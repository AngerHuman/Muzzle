import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { encodeFrame, FRAME_BYE, FrameParser, frameTypeForPayload } from "@muzzle/protocol/frame";
import { createSelfSignedEd25519Cert } from "@muzzle/protocol/x509";
import { TcpApi } from "../api/tcp";
import {
  createDefaultBackoff,
  createExclaveSession,
  type ExclaveLimits,
  type ExclaveSession,
  parseStaleFromCloseReason,
} from "./session";

/** Self-signed Ed25519 cert, generated in-process (same code as the server). */
function makeCert(cn: string, sans?: string[]): { certPem: string; keyPem: string } {
  const { certPem, keyPem } = createSelfSignedEd25519Cert({ cn, days: 1, sans });
  return { certPem, keyPem };
}

const SERVER_CERT = makeCert("muzzle-test-server", ["IP:127.0.0.1", "DNS:localhost"]);
const CLIENT_CERT = makeCert("ex_test0001");

type FakeSocket = Bun.Socket<{ handshake: number; parser: FrameParser }>;

interface FakeHubOptions {
  /** Sent in `welcome`; controls the client's app-ping cadence. */
  heartbeatIntervalMs?: number;
  /** Overrides merged into `welcome.limits`. */
  limits?: Partial<ExclaveLimits>;
  /** Methods advertised in `welcome.capabilities` (default: all three). */
  capabilities?: string[];
  /** The first N handshakes receive a `welcome` with an invalid `sessionId`. */
  malformedWelcomeHandshakes?: number;
  /** Custom open behavior (close codes, terminates); default sends a welcome. */
  onOpen?: (socket: FakeSocket) => void;
  /** The first N handshakes are closed with `4409 session_conflict`. */
  conflicts?: number;
  /** This exact handshake is closed with `4409` (after an earlier welcome). */
  conflictAt?: number;
  /** Close reason used for `4409` (default `session_conflict`). */
  conflictReason?: string;
}

interface FakeHub {
  /** The http origin the session derives its host from. */
  baseUrl(): string;
  tcpPort(): number;
  handshakes(): number;
  pings(): Array<Record<string, unknown>>;
  ops(): Array<Record<string, unknown>>;
  /** Pushes a frame to every open socket (protocol-level errors). */
  broadcast(payload: Record<string, unknown>): void;
  /** Abruptly kills every open socket (the client sees close code 1006). */
  terminateAll(): void;
  stop(): void;
}

const hubs: FakeHub[] = [];
const sessions: ExclaveSession[] = [];

afterEach(() => {
  for (const session of sessions.splice(0)) session.stop();
});

afterAll(() => {
  for (const hub of hubs.splice(0)) hub.stop();
});

function closeWith(socket: FakeSocket, code: number, reason: string): void {
  try {
    socket.write(encodeFrame(FRAME_BYE, { code, reason }));
  } catch {
    // Already gone.
  }
  socket.end();
}

/** A minimal stand-in for the server side of the `muzzle-tcp-v1` contract. */
function startFakeHub(options: FakeHubOptions = {}): FakeHub {
  const state = {
    handshakes: 0,
    pings: [] as Array<Record<string, unknown>>,
    ops: [] as Array<Record<string, unknown>>,
  };
  const sockets = new Set<FakeSocket>();

  const listener = Bun.listen<{ handshake: number; parser: FrameParser }>({
    hostname: "127.0.0.1",
    port: 0,
    tls: { cert: SERVER_CERT.certPem, key: SERVER_CERT.keyPem },
    socket: {
      open(socket) {
        state.handshakes += 1;
        const handshake = state.handshakes;
        socket.data = { handshake, parser: new FrameParser(1_048_576) };
        sockets.add(socket);

        if (options.onOpen) {
          options.onOpen(socket);
          return;
        }
        if (options.conflicts !== undefined && handshake <= options.conflicts) {
          closeWith(socket, 4409, options.conflictReason ?? "session_conflict");
          return;
        }
        if (options.conflictAt === handshake) {
          closeWith(socket, 4409, options.conflictReason ?? "session_conflict");
          return;
        }
        if (
          options.malformedWelcomeHandshakes !== undefined &&
          handshake <= options.malformedWelcomeHandshakes
        ) {
          socket.write(
            encodeFrame(frameTypeForPayload({ type: "welcome" }), {
              type: "welcome",
              sessionId: 42,
              heartbeatIntervalMs: 5_000,
              protocolVersion: 1,
            }),
          );
          return;
        }
        sendWelcome(socket);
      },
      data(socket, chunk) {
        let frames: ReturnType<FrameParser["push"]>;
        try {
          frames = socket.data.parser.push(chunk);
        } catch {
          closeWith(socket, 1009, "frame_too_large");
          return;
        }
        for (const frame of frames) {
          if (frame.type === FRAME_BYE) {
            socket.end();
            return;
          }
          let payload: Record<string, unknown>;
          try {
            payload = JSON.parse(frame.payloadText) as Record<string, unknown>;
          } catch {
            continue;
          }
          if (payload.type === "ping") {
            state.pings.push(payload);
            socket.write(
              encodeFrame(frameTypeForPayload({ type: "pong" }), {
                type: "pong",
                ts: typeof payload.ts === "number" ? payload.ts : null,
                serverTime: new Date().toISOString(),
              }),
            );
            continue;
          }
          if (payload.type !== "op") continue;
          answerOp(socket, payload);
        }
      },
      close(socket) {
        sockets.delete(socket);
      },
      error() {
        // Close follows.
      },
    },
  });

  function sendWelcome(socket: FakeSocket): void {
    const handshake = socket.data.handshake;
    socket.write(
      encodeFrame(frameTypeForPayload({ type: "welcome" }), {
        type: "welcome",
        sessionId: `sess-${handshake}`,
        exclaveId: "ex_test",
        serverTime: new Date().toISOString(),
        heartbeatIntervalMs: options.heartbeatIntervalMs ?? 5_000,
        protocolVersion: 1,
        limits: {
          maxOpFrameBytes: 131_072,
          maxConcurrentOps: 4,
          opsPerWindow: 20,
          windowMs: 10_000,
          sessionStaleMs: 60_000,
          ...options.limits,
        },
        capabilities: options.capabilities ?? ["secrets.list", "secrets.get", "secrets.inject"],
      }),
    );
  }

  /** Minimal `secrets.*` responder for TcpApi tests. */
  function answerOp(socket: FakeSocket, payload: Record<string, unknown>): void {
    state.ops.push(payload);
    const opId = payload.opId;
    const params = (payload.params ?? {}) as Record<string, unknown>;
    const send = (frame: Record<string, unknown>) =>
      socket.write(encodeFrame(frameTypeForPayload(frame), frame));

    if (payload.method === "secrets.list") {
      send({
        type: "ok",
        opId,
        result: {
          secrets: [
            {
              key: "my_token",
              type: "login",
              modes: { plain: true, inject: false, rest: false },
              fields: { username: "<REDACTED>", password: "<REDACTED>", totp: "EMPTY" },
              uris: [{ uri: "https://example.com/login", match: "host" }],
            },
          ],
          total: 1,
          truncated: false,
        },
      });
      return;
    }

    if (payload.method === "secrets.get" || payload.method === "secrets.inject") {
      if (params.key === "silent-forever" || params.key === "hang") return;
      if (params.key === "no-code") {
        send({ type: "err", opId, message: "broken" });
        return;
      }
      if (params.key === "my_token") {
        const field = params.field;
        if (field === "username") {
          send({ type: "ok", opId, result: { value: "fake-user" } });
          return;
        }
        if (typeof field === "string") {
          send({
            type: "err",
            opId,
            code: "bad_request",
            message: "Malformed operation request.",
            details: { reason: "field", field },
          });
          return;
        }
        send({ type: "ok", opId, result: { value: "fake-secret-value" } });
        return;
      }
      send({
        type: "err",
        opId,
        code: "mode_forbidden",
        message: "Secret mode is disabled for this key.",
        details: { reason: "mode", mode: "plain" },
      });
      return;
    }

    send({ type: "err", opId, code: "unknown_op", message: "Unknown operation." });
  }

  const hub: FakeHub = {
    baseUrl: () => `http://127.0.0.1:${listener.port}`,
    tcpPort: () => listener.port,
    handshakes: () => state.handshakes,
    pings: () => state.pings,
    ops: () => state.ops,
    broadcast(payload) {
      const frame = encodeFrame(frameTypeForPayload(payload), payload);
      for (const socket of sockets) socket.write(frame);
    },
    terminateAll() {
      for (const socket of sockets) socket.terminate();
    },
    stop() {
      listener.stop();
    },
  };
  hubs.push(hub);
  return hub;
}

function track(session: ExclaveSession): ExclaveSession {
  sessions.push(session);
  return session;
}

function connect(hub: FakeHub, extra: Partial<Parameters<typeof createExclaveSession>[0]> = {}) {
  return createExclaveSession({
    baseUrl: hub.baseUrl(),
    tcpPort: hub.tcpPort(),
    clientCert: CLIENT_CERT.certPem,
    clientKey: CLIENT_CERT.keyPem,
    serverCert: SERVER_CERT.certPem,
    log: () => {},
    ...extra,
  });
}

async function waitFor(check: () => boolean, timeoutMs = 2_000): Promise<void> {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (check()) return;
    await Bun.sleep(5);
  }
  throw new Error("Timed out waiting for a condition");
}

describe("createDefaultBackoff", () => {
  test("doubles from 1s and caps at 30s", () => {
    const next = createDefaultBackoff();
    expect([next(), next(), next(), next(), next(), next(), next(), next()]).toEqual([
      1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000, 30_000,
    ]);
  });
});

describe("parseStaleFromCloseReason", () => {
  test("extracts the stale window from the 4409 close reason", () => {
    expect(parseStaleFromCloseReason("session_conflict;stale_ms=40")).toBe(40);
    expect(parseStaleFromCloseReason("stale_ms=60000")).toBe(60_000);
    expect(parseStaleFromCloseReason("session_conflict;stale_ms=1;extra=1")).toBe(1);
  });

  test("malformed, fractional, absent or out-of-range values fall back", () => {
    for (const reason of [
      "",
      "session_conflict",
      "session_conflict;stale_ms=",
      "session_conflict;stale_ms=abc",
      "session_conflict;stale_ms=40.5",
      "session_conflict;stale_ms=0",
      "session_conflict;stale_ms=-5",
      "session_conflict;stale_ms=86400001",
    ]) {
      expect(parseStaleFromCloseReason(reason)).toBeUndefined();
    }
  });
});

describe("exclave session", () => {
  test("connects over mTLS and becomes ready on welcome", async () => {
    const hub = startFakeHub({ heartbeatIntervalMs: 5_000 });
    const session = track(connect(hub));

    await waitFor(() => session.isReady());

    expect(session.state()).toBe("ready");
    expect(session.sessionId()).toBe("sess-1");
  });

  test("a dial hostname outside the server certificate SAN still handshakes", async () => {
    // `muzzle.localhost` resolves to 127.0.0.1 on macOS and on CI's
    // systemd-resolved, but it is NOT in the pinned certificate's SAN
    // (`IP:127.0.0.1`, `DNS:localhost`). Identity is the fingerprint pin, so
    // the handshake must not care (rejectUnauthorized would have aborted it
    // on Linux — the production incident this test guards against).
    const hub = startFakeHub({ heartbeatIntervalMs: 5_000 });
    const session = track(connect(hub, { baseUrl: `http://muzzle.localhost:${hub.tcpPort()}` }));

    await waitFor(() => session.isReady());

    expect(session.state()).toBe("ready");
    expect(hub.handshakes()).toBe(1);
  });

  test("a stalled handshake trips the welcome watchdog and retries with a diagnostic", async () => {
    // A plain TCP listener that accepts and never sends a byte: the TLS
    // handshake can never complete and NO error or close follows — without
    // the watchdog the session would hang in `connecting` silently.
    const stalled = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });

    const lines: string[] = [];
    const delays: number[] = [];
    let watchdogFirings = 0;
    const session = track(
      createExclaveSession({
        baseUrl: `http://127.0.0.1:${stalled.port}`,
        tcpPort: stalled.port,
        clientCert: CLIENT_CERT.certPem,
        clientKey: CLIENT_CERT.keyPem,
        serverCert: SERVER_CERT.certPem,
        welcomeTimeoutMs: 60,
        backoff: () => {
          delays.push(5);
          return 5;
        },
        log: (line) => {
          if (line.includes("stalled")) watchdogFirings += 1;
          lines.push(line);
        },
      }),
    );

    try {
      await waitFor(() => watchdogFirings >= 2);
    } finally {
      session.stop();
      stalled.stop();
    }

    // Each firing explains itself instead of hanging on a bare 1006.
    expect(lines.some((line) => line.includes("stalled: no server response"))).toBe(true);
    expect(delays.length).toBeGreaterThanOrEqual(1);
    expect(session.state()).not.toBe("terminal");
  });

  test("a rogue server certificate is terminal 4402 (pin check fails)", async () => {
    const rogue = makeCert("rogue-server", ["IP:127.0.0.1"]);
    const hub = startFakeHub({ heartbeatIntervalMs: 5_000 });
    const lines: string[] = [];
    const session = track(
      connect(hub, {
        serverCert: rogue.certPem,
        backoff: () => 5,
        log: (line) => lines.push(line),
      }),
    );

    await waitFor(() => session.state() === "terminal");

    expect(lines.some((line) => line.includes("TLS certificate pin check failed"))).toBe(true);
    await Bun.sleep(60);
    // Depending on the TLS stack the rogue cert is rejected either during the
    // handshake (0 completed opens) or by the fingerprint pin in `open` (1);
    // either way the session is terminal and never retried.
    expect(hub.handshakes()).toBeLessThanOrEqual(1);
  });

  test("multi-pin: any certificate in serverCerts is accepted ([current, next])", async () => {
    const next = makeCert("muzzle-server-next", ["IP:127.0.0.1"]);
    const hub = startFakeHub({ heartbeatIntervalMs: 5_000 });

    // [next, current] and [current, next] both accept the live server cert.
    for (const serverCerts of [
      [next.certPem, SERVER_CERT.certPem],
      [SERVER_CERT.certPem, next.certPem],
    ]) {
      const session = track(connect(hub, { serverCerts }));
      await waitFor(() => session.isReady());
      expect(session.isReady()).toBe(true);
    }
  });

  test("multi-pin: a list without the live server cert is terminal 4402", async () => {
    const rogue = makeCert("rogue-server", ["IP:127.0.0.1"]);
    const next = makeCert("muzzle-server-next", ["IP:127.0.0.1"]);
    const hub = startFakeHub({ heartbeatIntervalMs: 5_000 });
    const session = track(
      connect(hub, { serverCerts: [rogue.certPem, next.certPem], backoff: () => 5 }),
    );
    await waitFor(() => session.state() === "terminal");
    expect(session.state()).toBe("terminal");
  });

  test("sends app-level ping frames on the welcome heartbeat interval", async () => {
    const hub = startFakeHub({ heartbeatIntervalMs: 15 });
    track(connect(hub));

    await waitFor(() => hub.pings().length >= 2);

    const [ping] = hub.pings();
    expect(ping?.type).toBe("ping");
    expect(typeof ping?.ts).toBe("number");
  });

  test("4401 is terminal: no retry, a single rejection line", async () => {
    const hub = startFakeHub({
      onOpen: (socket) => closeWith(socket, 4401, "invalid_certificate"),
    });
    const lines: string[] = [];
    const delays: number[] = [];
    const session = track(
      connect(hub, {
        backoff: () => {
          delays.push(5);
          return 5;
        },
        log: (line) => lines.push(line),
      }),
    );

    await waitFor(() => session.state() === "terminal");

    expect(lines).toEqual(["exclave rejected: client certificate invalid or revoked"]);
    // A retry (5ms backoff) would have fired well inside this window.
    await Bun.sleep(80);
    expect(hub.handshakes()).toBe(1);
    expect(delays).toEqual([]);
  });

  test("4403 is terminal: no retry", async () => {
    const hub = startFakeHub({ onOpen: (socket) => closeWith(socket, 4403, "revoked") });
    const lines: string[] = [];
    const session = track(connect(hub, { backoff: () => 5, log: (line) => lines.push(line) }));

    await waitFor(() => session.state() === "terminal");

    expect(lines).toEqual(["exclave rejected: client certificate invalid or revoked"]);
    await Bun.sleep(80);
    expect(hub.handshakes()).toBe(1);
  });

  test("an abnormal close (1006) reconnects with the next backoff step", async () => {
    const hub = startFakeHub({ heartbeatIntervalMs: 5_000 });
    const delays: number[] = [];
    const session = track(
      connect(hub, {
        backoff: () => {
          const delay = delays.length === 0 ? 7 : 11;
          delays.push(delay);
          return delay;
        },
      }),
    );

    await waitFor(() => session.isReady());
    const firstSessionId = session.sessionId();
    expect(firstSessionId).toBe("sess-1");

    hub.terminateAll();
    await waitFor(() => hub.handshakes() === 2);
    await waitFor(() => session.isReady());

    expect(delays).toEqual([7]);
    expect(session.sessionId()).not.toBe(firstSessionId);

    hub.terminateAll();
    await waitFor(() => hub.handshakes() === 3);
    await waitFor(() => session.isReady());

    // The second reconnect used the NEXT backoff step.
    expect(delays).toEqual([7, 11]);
  });

  test("a refused first connect keeps trying", async () => {
    const temp = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
    const deadPort = temp.port;
    temp.stop();

    const attempts: number[] = [];
    const session = track(
      createExclaveSession({
        baseUrl: `http://127.0.0.1:${deadPort}`,
        tcpPort: deadPort,
        clientCert: CLIENT_CERT.certPem,
        clientKey: CLIENT_CERT.keyPem,
        serverCert: SERVER_CERT.certPem,
        backoff: () => {
          attempts.push(5);
          return 5;
        },
        log: () => {},
      }),
    );

    await waitFor(() => attempts.length >= 3);

    expect(session.isReady()).toBe(false);
    expect(session.state()).not.toBe("terminal");
  });

  test("a single 4409 waits out the stale window (not the normal backoff) and reconnects", async () => {
    const hub = startFakeHub({ conflicts: 1 });
    let backoffCalls = 0;
    const session = track(
      connect(hub, {
        staleDelayMs: 15,
        backoff: () => {
          backoffCalls += 1;
          return 5;
        },
      }),
    );

    await waitFor(() => session.isReady());

    expect(hub.handshakes()).toBe(2);
    // A 4409 retry is stale-window paced, never the normal reconnect backoff.
    expect(backoffCalls).toBe(0);
    expect(session.state()).toBe("ready");
  });

  test("three consecutive 4409 closes are terminal (duplicate binary)", async () => {
    const hub = startFakeHub({ conflicts: 99 });
    const lines: string[] = [];
    const session = track(
      connect(hub, { staleDelayMs: 5, backoff: () => 5, log: (line) => lines.push(line) }),
    );

    await waitFor(() => session.state() === "terminal");

    expect(hub.handshakes()).toBe(3);
    expect(lines.some((line) => line.includes("this binary appears to be a duplicate"))).toBe(true);

    await Bun.sleep(80);
    expect(hub.handshakes()).toBe(3);
  });

  test("welcome limits are parsed and exposed", async () => {
    const hub = startFakeHub({
      limits: { maxConcurrentOps: 3, sessionStaleMs: 1_234 },
    });
    const session = track(connect(hub));

    await waitFor(() => session.isReady());

    expect(session.limits()).toEqual({
      maxOpFrameBytes: 131_072,
      maxConcurrentOps: 3,
      opsPerWindow: 20,
      windowMs: 10_000,
      sessionStaleMs: 1_234,
    });
  });

  test("4409 pacing derives from the advertised sessionStaleMs", async () => {
    const hub = startFakeHub({ conflictAt: 2, limits: { sessionStaleMs: 20 } });
    const session = track(connect(hub, { backoff: () => 5 }));

    await waitFor(() => session.isReady());
    expect(session.limits().sessionStaleMs).toBe(20);

    // Force a reconnect whose handshake 2 is rejected with 4409: the retry
    // delay now comes from the advertised 20 ms stale window, not the 60 s default.
    const started = Date.now();
    hub.terminateAll();
    await waitFor(() => session.state() !== "ready");
    await waitFor(() => session.isReady() && hub.handshakes() === 3);
    const elapsed = Date.now() - started;

    expect(hub.handshakes()).toBe(3);
    expect(elapsed).toBeGreaterThanOrEqual(20);
    expect(elapsed).toBeLessThan(1_000);
  });

  test("a 4409 close reason carries the stale window before any welcome", async () => {
    const hub = startFakeHub({
      conflicts: 1,
      conflictReason: "session_conflict;stale_ms=40",
    });
    const session = track(connect(hub, { backoff: () => 5 }));

    let conflictAt = 0;
    session.onStateChange((change) => {
      if (change.state === "backoff" && change.closeCode === 4409) conflictAt = Date.now();
    });

    await waitFor(() => session.isReady());

    expect(hub.handshakes()).toBe(2);
    expect(conflictAt).toBeGreaterThan(0);
    // 40 ms advertised + 500..750 ms jitter, not the 60 s default.
    const elapsed = Date.now() - conflictAt;
    expect(elapsed).toBeGreaterThanOrEqual(500);
    expect(elapsed).toBeLessThan(1_500);
  });

  test("a malformed 4409 reason falls back to the advertised limits", async () => {
    const hub = startFakeHub({
      conflicts: 1,
      conflictReason: "session_conflict;stale_ms=not-a-number",
      limits: { sessionStaleMs: 20 },
    });
    const session = track(connect(hub, { staleDelayMs: 10 }));

    await waitFor(() => session.isReady());

    // The test override still wins; the malformed reason is simply ignored.
    expect(hub.handshakes()).toBe(2);
    expect(session.isReady()).toBe(true);
  });

  test("a malformed welcome closes the socket and a second handshake follows", async () => {
    const hub = startFakeHub({ malformedWelcomeHandshakes: 1 });
    const states: string[] = [];
    const messages: Array<Record<string, unknown>> = [];
    const session = track(connect(hub, { backoff: () => 5 }));
    session.onStateChange((change) => states.push(change.state));
    session.onMessage((message) => messages.push(message));

    await waitFor(() => session.isReady());

    expect(hub.handshakes()).toBe(2);
    expect(states).toContain("backoff");
    expect(session.sessionId()).toBe("sess-2");
    // The rejected welcome must not reach subscribers; only the accepted one does.
    expect(messages.some((message) => message.type === "welcome" && message.sessionId === 42)).toBe(
      false,
    );
  });
});

describe("TcpApi over the exclave session", () => {
  function createApi(hub: FakeHub, options: { timeoutMs?: number } = {}) {
    const session = track(connect(hub));
    const api = new TcpApi(
      {
        baseUrl: hub.baseUrl(),
        tcpPort: hub.tcpPort(),
        clientCert: CLIENT_CERT.certPem,
        clientKey: CLIENT_CERT.keyPem,
        serverCert: SERVER_CERT.certPem,
        serverCerts: [SERVER_CERT.certPem],
      },
      session,
      options,
    );
    return { api, session };
  }

  test("get returns the value from an ok frame", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    expect(await api.get("my_token")).toBe("fake-secret-value");
  });

  test("list returns the paging envelope with key/modes summaries", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    expect(await api.list()).toEqual({
      secrets: [
        {
          key: "my_token",
          type: "login",
          modes: { plain: true, inject: false, rest: false },
          fields: { username: "<REDACTED>", password: "<REDACTED>", totp: "EMPTY" },
          uris: [{ uri: "https://example.com/login", match: "host" }],
        },
      ],
      total: 1,
      truncated: false,
    });
  });

  test("get with field sends params.field and returns the field value", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    expect(await api.get("my_token", "username")).toBe("fake-user");
    const op = hub.ops().at(-1);
    expect(op?.method).toBe("secrets.get");
    expect(op?.params).toEqual({ key: "my_token", field: "username" });
  });

  test("get without field sends no field param", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    expect(await api.get("my_token")).toBe("fake-secret-value");
    expect(hub.ops().at(-1)?.params).toEqual({ key: "my_token" });
  });

  test("a malformed field is rejected client-side without a round-trip", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    const before = hub.ops().length;
    await expect(api.get("my_token", "bad field!")).rejects.toThrow("field must be 1–64 chars");
    expect(hub.ops().length).toBe(before);
  });

  test("getForInject forwards field in secrets.inject params", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    expect(await api.getForInject("my_token", "SITE_USER", "sh", undefined, "username")).toBe(
      "fake-user",
    );
    const op = hub.ops().at(-1);
    expect(op?.params).toEqual({
      key: "my_token",
      envVar: "SITE_USER",
      command: "sh",
      field: "username",
    });
  });

  test("getForInject sends secrets.inject and returns the value", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    expect(await api.getForInject("my_token", "TOKEN", "sh", ["-c", "true"])).toBe(
      "fake-secret-value",
    );
    const op = hub.ops().at(-1);
    expect(op?.method).toBe("secrets.inject");
    expect(op?.params).toEqual({
      key: "my_token",
      envVar: "TOKEN",
      command: "sh",
      args: ["-c", "true"],
    });
  });

  test("server error codes are rendered verbatim", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    await expect(api.get("denied")).rejects.toThrow(
      "muzzle: mode_forbidden: Secret mode is disabled for this key.",
    );
  });

  test("a silent server times out the op", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub, { timeoutMs: 40 });
    await waitFor(() => session.isReady());

    await expect(api.get("silent-forever")).rejects.toThrow("timed out after 40ms");
  });

  test("ops fail fast while the session is not ready", async () => {
    const hub = startFakeHub({ onOpen: () => {} });
    const { api } = createApi(hub);

    await expect(api.get("my_token")).rejects.toThrow(
      "muzzle: exclave session down (state=connecting)",
    );
  });

  test("closing the session rejects pending ops immediately", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    const pending = api.get("hang");
    await waitFor(() => hub.ops().length === 1);
    hub.terminateAll();

    await expect(pending).rejects.toThrow("muzzle: exclave session lost (close 1006)");
  });

  test("a pre-ops server has no secrets protocol", async () => {
    const hub = startFakeHub({
      onOpen: (socket) => {
        socket.write(
          encodeFrame(frameTypeForPayload({ type: "welcome" }), {
            type: "welcome",
            sessionId: "sess-legacy",
            exclaveId: "ex_test",
            serverTime: new Date().toISOString(),
            heartbeatIntervalMs: 5_000,
          }),
        );
      },
    });
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    expect(session.protocolVersion()).toBeNull();
    expect(session.hasSecretsProtocol()).toBe(false);
    await expect(api.get("my_token")).rejects.toThrow("muzzle: server has no secrets protocol");
  });

  test("a protocol-level err (opId null) fails every pending op immediately", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    const pending = api.get("hang");
    await waitFor(() => hub.ops().length === 1);

    hub.broadcast({
      type: "err",
      opId: null,
      code: "server_error",
      message: "Internal server error.",
    });

    await expect(pending).rejects.toThrow("muzzle: server_error: Internal server error.");
  });

  test("an oversized op frame is rejected locally without reaching the server", async () => {
    const hub = startFakeHub({ limits: { maxOpFrameBytes: 100 } });
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    await expect(api.getForInject("my_token", "TOKEN", "sh", ["x".repeat(200)])).rejects.toThrow(
      "muzzle: op secrets.inject exceeds 100 bytes",
    );
    expect(hub.ops()).toHaveLength(0);
  });

  test("a fifth concurrent op is rejected locally", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    const pending = [api.get("hang"), api.get("hang"), api.get("hang"), api.get("hang")];
    for (const op of pending) op.catch(() => {});
    await waitFor(() => hub.ops().length === 4);

    await expect(api.get("hang")).rejects.toThrow("muzzle: too many concurrent ops (max 4)");
    expect(hub.ops()).toHaveLength(4);
  });

  test("the advertised capabilities gate each call", async () => {
    const hub = startFakeHub({ capabilities: ["secrets.list"] });
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    await expect(api.get("my_token")).rejects.toThrow(
      "muzzle: server does not support secrets.get",
    );
    expect(hub.ops()).toHaveLength(0);
  });

  test("an err frame without a code is malformed_response", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    await expect(api.get("no-code")).rejects.toThrow("muzzle: malformed_response: broken");
  });
});
