import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { createSelfSignedEd25519Cert } from "@muzzle/protocol/x509";
import {
  decodeFrame,
  encodeWireFrame,
  encodeWireMessage,
  MESSAGE_TYPE,
  type Op,
  type Ping,
  type WelcomeLimits,
  type WireCloseCode,
  WireFrameReader,
  type WireMessage,
} from "@muzzle/wire";
import { ApiRateLimitedError } from "../api";
import { TcpApi } from "../api/tcp";
import {
  createDefaultBackoff,
  createExclaveSession,
  type ExclaveEvent,
  type ExclaveSession,
  type ExclaveSessionOptions,
} from "./session";

/** Self-signed Ed25519 cert, generated in-process (same code as the server). */
function makeCert(cn: string, sans?: string[]): { certPem: string; keyPem: string } {
  const { certPem, keyPem } = createSelfSignedEd25519Cert({ cn, days: 1, sans });
  return { certPem, keyPem };
}

const SERVER_CERT = makeCert("muzzle-test-server", ["IP:127.0.0.1", "DNS:localhost"]);
const CLIENT_CERT = makeCert("ex_test0001");

type FakeSocket = Bun.Socket<{ handshake: number; reader: WireFrameReader }>;

interface FakeHubOptions {
  /** Overrides merged into `welcome.limits`. */
  limits?: Partial<WelcomeLimits>;
  /** Methods advertised in `welcome.capabilities` (default: all three). */
  capabilities?: string[];
  /** `heartbeatMs` the welcome negotiates (default 5 000). */
  heartbeatMs?: number;
  /** The first N handshakes receive a `welcome` with an invalid `sessionId`. */
  malformedWelcomeHandshakes?: number;
  /** Custom open behavior (close codes, terminates); default runs the handshake. */
  onOpen?: (socket: FakeSocket) => void;
  /** The first N handshakes are closed with `4409 session_conflict` on HELLO (pre-welcome). */
  conflicts?: number;
  /**
   * These handshakes are closed with `4409` on ATTEST — after a WELCOME, the
   * v2 order (a duplicate loses the slot at ATTEST, not at HELLO). A number
   * is one exact handshake; an array is a set of handshakes.
   */
  conflictAt?: number | number[];
  /** Close reason used for `4409` (default `session_conflict`). */
  conflictReason?: string;
  /** `retryAfterMs` carried by the `4409` bye (the real hub sends one). */
  conflictRetryAfterMs?: number;
  /** `sudoEnabled` carried by the `READY` (default `false`, like the real hub in Phase 0). */
  sudoEnabled?: boolean;
}

interface FakeHub {
  /** The http origin the session derives its host from. */
  baseUrl(): string;
  tcpPort(): number;
  handshakes(): number;
  /** PING frames the client's kernel keepalive sent. */
  pings(): Ping[];
  /** OP frames the hub received. */
  ops(): Op[];
  /** `eventId`s the client acked with an `EventAck`. */
  eventAcks(): number[];
  /** The `posture` of every ATTEST the hub received, in handshake order. */
  postures(): Record<string, unknown>[];
  /** Pushes one v2 message to every open socket. */
  broadcast(message: WireMessage): void;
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

function closeWith(
  socket: FakeSocket,
  code: WireCloseCode,
  reason: string,
  retryAfterMs?: number,
): void {
  // Deferred by a tick: the client's HELLO must land on a live socket first,
  // exactly like the real hub (which answers the handshake before it closes).
  setTimeout(() => {
    try {
      socket.write(
        encodeWireMessage({
          type: MESSAGE_TYPE.BYE,
          code,
          reason,
          ...(retryAfterMs === undefined ? {} : { retryAfterMs }),
        }),
      );
    } catch {
      // Already gone.
    }
    socket.end();
  }, 0);
}

/** The v2 welcome the fake hub sends; the session reads it as admission data. */
function makeWelcome(handshake: number, options: FakeHubOptions): WireMessage {
  return {
    type: MESSAGE_TYPE.WELCOME,
    sessionId: `sess-${handshake}`,
    serverNonce: crypto.randomUUID(),
    heartbeatMs: options.heartbeatMs ?? 5_000,
    ackEvery: 1,
    trustEpoch: 0,
    resume: false,
    limits: {
      maxBody: 131_072,
      maxInflight: 4,
      opsPerWindow: 20,
      windowMs: 10_000,
      sendWindowBytes: 0,
      eventWindow: 0,
      ...options.limits,
    },
    capabilities: options.capabilities ?? ["secrets.list", "secrets.get", "secrets.inject"],
    serverTime: new Date().toISOString(),
  };
}

/** A minimal stand-in for the server side of the `muzzle-tcp-v2` contract. */
function startFakeHub(options: FakeHubOptions = {}): FakeHub {
  const state = {
    handshakes: 0,
    pings: [] as Ping[],
    ops: [] as Op[],
    eventAcks: [] as number[],
    postures: [] as Record<string, unknown>[],
  };
  const sockets = new Set<FakeSocket>();

  const preWelcomeConflict = (handshake: number): boolean =>
    options.conflicts !== undefined && handshake <= options.conflicts;

  const postWelcomeConflict = (handshake: number): boolean => {
    const at = options.conflictAt;
    if (at === undefined) return false;
    return Array.isArray(at) ? at.includes(handshake) : at === handshake;
  };

  const listener = Bun.listen<{ handshake: number; reader: WireFrameReader }>({
    hostname: "127.0.0.1",
    port: 0,
    tls: { cert: SERVER_CERT.certPem, key: SERVER_CERT.keyPem },
    socket: {
      open(socket) {
        state.handshakes += 1;
        socket.data = { handshake: state.handshakes, reader: new WireFrameReader() };
        sockets.add(socket);

        if (options.onOpen) {
          options.onOpen(socket);
        }
      },
      data(socket, chunk) {
        let frames: ReturnType<WireFrameReader["push"]>;
        try {
          frames = socket.data.reader.push(chunk);
        } catch {
          closeWith(socket, 1009, "frame_too_large");
          return;
        }
        for (const frame of frames) {
          let message: WireMessage;
          try {
            message = decodeFrame(frame);
          } catch {
            continue;
          }
          switch (message.type) {
            case MESSAGE_TYPE.PING:
              state.pings.push(message);
              socket.write(
                encodeWireMessage({ type: MESSAGE_TYPE.PONG, ts: Date.now(), echo: message.ts }),
              );
              break;
            case MESSAGE_TYPE.PONG:
              break;
            case MESSAGE_TYPE.BYE:
              socket.end();
              break;
            case MESSAGE_TYPE.HELLO: {
              const handshake = socket.data.handshake;
              if (preWelcomeConflict(handshake)) {
                closeWith(
                  socket,
                  4409,
                  options.conflictReason ?? "session_conflict",
                  options.conflictRetryAfterMs,
                );
                break;
              }
              if (
                options.malformedWelcomeHandshakes !== undefined &&
                handshake <= options.malformedWelcomeHandshakes
              ) {
                // A welcome the v2 schema rejects (`sessionId` is not a
                // string): the client's codec answers 1002, like any bad frame.
                socket.write(
                  encodeWireFrame(
                    { type: MESSAGE_TYPE.WELCOME },
                    Buffer.from(
                      JSON.stringify({
                        sessionId: 42,
                        serverNonce: "n",
                        heartbeatMs: 5_000,
                        ackEvery: 1,
                        trustEpoch: 0,
                        resume: false,
                        limits: {
                          maxBody: 131_072,
                          maxInflight: 4,
                          opsPerWindow: 20,
                          windowMs: 10_000,
                          sendWindowBytes: 0,
                          eventWindow: 0,
                        },
                        capabilities: [],
                        serverTime: new Date().toISOString(),
                      }),
                      "utf8",
                    ),
                  ),
                );
                break;
              }
              socket.write(encodeWireMessage(makeWelcome(handshake, options)));
              break;
            }
            case MESSAGE_TYPE.EVENT_ACK:
              state.eventAcks.push(message.eventId);
              break;
            case MESSAGE_TYPE.ATTEST:
              state.postures.push(message.posture);
              if (postWelcomeConflict(socket.data.handshake)) {
                closeWith(
                  socket,
                  4409,
                  options.conflictReason ?? "session_conflict",
                  options.conflictRetryAfterMs,
                );
                break;
              }
              socket.write(
                encodeWireMessage({
                  type: MESSAGE_TYPE.READY,
                  capabilities: options.capabilities ?? [
                    "secrets.list",
                    "secrets.get",
                    "secrets.inject",
                  ],
                  sudoEnabled: options.sudoEnabled ?? false,
                  expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
                }),
              );
              break;
            case MESSAGE_TYPE.OP:
              answerOp(socket, message);
              break;
            default:
              break;
          }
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

  /** Minimal `secrets.*` responder for TcpApi tests; the v2 RESULT/ERROR shapes. */
  function answerOp(socket: FakeSocket, op: Op): void {
    state.ops.push(op);
    const params = (op.params ?? {}) as Record<string, unknown>;
    const send = (message: WireMessage) => socket.write(encodeWireMessage(message));

    if (op.method === "secrets.list") {
      send({
        type: MESSAGE_TYPE.RESULT,
        opId: op.opId,
        durationMs: 1,
        result: {
          secrets: [
            {
              key: "my_token",
              type: "login",
              modes: { plain: true, inject: false, browser: false },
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

    if (op.method === "secrets.inject") {
      if (params.key === "silent-forever" || params.key === "hang") return;
      if (params.key !== "my_token") {
        send({
          type: MESSAGE_TYPE.ERROR,
          opId: op.opId,
          code: "mode_forbidden",
          message: "Secret mode is disabled for this key.",
          retryable: false,
          details: { reason: "mode", mode: "plain" },
        });
        return;
      }
      // The v2 multi-field answer: one value per requested field, and the
      // Hub's own sensitivity verdict (a username is not sensitive).
      const env = (params.env ?? {}) as Record<string, string>;
      if (Object.values(env).includes("missing")) {
        send({
          type: MESSAGE_TYPE.ERROR,
          opId: op.opId,
          code: "bad_request",
          message: "Malformed operation request.",
          retryable: false,
          details: { reason: "field", field: "missing" },
        });
        return;
      }
      const values: Record<string, string> = {};
      for (const field of new Set(Object.values(env))) {
        values[field] = field === "username" ? "fake-user" : "fake-secret-value";
      }
      send({
        type: MESSAGE_TYPE.RESULT,
        opId: op.opId,
        durationMs: 1,
        result: {
          values,
          sensitiveFields: Object.keys(values).filter((field) => field !== "username"),
        },
      });
      return;
    }

    if (op.method === "secrets.get") {
      if (params.key === "silent-forever" || params.key === "hang") return;
      if (params.key === "no-code") {
        send({
          type: MESSAGE_TYPE.ERROR,
          opId: op.opId,
          code: "",
          message: "broken",
          retryable: false,
        });
        return;
      }
      if (params.key === "my_token") {
        const field = params.field;
        if (field === "username") {
          send({
            type: MESSAGE_TYPE.RESULT,
            opId: op.opId,
            durationMs: 1,
            result: { value: "fake-user" },
          });
          return;
        }
        if (typeof field === "string") {
          send({
            type: MESSAGE_TYPE.ERROR,
            opId: op.opId,
            code: "bad_request",
            message: "Malformed operation request.",
            retryable: false,
            details: { reason: "field", field },
          });
          return;
        }
        send({
          type: MESSAGE_TYPE.RESULT,
          opId: op.opId,
          durationMs: 1,
          result: { value: "fake-secret-value" },
        });
        return;
      }
      send({
        type: MESSAGE_TYPE.ERROR,
        opId: op.opId,
        code: "mode_forbidden",
        message: "Secret mode is disabled for this key.",
        retryable: false,
        details: { reason: "mode", mode: "plain" },
      });
      return;
    }

    send({
      type: MESSAGE_TYPE.ERROR,
      opId: op.opId,
      code: "unknown_op",
      message: "Unknown operation.",
      retryable: false,
    });
  }

  const hub: FakeHub = {
    baseUrl: () => `http://127.0.0.1:${listener.port}`,
    tcpPort: () => listener.port,
    handshakes: () => state.handshakes,
    pings: () => state.pings,
    ops: () => state.ops,
    eventAcks: () => state.eventAcks,
    postures: () => state.postures,
    broadcast(message) {
      const frame = encodeWireMessage(message);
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

function connect(hub: FakeHub, extra: Partial<ExclaveSessionOptions> = {}): ExclaveSession {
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

describe("exclave session", () => {
  test("connects over mTLS and becomes ready on welcome", async () => {
    const hub = startFakeHub();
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
    const hub = startFakeHub();
    const session = track(connect(hub, { baseUrl: `http://muzzle.localhost:${hub.tcpPort()}` }));

    await waitFor(() => session.isReady());

    expect(session.state()).toBe("ready");
    expect(hub.handshakes()).toBe(1);
  });

  test("a stalled handshake trips the attempt deadline and retries with a diagnostic", async () => {
    // A plain TCP listener that accepts and never sends a byte: the TLS
    // handshake can never complete and NO error or close follows — without
    // the deadline the session would hang in `connecting` silently.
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
    const hub = startFakeHub();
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
    // handshake (0 completed opens) or by the dialer's pin check (1); either
    // way the session is terminal and never retried.
    expect(hub.handshakes()).toBeLessThanOrEqual(1);
  });

  test("multi-pin: any certificate in serverCerts is accepted ([current, next])", async () => {
    const next = makeCert("muzzle-server-next", ["IP:127.0.0.1"]);
    const hub = startFakeHub();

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
    const hub = startFakeHub();
    const session = track(
      connect(hub, { serverCerts: [rogue.certPem, next.certPem], backoff: () => 5 }),
    );
    await waitFor(() => session.state() === "terminal");
    expect(session.state()).toBe("terminal");
  });

  test("the kernel keepalive pings on the negotiated welcome heartbeat", async () => {
    // The client fallback is deliberately long (60 s): the fast pings below
    // can only come from the welcome's negotiated heartbeatMs re-arming the
    // kernel timers (F09). The explicit dead window keeps the 4408 liveness
    // window far away while the test runs.
    const hub = startFakeHub({ heartbeatMs: 15 });
    track(connect(hub, { heartbeatMs: 60_000, deadWindowMs: 120_000 }));

    await waitFor(() => hub.pings().length >= 2);

    const [ping] = hub.pings();
    expect(ping?.type).toBe(MESSAGE_TYPE.PING);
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
    const hub = startFakeHub();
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

  test("a single 4409 waits out the explicit stale window (not the normal backoff) and reconnects", async () => {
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
    // The v2 order: every handshake gets a WELCOME, then loses the slot at
    // ATTEST. A WELCOME is not a fresh-host signal (the duplicate sees one
    // before its 4409), so only READY may reset the duplicate counter —
    // on the old onWelcome reset this looped forever instead of going terminal.
    const hub = startFakeHub({ conflictAt: [1, 2, 3] });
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
      limits: { maxInflight: 3 },
    });
    const session = track(connect(hub));

    await waitFor(() => session.isReady());

    expect(session.limits()).toEqual({
      maxOpFrameBytes: 131_072,
      maxConcurrentOps: 3,
    });
  });

  test("a 4409 with retryAfterMs paces the reconnect on it, never the backoff", async () => {
    const hub = startFakeHub({ conflictAt: 2, conflictRetryAfterMs: 30 });
    let backoffCalls = 0;
    const session = track(
      connect(hub, {
        backoff: () => {
          backoffCalls += 1;
          return 5;
        },
      }),
    );

    await waitFor(() => session.isReady());
    expect(hub.handshakes()).toBe(1);

    // Force a reconnect whose handshake 2 is rejected with 4409 + retryAfter:
    // the retry delay now comes from the bye, not the 5 ms backoff.
    let conflictAt = 0;
    session.onStateChange((change) => {
      if (change.state === "backoff" && change.closeCode === 4409) conflictAt = Date.now();
    });
    hub.terminateAll();
    await waitFor(() => session.isReady() && hub.handshakes() === 3);

    expect(hub.handshakes()).toBe(3);
    // The 1006 reconnect used the backoff once; the 4409 retry did not.
    expect(backoffCalls).toBe(1);
    const elapsed = Date.now() - conflictAt;
    expect(elapsed).toBeGreaterThanOrEqual(30);
    expect(elapsed).toBeLessThan(1_000);
  });

  test("a 4409 before any welcome paces the reconnect on the bye's retryAfterMs", async () => {
    const hub = startFakeHub({ conflicts: 1, conflictRetryAfterMs: 40 });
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

  test("the explicit stale wait wins over the bye's retryAfterMs", async () => {
    const hub = startFakeHub({ conflicts: 1, conflictRetryAfterMs: 10_000 });
    const session = track(connect(hub, { staleDelayMs: 10 }));

    await waitFor(() => session.isReady());

    // The test override still wins; the 10 s bye wait never applies, so the
    // reconnect lands well inside the 2 s waitFor window.
    expect(hub.handshakes()).toBe(2);
    expect(session.isReady()).toBe(true);
  });

  test("a malformed welcome closes the socket and a second handshake follows", async () => {
    const hub = startFakeHub({ malformedWelcomeHandshakes: 1 });
    const states: string[] = [];
    const session = track(connect(hub, { backoff: () => 5 }));
    session.onStateChange((change) => states.push(change.state));

    await waitFor(() => session.isReady());

    expect(hub.handshakes()).toBe(2);
    expect(states).toContain("backoff");
    expect(session.sessionId()).toBe("sess-2");
  });
});

describe("exclave session event plane", () => {
  test("a server Event reaches onEvent and the client auto-acks it", async () => {
    const hub = startFakeHub();
    const session = track(connect(hub));
    const events: ExclaveEvent[] = [];
    session.onEvent((event) => events.push(event));

    await waitFor(() => session.isReady());

    hub.broadcast({
      type: MESSAGE_TYPE.EVENT,
      eventId: 7,
      kind: "ops.ping",
      payload: { note: "opaque to the session layer" },
    });

    await waitFor(() => events.length === 1);
    expect(events[0]).toEqual({
      eventId: 7,
      kind: "ops.ping",
      payload: { note: "opaque to the session layer" },
    });
    // The kernel acks every delivered event on its own.
    await waitFor(() => hub.eventAcks().includes(7));
  });

  test("unsubscribing stops delivery without breaking the tunnel", async () => {
    const hub = startFakeHub();
    const session = track(connect(hub));
    const events: ExclaveEvent[] = [];
    const unsubscribe = session.onEvent((event) => events.push(event));

    await waitFor(() => session.isReady());

    hub.broadcast({ type: MESSAGE_TYPE.EVENT, eventId: 1, kind: "first", payload: null });
    await waitFor(() => events.length === 1);

    unsubscribe();
    hub.broadcast({ type: MESSAGE_TYPE.EVENT, eventId: 2, kind: "second", payload: null });
    // The second event still travels (the ack proves the tunnel delivered it)…
    await waitFor(() => hub.eventAcks().includes(2));
    await Bun.sleep(30);
    // …but nobody is left to hear it.
    expect(events).toHaveLength(1);
    expect(session.isReady()).toBe(true);
  });

  test("a throwing subscriber never trips the tunnel's 1011 close", async () => {
    const hub = startFakeHub();
    const session = track(connect(hub));
    const received: ExclaveEvent[] = [];
    session.onEvent(() => {
      throw new Error("subscriber defect");
    });
    session.onEvent((event) => received.push(event));

    await waitFor(() => session.isReady());

    hub.broadcast({ type: MESSAGE_TYPE.EVENT, eventId: 1, kind: "first", payload: null });
    await waitFor(() => received.length === 1);

    // The tunnel survives: a second event still reaches the healthy subscriber.
    hub.broadcast({ type: MESSAGE_TYPE.EVENT, eventId: 2, kind: "second", payload: null });
    await waitFor(() => received.length === 2);
    expect(session.isReady()).toBe(true);
    expect(session.state()).toBe("ready");
  });
});

describe("exclave session sudo gate", () => {
  test("sudoEnabled is false before READY, true on Ready.sudoEnabled, false after a drop", async () => {
    const hub = startFakeHub({ sudoEnabled: true });
    const session = track(connect(hub, { backoff: () => 50 }));

    // The first dial has not completed: no READY has arrived yet.
    expect(session.sudoEnabled()).toBe(false);

    await waitFor(() => session.isReady());
    expect(session.sudoEnabled()).toBe(true);

    hub.terminateAll();
    // The flag dies with the tunnel, before any reconnect can restore it
    // (the 50 ms backoff keeps the reset observable).
    await waitFor(() => !session.sudoEnabled());
    await waitFor(() => session.isReady());
    expect(session.sudoEnabled()).toBe(true);
  });

  test("sudoEnabled stays false when the server advertises false", async () => {
    const hub = startFakeHub();
    const session = track(connect(hub));

    await waitFor(() => session.isReady());

    expect(session.sudoEnabled()).toBe(false);
  });
});

describe("exclave session lazy posture", () => {
  test("a posture function is re-probed on every handshake", async () => {
    const hub = startFakeHub();
    let probes = 0;
    const session = track(
      connect(hub, {
        identity: {
          posture: () => {
            probes += 1;
            return { probed: probes };
          },
        },
        backoff: () => 5,
      }),
    );

    await waitFor(() => session.isReady());

    expect(probes).toBe(1);
    expect(hub.postures()).toEqual([{ probed: 1 }]);

    hub.terminateAll();
    await waitFor(() => session.isReady() && hub.handshakes() === 2);

    expect(probes).toBe(2);
    expect(hub.postures()).toEqual([{ probed: 1 }, { probed: 2 }]);
  });

  test("an async posture is awaited per attempt", async () => {
    const hub = startFakeHub();
    let probes = 0;
    const session = track(
      connect(hub, {
        identity: {
          posture: async () => {
            probes += 1;
            await Bun.sleep(1);
            return { probed: probes };
          },
        },
      }),
    );

    await waitFor(() => session.isReady());

    expect(probes).toBe(1);
    expect(hub.postures()).toEqual([{ probed: 1 }]);
  });

  test("a throwing posture falls back to an empty posture without breaking the handshake", async () => {
    const hub = startFakeHub();
    const session = track(
      connect(hub, {
        identity: {
          posture: () => {
            throw new Error("execd socket is down");
          },
        },
      }),
    );

    await waitFor(() => session.isReady());

    expect(session.isReady()).toBe(true);
    expect(hub.postures()).toEqual([{}]);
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
        exclaveId: "ex_test",
        execdSocketPath: "/run/muzzle/exec.sock",
        execdVersionAllowed: "*",
        version: "0.2.0",
      },
      session,
      options,
    );
    return { api, session };
  }

  test("get returns the value from a result frame", async () => {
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
          modes: { plain: true, inject: false, browser: false },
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

  test("getForInject sends the env map in one atomic secrets.inject op", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    expect(
      await api.getForInject("my_token", { SITE_USER: "username", SITE_PASS: "password" }, "sh", [
        "-c",
        "true",
      ]),
    ).toEqual({
      values: { username: "fake-user", password: "fake-secret-value" },
      // The Hub's verdict, carried through verbatim: the username is readable.
      sensitiveFields: ["password"],
    });
    const op = hub.ops().at(-1);
    expect(op?.method).toBe("secrets.inject");
    expect(op?.params).toEqual({
      key: "my_token",
      env: { SITE_USER: "username", SITE_PASS: "password" },
      command: "sh",
      args: ["-c", "true"],
    });
    // No legacy envVar/field keys ride along.
    expect(op?.params).not.toHaveProperty("envVar");
    expect(op?.params).not.toHaveProperty("field");
  });

  test("getForInject answers a malformed multi-field result", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    // A field the Hub did not reveal is a malformed answer, never an empty value.
    await expect(api.getForInject("my_token", { TOKEN: "missing" }, "sh")).rejects.toThrow(
      "bad_request",
    );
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

  test("a v2 welcome admits the session without a protocol version", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    expect(session.capabilities()).toContain("secrets.get");
    expect(await api.get("my_token")).toBe("fake-secret-value");
  });

  test("a protocol-level error (opId null) fails every pending op immediately", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    const pending = api.get("hang");
    await waitFor(() => hub.ops().length === 1);

    hub.broadcast({
      type: MESSAGE_TYPE.ERROR,
      opId: null,
      code: "server_error",
      message: "Internal server error.",
      retryable: false,
    });

    await expect(pending).rejects.toThrow("muzzle: server_error: Internal server error.");
  });

  test("an oversized op frame is rejected locally without reaching the server", async () => {
    const hub = startFakeHub({ limits: { maxBody: 100 } });
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    await expect(
      api.getForInject("my_token", { TOKEN: "value" }, "sh", ["x".repeat(200)]),
    ).rejects.toThrow("muzzle: op secrets.inject exceeds 100 bytes");
    expect(hub.ops()).toHaveLength(0);
  });

  test("a fifth concurrent op is rejected locally with the rate_limited contract", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    const pending = [api.get("hang"), api.get("hang"), api.get("hang"), api.get("hang")];
    for (const op of pending) op.catch(() => {});
    await waitFor(() => hub.ops().length === 4);

    // The local cap mirror answers with the same rate_limited contract the
    // Hub uses for its own cap rejections — one consistent transient-retry
    // error for a thundering herd, never a transport-style wording.
    const rejection = api.get("hang");
    await expect(rejection).rejects.toThrow(
      "muzzle: rate_limited: local concurrent-op cap reached (max 4 in flight)",
    );
    await expect(rejection).rejects.toBeInstanceOf(ApiRateLimitedError);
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

  test("hasCapability reads the welcome capabilities (0.10.0 PR 1 feature gating)", async () => {
    const hub = startFakeHub({ capabilities: ["secrets.list", "operations.v1"] });
    const { session } = createApi(hub);
    // Fail-closed before the welcome arrives.
    expect(session.hasCapability("operations.v1")).toBe(false);
    await waitFor(() => session.isReady());

    expect(session.hasCapability("operations.v1")).toBe(true);
    expect(session.hasCapability("secrets.list")).toBe(true);
    expect(session.hasCapability("secrets.get")).toBe(false);
    expect(session.hasCapability("browser.open")).toBe(false);
  });

  test("an error frame without a code is malformed_response", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    await expect(api.get("no-code")).rejects.toThrow("muzzle: malformed_response: broken");
  });
});
