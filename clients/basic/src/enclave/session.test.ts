import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { WsApi } from "../api/ws";
import {
  createDefaultBackoff,
  createEnclaveSession,
  type EnclaveLimits,
  type EnclaveSession,
  enclaveWsUrl,
  parseStaleFromCloseReason,
} from "./session";

const TOKEN = "ag_live_test_token";

type FakeSocket = Bun.ServerWebSocket<{ handshake: number }>;

interface FakeHubOptions {
  /** Sent in `welcome`; controls the client's app-ping cadence. */
  heartbeatIntervalMs?: number;
  /** Overrides merged into `welcome.limits`. */
  limits?: Partial<EnclaveLimits>;
  /** Methods advertised in `welcome.capabilities` (default: all three). */
  capabilities?: string[];
  /** The first N handshakes receive a `welcome` with an invalid `sessionId`. */
  malformedWelcomeHandshakes?: number;
  /** Custom open behavior (close codes, terminates); default sends a welcome. */
  onOpen?: (ws: FakeSocket) => void;
  /** The first N handshakes are closed with `4409 session_conflict`. */
  conflicts?: number;
  /** This exact handshake is closed with `4409` (after an earlier welcome). */
  conflictAt?: number;
  /** Close reason used for `4409` (default `session_conflict`). */
  conflictReason?: string;
}

interface FakeHub {
  /** The http origin the session derives its `ws://…/ws/enclave` URL from. */
  httpUrl(): string;
  handshakes(): number;
  lastAuthorization(): string | null;
  pings(): Array<Record<string, unknown>>;
  ops(): Array<Record<string, unknown>>;
  /** Pushes a raw frame to every open socket (protocol-level errors). */
  broadcast(payload: Record<string, unknown>): void;
  /** Abruptly kills every open socket (the client sees close code 1006). */
  terminateAll(): void;
  stop(): Promise<void>;
}

const hubs: FakeHub[] = [];
const sessions: EnclaveSession[] = [];

afterEach(() => {
  for (const session of sessions.splice(0)) session.stop();
});

afterAll(async () => {
  for (const hub of hubs.splice(0)) await hub.stop();
});

/** A minimal stand-in for the server side of the frozen enclave contract. */
function startFakeHub(options: FakeHubOptions = {}): FakeHub {
  const state = {
    handshakes: 0,
    lastAuthorization: null as string | null,
    pings: [] as Array<Record<string, unknown>>,
    ops: [] as Array<Record<string, unknown>>,
  };
  const sockets = new Set<FakeSocket>();

  const server = Bun.serve<{ handshake: number }>({
    port: 0,
    fetch(req, socketServer) {
      state.handshakes += 1;
      state.lastAuthorization = req.headers.get("authorization");
      if (socketServer.upgrade(req, { data: { handshake: state.handshakes } })) return;
      return new Response("Expected a WebSocket upgrade request.", { status: 400 });
    },
    websocket: {
      open(ws) {
        sockets.add(ws);
        if (options.onOpen) {
          options.onOpen(ws);
          return;
        }
        if (options.conflicts !== undefined && ws.data.handshake <= options.conflicts) {
          ws.close(4409, options.conflictReason ?? "session_conflict");
          return;
        }
        if (options.conflictAt === ws.data.handshake) {
          ws.close(4409, options.conflictReason ?? "session_conflict");
          return;
        }
        if (
          options.malformedWelcomeHandshakes !== undefined &&
          ws.data.handshake <= options.malformedWelcomeHandshakes
        ) {
          ws.send(
            JSON.stringify({
              type: "welcome",
              sessionId: 42,
              heartbeatIntervalMs: 5_000,
              protocolVersion: 1,
            }),
          );
          return;
        }
        sendWelcome(ws);
      },
      message(ws, message) {
        const payload = JSON.parse(String(message)) as Record<string, unknown>;
        if (payload.type === "ping") {
          state.pings.push(payload);
          ws.send(
            JSON.stringify({
              type: "pong",
              ts: typeof payload.ts === "number" ? payload.ts : null,
              serverTime: new Date().toISOString(),
            }),
          );
          return;
        }
        if (payload.type !== "op") return;
        answerOp(ws, payload);
      },
      close(ws) {
        sockets.delete(ws);
      },
    },
  });

  function sendWelcome(ws: FakeSocket): void {
    ws.send(
      JSON.stringify({
        type: "welcome",
        sessionId: `sess-${ws.data.handshake}`,
        enclaveId: "cl_test",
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

  /** Minimal `secrets.*` responder for WsApi tests. */
  function answerOp(ws: FakeSocket, payload: Record<string, unknown>): void {
    state.ops.push(payload);
    const opId = payload.opId;
    const params = (payload.params ?? {}) as Record<string, unknown>;

    if (payload.method === "secrets.list") {
      ws.send(
        JSON.stringify({
          type: "ok",
          opId,
          result: {
            secrets: [{ key: "my_token", modes: { plain: true, inject: false, rest: false } }],
            total: 1,
            truncated: false,
          },
        }),
      );
      return;
    }

    if (payload.method === "secrets.get" || payload.method === "secrets.inject") {
      if (params.key === "silent-forever" || params.key === "hang") return;
      if (params.key === "no-code") {
        ws.send(JSON.stringify({ type: "err", opId, message: "broken" }));
        return;
      }
      if (params.key === "my_token") {
        ws.send(JSON.stringify({ type: "ok", opId, result: { value: "fake-secret-value" } }));
        return;
      }
      ws.send(
        JSON.stringify({
          type: "err",
          opId,
          code: "mode_forbidden",
          message: "Secret mode is disabled for this key.",
          details: { reason: "mode", mode: "plain" },
        }),
      );
      return;
    }

    ws.send(
      JSON.stringify({
        type: "err",
        opId,
        code: "unknown_op",
        message: "Unknown operation.",
      }),
    );
  }

  const hub: FakeHub = {
    httpUrl: () => `http://127.0.0.1:${server.port}`,
    handshakes: () => state.handshakes,
    lastAuthorization: () => state.lastAuthorization,
    pings: () => state.pings,
    ops: () => state.ops,
    broadcast(payload) {
      for (const ws of sockets) ws.send(JSON.stringify(payload));
    },
    terminateAll() {
      for (const ws of sockets) ws.terminate();
    },
    async stop() {
      await server.stop(true);
    },
  };
  hubs.push(hub);
  return hub;
}

function track(session: EnclaveSession): EnclaveSession {
  sessions.push(session);
  return session;
}

async function waitFor(check: () => boolean, timeoutMs = 2_000): Promise<void> {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (check()) return;
    await Bun.sleep(5);
  }
  throw new Error("Timed out waiting for a condition");
}

describe("enclaveWsUrl", () => {
  test("derives ws://host:port/ws/enclave from an http origin", () => {
    expect(enclaveWsUrl("http://127.0.0.1:8081")).toBe("ws://127.0.0.1:8081/ws/enclave");
  });

  test("upgrades https to wss", () => {
    expect(enclaveWsUrl("https://muzzle.example.com")).toBe("wss://muzzle.example.com/ws/enclave");
  });
});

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

describe("enclave session", () => {
  test("sends Authorization Bearer on the handshake and becomes ready on welcome", async () => {
    const hub = startFakeHub({ heartbeatIntervalMs: 5_000 });
    const session = track(
      createEnclaveSession({ baseUrl: hub.httpUrl(), token: TOKEN, log: () => {} }),
    );

    await waitFor(() => session.isReady());

    expect(hub.lastAuthorization()).toBe(`Bearer ${TOKEN}`);
    expect(session.state()).toBe("ready");
    expect(session.sessionId()).toBe("sess-1");
  });

  test("sends app-level ping frames on the welcome heartbeat interval", async () => {
    const hub = startFakeHub({ heartbeatIntervalMs: 15 });
    track(createEnclaveSession({ baseUrl: hub.httpUrl(), token: TOKEN, log: () => {} }));

    await waitFor(() => hub.pings().length >= 2);

    const [ping] = hub.pings();
    expect(ping?.type).toBe("ping");
    expect(typeof ping?.ts).toBe("number");
  });

  test("4401 is terminal: no retry, a single rejection line", async () => {
    const hub = startFakeHub({ onOpen: (ws) => ws.close(4401, "invalid_token") });
    const lines: string[] = [];
    const delays: number[] = [];
    const session = track(
      createEnclaveSession({
        baseUrl: hub.httpUrl(),
        token: TOKEN,
        backoff: () => {
          delays.push(5);
          return 5;
        },
        log: (line) => lines.push(line),
      }),
    );

    await waitFor(() => session.state() === "terminal");

    expect(lines).toEqual(["enclave rejected: token invalid or revoked"]);
    // A retry (5ms backoff) would have fired well inside this window.
    await Bun.sleep(80);
    expect(hub.handshakes()).toBe(1);
    expect(delays).toEqual([]);
  });

  test("4403 is terminal: no retry", async () => {
    const hub = startFakeHub({ onOpen: (ws) => ws.close(4403, "revoked") });
    const lines: string[] = [];
    const session = track(
      createEnclaveSession({
        baseUrl: hub.httpUrl(),
        token: TOKEN,
        backoff: () => 5,
        log: (line) => lines.push(line),
      }),
    );

    await waitFor(() => session.state() === "terminal");

    expect(lines).toEqual(["enclave rejected: token invalid or revoked"]);
    await Bun.sleep(80);
    expect(hub.handshakes()).toBe(1);
  });

  test("an abnormal close (1006) reconnects with the next backoff step", async () => {
    const hub = startFakeHub({ heartbeatIntervalMs: 5_000 });
    const delays: number[] = [];
    const session = track(
      createEnclaveSession({
        baseUrl: hub.httpUrl(),
        token: TOKEN,
        backoff: () => {
          const delay = delays.length === 0 ? 7 : 11;
          delays.push(delay);
          return delay;
        },
        log: () => {},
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
    const temp = Bun.serve({ port: 0, fetch: () => new Response("unreachable") });
    const deadPort = temp.port;
    await temp.stop(true);

    const attempts: number[] = [];
    const session = track(
      createEnclaveSession({
        baseUrl: `http://127.0.0.1:${deadPort}`,
        token: TOKEN,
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
      createEnclaveSession({
        baseUrl: hub.httpUrl(),
        token: TOKEN,
        staleDelayMs: 15,
        backoff: () => {
          backoffCalls += 1;
          return 5;
        },
        log: () => {},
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
      createEnclaveSession({
        baseUrl: hub.httpUrl(),
        token: TOKEN,
        staleDelayMs: 5,
        backoff: () => 5,
        log: (line) => lines.push(line),
      }),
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
    const session = track(
      createEnclaveSession({ baseUrl: hub.httpUrl(), token: TOKEN, log: () => {} }),
    );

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
    const session = track(
      createEnclaveSession({
        baseUrl: hub.httpUrl(),
        token: TOKEN,
        backoff: () => 5,
        log: () => {},
      }),
    );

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
    const session = track(
      createEnclaveSession({
        baseUrl: hub.httpUrl(),
        token: TOKEN,
        backoff: () => 5,
        log: () => {},
      }),
    );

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
    const session = track(
      createEnclaveSession({
        baseUrl: hub.httpUrl(),
        token: TOKEN,
        staleDelayMs: 10,
        log: () => {},
      }),
    );

    await waitFor(() => session.isReady());

    // The test override still wins; the malformed reason is simply ignored.
    expect(hub.handshakes()).toBe(2);
    expect(session.isReady()).toBe(true);
  });

  test("a malformed welcome closes the socket and a second handshake follows", async () => {
    const hub = startFakeHub({ malformedWelcomeHandshakes: 1 });
    const states: string[] = [];
    const messages: Array<Record<string, unknown>> = [];
    const session = track(
      createEnclaveSession({
        baseUrl: hub.httpUrl(),
        token: TOKEN,
        backoff: () => 5,
        log: () => {},
      }),
    );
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

describe("WsApi over the enclave session", () => {
  function createApi(hub: FakeHub, options: { timeoutMs?: number } = {}) {
    const session = track(
      createEnclaveSession({ baseUrl: hub.httpUrl(), token: TOKEN, log: () => {} }),
    );
    const api = new WsApi({ baseUrl: hub.httpUrl(), token: TOKEN }, session, options);
    return { api, session };
  }

  test("get returns the value from an ok frame", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    expect(await api.get("my_token")).toBe("fake-secret-value");
  });

  test("list returns key/modes summaries", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    expect(await api.list()).toEqual([
      { key: "my_token", modes: { plain: true, inject: false, rest: false } },
    ]);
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
      "muzzle: enclave session down (state=connecting)",
    );
  });

  test("closing the session rejects pending ops immediately", async () => {
    const hub = startFakeHub();
    const { api, session } = createApi(hub);
    await waitFor(() => session.isReady());

    const pending = api.get("hang");
    await waitFor(() => hub.ops().length === 1);
    hub.terminateAll();

    await expect(pending).rejects.toThrow("muzzle: enclave session lost (close 1006)");
  });

  test("a pre-ops server has no secrets protocol", async () => {
    const hub = startFakeHub({
      onOpen: (ws) => {
        ws.send(
          JSON.stringify({
            type: "welcome",
            sessionId: "sess-legacy",
            enclaveId: "cl_test",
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
