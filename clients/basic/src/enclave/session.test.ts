import { afterAll, afterEach, describe, expect, test } from "bun:test";
import {
  createDefaultBackoff,
  createEnclaveSession,
  type EnclaveSession,
  enclaveWsUrl,
} from "./session";

const TOKEN = "ag_live_test_token";

type FakeSocket = Bun.ServerWebSocket<{ handshake: number }>;

interface FakeHubOptions {
  /** Sent in `welcome`; controls the client's app-ping cadence. */
  heartbeatIntervalMs?: number;
  /** Custom open behavior (close codes, terminates); default sends a welcome. */
  onOpen?: (ws: FakeSocket) => void;
}

interface FakeHub {
  /** The http origin the session derives its `ws://…/ws/enclave` URL from. */
  httpUrl(): string;
  handshakes(): number;
  lastAuthorization(): string | null;
  pings(): Array<Record<string, unknown>>;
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
        ws.send(
          JSON.stringify({
            type: "welcome",
            sessionId: `sess-${ws.data.handshake}`,
            enclaveId: "cl_test",
            serverTime: new Date().toISOString(),
            heartbeatIntervalMs: options.heartbeatIntervalMs ?? 5_000,
          }),
        );
      },
      message(ws, message) {
        const payload = JSON.parse(String(message)) as Record<string, unknown>;
        if (payload.type !== "ping") return;
        state.pings.push(payload);
        ws.send(
          JSON.stringify({
            type: "pong",
            ts: typeof payload.ts === "number" ? payload.ts : null,
            serverTime: new Date().toISOString(),
          }),
        );
      },
      close(ws) {
        sockets.delete(ws);
      },
    },
  });

  const hub: FakeHub = {
    httpUrl: () => `http://127.0.0.1:${server.port}`,
    handshakes: () => state.handshakes,
    lastAuthorization: () => state.lastAuthorization,
    pings: () => state.pings,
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
});
