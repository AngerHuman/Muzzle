import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase } from "../src/core/db";
import type { EnclaveRecord } from "../src/features/enclaves";
import type { SessionRecord } from "../src/features/sessions";
import { startMuzzleServer } from "../src/index";
import {
  adminWsUrl,
  basicAuth,
  bearerHeaders,
  closeCodeFor,
  connectWs,
  cookieHeaders,
  makeTestServer,
  type TestContext,
  useTestServer,
  type WsConnection,
  waitFor,
} from "./helpers";

const ctx = useTestServer();

/** Connects an admin socket (browser path: session cookie) and waits for its snapshot. */
async function connectAdmin(target: TestContext): Promise<WsConnection> {
  const admin = connectWs(adminWsUrl(target), { headers: cookieHeaders(target) });
  await admin.opened;
  await admin.waitFor((message) => isType(message, "snapshot"));
  return admin;
}

describe("enclave WebSocket", () => {
  test("welcome, ping/pong and session history", async () => {
    const built = await ctx.buildMockEnclave();
    const connection = connectWs(`${ctx.wsUrl}/ws/enclave`, {
      headers: bearerHeaders(built.token),
    });
    await connection.opened;

    const welcome = await connection.waitFor<{
      type: string;
      sessionId: string;
      enclaveId: string;
      serverTime: string;
      heartbeatIntervalMs: number;
    }>((message) => isType(message, "welcome"));

    expect(welcome.type).toBe("welcome");
    expect(welcome.enclaveId).toBe(built.enclave.id);
    expect(welcome.heartbeatIntervalMs).toBe(30_000);
    expect(Number.isNaN(Date.parse(welcome.serverTime))).toBe(false);

    connection.ws.send(JSON.stringify({ type: "ping", ts: 42 }));
    const pong = await connection.waitFor<{ type: string; ts: number; serverTime: string }>(
      (message) => isType(message, "pong"),
    );
    expect(pong.ts).toBe(42);
    expect(Number.isNaN(Date.parse(pong.serverTime))).toBe(false);

    const connectedList = (await (await ctx.api("/api/enclaves")).json()) as EnclaveRecord[];
    const connectedEnclave = connectedList.find((enclave) => enclave.id === built.enclave.id);
    expect(connectedEnclave?.connected).toBe(true);
    expect(connectedEnclave?.activeSessions).toBe(1);
    expect(connectedEnclave?.lastSeenAt).not.toBeNull();

    const activeSessions = (await (
      await ctx.api(`/api/sessions?enclaveId=${built.enclave.id}&active=true`)
    ).json()) as SessionRecord[];
    expect(activeSessions.some((session) => session.id === welcome.sessionId)).toBe(true);

    connection.close();
    const closed = await connection.closed;
    expect(closed.code).toBe(1000);

    await waitFor(async () => {
      const sessions = (await (
        await ctx.api(`/api/enclaves/${built.enclave.id}/sessions`)
      ).json()) as SessionRecord[];
      const session = sessions.find((item) => item.id === welcome.sessionId);
      return Boolean(session?.disconnectedAt);
    });

    const sessions = (await (
      await ctx.api(`/api/enclaves/${built.enclave.id}/sessions`)
    ).json()) as SessionRecord[];
    const session = sessions.find((item) => item.id === welcome.sessionId);
    expect(session).toBeDefined();
    expect(session?.closeReason).toBe("enclave_closed");
    expect(session?.disconnectedAt).not.toBeNull();
    expect(session?.durationSeconds).not.toBeNull();
    expect(session?.remoteAddr).not.toBeNull();

    const afterList = (await (await ctx.api("/api/enclaves")).json()) as EnclaveRecord[];
    const afterEnclave = afterList.find((enclave) => enclave.id === built.enclave.id);
    expect(afterEnclave?.connected).toBe(false);
    expect(afterEnclave?.activeSessions).toBe(0);

    const noLongerActive = (await (
      await ctx.api(`/api/sessions?enclaveId=${built.enclave.id}&active=true`)
    ).json()) as SessionRecord[];
    expect(noLongerActive.some((item) => item.id === welcome.sessionId)).toBe(false);
  });

  test("Authorization Bearer is accepted for enclave sockets", async () => {
    const built = await ctx.buildMockEnclave();
    const connection = connectWs(`${ctx.wsUrl}/ws/enclave`, {
      headers: bearerHeaders(built.token),
    });
    await connection.opened;
    const welcome = await connection.waitFor<{ type: string; enclaveId: string }>((message) =>
      isType(message, "welcome"),
    );
    expect(welcome.enclaveId).toBe(built.enclave.id);
    connection.close();
    await connection.closed;
  });

  test("idle enclaves are closed with 4408 and heartbeat_timeout", async () => {
    const short = await makeTestServer({
      heartbeatIntervalMs: 30_000,
      sessionTimeoutMs: 200,
    });

    try {
      await short.login();
      const built = await short.buildMockEnclave();
      const connection = connectWs(`${short.wsUrl}/ws/enclave`, {
        headers: bearerHeaders(built.token),
      });
      await connection.opened;
      const welcome = await connection.waitFor<{ sessionId: string }>((message) =>
        isType(message, "welcome"),
      );

      const closed = await connection.closed;
      expect(closed.code).toBe(4408);
      expect(closed.reason).toBe("heartbeat_timeout");

      await waitFor(async () => {
        const sessions = (await (
          await short.api(`/api/enclaves/${built.enclave.id}/sessions`)
        ).json()) as SessionRecord[];
        const session = sessions.find((item) => item.id === welcome.sessionId);
        return session?.closeReason === "heartbeat_timeout";
      });
    } finally {
      await short.cleanup();
    }
  });

  test("revoking a connected enclave closes it with 4403", async () => {
    const admin = await connectAdmin(ctx);

    const built = await ctx.buildMockEnclave();
    const connection = connectWs(`${ctx.wsUrl}/ws/enclave`, {
      headers: bearerHeaders(built.token),
    });
    await connection.opened;
    const welcome = await connection.waitFor<{ sessionId: string }>((message) =>
      isType(message, "welcome"),
    );

    const response = await ctx.api(`/api/enclaves/${built.enclave.id}/revoke`, {
      method: "POST",
    });
    expect(response.status).toBe(200);

    const revoked = await admin.waitFor<{ type: string; enclave: EnclaveRecord }>((message) =>
      isType(message, "enclave.revoked"),
    );
    expect(revoked.enclave.status).toBe("revoked");

    const closed = await connection.closed;
    expect(closed.code).toBe(4403);
    expect(closed.reason).toBe("revoked");

    await waitFor(async () => {
      const sessions = (await (
        await ctx.api(`/api/enclaves/${built.enclave.id}/sessions`)
      ).json()) as SessionRecord[];
      const session = sessions.find((item) => item.id === welcome.sessionId);
      return session?.closeReason === "revoked" && Boolean(session.disconnectedAt);
    });

    admin.close();
  });

  test("invalid and revoked tokens close with 4401", async () => {
    const invalid = await closeCodeFor(`${ctx.wsUrl}/ws/enclave`, bearerHeaders("not-a-token"));
    expect(invalid.code).toBe(4401);
    expect(invalid.reason).toBe("invalid_token");

    const built = await ctx.buildMockEnclave();
    const revoke = await ctx.api(`/api/enclaves/${built.enclave.id}/revoke`, { method: "POST" });
    expect(revoke.status).toBe(200);

    const revoked = await closeCodeFor(`${ctx.wsUrl}/ws/enclave`, bearerHeaders(built.token));
    expect(revoked.code).toBe(4401);
    expect(revoked.reason).toBe("invalid_token");
  });

  test("a second connect while a fresh session is live is rejected with 4409", async () => {
    const admin = await connectAdmin(ctx);

    const built = await ctx.buildMockEnclave();
    const first = connectWs(`${ctx.wsUrl}/ws/enclave`, { headers: bearerHeaders(built.token) });
    await first.opened;
    await first.waitFor<{ sessionId: string }>((message) => isType(message, "welcome"));

    const second = await closeCodeFor(`${ctx.wsUrl}/ws/enclave`, bearerHeaders(built.token));
    expect(second.code).toBe(4409);
    expect(second.reason).toBe("session_conflict");

    const conflict = await admin.waitFor<{
      type: string;
      enclave: EnclaveRecord;
      remoteAddr: string | null;
      occurredAt: string;
    }>((message) => isType(message, "session.conflict"));
    expect(conflict.enclave.id).toBe(built.enclave.id);
    expect(conflict.enclave.conflictCount).toBe(1);
    expect(conflict.enclave.activeSessions).toBe(1);
    expect(conflict.remoteAddr).not.toBeNull();
    expect(Number.isNaN(Date.parse(conflict.occurredAt))).toBe(false);

    const record = (await (
      await ctx.api(`/api/enclaves/${built.enclave.id}`)
    ).json()) as EnclaveRecord;
    expect(record.conflictCount).toBe(1);
    expect(record.lastConflictAt).not.toBeNull();
    expect(record.connected).toBe(true);
    expect(record.activeSessions).toBe(1);

    // The live session is untouched and still answers ping/pong.
    first.ws.send(JSON.stringify({ type: "ping", ts: 7 }));
    const pong = await first.waitFor<{ type: string; ts: number }>((message) =>
      isType(message, "pong"),
    );
    expect(pong.ts).toBe(7);

    first.close();
    await first.closed;
    admin.close();
  });

  test("a stale live socket is displaced by a reconnect with 4410 superseded", async () => {
    const admin = await connectAdmin(ctx);

    const built = await ctx.buildMockEnclave();
    const first = connectWs(`${ctx.wsUrl}/ws/enclave`, { headers: bearerHeaders(built.token) });
    await first.opened;
    const welcome = await first.waitFor<{ sessionId: string }>((message) =>
      isType(message, "welcome"),
    );

    // Age the live connection beyond the stale window (in-process, no sleeps).
    const hub = ctx.instance.hub as unknown as {
      enclaveSockets: Map<unknown, { lastActivity: number }>;
    };
    for (const connection of hub.enclaveSockets.values()) {
      connection.lastActivity = Date.now() - 10 * 60_000;
    }

    const second = connectWs(`${ctx.wsUrl}/ws/enclave`, { headers: bearerHeaders(built.token) });
    await second.opened;
    const newcomer = await second.waitFor<{ sessionId: string }>((message) =>
      isType(message, "welcome"),
    );
    expect(newcomer.sessionId).not.toBe(welcome.sessionId);

    const displaced = await first.closed;
    expect(displaced.code).toBe(4410);
    expect(displaced.reason).toBe("superseded");

    const disconnected = await admin.waitFor<{
      type: string;
      enclave: EnclaveRecord;
      session: SessionRecord;
    }>((message) => isType(message, "enclave.disconnected"));
    expect(disconnected.session.id).toBe(welcome.sessionId);
    expect(disconnected.session.closeReason).toBe("superseded");

    await waitFor(async () => {
      const sessions = (await (
        await ctx.api(`/api/enclaves/${built.enclave.id}/sessions`)
      ).json()) as SessionRecord[];
      const old = sessions.find((item) => item.id === welcome.sessionId);
      return old?.closeReason === "superseded" && Boolean(old?.disconnectedAt);
    });

    const active = (await (
      await ctx.api(`/api/sessions?enclaveId=${built.enclave.id}&active=true`)
    ).json()) as SessionRecord[];
    expect(active).toHaveLength(1);
    expect(active[0]?.id).toBe(newcomer.sessionId);

    const list = (await (await ctx.api("/api/enclaves")).json()) as EnclaveRecord[];
    const record = list.find((enclave) => enclave.id === built.enclave.id);
    expect(record?.activeSessions).toBe(1);
    // A takeover of a silent socket is a reconnect, not an incident.
    expect(record?.conflictCount).toBe(0);

    second.close();
    await second.closed;
    admin.close();
  });

  test("an immediate reconnect after a normal close gets welcome (no conflict)", async () => {
    const built = await ctx.buildMockEnclave();
    const first = connectWs(`${ctx.wsUrl}/ws/enclave`, { headers: bearerHeaders(built.token) });
    await first.opened;
    await first.waitFor<{ sessionId: string }>((message) => isType(message, "welcome"));

    first.close();
    await first.closed;

    const second = connectWs(`${ctx.wsUrl}/ws/enclave`, { headers: bearerHeaders(built.token) });
    await second.opened;
    const welcome = await second.waitFor<{ type: string; sessionId: string }>((message) =>
      isType(message, "welcome"),
    );
    expect(welcome.type).toBe("welcome");

    second.close();
    await second.closed;
  });

  test("an orphan open session row is closed as server_restart on the next connect", async () => {
    const built = await ctx.buildMockEnclave();
    const orphanId = crypto.randomUUID();
    ctx.instance.db
      .query(
        `INSERT INTO sessions
          (id, enclave_id, connected_at, disconnected_at, last_heartbeat_at,
           remote_addr, user_agent, close_reason)
         VALUES (?, ?, ?, NULL, ?, NULL, NULL, NULL)`,
      )
      .run(orphanId, built.enclave.id, new Date().toISOString(), new Date().toISOString());

    const connection = connectWs(`${ctx.wsUrl}/ws/enclave`, {
      headers: bearerHeaders(built.token),
    });
    await connection.opened;
    const welcome = await connection.waitFor<{ sessionId: string }>((message) =>
      isType(message, "welcome"),
    );
    expect(welcome.sessionId).not.toBe(orphanId);

    const sessions = (await (
      await ctx.api(`/api/enclaves/${built.enclave.id}/sessions`)
    ).json()) as SessionRecord[];
    const orphan = sessions.find((item) => item.id === orphanId);
    expect(orphan?.closeReason).toBe("server_restart");
    expect(orphan?.disconnectedAt).not.toBeNull();

    connection.close();
    await connection.closed;
  });
});

describe("admin WebSocket", () => {
  test("snapshot, ping/pong, enclave events and secret events", async () => {
    const admin = await connectAdmin(ctx);

    const snapshot = await admin.waitFor<{
      type: string;
      stats: unknown;
      enclaves: unknown[];
      sessions: unknown[];
    }>((message) => isType(message, "snapshot"));
    expect(snapshot.type).toBe("snapshot");
    expect(snapshot.stats).toBeDefined();
    expect(Array.isArray(snapshot.enclaves)).toBe(true);
    expect(Array.isArray(snapshot.sessions)).toBe(true);

    admin.ws.send(JSON.stringify({ type: "ping", ts: 7 }));
    const pong = await admin.waitFor<{ type: string; ts: number }>((message) =>
      isType(message, "pong"),
    );
    expect(pong.ts).toBe(7);

    const built = await ctx.buildMockEnclave();
    const enclave = connectWs(`${ctx.wsUrl}/ws/enclave`, { headers: bearerHeaders(built.token) });
    await enclave.opened;
    const welcome = await enclave.waitFor<{ sessionId: string }>((message) =>
      isType(message, "welcome"),
    );

    const connected = await admin.waitFor<{
      type: string;
      enclave: EnclaveRecord;
      session: SessionRecord;
    }>((message) => isType(message, "enclave.connected"));
    expect(connected.enclave.id).toBe(built.enclave.id);
    expect(connected.enclave.connected).toBe(true);
    expect(connected.session.id).toBe(welcome.sessionId);

    const key = `event_${crypto.randomUUID().slice(0, 8)}`;
    const createdSecret = await ctx.api("/api/secrets", {
      method: "POST",
      body: JSON.stringify({ key, value: "event-value" }),
    });
    expect(createdSecret.status).toBe(201);
    const secret = await admin.waitFor<{
      type: string;
      secret: { key: string; maskedValue: string };
    }>((message) => isType(message, "secret.created"));
    expect(secret.secret.key).toBe(key);
    expect(JSON.stringify(secret)).not.toContain("event-value");

    enclave.close();
    const disconnected = await admin.waitFor<{
      type: string;
      enclave: EnclaveRecord;
      session: SessionRecord;
    }>((message) => isType(message, "enclave.disconnected"));
    expect(disconnected.enclave.id).toBe(built.enclave.id);
    expect(disconnected.session.closeReason).toBe("enclave_closed");

    admin.close();
  });

  test("admin WebSocket accepts the session cookie (browser path)", async () => {
    const admin = connectWs(adminWsUrl(ctx), { headers: cookieHeaders(ctx) });
    await admin.opened;
    const snapshot = await admin.waitFor<{ type: string }>((message) =>
      isType(message, "snapshot"),
    );
    expect(snapshot.type).toBe("snapshot");
    admin.close();
  });

  test("admin WebSocket accepts HTTP Basic (CLI path)", async () => {
    const admin = connectWs(adminWsUrl(ctx), { headers: { authorization: basicAuth() } });
    await admin.opened;
    const snapshot = await admin.waitFor<{ type: string }>((message) =>
      isType(message, "snapshot"),
    );
    expect(snapshot.type).toBe("snapshot");
    admin.close();
  });

  test("anonymous admin upgrades are rejected before upgrade", async () => {
    const response = await fetch(`${ctx.baseUrl}/ws/admin`);
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "Not authenticated." });
  });
});

describe("restart and persistence", () => {
  test("open sessions are reconciled to server_restart on startup", async () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-bun-restart-"));
    const dbPath = join(dir, "muzzle.db");
    const db = openDatabase(dbPath);
    const now = new Date().toISOString();

    db.query(
      `INSERT INTO enclaves
        (id, name, token_hash, token_prefix, base_url, target, artifact_path,
         artifact_size, downloads, created_at, revoked_at)
       VALUES (?, ?, ?, ?, ?, ?, NULL, 0, 0, ?, NULL)`,
    ).run(
      "cl_restart",
      "restart-enclave",
      "hash-restart",
      "restart1",
      "http://127.0.0.1:8081",
      "bun-linux-x64",
      now,
    );

    const sessionId = crypto.randomUUID();
    db.query(
      `INSERT INTO sessions
        (id, enclave_id, connected_at, disconnected_at, last_heartbeat_at,
         remote_addr, user_agent, close_reason)
       VALUES (?, ?, ?, NULL, ?, ?, ?, NULL)`,
    ).run(sessionId, "cl_restart", now, now, "127.0.0.1", "test");

    db.close();

    const instance = await startMuzzleServer({
      port: 0,
      password: "restart-password",
      dbPath,
      artifactDir: join(dir, "artifacts"),
      staticDir: join(dir, "missing-static"),
      buildMock: true,
      seedDemo: false,
    });

    try {
      const row = instance.db
        .query("SELECT disconnected_at, close_reason FROM sessions WHERE id = ?")
        .get(sessionId) as { disconnected_at: string | null; close_reason: string | null };

      expect(row.disconnected_at).not.toBeNull();
      expect(row.close_reason).toBe("server_restart");
    } finally {
      await instance.stop();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("graceful shutdown marks open sessions server_shutdown", async () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-bun-shutdown-"));
    const options = {
      port: 0,
      password: "shutdown-password",
      dbPath: join(dir, "muzzle.db"),
      artifactDir: join(dir, "artifacts"),
      staticDir: join(dir, "missing-static"),
      buildMock: true,
      seedDemo: false,
    };

    const instance = await startMuzzleServer(options);
    let sessionId = "";
    try {
      const port = instance.server.port;
      const base = `http://127.0.0.1:${port}`;
      const login = await fetch(`${base}/api/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ password: "shutdown-password" }),
      });
      const cookie = (login.headers.get("set-cookie") ?? "").split(";")[0] ?? "";

      const build = await fetch(`${base}/api/enclaves/build`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie },
        body: JSON.stringify({
          name: "shutdown-enclave",
          baseUrl: "http://127.0.0.1",
          port,
          target: "bun-linux-x64",
        }),
      });
      const built = (await build.json()) as { enclave: { id: string } };
      const download = await fetch(`${base}/api/enclaves/${built.enclave.id}/download`, {
        headers: { cookie },
      });
      const artifact = (await download.json()) as { runtime: { token: string } };

      const connection = connectWs(`ws://127.0.0.1:${port}/ws/enclave`, {
        headers: bearerHeaders(artifact.runtime.token),
      });
      await connection.opened;
      const welcome = await connection.waitFor<{ sessionId: string }>((message) =>
        isType(message, "welcome"),
      );
      sessionId = welcome.sessionId;
    } finally {
      await instance.stop();
    }

    const db = openDatabase(options.dbPath);
    try {
      const row = db
        .query("SELECT disconnected_at, close_reason FROM sessions WHERE id = ?")
        .get(sessionId) as { disconnected_at: string | null; close_reason: string | null };
      expect(row.disconnected_at).not.toBeNull();
      expect(row.close_reason).toBe("server_shutdown");
    } finally {
      db.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("admin sessions survive a server restart", async () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-bun-admin-restart-"));
    const options = {
      port: 0,
      password: "persist-password",
      dbPath: join(dir, "muzzle.db"),
      artifactDir: join(dir, "artifacts"),
      staticDir: join(dir, "missing-static"),
      buildMock: true,
      seedDemo: false,
    };

    const first = await startMuzzleServer(options);
    let cookie = "";
    try {
      const port = first.server.port;
      expect(port).toBeDefined();
      const response = await fetch(`http://127.0.0.1:${port}/api/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ password: "persist-password" }),
      });
      expect(response.status).toBe(200);
      cookie = (response.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
    } finally {
      await first.stop();
    }

    const second = await startMuzzleServer(options);
    try {
      const port = second.server.port;
      const response = await fetch(`http://127.0.0.1:${port}/api/auth/session`, {
        headers: { cookie },
      });
      expect(response.status).toBe(200);
      const body = (await response.json()) as { authenticated: boolean };
      expect(body.authenticated).toBe(true);
    } finally {
      await second.stop();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

function isType(message: unknown, type: string): boolean {
  return (
    typeof message === "object" && message !== null && (message as { type?: unknown }).type === type
  );
}
