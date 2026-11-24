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
    ctx.instance.hub.ageConnectionsForTest(10 * 60_000);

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

describe("enclave ops", () => {
  async function createSecret(body: Record<string, unknown>): Promise<string> {
    const key = (body.key as string | undefined) ?? `op_${crypto.randomUUID().slice(0, 8)}`;
    const response = await ctx.api("/api/secrets", {
      method: "POST",
      body: JSON.stringify({ ...body, key }),
    });
    expect(response.status).toBe(201);
    return key;
  }

  async function connectEnclave(): Promise<{
    connection: WsConnection;
    token: string;
    enclaveId: string;
  }> {
    const built = await ctx.buildMockEnclave();
    const connection = connectWs(`${ctx.wsUrl}/ws/enclave`, {
      headers: bearerHeaders(built.token),
    });
    await connection.opened;
    const welcome = await connection.waitFor<{ type: string }>((message) =>
      isType(message, "welcome"),
    );
    expect(welcome.type).toBe("welcome");
    return { connection, token: built.token, enclaveId: built.enclave.id };
  }

  function sendOp(
    connection: WsConnection,
    opId: number,
    method: string,
    params: Record<string, unknown> = {},
  ): void {
    connection.ws.send(JSON.stringify({ type: "op", opId, method, params }));
  }

  function opResponse<T>(connection: WsConnection, opId: number, timeoutMs = 2_000): Promise<T> {
    return connection.waitFor<T>(
      (message) =>
        (isType(message, "ok") || isType(message, "err")) &&
        (message as { opId?: unknown }).opId === opId,
      timeoutMs,
    );
  }

  interface OkFrame {
    type: "ok";
    opId: number;
    result: Record<string, unknown>;
  }

  interface ErrFrame {
    type: "err";
    opId: number | null;
    code: string;
    message: string;
    details?: Record<string, unknown>;
  }

  test("welcome advertises protocolVersion, limits and capabilities", async () => {
    const built = await ctx.buildMockEnclave();
    const connection = connectWs(`${ctx.wsUrl}/ws/enclave`, {
      headers: bearerHeaders(built.token),
    });
    await connection.opened;
    const welcome = await connection.waitFor<{
      protocolVersion: number;
      limits: {
        maxOpFrameBytes: number;
        maxConcurrentOps: number;
        opsPerWindow: number;
        windowMs: number;
        sessionStaleMs: number;
      };
      capabilities: string[];
    }>((message) => isType(message, "welcome"));

    expect(welcome.protocolVersion).toBe(1);
    expect(welcome.limits).toEqual({
      maxOpFrameBytes: ctx.instance.config.opsFrameBytes,
      maxConcurrentOps: ctx.instance.config.opsMaxConcurrent,
      opsPerWindow: ctx.instance.config.opsLimit,
      windowMs: ctx.instance.config.opsWindowMs,
      sessionStaleMs: ctx.instance.config.sessionStaleMs,
    });
    expect(welcome.capabilities).toEqual(["secrets.list", "secrets.get", "secrets.inject"]);

    connection.close();
    await connection.closed;
  });

  test("advertised capabilities come from the single dispatch catalog", async () => {
    const built = await ctx.buildMockEnclave();
    const connection = connectWs(`${ctx.wsUrl}/ws/enclave`, {
      headers: bearerHeaders(built.token),
    });
    await connection.opened;
    const welcome = await connection.waitFor<{ capabilities: string[] }>((message) =>
      isType(message, "welcome"),
    );

    // The table in secrets/ops.ts is the only source of both capabilities and
    // dispatch: a 4th method cannot be advertised without a handler entry.
    expect([...welcome.capabilities].sort()).toEqual([
      "secrets.get",
      "secrets.inject",
      "secrets.list",
    ]);
    expect(welcome.capabilities).not.toContain("secrets.rest");

    connection.close();
    await connection.closed;
  });

  test("secrets.list returns keys and modes but no values or scopes", async () => {
    const plainKey = await createSecret({
      value: "list-plain-value",
      modes: { plain: true, inject: false, rest: false },
    });
    await createSecret({
      value: "list-inject-value",
      modes: { plain: false, inject: true, rest: false },
      allowedBins: ["sh"],
    });
    const { connection } = await connectEnclave();

    sendOp(connection, 1, "secrets.list");
    const frame = await opResponse<OkFrame>(connection, 1);
    expect(frame.type).toBe("ok");
    const result = frame.result as {
      secrets: Array<{ key: string; modes: Record<string, boolean> }>;
      total: number;
      truncated: boolean;
    };
    expect(Array.isArray(result.secrets)).toBe(true);
    expect(result.total).toBe(result.secrets.length);
    expect(result.truncated).toBe(false);

    const plain = result.secrets.find((entry) => entry.key === plainKey);
    expect(plain?.modes).toEqual({ plain: true, inject: false, rest: false });

    const payload = JSON.stringify(frame);
    for (const forbidden of [
      "value",
      "maskedValue",
      "allowedDomains",
      "allowedBins",
      "updatedAt",
      "list-plain-value",
      "list-inject-value",
    ]) {
      expect(payload).not.toContain(forbidden);
    }
    for (const entry of result.secrets) {
      expect(Object.keys(entry).sort()).toEqual(["key", "modes"]);
    }

    connection.close();
    await connection.closed;
  });

  test("secrets.get releases a plain value", async () => {
    const key = await createSecret({
      value: "plain-release-value",
      modes: { plain: true, inject: false, rest: false },
    });
    const { connection } = await connectEnclave();

    sendOp(connection, 11, "secrets.get", { key });
    const frame = await opResponse<OkFrame>(connection, 11);
    expect(frame.type).toBe("ok");
    expect(frame.result.value).toBe("plain-release-value");

    connection.close();
    await connection.closed;
  });

  test("secrets.get denies a non-plain secret with mode_forbidden", async () => {
    const key = await createSecret({
      value: "hidden-inject-only",
      modes: { plain: false, inject: true, rest: false },
    });
    const { connection } = await connectEnclave();

    sendOp(connection, 12, "secrets.get", { key });
    const frame = await opResponse<ErrFrame>(connection, 12);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("mode_forbidden");
    expect(frame.details?.mode).toBe("plain");
    expect(JSON.stringify(frame)).not.toContain("hidden-inject-only");

    connection.close();
    await connection.closed;
  });

  test("secrets.get on an unknown key is not_found", async () => {
    const { connection } = await connectEnclave();

    sendOp(connection, 13, "secrets.get", { key: "definitely_absent" });
    const frame = await opResponse<ErrFrame>(connection, 13);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("not_found");

    connection.close();
    await connection.closed;
  });

  test("secrets.inject releases the value for an allowed binary", async () => {
    const key = await createSecret({
      value: "inject-sh-value",
      modes: { plain: false, inject: true, rest: false },
      allowedBins: ["sh"],
    });
    const { connection } = await connectEnclave();

    sendOp(connection, 21, "secrets.inject", { key, envVar: "TOKEN", command: "sh", args: ["-c"] });
    const frame = await opResponse<OkFrame>(connection, 21);
    expect(frame.type).toBe("ok");
    expect(frame.result.value).toBe("inject-sh-value");

    connection.close();
    await connection.closed;
  });

  test("secrets.inject rejects a binary outside allowed_bins", async () => {
    const key = await createSecret({
      value: "inject-bin-gated",
      modes: { plain: false, inject: true, rest: false },
      allowedBins: ["sh"],
    });
    const { connection } = await connectEnclave();

    sendOp(connection, 22, "secrets.inject", { key, envVar: "TOKEN", command: "curl" });
    const frame = await opResponse<ErrFrame>(connection, 22);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("bin_not_allowed");
    expect(frame.details?.command).toBe("curl");
    expect(JSON.stringify(frame)).not.toContain("inject-bin-gated");

    connection.close();
    await connection.closed;
  });

  test("an empty allowed_bins list allows any binary", async () => {
    const key = await createSecret({
      value: "inject-open-value",
      modes: { plain: false, inject: true, rest: false },
      allowedBins: [],
    });
    const { connection } = await connectEnclave();

    sendOp(connection, 23, "secrets.inject", {
      key,
      envVar: "OPEN_VAL",
      command: "/opt/tools/anything",
    });
    const frame = await opResponse<OkFrame>(connection, 23);
    expect(frame.type).toBe("ok");
    expect(frame.result.value).toBe("inject-open-value");

    connection.close();
    await connection.closed;
  });

  test("secrets.inject denies a non-inject secret with mode_forbidden", async () => {
    const key = await createSecret({
      value: "plain-only-value",
      modes: { plain: true, inject: false, rest: false },
    });
    const { connection } = await connectEnclave();

    sendOp(connection, 24, "secrets.inject", { key, envVar: "TOKEN", command: "sh" });
    const frame = await opResponse<ErrFrame>(connection, 24);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("mode_forbidden");
    expect(frame.details?.mode).toBe("inject");

    connection.close();
    await connection.closed;
  });

  test("an unknown method is unknown_op and the socket stays usable", async () => {
    const { connection } = await connectEnclave();

    sendOp(connection, 31, "secrets.put", { key: "x" });
    const frame = await opResponse<ErrFrame>(connection, 31);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("unknown_op");

    // `secrets.rest` is M3: the method name is not in the M2 catalog either.
    sendOp(connection, 32, "secrets.rest");
    const rest = await opResponse<ErrFrame>(connection, 32);
    expect(rest.code).toBe("unknown_op");

    connection.ws.send(JSON.stringify({ type: "ping", ts: 55 }));
    const pong = await connection.waitFor<{ type: string; ts: number }>((message) =>
      isType(message, "pong"),
    );
    expect(pong.ts).toBe(55);

    connection.close();
    await connection.closed;
  });

  test("a malformed op is bad_request", async () => {
    const { connection } = await connectEnclave();

    connection.ws.send(JSON.stringify({ type: "op", method: "secrets.list", params: {} }));
    const frame = await connection.waitFor<ErrFrame>((message) => isType(message, "err"));
    expect(frame.code).toBe("bad_request");
    expect(frame.opId).toBeNull();

    connection.ws.send(JSON.stringify({ type: "op", opId: 41, method: "secrets.get" }));
    const noParams = await opResponse<ErrFrame>(connection, 41);
    expect(noParams.code).toBe("bad_request");

    connection.close();
    await connection.closed;
  });

  test("the op rate window answers rate_limited", async () => {
    const { connection } = await connectEnclave();

    for (let opId = 1; opId <= 25; opId += 1) {
      sendOp(connection, opId, "secrets.list");
    }

    const limited = await connection.waitFor<ErrFrame>(
      (message) => isType(message, "err") && (message as ErrFrame).code === "rate_limited",
    );
    expect(typeof limited.details?.retryAfterMs).toBe("number");
    expect(Number(limited.details?.retryAfterMs)).toBeGreaterThan(0);
    expect(Number(limited.details?.retryAfterMs)).toBeLessThanOrEqual(10_000);

    await connection.waitFor(
      (message) => isType(message, "err") && (message as ErrFrame).code === "rate_limited",
    );
    // Drain: all 25 are answered and exactly 20 passed the window.
    const frames = await (async () => {
      const started = Date.now();
      while (Date.now() - started < 2_000) {
        const answered = connection.messages.filter(
          (message) => isType(message, "ok") || isType(message, "err"),
        );
        if (answered.length >= 25) return answered;
        await Bun.sleep(5);
      }
      return connection.messages.filter(
        (message) => isType(message, "ok") || isType(message, "err"),
      );
    })();
    expect(frames.filter((message) => isType(message, "ok"))).toHaveLength(20);
    expect(
      frames.filter(
        (message) => isType(message, "err") && (message as ErrFrame).code === "rate_limited",
      ),
    ).toHaveLength(5);

    connection.close();
    await connection.closed;
  });

  test("responses echo the request opId", async () => {
    const key = await createSecret({
      value: "correlation-value",
      modes: { plain: true, inject: false, rest: false },
    });
    const { connection } = await connectEnclave();

    sendOp(connection, 700, "secrets.list");
    sendOp(connection, 701, "secrets.get", { key });

    const list = await opResponse<OkFrame>(connection, 700);
    const get = await opResponse<OkFrame>(connection, 701);
    expect(list.opId).toBe(700);
    expect(get.opId).toBe(701);
    expect(get.result.value).toBe("correlation-value");

    connection.close();
    await connection.closed;
  });

  test("an op from a superseded socket is ignored", async () => {
    const built = await ctx.buildMockEnclave();
    const first = connectWs(`${ctx.wsUrl}/ws/enclave`, {
      headers: bearerHeaders(built.token),
    });
    await first.opened;
    const oldWelcome = await first.waitFor<{ sessionId: string }>((message) =>
      isType(message, "welcome"),
    );

    ctx.instance.hub.ageConnectionsForTest(10 * 60_000);

    const second = connectWs(`${ctx.wsUrl}/ws/enclave`, {
      headers: bearerHeaders(built.token),
    });
    await second.opened;
    const newWelcome = await second.waitFor<{ sessionId: string }>((message) =>
      isType(message, "welcome"),
    );
    expect(newWelcome.sessionId).not.toBe(oldWelcome.sessionId);

    try {
      sendOp(first, 900, "secrets.list");
    } catch {
      // The displaced socket may already be gone; the invariant is "no reply".
    }
    await Bun.sleep(120);
    const firstAnswers = first.messages.filter(
      (message) => isType(message, "ok") || isType(message, "err"),
    );
    expect(firstAnswers).toHaveLength(0);

    sendOp(second, 901, "secrets.list");
    const answer = await opResponse<OkFrame>(second, 901);
    expect(answer.type).toBe("ok");

    second.close();
    await second.closed;
  });

  test("an oversized frame is bad_request/too_large", async () => {
    const { connection } = await connectEnclave();

    const padding = "x".repeat(131_072);
    connection.ws.send(
      JSON.stringify({ type: "op", opId: 1, method: "secrets.list", params: { padding } }),
    );

    const frame = await connection.waitFor<ErrFrame>((message) => isType(message, "err"));
    expect(frame.code).toBe("bad_request");
    expect(frame.message).toBe("Malformed operation request.");
    expect(frame.details?.reason).toBe("too_large");
    expect(frame.details?.maxBytes).toBe(131_072);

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
