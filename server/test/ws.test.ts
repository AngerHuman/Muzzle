import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase } from "../src/core/db";
import type { ExclaveRecord } from "../src/features/exclaves";
import { ADMIN_REQUESTS_PER_WINDOW } from "../src/features/hub/admin-requests";
import { CLOSE_CODES } from "../src/features/hub/transport-tcp-exclave";
import type { CloseReason } from "../src/features/hub/types";
import type { SessionRecord } from "../src/features/sessions";
import { startMuzzleServer } from "../src/index";
import {
  adminWsUrl,
  basicAuth,
  bearerHeaders,
  closeCodeForExclave,
  connectExclave,
  connectWs,
  cookieHeaders,
  type ErrFrame,
  isType,
  type MockExclaveCredentials,
  makeTestServer,
  type OkFrame,
  openExclave,
  opResponse,
  sendOp,
  type TestContext,
  useTestServer,
  type WsConnection,
  waitFor,
} from "./helpers";

const ctx = useTestServer();

/** Connects an admin socket (a tool: Bearer session token) and waits for its snapshot. */
async function connectAdmin(target: TestContext): Promise<WsConnection> {
  const admin = connectWs(adminWsUrl(target), { headers: bearerHeaders(target.token) });
  await admin.opened;
  await admin.waitFor((message) => isType(message, "snapshot"));
  return admin;
}

describe("exclave WebSocket", () => {
  test("welcome, ping/pong and session history", async () => {
    const built = await ctx.buildMockExclave();
    const opened = await openExclave(ctx, built.credentials);
    const connection = opened.connection;
    const welcome = opened.welcome as {
      type: string;
      sessionId: string;
      exclaveId: string;
      serverTime: string;
      heartbeatIntervalMs: number;
    };

    expect(welcome.type).toBe("welcome");
    expect(welcome.exclaveId).toBe(built.exclave.id);
    expect(welcome.heartbeatIntervalMs).toBe(30_000);
    expect(Number.isNaN(Date.parse(welcome.serverTime))).toBe(false);

    connection.send({ type: "ping", ts: 42 });
    const pong = await connection.waitFor<{ type: string; ts: number; serverTime: string }>(
      (message) => isType(message, "pong"),
    );
    expect(pong.ts).toBe(42);
    expect(Number.isNaN(Date.parse(pong.serverTime))).toBe(false);

    const connectedList = (await (await ctx.api("/api/exclaves")).json()) as ExclaveRecord[];
    const connectedExclave = connectedList.find((exclave) => exclave.id === built.exclave.id);
    expect(connectedExclave?.connected).toBe(true);
    expect(connectedExclave?.activeSessions).toBe(1);
    expect(connectedExclave?.lastSeenAt).not.toBeNull();

    const activeSessions = (await (
      await ctx.api(`/api/sessions?exclaveId=${built.exclave.id}&active=true`)
    ).json()) as SessionRecord[];
    expect(activeSessions.some((session) => session.id === welcome.sessionId)).toBe(true);

    // The pre-rename query parameter is still a working alias, not a silent no-op.
    const legacyParamSessions = (await (
      await ctx.api(`/api/sessions?enclaveId=${built.exclave.id}&active=true`)
    ).json()) as SessionRecord[];
    expect(legacyParamSessions.some((session) => session.id === welcome.sessionId)).toBe(true);

    connection.close();
    const closed = await connection.closed;
    expect(closed.code).toBe(1000);

    await waitFor(async () => {
      const sessions = (await (
        await ctx.api(`/api/exclaves/${built.exclave.id}/sessions`)
      ).json()) as SessionRecord[];
      const session = sessions.find((item) => item.id === welcome.sessionId);
      return Boolean(session?.disconnectedAt);
    });

    const sessions = (await (
      await ctx.api(`/api/exclaves/${built.exclave.id}/sessions`)
    ).json()) as SessionRecord[];
    const session = sessions.find((item) => item.id === welcome.sessionId);
    expect(session).toBeDefined();
    expect(session?.closeReason).toBe("exclave_closed");
    expect(session?.disconnectedAt).not.toBeNull();
    expect(session?.durationSeconds).not.toBeNull();
    expect(session?.remoteAddr).not.toBeNull();

    const afterList = (await (await ctx.api("/api/exclaves")).json()) as ExclaveRecord[];
    const afterExclave = afterList.find((exclave) => exclave.id === built.exclave.id);
    expect(afterExclave?.connected).toBe(false);
    expect(afterExclave?.activeSessions).toBe(0);

    const noLongerActive = (await (
      await ctx.api(`/api/sessions?exclaveId=${built.exclave.id}&active=true`)
    ).json()) as SessionRecord[];
    expect(noLongerActive.some((item) => item.id === welcome.sessionId)).toBe(false);
  });

  test("Authorization Bearer is accepted for exclave sockets", async () => {
    const built = await ctx.buildMockExclave();
    const { connection, welcome } = await openExclave(ctx, built.credentials);
    expect(welcome.exclaveId).toBe(built.exclave.id);
    connection.close();
    await connection.closed;
  });

  test("idle exclaves are closed with 4408 and heartbeat_timeout", async () => {
    const short = await makeTestServer({
      heartbeatIntervalMs: 30_000,
      sessionTimeoutMs: 200,
    });

    try {
      await short.login();
      const built = await short.buildMockExclave();
      const { connection, welcome } = await openExclave(short, built.credentials);

      const closed = await connection.closed;
      expect(closed.code).toBe(4408);
      expect(closed.reason).toBe("heartbeat_timeout");

      await waitFor(async () => {
        const sessions = (await (
          await short.api(`/api/exclaves/${built.exclave.id}/sessions`)
        ).json()) as SessionRecord[];
        const session = sessions.find((item) => item.id === welcome.sessionId);
        return session?.closeReason === "heartbeat_timeout";
      });
    } finally {
      await short.cleanup();
    }
  });

  test("revoking a connected exclave closes it with 4403", async () => {
    const admin = await connectAdmin(ctx);

    const built = await ctx.buildMockExclave();
    const { connection, welcome } = await openExclave(ctx, built.credentials);

    const response = await ctx.api(`/api/exclaves/${built.exclave.id}/revoke`, {
      method: "POST",
    });
    expect(response.status).toBe(200);

    const revoked = await admin.waitFor<{ type: string; exclave: ExclaveRecord }>((message) =>
      isType(message, "exclave.revoked"),
    );
    expect(revoked.exclave.status).toBe("revoked");

    const closed = await connection.closed;
    expect(closed.code).toBe(4403);
    expect(closed.reason).toBe("revoked");

    await waitFor(async () => {
      const sessions = (await (
        await ctx.api(`/api/exclaves/${built.exclave.id}/sessions`)
      ).json()) as SessionRecord[];
      const session = sessions.find((item) => item.id === welcome.sessionId);
      return session?.closeReason === "revoked" && Boolean(session.disconnectedAt);
    });

    admin.close();
  });

  test("missing and revoked client certificates close with 4401/4403", async () => {
    const built = await ctx.buildMockExclave();

    const invalid = await closeCodeForExclave(ctx, built.credentials, { noClientCert: true });
    expect(invalid.code).toBe(4401);
    expect(invalid.reason).toBe("invalid_certificate");

    const revoke = await ctx.api(`/api/exclaves/${built.exclave.id}/revoke`, { method: "POST" });
    expect(revoke.status).toBe(200);

    const revoked = await closeCodeForExclave(ctx, built.credentials);
    expect(revoked.code).toBe(4403);
    expect(revoked.reason).toBe("revoked");
  });

  test("every CloseReason maps to a frozen close code", () => {
    // Keep this list frozen with the protocol: a new union member must fail
    // here (and in the README table) before it can close a socket.
    const reasons: CloseReason[] = [
      "exclave_closed",
      "error",
      "heartbeat_timeout",
      "revoked",
      "server_restart",
      "server_shutdown",
      "superseded",
    ];

    expect(Object.keys(CLOSE_CODES).sort()).toEqual([...reasons].sort());
    for (const reason of reasons) {
      const mapped = CLOSE_CODES[reason];
      expect(mapped.code).toBeGreaterThanOrEqual(1000);
      expect(mapped.code).toBeLessThanOrEqual(4999);
      expect(mapped.reason.length).toBeGreaterThan(0);
    }
  });

  test("a second connect while a fresh session is live is rejected with 4409", async () => {
    const admin = await connectAdmin(ctx);

    const built = await ctx.buildMockExclave();
    const { connection: first } = await openExclave(ctx, built.credentials);

    const second = await closeCodeForExclave(ctx, built.credentials);
    expect(second.code).toBe(4409);
    // The additive `stale_ms` lets a client rejected before `welcome` pace its
    // retry from the operator-tuned window.
    expect(second.reason).toBe(`session_conflict;stale_ms=${ctx.instance.config.sessionStaleMs}`);

    const conflict = await admin.waitFor<{
      type: string;
      exclave: ExclaveRecord;
      remoteAddr: string | null;
      occurredAt: string;
    }>((message) => isType(message, "session.conflict"));
    expect(conflict.exclave.id).toBe(built.exclave.id);
    expect(conflict.exclave.conflictCount).toBe(1);
    expect(conflict.exclave.activeSessions).toBe(1);
    expect(conflict.remoteAddr).not.toBeNull();
    expect(Number.isNaN(Date.parse(conflict.occurredAt))).toBe(false);

    const record = (await (
      await ctx.api(`/api/exclaves/${built.exclave.id}`)
    ).json()) as ExclaveRecord;
    expect(record.conflictCount).toBe(1);
    expect(record.lastConflictAt).not.toBeNull();
    expect(record.connected).toBe(true);
    expect(record.activeSessions).toBe(1);

    // The live session is untouched and still answers ping/pong.
    first.send({ type: "ping", ts: 7 });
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

    const built = await ctx.buildMockExclave();
    const openedFirst = await openExclave(ctx, built.credentials);
    const first = openedFirst.connection;
    const welcome = openedFirst.welcome as { sessionId: string };

    // Age the live connection beyond the stale window (in-process, no sleeps).
    ctx.instance.hub.ageConnectionsForTest(10 * 60_000);

    const openedSecond = await openExclave(ctx, built.credentials);
    const second = openedSecond.connection;
    const newcomer = openedSecond.welcome as { sessionId: string };
    expect(newcomer.sessionId).not.toBe(welcome.sessionId);

    const displaced = await first.closed;
    expect(displaced.code).toBe(4410);
    expect(displaced.reason).toBe("superseded");

    const disconnected = await admin.waitFor<{
      type: string;
      exclave: ExclaveRecord;
      session: SessionRecord;
    }>((message) => isType(message, "exclave.disconnected"));
    expect(disconnected.session.id).toBe(welcome.sessionId);
    expect(disconnected.session.closeReason).toBe("superseded");

    await waitFor(async () => {
      const sessions = (await (
        await ctx.api(`/api/exclaves/${built.exclave.id}/sessions`)
      ).json()) as SessionRecord[];
      const old = sessions.find((item) => item.id === welcome.sessionId);
      return old?.closeReason === "superseded" && Boolean(old?.disconnectedAt);
    });

    const active = (await (
      await ctx.api(`/api/sessions?exclaveId=${built.exclave.id}&active=true`)
    ).json()) as SessionRecord[];
    expect(active).toHaveLength(1);
    expect(active[0]?.id).toBe(newcomer.sessionId);

    const list = (await (await ctx.api("/api/exclaves")).json()) as ExclaveRecord[];
    const record = list.find((exclave) => exclave.id === built.exclave.id);
    expect(record?.activeSessions).toBe(1);
    // A takeover of a silent socket is a reconnect, not an incident.
    expect(record?.conflictCount).toBe(0);

    second.close();
    await second.closed;
    admin.close();
  });

  test("an immediate reconnect after a normal close gets welcome (no conflict)", async () => {
    const built = await ctx.buildMockExclave();
    const { connection: first } = await openExclave(ctx, built.credentials);

    first.close();
    await first.closed;

    const { connection: second, welcome } = await openExclave(ctx, built.credentials);
    expect(welcome.type).toBe("welcome");

    second.close();
    await second.closed;
  });

  test("an orphan open session row is closed as server_restart on the next connect", async () => {
    const built = await ctx.buildMockExclave();
    const orphanId = crypto.randomUUID();
    ctx.instance.db
      .query(
        `INSERT INTO sessions
          (id, exclave_id, connected_at, disconnected_at, last_heartbeat_at,
           remote_addr, user_agent, close_reason)
         VALUES (?, ?, ?, NULL, ?, NULL, NULL, NULL)`,
      )
      .run(orphanId, built.exclave.id, new Date().toISOString(), new Date().toISOString());

    const { connection, welcome } = await openExclave(ctx, built.credentials);
    expect(welcome.sessionId).not.toBe(orphanId);

    const sessions = (await (
      await ctx.api(`/api/exclaves/${built.exclave.id}/sessions`)
    ).json()) as SessionRecord[];
    const orphan = sessions.find((item) => item.id === orphanId);
    expect(orphan?.closeReason).toBe("server_restart");
    expect(orphan?.disconnectedAt).not.toBeNull();

    connection.close();
    await connection.closed;
  });
});

describe("exclave ops", () => {
  async function createSecret(body: Record<string, unknown>): Promise<string> {
    const key = (body.key as string | undefined) ?? `op_${crypto.randomUUID().slice(0, 8)}`;
    const response = await ctx.api("/api/secrets", {
      method: "POST",
      body: JSON.stringify({ ...body, key }),
    });
    expect(response.status).toBe(201);
    return key;
  }

  test("welcome advertises protocolVersion, limits and capabilities", async () => {
    const built = await ctx.buildMockExclave();
    const opened = await openExclave(ctx, built.credentials);
    const connection = opened.connection;
    const welcome = opened.welcome as {
      protocolVersion: number;
      limits: {
        maxOpFrameBytes: number;
        maxConcurrentOps: number;
        opsPerWindow: number;
        windowMs: number;
        sessionStaleMs: number;
      };
      capabilities: string[];
    };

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
    const built = await ctx.buildMockExclave();
    const { connection, welcome } = await openExclave(ctx, built.credentials);

    // The table in secrets/ops.ts is the only source of both capabilities and
    // dispatch: a 4th method cannot be advertised without a handler entry.
    expect([...(welcome.capabilities as string[])].sort()).toEqual([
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
    const loginKey = await createSecret({
      type: "login",
      data: {
        username: "list-user@example.com",
        password: "list-login-pw",
        uris: [
          {
            uri: "https://ops-user:ops-pass@example.com/login?token=ops-secret",
            match: "host",
          },
        ],
      },
      modes: { plain: true, inject: false, rest: false },
    });
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 1, "secrets.list");
    const frame = await opResponse<OkFrame>(connection, 1);
    expect(frame.type).toBe("ok");
    const result = frame.result as {
      secrets: Array<{
        key: string;
        type: string;
        modes: Record<string, boolean>;
        fields: Record<string, string>;
        uris?: { uri: string; match: string }[];
      }>;
      total: number;
      truncated: boolean;
    };
    expect(Array.isArray(result.secrets)).toBe(true);
    expect(result.total).toBe(result.secrets.length);
    expect(result.truncated).toBe(false);

    const plain = result.secrets.find((entry) => entry.key === plainKey);
    expect(plain?.modes).toEqual({ plain: true, inject: false, rest: false });
    // The list shape carries type and per-field presence markers, never sizes.
    expect(plain?.type).toBe("text");
    expect(plain?.fields).toEqual({ value: "<REDACTED>" });

    // Login URIs reach agents stripped (no query/userinfo) with their match strategy.
    const login = result.secrets.find((entry) => entry.key === loginKey);
    expect(login?.type).toBe("login");
    expect(login?.uris).toEqual([{ uri: "https://example.com/login", match: "host" }]);
    expect(login?.fields).toEqual({
      username: "<REDACTED>",
      password: "<REDACTED>",
      totp: "EMPTY",
    });

    const payload = JSON.stringify(frame);
    for (const forbidden of [
      "maskedValue",
      "allowedDomains",
      "allowedBins",
      "updatedAt",
      "list-plain-value",
      "list-inject-value",
      "list-login-pw",
      "list-user@example.com",
      "ops-user",
      "ops-pass",
      "ops-secret",
    ]) {
      expect(payload).not.toContain(forbidden);
    }
    const allowedKeys = ["fields", "key", "modes", "type", "uris"];
    const markers = new Set(["<REDACTED>", "EMPTY"]);
    for (const entry of result.secrets) {
      for (const key of Object.keys(entry)) expect(allowedKeys).toContain(key);
      expect(Object.keys(entry)).toEqual(
        expect.arrayContaining(["fields", "key", "modes", "type"]),
      );
      for (const marker of Object.values(entry.fields)) {
        expect(markers.has(marker), `non-marker field value: ${marker}`).toBe(true);
      }
    }

    connection.close();
    await connection.closed;
  });

  test("secrets.get releases a plain value", async () => {
    const key = await createSecret({
      value: "plain-release-value",
      modes: { plain: true, inject: false, rest: false },
    });
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 11, "secrets.get", { key });
    const frame = await opResponse<OkFrame>(connection, 11);
    expect(frame.type).toBe("ok");
    expect(frame.result.value).toBe("plain-release-value");

    connection.close();
    await connection.closed;
  });

  test("a corrupt data row never releases and does not kill the listing", async () => {
    const healthyKey = await createSecret({
      value: "corrupt-healthy-value",
      modes: { plain: true, inject: false, rest: false },
    });
    const corruptKey = await createSecret({
      value: "corrupt-broken-value",
      modes: { plain: true, inject: true, rest: false },
    });
    // Simulate a hand-edited / crashed-write blob and the bare schema default.
    ctx.instance.db.query("UPDATE secrets SET data = 'not-json' WHERE key = ?").run(corruptKey);
    const { connection } = await connectExclave(ctx);

    // The listing survives and flags the row instead of dying with server_error.
    sendOp(connection, 30, "secrets.list");
    const list = await opResponse<OkFrame>(connection, 30);
    expect(list.type).toBe("ok");
    const entry = (
      list.result as {
        secrets: Array<{ key: string; corrupt?: boolean; fields: Record<string, string> }>;
      }
    ).secrets.find((item) => item.key === corruptKey);
    expect(entry?.corrupt).toBe(true);
    expect(JSON.stringify(list.result)).not.toContain("corrupt-broken-value");

    // Both reveal paths refuse on the unreadable payload - even with plain=1.
    sendOp(connection, 31, "secrets.get", { key: corruptKey });
    const denied = await opResponse<ErrFrame>(connection, 31);
    expect(denied.type).toBe("err");
    expect(denied.code).toBe("server_error");
    expect(denied.details?.reason).toBe("data_corrupt");
    expect(JSON.stringify(denied)).not.toContain("corrupt-broken-value");

    // The healthy neighbour still reveals; the socket stays alive throughout.
    sendOp(connection, 32, "secrets.get", { key: healthyKey });
    const ok = await opResponse<OkFrame>(connection, 32);
    expect(ok.type).toBe("ok");
    expect(ok.result.value).toBe("corrupt-healthy-value");

    connection.close();
    await connection.closed;
  });

  test("secrets.get denies a non-plain secret with mode_forbidden", async () => {
    const key = await createSecret({
      value: "hidden-inject-only",
      modes: { plain: false, inject: true, rest: false },
    });
    const { connection } = await connectExclave(ctx);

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
    const { connection } = await connectExclave(ctx);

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
    const { connection } = await connectExclave(ctx);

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
    const { connection } = await connectExclave(ctx);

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
    const { connection } = await connectExclave(ctx);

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

  test("secrets.list honors limit/offset with key ordering and honest truncation", async () => {
    // Keys sort after every other row created by earlier tests in this file,
    // so the full-list total gives us a stable anchor for the last page.
    const pageKeys = ["z1_page", "z2_page", "z3_page", "z4_page", "z5_page"];
    for (const key of pageKeys) {
      await createSecret({
        key,
        value: `page-${key}`,
        modes: { plain: true, inject: false, rest: false },
      });
    }
    const { connection } = await connectExclave(ctx);

    const list = async (
      opId: number,
      params: Record<string, unknown>,
    ): Promise<{ total: number; truncated: boolean; keys: string[] }> => {
      sendOp(connection, opId, "secrets.list", params);
      const frame = await opResponse<OkFrame | ErrFrame>(connection, opId);
      const invalid =
        (params.limit !== undefined &&
          (!Number.isInteger(params.limit) ||
            (params.limit as number) < 1 ||
            (params.limit as number) > 512)) ||
        (params.offset !== undefined &&
          (!Number.isInteger(params.offset) || (params.offset as number) < 0));
      expect(frame.type).toBe(invalid ? "err" : "ok");
      if (frame.type === "err") {
        expect(frame.code).toBe("bad_request");
        return { total: -1, truncated: false, keys: [] };
      }
      const result = frame.result as {
        total: number;
        truncated: boolean;
        secrets: Array<{ key: string }>;
      };
      return {
        total: result.total,
        truncated: result.truncated,
        keys: result.secrets.map((s) => s.key),
      };
    };

    const full = await list(40, {});
    const total = full.total;
    expect(total).toBeGreaterThanOrEqual(pageKeys.length);

    // First page of 2: exactly two rows, sorted by key, with more beyond.
    const page1 = await list(41, { limit: 2 });
    expect(page1.keys).toHaveLength(2);
    expect([...page1.keys]).toEqual([...page1.keys].sort());
    expect(page1.truncated).toBe(true);

    // Our z-keys sort last: slice the tail of the full ordering.
    const page2 = await list(42, { limit: 2, offset: total - 3 });
    expect(page2.keys).toEqual(["z3_page", "z4_page"]);
    expect(page2.truncated).toBe(true);
    const last = await list(43, { limit: 2, offset: total - 1 });
    expect(last.keys).toEqual(["z5_page"]);
    expect(last.truncated).toBe(false);

    // Beyond the end: an honest empty page.
    const beyond = await list(44, { offset: total });
    expect(beyond.keys).toEqual([]);
    expect(beyond.truncated).toBe(false);

    // Out-of-range paging params are rejected, not clamped.
    await list(45, { limit: 0 });
    await list(46, { limit: 513 });
    await list(47, { limit: 1.5 });
    await list(48, { offset: -1 });

    connection.close();
    await connection.closed;
  });

  test("secrets.inject denies a non-inject secret with mode_forbidden", async () => {
    const key = await createSecret({
      value: "plain-only-value",
      modes: { plain: true, inject: false, rest: false },
    });
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 24, "secrets.inject", { key, envVar: "TOKEN", command: "sh" });
    const frame = await opResponse<ErrFrame>(connection, 24);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("mode_forbidden");
    expect(frame.details?.mode).toBe("inject");

    connection.close();
    await connection.closed;
  });

  test("an unknown method is unknown_op and the socket stays usable", async () => {
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 31, "secrets.put", { key: "x" });
    const frame = await opResponse<ErrFrame>(connection, 31);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("unknown_op");

    // `secrets.rest` is M3: the method name is not in the M2 catalog either.
    sendOp(connection, 32, "secrets.rest");
    const rest = await opResponse<ErrFrame>(connection, 32);
    expect(rest.code).toBe("unknown_op");

    connection.send({ type: "ping", ts: 55 });
    const pong = await connection.waitFor<{ type: string; ts: number }>((message) =>
      isType(message, "pong"),
    );
    expect(pong.ts).toBe(55);

    connection.close();
    await connection.closed;
  });

  test("a malformed op is bad_request", async () => {
    const { connection } = await connectExclave(ctx);

    connection.send({ type: "op", method: "secrets.list", params: {} });
    const frame = await connection.waitFor<ErrFrame>((message) => isType(message, "err"));
    expect(frame.code).toBe("bad_request");
    expect(frame.opId).toBeNull();

    connection.send({ type: "op", opId: 41, method: "secrets.get" });
    const noParams = await opResponse<ErrFrame>(connection, 41);
    expect(noParams.code).toBe("bad_request");

    connection.close();
    await connection.closed;
  });

  test("the op rate window answers rate_limited", async () => {
    const { connection } = await connectExclave(ctx);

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
    const { connection } = await connectExclave(ctx);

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
    const built = await ctx.buildMockExclave();
    const openedFirst = await openExclave(ctx, built.credentials);
    const first = openedFirst.connection;
    const oldWelcome = openedFirst.welcome as { sessionId: string };

    ctx.instance.hub.ageConnectionsForTest(10 * 60_000);

    const openedSecond = await openExclave(ctx, built.credentials);
    const second = openedSecond.connection;
    const newWelcome = openedSecond.welcome as { sessionId: string };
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
    const { connection } = await connectExclave(ctx);

    const padding = "x".repeat(131_072);
    connection.send({ type: "op", opId: 1, method: "secrets.list", params: { padding } });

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
  test("snapshot, ping/pong, exclave events and secret events", async () => {
    const admin = await connectAdmin(ctx);

    const snapshot = await admin.waitFor<{
      type: string;
      stats: unknown;
      exclaves: unknown[];
      sessions: unknown[];
    }>((message) => isType(message, "snapshot"));
    expect(snapshot.type).toBe("snapshot");
    expect(snapshot.stats).toBeDefined();
    expect(Array.isArray(snapshot.exclaves)).toBe(true);
    expect(Array.isArray(snapshot.sessions)).toBe(true);

    admin.ws.send(JSON.stringify({ type: "ping", ts: 7 }));
    const pong = await admin.waitFor<{ type: string; ts: number }>((message) =>
      isType(message, "pong"),
    );
    expect(pong.ts).toBe(7);

    const built = await ctx.buildMockExclave();
    const { connection: exclave, welcome } = await openExclave(ctx, built.credentials);

    const connected = await admin.waitFor<{
      type: string;
      exclave: ExclaveRecord;
      session: SessionRecord;
    }>((message) => isType(message, "exclave.connected"));
    expect(connected.exclave.id).toBe(built.exclave.id);
    expect(connected.exclave.connected).toBe(true);
    expect(connected.session.id).toBe(String(welcome.sessionId));

    const key = `event_${crypto.randomUUID().slice(0, 8)}`;
    const createdSecret = await ctx.api("/api/secrets", {
      method: "POST",
      body: JSON.stringify({ key, value: "event-value" }),
    });
    expect(createdSecret.status).toBe(201);
    const secret = await admin.waitFor<{
      type: string;
      secret: { key: string; maskedFields: Record<string, unknown> };
    }>((message) => isType(message, "secret.created"));
    expect(secret.secret.key).toBe(key);
    expect(JSON.stringify(secret)).not.toContain("event-value");

    exclave.close();
    const disconnected = await admin.waitFor<{
      type: string;
      exclave: ExclaveRecord;
      session: SessionRecord;
    }>((message) => isType(message, "exclave.disconnected"));
    expect(disconnected.exclave.id).toBe(built.exclave.id);
    expect(disconnected.session.closeReason).toBe("exclave_closed");

    admin.close();
  });

  test("admin WebSocket accepts the Bearer session token (tool path)", async () => {
    const admin = connectWs(adminWsUrl(ctx), { headers: bearerHeaders(ctx.token) });
    await admin.opened;
    const snapshot = await admin.waitFor<{ type: string }>((message) =>
      isType(message, "snapshot"),
    );
    expect(snapshot.type).toBe("snapshot");
    admin.close();
  });

  test("admin WebSocket accepts the pairing-code session cookie (browser path)", async () => {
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

/** Frame index is explicit: request/response assertions must not confuse a
 * fresh answer with the subscribe-time snapshot or an earlier event. */
async function waitForFrame<T>(
  ws: WsConnection,
  since: number,
  predicate: (message: unknown) => boolean,
  what: string,
  timeoutMs = 2_000,
): Promise<{ frame: T; next: number }> {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    for (let index = since; index < ws.messages.length; index += 1) {
      if (predicate(ws.messages[index])) {
        return { frame: ws.messages[index] as T, next: index + 1 };
      }
    }
    await Bun.sleep(5);
  }
  throw new Error(`Timed out waiting for ${what}: ${JSON.stringify(ws.messages)}`);
}

describe("admin WebSocket request surface", () => {
  test("build broadcasts exclave.created with the full record", async () => {
    const admin = await connectAdmin(ctx);
    const built = await ctx.buildMockExclave();

    const event = await admin.waitFor<{ type: string; exclave: ExclaveRecord }>(
      (message) =>
        isType(message, "exclave.created") &&
        (message as { exclave?: { id?: string } }).exclave?.id === built.exclave.id,
    );
    expect(event.exclave.id).toBe(built.exclave.id);
    expect(event.exclave.status).toBe("active");
    expect(event.exclave.connected).toBe(false);

    admin.close();
  });

  test("hard delete broadcasts exclave.deleted and no fake revoked", async () => {
    const admin = await connectAdmin(ctx);
    const built = await ctx.buildMockExclave();

    const deleted = await ctx.api(`/api/exclaves/${built.exclave.id}`, { method: "DELETE" });
    expect(deleted.status).toBe(204);

    const event = await admin.waitFor<{ type: string; exclaveId: string }>(
      (message) =>
        isType(message, "exclave.deleted") &&
        (message as { exclaveId?: string }).exclaveId === built.exclave.id,
    );
    expect(event.exclaveId).toBe(built.exclave.id);

    await Bun.sleep(50);
    // The pre-M2.5 event was a lie (`revoked` with `status: "active"`);
    // hard delete now announces the disappearance, nothing else.
    expect(
      admin.messages.some(
        (message) =>
          isType(message, "exclave.revoked") &&
          (message as { exclave?: { id?: string } }).exclave?.id === built.exclave.id,
      ),
    ).toBe(false);

    admin.close();
  });

  test("soft revoke still broadcasts exclave.revoked", async () => {
    const admin = await connectAdmin(ctx);
    const built = await ctx.buildMockExclave();

    const revoked = await ctx.api(`/api/exclaves/${built.exclave.id}/revoke`, {
      method: "POST",
    });
    expect(revoked.status).toBe(200);

    const event = await admin.waitFor<{ type: string; exclave: ExclaveRecord }>(
      (message) =>
        isType(message, "exclave.revoked") &&
        (message as { exclave?: { id?: string } }).exclave?.id === built.exclave.id,
    );
    expect(event.exclave.status).toBe("revoked");

    admin.close();
  });

  test("hard delete kicks the live socket and broadcasts no disconnected", async () => {
    const admin = await connectAdmin(ctx);
    const built = await ctx.buildMockExclave();
    const { connection } = await openExclave(ctx, built.credentials);
    await admin.waitFor<{ exclave: ExclaveRecord }>(
      (message) =>
        isType(message, "exclave.connected") &&
        (message as { exclave?: { id?: string } }).exclave?.id === built.exclave.id,
    );

    const deleted = await ctx.api(`/api/exclaves/${built.exclave.id}`, { method: "DELETE" });
    expect(deleted.status).toBe(204);

    await admin.waitFor<{ exclaveId: string }>(
      (message) =>
        isType(message, "exclave.deleted") &&
        (message as { exclaveId?: string }).exclaveId === built.exclave.id,
    );
    const closed = await connection.closed;
    expect(closed.code).toBe(4403);

    await Bun.sleep(50);
    // The row is gone before the close lands, so the disconnected broadcast
    // finds no exclave and stays silent: no ghost resurrection.
    expect(
      admin.messages.some(
        (message) =>
          isType(message, "exclave.disconnected") &&
          (message as { exclave?: { id?: string } }).exclave?.id === built.exclave.id,
      ),
    ).toBe(false);

    admin.close();
  });

  test("resync answers a fresh read of the fleet", async () => {
    const admin = await connectAdmin(ctx);
    const built = await ctx.buildMockExclave();

    // A direct DB write produces no event at all: only a fresh read can see
    // it, which is exactly what `resync` promises to the Refresh button.
    ctx.instance.db
      .query("UPDATE exclaves SET name = ? WHERE id = ?")
      .run("renamed-directly", built.exclave.id);

    const startIndex = admin.messages.length;
    admin.ws.send(JSON.stringify({ type: "resync" }));
    const { frame } = await waitForFrame<{ exclaves: { id: string; name: string }[] }>(
      admin,
      startIndex,
      (message) => isType(message, "snapshot"),
      "a resync snapshot",
    );
    expect(frame.exclaves.find((row) => row.id === built.exclave.id)?.name).toBe(
      "renamed-directly",
    );

    admin.close();
  });

  test("sessions.get answers only the requested exclave", async () => {
    const admin = await connectAdmin(ctx);
    const first = await ctx.buildMockExclave();
    const second = await ctx.buildMockExclave();
    const { connection } = await openExclave(ctx, first.credentials);

    const startIndex = admin.messages.length;
    admin.ws.send(JSON.stringify({ type: "sessions.get", exclaveId: first.exclave.id }));
    const { frame } = await waitForFrame<{
      exclaveId: string;
      sessions: { exclaveId: string }[];
    }>(
      admin,
      startIndex,
      (message) =>
        isType(message, "sessions.snapshot") &&
        (message as { exclaveId?: string }).exclaveId === first.exclave.id,
      "a sessions snapshot for the first exclave",
    );
    expect(frame.sessions.length).toBeGreaterThanOrEqual(1);
    expect(frame.sessions.every((session) => session.exclaveId === first.exclave.id)).toBe(true);
    void second;

    connection.close();
    admin.close();
  });

  test("sessions.get on an unknown exclave answers not_found, socket survives", async () => {
    const admin = await connectAdmin(ctx);

    const startIndex = admin.messages.length;
    admin.ws.send(JSON.stringify({ type: "sessions.get", exclaveId: "ex_missing" }));
    const { frame } = await waitForFrame<{ for: string; code: string; exclaveId?: string }>(
      admin,
      startIndex,
      (message) =>
        isType(message, "admin.error") && (message as { for?: string }).for === "sessions.get",
      "a not_found admin error",
    );
    expect(frame.code).toBe("not_found");
    expect(frame.exclaveId).toBe("ex_missing");

    admin.ws.send(JSON.stringify({ type: "ping", ts: 3 }));
    await waitForFrame(admin, admin.messages.length, (message) => isType(message, "pong"), "pong");

    admin.close();
  });

  test("malformed admin requests are answered bad_request without closing", async () => {
    const admin = await connectAdmin(ctx);

    const startIndex = admin.messages.length;
    admin.ws.send(JSON.stringify({ type: "sessions.get" }));
    const { frame } = await waitForFrame<{ for: string; code: string }>(
      admin,
      startIndex,
      (message) =>
        isType(message, "admin.error") && (message as { for?: string }).for === "sessions.get",
      "a bad_request admin error",
    );
    expect(frame.code).toBe("bad_request");

    admin.ws.send(JSON.stringify({ type: "ping", ts: 4 }));
    await waitForFrame(admin, admin.messages.length, (message) => isType(message, "pong"), "pong");

    admin.close();
  });

  test("unknown frame types are ignored silently and ping still answers", async () => {
    const admin = await connectAdmin(ctx);

    admin.ws.send(JSON.stringify({ type: "bogus" }));
    admin.ws.send(JSON.stringify({ hello: "world" }));
    await Bun.sleep(50);

    expect(admin.messages.some((message) => isType(message, "admin.error"))).toBe(false);

    admin.ws.send(JSON.stringify({ type: "ping", ts: 5 }));
    await waitForFrame(admin, admin.messages.length, (message) => isType(message, "pong"), "pong");

    admin.close();
  });

  test("the request window rate-limits a resync flood", async () => {
    const admin = await connectAdmin(ctx);

    for (let index = 0; index < ADMIN_REQUESTS_PER_WINDOW + 5; index += 1) {
      admin.ws.send(JSON.stringify({ type: "resync" }));
    }

    const limited = await admin.waitFor<{ type: string; for: string; code: string }>(
      (message) =>
        isType(message, "admin.error") && (message as { code?: string }).code === "rate_limited",
    );
    expect(limited.for).toBe("resync");

    // The window let the legitimate part through: 20 snapshots were answered.
    const snapshots = admin.messages.filter((message) => isType(message, "snapshot")).length;
    expect(snapshots).toBe(ADMIN_REQUESTS_PER_WINDOW + 1); // subscribe + 20 resyncs

    admin.close();
  });

  test("malformed recognized requests consume the window too", async () => {
    const admin = await connectAdmin(ctx);

    for (let index = 0; index < ADMIN_REQUESTS_PER_WINDOW + 1; index += 1) {
      admin.ws.send(JSON.stringify({ type: "sessions.get" })); // no exclaveId
    }

    const limited = await admin.waitFor<{ type: string; for: string; code: string }>(
      (message) =>
        isType(message, "admin.error") &&
        (message as { code?: string }).code === "rate_limited" &&
        (message as { for?: string }).for === "sessions.get",
    );
    expect(limited).toBeDefined();

    admin.close();
  });

  test("a rate_limited sessions.get echoes the exclaveId for routing", async () => {
    const admin = await connectAdmin(ctx);
    const built = await ctx.buildMockExclave();

    for (let index = 0; index < ADMIN_REQUESTS_PER_WINDOW + 1; index += 1) {
      admin.ws.send(JSON.stringify({ type: "sessions.get", exclaveId: built.exclave.id }));
    }

    const { frame } = await waitForFrame<{ for: string; code: string; exclaveId?: string }>(
      admin,
      admin.messages.length,
      (message) =>
        isType(message, "admin.error") && (message as { code?: string }).code === "rate_limited",
      "a rate_limited sessions.get refusal",
    );
    expect(frame.for).toBe("sessions.get");
    // The dialog guard matches by id: a refusal without the echo would
    // strand the consumer that asked.
    expect(frame.exclaveId).toBe(built.exclave.id);

    admin.close();
  });

  test("unknown types do not consume the window", async () => {
    const admin = await connectAdmin(ctx);

    for (let index = 0; index < ADMIN_REQUESTS_PER_WINDOW + 10; index += 1) {
      admin.ws.send(JSON.stringify({ type: "bogus" }));
    }
    for (let index = 0; index < 5; index += 1) {
      admin.ws.send(JSON.stringify({ type: "resync" }));
    }

    await Bun.sleep(100);
    expect(
      admin.messages.some(
        (message) =>
          isType(message, "admin.error") && (message as { code?: string }).code === "rate_limited",
      ),
    ).toBe(false);
    const snapshots = admin.messages.filter((message) => isType(message, "snapshot")).length;
    expect(snapshots).toBe(6); // subscribe + 5 resyncs

    admin.close();
  });

  test("an oversize inbound frame closes with 1009", async () => {
    const admin = await connectAdmin(ctx);

    // 64 KiB cap: request frames are tiny; big garbage gets a clean close,
    // not an unbounded JSON.parse on every frame.
    admin.ws.send(`{"type":"resync","pad":"${"x".repeat(100_000)}"}`);

    const bye = await admin.closed;
    expect(bye.code).toBe(1009);
  });
});

interface TestLogEntry {
  id: number;
  opId: number | null;
  method: string | null;
  exclaveId: string;
  status: string;
}

interface TestLogPageFrame {
  type: string;
  entries: TestLogEntry[];
  oldestId: number | null;
  hasMore: boolean;
}

async function subscribeLogs(
  admin: WsConnection,
  filter: Record<string, unknown> = {},
): Promise<TestLogPageFrame> {
  const startIndex = admin.messages.length;
  admin.ws.send(JSON.stringify({ type: "logs.subscribe", ...filter }));
  const { frame } = await waitForFrame<TestLogPageFrame>(
    admin,
    startIndex,
    (message) => isType(message, "logs.page"),
    "a logs.page frame",
  );
  return frame;
}

describe("admin WebSocket log tail", () => {
  test("logs.subscribe answers a newest-first page of matching entries", async () => {
    const built = await ctx.buildMockExclave();
    const { connection } = await openExclave(ctx, built.credentials);
    sendOp(connection, 4101, "secrets.list");
    await opResponse(connection, 4101);
    sendOp(connection, 4102, "secrets.get", { key: "absent-key" });
    await opResponse(connection, 4102);

    const admin = await connectAdmin(ctx);
    const page = await subscribeLogs(admin, { exclaveId: built.exclave.id });
    expect(page.entries.map((entry) => entry.opId)).toEqual([4102, 4101]);
    expect(page.entries.every((entry) => entry.exclaveId === built.exclave.id)).toBe(true);
    expect(page.hasMore).toBe(false);
    expect(typeof page.oldestId).toBe("number");

    admin.close();
    connection.close();
  });

  test("new ops stream as logs.entry while subscribed", async () => {
    const built = await ctx.buildMockExclave();
    const { connection } = await openExclave(ctx, built.credentials);

    const admin = await connectAdmin(ctx);
    await subscribeLogs(admin, { exclaveId: built.exclave.id });

    // The tail entry can land while opResponse is still settling, so the
    // scan starts before the op is sent.
    const startIndex = admin.messages.length;
    sendOp(connection, 4110, "secrets.list");
    await opResponse(connection, 4110);

    const { frame } = await waitForFrame<{ entry: TestLogEntry }>(
      admin,
      startIndex,
      (message) =>
        isType(message, "logs.entry") &&
        (message as { entry?: { opId?: number } }).entry?.opId === 4110,
      "a streamed logs.entry",
    );
    expect(frame.entry.method).toBe("secrets.list");
    expect(frame.entry.status).toBe("ok");
    expect(frame.entry.exclaveId).toBe(built.exclave.id);

    admin.close();
    connection.close();
  });

  test("the filter isolates exclaves and a resubscribe replaces it wholesale", async () => {
    const first = await ctx.buildMockExclave();
    const second = await ctx.buildMockExclave();
    const firstConn = (await openExclave(ctx, first.credentials)).connection;
    const secondConn = (await openExclave(ctx, second.credentials)).connection;

    const admin = await connectAdmin(ctx);
    await subscribeLogs(admin, { exclaveId: first.exclave.id });

    sendOp(secondConn, 4121, "secrets.list");
    await opResponse(secondConn, 4121);
    await Bun.sleep(50);
    // The other exclave's op never crosses the filter.
    expect(
      admin.messages.some(
        (message) =>
          isType(message, "logs.entry") &&
          (message as { entry?: { exclaveId?: string } }).entry?.exclaveId === second.exclave.id,
      ),
    ).toBe(false);

    // Filter change: the new page shows the second exclave only, and the old
    // filter's silence on the first one proves the subscription was replaced,
    // not merged.
    const page = await subscribeLogs(admin, { exclaveId: second.exclave.id });
    expect(page.entries.map((entry) => entry.opId)).toEqual([4121]);

    sendOp(firstConn, 4122, "secrets.list");
    await opResponse(firstConn, 4122);
    await Bun.sleep(50);
    expect(
      admin.messages.some(
        (message) =>
          isType(message, "logs.entry") &&
          (message as { entry?: { opId?: number } }).entry?.opId === 4122,
      ),
    ).toBe(false);

    admin.close();
    firstConn.close();
    secondConn.close();
  });

  test("logs.more pages backwards on an exclusive cursor", async () => {
    const built = await ctx.buildMockExclave();
    const { connection } = await openExclave(ctx, built.credentials);
    for (const opId of [4131, 4132, 4133]) {
      sendOp(connection, opId, "secrets.list");
      await opResponse(connection, opId);
    }

    const admin = await connectAdmin(ctx);
    const startIndex = admin.messages.length;
    admin.ws.send(
      JSON.stringify({ type: "logs.subscribe", exclaveId: built.exclave.id, limit: 2 }),
    );
    const firstPage = await waitForFrame<TestLogPageFrame>(
      admin,
      startIndex,
      (message) => isType(message, "logs.page"),
      "the first log page",
    );
    const first = firstPage.frame;
    expect(first.entries.map((entry) => entry.opId)).toEqual([4133, 4132]);
    expect(first.hasMore).toBe(true);
    expect(first.oldestId).not.toBeNull();

    admin.ws.send(JSON.stringify({ type: "logs.more", before: first.oldestId }));
    const secondPage = await waitForFrame<TestLogPageFrame>(
      admin,
      firstPage.next,
      (message) => isType(message, "logs.page"),
      "the second log page",
    );
    const second = secondPage.frame;
    // Exclusive cursor: the boundary row (4132) never repeats.
    expect(second.entries.map((entry) => entry.opId)).toEqual([4131]);
    expect(second.hasMore).toBe(false);

    admin.close();
    connection.close();
  });

  test("logs.more without a subscription answers bad_request, socket survives", async () => {
    const admin = await connectAdmin(ctx);

    const startIndex = admin.messages.length;
    admin.ws.send(JSON.stringify({ type: "logs.more", before: 10 }));
    const { frame } = await waitForFrame<{ for: string; code: string }>(
      admin,
      startIndex,
      (message) =>
        isType(message, "admin.error") && (message as { for?: string }).for === "logs.more",
      "a bad_request for logs.more",
    );
    expect(frame.code).toBe("bad_request");

    admin.ws.send(JSON.stringify({ type: "ping", ts: 7 }));
    await waitForFrame(admin, admin.messages.length, (message) => isType(message, "pong"), "pong");

    admin.close();
  });

  test("logs.unsubscribe stops the tail and frees the slot", async () => {
    const built = await ctx.buildMockExclave();
    const { connection } = await openExclave(ctx, built.credentials);

    const admin = await connectAdmin(ctx);
    await subscribeLogs(admin, { exclaveId: built.exclave.id });

    const startIndex = admin.messages.length;
    admin.ws.send(JSON.stringify({ type: "logs.unsubscribe" }));
    await Bun.sleep(50);
    // Unsubscribe is silent: no frame, and the slot is gone.
    expect(admin.messages.slice(startIndex).some((message) => isType(message, "logs.page"))).toBe(
      false,
    );

    sendOp(connection, 4141, "secrets.list");
    await opResponse(connection, 4141);
    await Bun.sleep(50);
    expect(
      admin.messages.some(
        (message) =>
          isType(message, "logs.entry") &&
          (message as { entry?: { opId?: number } }).entry?.opId === 4141,
      ),
    ).toBe(false);

    // The slot really emptied: logs.more now behaves like an unterminated ask.
    const moreIndex = admin.messages.length;
    admin.ws.send(JSON.stringify({ type: "logs.more", before: 999_999 }));
    await waitForFrame<{ for: string }>(
      admin,
      moreIndex,
      (message) =>
        isType(message, "admin.error") && (message as { for?: string }).for === "logs.more",
      "an admin error after unsubscribe",
    );

    admin.close();
    connection.close();
  });

  test("malformed logs.subscribe answers bad_request and keeps the old tail", async () => {
    const built = await ctx.buildMockExclave();
    const { connection } = await openExclave(ctx, built.credentials);

    const admin = await connectAdmin(ctx);
    await subscribeLogs(admin, { exclaveId: built.exclave.id });

    const startIndex = admin.messages.length;
    admin.ws.send(JSON.stringify({ type: "logs.subscribe", limit: 501 }));
    const { frame: errorFrame } = await waitForFrame<{ for: string; code: string }>(
      admin,
      startIndex,
      (message) =>
        isType(message, "admin.error") && (message as { for?: string }).for === "logs.subscribe",
      "a bad_request for logs.subscribe",
    );
    expect(errorFrame.code).toBe("bad_request");
    // A rejected parse must not paint a page either: the old subscription
    // keeps streaming, it is not re-asked and its baseline stays intact.
    expect(admin.messages.slice(startIndex).some((message) => isType(message, "logs.page"))).toBe(
      false,
    );

    const tailIndex = admin.messages.length;
    sendOp(connection, 4151, "secrets.list");
    await opResponse(connection, 4151);
    const { frame } = await waitForFrame<{ entry: TestLogEntry }>(
      admin,
      tailIndex,
      (message) =>
        isType(message, "logs.entry") &&
        (message as { entry?: { opId?: number } }).entry?.opId === 4151,
      "the still-live tail entry",
    );
    expect(frame.entry.exclaveId).toBe(built.exclave.id);

    admin.close();
    connection.close();
  });
});

describe("restart and persistence", () => {
  test("open sessions are reconciled to server_restart on startup", async () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-bun-restart-"));
    const dbPath = join(dir, "muzzle.db");
    const db = openDatabase(dbPath);
    const now = new Date().toISOString();

    db.query(
      `INSERT INTO exclaves
        (id, name, token_hash, token_prefix, base_url, target, artifact_path,
         artifact_size, downloads, created_at, revoked_at)
       VALUES (?, ?, ?, ?, ?, ?, NULL, 0, 0, ?, NULL)`,
    ).run(
      "ex_restart",
      "restart-exclave",
      "hash-restart",
      "restart1",
      "http://127.0.0.1:8081",
      "bun-linux-x64",
      now,
    );

    const sessionId = crypto.randomUUID();
    db.query(
      `INSERT INTO sessions
        (id, exclave_id, connected_at, disconnected_at, last_heartbeat_at,
         remote_addr, user_agent, close_reason)
       VALUES (?, ?, ?, NULL, ?, ?, ?, NULL)`,
    ).run(sessionId, "ex_restart", now, now, "127.0.0.1", "test");

    db.close();

    const instance = await startMuzzleServer({
      port: 0,
      exclaveTcpPort: 0,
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
      exclaveTcpPort: 0,
      password: "shutdown-password",
      dbPath: join(dir, "muzzle.db"),
      artifactDir: join(dir, "artifacts"),
      staticDir: join(dir, "missing-static"),
      buildMock: true,
      seedDemo: false,
    };

    const instance = await startMuzzleServer(options);
    let sessionId = "";
    let socketClose: { code: number; reason: string } | undefined;
    try {
      const port = instance.server.port;
      const base = `http://127.0.0.1:${port}`;
      const login = await fetch(`${base}/api/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ password: "shutdown-password" }),
      });
      const { token } = (await login.json()) as { token: string };
      const authorization = `Bearer ${token}`;

      const build = await fetch(`${base}/api/exclaves/build`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization },
        body: JSON.stringify({
          name: "shutdown-exclave",
          baseUrl: "http://127.0.0.1",
          port,
          target: "bun-linux-x64",
        }),
      });
      const built = (await build.json()) as { exclave: { id: string } };
      const download = await fetch(`${base}/api/exclaves/${built.exclave.id}/download`, {
        headers: { authorization },
      });
      const artifact = (await download.json()) as {
        runtime: MockExclaveCredentials;
      };

      const { connection, welcome } = await openExclave(
        { instance, tcpPort: instance.exclaveTcpPort } as TestContext,
        artifact.runtime,
      );
      sessionId = String(welcome.sessionId);

      // The socket must observe the graceful shutdown, not just the DB row.
      const closed = connection.closed;
      await instance.stop();
      socketClose = await closed;
    } finally {
      await instance.stop();
    }

    expect(socketClose).toEqual({ code: 1001, reason: "server_shutdown" });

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
      exclaveTcpPort: 0,
      password: "persist-password",
      dbPath: join(dir, "muzzle.db"),
      artifactDir: join(dir, "artifacts"),
      staticDir: join(dir, "missing-static"),
      buildMock: true,
      seedDemo: false,
    };

    const first = await startMuzzleServer(options);
    let token = "";
    try {
      const port = first.server.port;
      expect(port).toBeDefined();
      const response = await fetch(`http://127.0.0.1:${port}/api/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ password: "persist-password" }),
      });
      expect(response.status).toBe(200);
      token = ((await response.json()) as { token: string }).token;
    } finally {
      await first.stop();
    }

    const second = await startMuzzleServer(options);
    try {
      const port = second.server.port;
      const response = await fetch(`http://127.0.0.1:${port}/api/auth/session`, {
        headers: { authorization: `Bearer ${token}` },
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
