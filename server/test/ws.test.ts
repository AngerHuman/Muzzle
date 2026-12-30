import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FIELD_MARKERS } from "@muzzle/protocol";
import { createCsr } from "@muzzle/protocol/x509";
import { MESSAGE_TYPE, OP_REQUEST_MAX_BYTES } from "@muzzle/wire";
import { openDatabase } from "../src/core/db";
import { projectSecretSummary } from "../src/core/secret-crypto";
import { PRODUCT_VERSION } from "../src/core/version";
import type { ExclaveRecord } from "../src/features/exclaves";
import { CLOSE_CODES } from "../src/features/hub/close";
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
  isMessage,
  isType,
  makeTestServer,
  type OkFrame,
  openExclave,
  opResponse,
  sendOp,
  TEST_OP_DEADLINE_MS,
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
    const welcome = opened.welcome;

    expect(welcome.type).toBe(MESSAGE_TYPE.WELCOME);
    expect(welcome.heartbeatMs).toBe(30_000);
    expect(Number.isNaN(Date.parse(welcome.serverTime))).toBe(false);

    // Kernel-plane ping/pong: the hub answers a PING with a PONG echoing ts.
    connection.send({ type: MESSAGE_TYPE.PING, ts: 42 });
    const pong = await connection.waitFor<{ type: number; ts: number; echo: number }>((message) =>
      isMessage(message, MESSAGE_TYPE.PONG),
    );
    expect(pong.echo).toBe(42);
    expect(Number.isFinite(pong.ts)).toBe(true);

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
    expect(typeof welcome.sessionId).toBe("string");
    connection.close();
    await connection.closed;
  });

  test("idle exclaves are closed with 4408 and heartbeat_timeout", async () => {
    // The matrix must be coherent: the session timeout has to stay above the
    // heartbeat (the config floors it at heartbeat + 1 and the tunnel kernel
    // rejects deadWindowMs <= heartbeatMs), so the old 30 s/200 ms pairing —
    // timeout far below the heartbeat — is no longer constructible.
    const short = await makeTestServer({
      heartbeatIntervalMs: 50,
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
    // The v2 BYE carries the operator-tuned stale window as the structured
    // `retryAfterMs` of the close frame, so the reason stays a plain label.
    expect(second.reason).toBe("session_conflict");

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
    first.send({ type: MESSAGE_TYPE.PING, ts: 7 });
    const pong = await first.waitFor<{ type: number; echo: number }>((message) =>
      isMessage(message, MESSAGE_TYPE.PONG),
    );
    expect(pong.echo).toBe(7);

    first.close();
    await first.closed;
    admin.close();
  });

  test("a stale live socket is displaced by a reconnect with 4410 superseded", async () => {
    // The v2 slot policy reads the kernel's last inbound frame as well, and
    // `ageConnectionsForTest` backdates only the domain side: a short stale
    // window plus a real idle period ages BOTH liveness sources.
    const shortLived = await makeTestServer({ sessionStaleMs: 100 });
    try {
      await shortLived.login();
      const admin = await connectAdmin(shortLived);

      const built = await shortLived.buildMockExclave();
      const openedFirst = await openExclave(shortLived, built.credentials);
      const first = openedFirst.connection;
      const welcome = openedFirst.welcome;

      await Bun.sleep(300);

      const openedSecond = await openExclave(shortLived, built.credentials);
      const second = openedSecond.connection;
      const newcomer = openedSecond.welcome;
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
          await shortLived.api(`/api/exclaves/${built.exclave.id}/sessions`)
        ).json()) as SessionRecord[];
        const old = sessions.find((item) => item.id === welcome.sessionId);
        return old?.closeReason === "superseded" && Boolean(old?.disconnectedAt);
      });

      const active = (await (
        await shortLived.api(`/api/sessions?exclaveId=${built.exclave.id}&active=true`)
      ).json()) as SessionRecord[];
      expect(active).toHaveLength(1);
      expect(active[0]?.id).toBe(newcomer.sessionId);

      const list = (await (await shortLived.api("/api/exclaves")).json()) as ExclaveRecord[];
      const record = list.find((exclave) => exclave.id === built.exclave.id);
      expect(record?.activeSessions).toBe(1);
      // A takeover of a silent socket is a reconnect, not an incident.
      expect(record?.conflictCount).toBe(0);

      second.close();
      await second.closed;
      admin.close();
    } finally {
      await shortLived.cleanup();
    }
  });

  test("an immediate reconnect after a normal close gets welcome (no conflict)", async () => {
    const built = await ctx.buildMockExclave();
    const { connection: first } = await openExclave(ctx, built.credentials);

    first.close();
    await first.closed;

    const { connection: second, welcome } = await openExclave(ctx, built.credentials);
    expect(welcome.type).toBe(MESSAGE_TYPE.WELCOME);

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
    // 0.10.8 T22: new secrets default to approval-ON and a deny-all exclave
    // scope. These tests exercise ops semantics, so they opt out explicitly:
    // approval off in the body, legacy-style access applied after create.
    const response = await ctx.api("/api/secrets", {
      method: "POST",
      body: JSON.stringify({ ...body, key, requireApproval: false }),
    });
    expect(response.status).toBe(201);
    ctx.instance.db.query("UPDATE secrets SET exclave_scope = 'all' WHERE key = ?").run(key);
    return key;
  }

  test("the attested binary version reaches the record; an older one is flagged, never refused", async () => {
    const current = await ctx.buildMockExclave();
    const live = await openExclave(ctx, current.credentials);
    const fresh = (await (
      await ctx.api(`/api/exclaves/${current.exclave.id}`)
    ).json()) as ExclaveRecord;

    // The version the build embedded is what the record reports, unchanged.
    expect(fresh.binaryVersion).toBe(PRODUCT_VERSION);
    expect(fresh.binaryVersionOutdated).toBe(false);
    live.connection.close();

    // An artifact built by an older Hub: the handshake still succeeds (READY
    // arrived) and only the soft badge changes.
    const legacy = await ctx.buildMockExclave();
    const older = await openExclave(ctx, legacy.credentials, { binaryVersion: "0.0.1" });
    expect(older.ready.type).toBe(MESSAGE_TYPE.READY);
    const flagged = (await (
      await ctx.api(`/api/exclaves/${legacy.exclave.id}`)
    ).json()) as ExclaveRecord;

    expect(flagged.binaryVersion).toBe("0.0.1");
    expect(flagged.binaryVersionOutdated).toBe(true);
    older.connection.close();
  });

  test("welcome advertises limits and capabilities", async () => {
    const built = await ctx.buildMockExclave();
    const opened = await openExclave(ctx, built.credentials);
    const connection = opened.connection;
    const welcome = opened.welcome;

    // The WELCOME answers limits and capabilities only — no protocol version,
    // on any transport.
    expect(Object.hasOwn(welcome, "version")).toBe(false);
    expect(welcome.limits).toEqual({
      // The welcome advertises the REQUEST clamp of the config knob (the Op
      // wire cap), not the raw knob value (which defaults to the larger
      // OpResult cap).
      maxBody: Math.min(ctx.instance.config.opsFrameBytes, OP_REQUEST_MAX_BYTES),
      maxInflight: ctx.instance.config.opsMaxConcurrent,
      opsPerWindow: ctx.instance.config.opsLimit,
      windowMs: ctx.instance.config.opsWindowMs,
      sendWindowBytes: 0,
      eventWindow: 0,
    });
    expect(welcome.capabilities).toEqual([
      "secrets.list",
      "secrets.get",
      "secrets.inject",
      "sudo.request",
      "sudo.report",
      "sudo.execdDownloadToken",
      "update.check",
      "update.fetch",
      "operations.get",
      "operations.wait",
      "operations.claim",
      "operations.cancel",
      "operations.v1",
      // T21: the OP_CANCEL capability token rides along (a capability, not
      // a method) so gated clients may cancel in-flight ops.
      "op_cancel.v1",
    ]);

    connection.close();
    await connection.closed;
  });

  test("advertised capabilities come from the single dispatch catalog", async () => {
    const built = await ctx.buildMockExclave();
    const { connection, welcome } = await openExclave(ctx, built.credentials);

    // `composeExclaveOps` unions the dispatch tables of the composed feature
    // handlers (vault + sudo + self-update + operations): a method cannot be
    // advertised without a handler entry somewhere in the composition. The
    // `operations.v1` capability token rides along — it is a capability, not
    // a method, so it never appears in OPS_METHOD_NAMES.
    expect([...welcome.capabilities].sort()).toEqual([
      "op_cancel.v1",
      "operations.cancel",
      "operations.claim",
      "operations.get",
      "operations.v1",
      "operations.wait",
      "secrets.get",
      "secrets.inject",
      "secrets.list",
      "sudo.execdDownloadToken",
      "sudo.report",
      "sudo.request",
      "update.check",
      "update.fetch",
    ]);
    expect(welcome.capabilities).not.toContain("secrets.browser");

    connection.close();
    await connection.closed;
  });

  test("secrets.list returns keys and modes but no values or scopes", async () => {
    const plainKey = await createSecret({
      value: "list-plain-value",
      modes: { plain: true, inject: false, browser: false },
    });
    await createSecret({
      value: "list-inject-value",
      modes: { plain: false, inject: true, browser: false },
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
      modes: { plain: true, inject: false, browser: false },
    });
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 1, "secrets.list");
    const frame = await opResponse<OkFrame>(connection, 1);
    expect(frame.type).toBe(MESSAGE_TYPE.RESULT);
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
    expect(plain?.modes).toEqual({ plain: true, inject: false, browser: false });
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
    const allowedKeys = ["fields", "freshness", "key", "modes", "origin", "type", "uris"];
    const markers = new Set(FIELD_MARKERS);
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
      modes: { plain: true, inject: false, browser: false },
    });
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 11, "secrets.get", { key });
    const frame = await opResponse<OkFrame>(connection, 11);
    expect(frame.type).toBe(MESSAGE_TYPE.RESULT);
    expect(frame.result.value).toBe("plain-release-value");

    connection.close();
    await connection.closed;
  });

  test("a corrupt data row never releases and does not kill the listing", async () => {
    const healthyKey = await createSecret({
      value: "corrupt-healthy-value",
      modes: { plain: true, inject: false, browser: false },
    });
    const corruptKey = await createSecret({
      value: "corrupt-broken-value",
      modes: { plain: true, inject: true, browser: false },
    });
    // Simulate a hand-edited / crashed-write blob and the bare schema default.
    // 0.10.9 T23: `data` and its non-secret summary columns move together —
    // the listing reads the summary columns without decrypting `data`.
    const corruptProjection = projectSecretSummary("not-json");
    ctx.instance.db
      .query(
        "UPDATE secret_values SET data = 'not-json', presence_json = ?, uris_json = ? " +
          "WHERE secret_id = (SELECT id FROM secrets WHERE key = ?)",
      )
      .run(corruptProjection.presenceJson, corruptProjection.urisJson, corruptKey);
    const { connection } = await connectExclave(ctx);

    // The listing survives and flags the row instead of dying with server_error.
    sendOp(connection, 30, "secrets.list");
    const list = await opResponse<OkFrame>(connection, 30);
    expect(list.type).toBe(MESSAGE_TYPE.RESULT);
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
    expect(denied.type).toBe(MESSAGE_TYPE.ERROR);
    expect(denied.code).toBe("server_error");
    expect(denied.details?.reason).toBe("data_corrupt");
    expect(JSON.stringify(denied)).not.toContain("corrupt-broken-value");

    // The healthy neighbour still reveals; the socket stays alive throughout.
    sendOp(connection, 32, "secrets.get", { key: healthyKey });
    const ok = await opResponse<OkFrame>(connection, 32);
    expect(ok.type).toBe(MESSAGE_TYPE.RESULT);
    expect(ok.result.value).toBe("corrupt-healthy-value");

    connection.close();
    await connection.closed;
  });

  test("secrets.get denies a non-plain secret with mode_forbidden", async () => {
    const key = await createSecret({
      value: "hidden-inject-only",
      modes: { plain: false, inject: true, browser: false },
    });
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 12, "secrets.get", { key });
    const frame = await opResponse<ErrFrame>(connection, 12);
    expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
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
    expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
    expect(frame.code).toBe("not_found");

    connection.close();
    await connection.closed;
  });

  test("secrets.inject releases the value for an allowed binary", async () => {
    const key = await createSecret({
      value: "inject-sh-value",
      modes: { plain: false, inject: true, browser: false },
      allowedBins: ["sh"],
    });
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 21, "secrets.inject", {
      key,
      env: { TOKEN: "value" },
      command: "sh",
      args: ["-c"],
    });
    const frame = await opResponse<OkFrame>(connection, 21);
    expect(frame.type).toBe(MESSAGE_TYPE.RESULT);
    expect(frame.result.values).toEqual({ value: "inject-sh-value" });
    expect(frame.result.sensitiveFields).toEqual(["value"]);

    connection.close();
    await connection.closed;
  });

  test("secrets.inject rejects a binary outside allowed_bins", async () => {
    const key = await createSecret({
      value: "inject-bin-gated",
      modes: { plain: false, inject: true, browser: false },
      allowedBins: ["sh"],
    });
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 22, "secrets.inject", { key, env: { TOKEN: "value" }, command: "curl" });
    const frame = await opResponse<ErrFrame>(connection, 22);
    expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
    expect(frame.code).toBe("bin_not_allowed");
    expect(frame.details?.command).toBe("curl");
    expect(JSON.stringify(frame)).not.toContain("inject-bin-gated");

    connection.close();
    await connection.closed;
  });

  test("0.10.8 T22: an empty allowed_bins list denies any binary (fail-closed)", async () => {
    const key = await createSecret({
      value: "inject-open-value",
      modes: { plain: false, inject: true, browser: false },
      allowedBins: [],
    });
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 23, "secrets.inject", {
      key,
      env: { OPEN_VAL: "value" },
      command: "/opt/tools/anything",
    });
    // An empty list used to mean "no restriction"; it now denies every binary.
    const frame = await opResponse<ErrFrame>(connection, 23);
    expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
    expect(frame.code).toBe("bin_not_allowed");
    expect(JSON.stringify(frame)).not.toContain("inject-open-value");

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
        modes: { plain: true, inject: false, browser: false },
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
      expect(frame.type).toBe(invalid ? MESSAGE_TYPE.ERROR : MESSAGE_TYPE.RESULT);
      if (frame.type === MESSAGE_TYPE.ERROR) {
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
      modes: { plain: true, inject: false, browser: false },
    });
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 24, "secrets.inject", { key, env: { TOKEN: "value" }, command: "sh" });
    const frame = await opResponse<ErrFrame>(connection, 24);
    expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
    expect(frame.code).toBe("mode_forbidden");
    expect(frame.details?.mode).toBe("inject");

    connection.close();
    await connection.closed;
  });

  test("secrets.inject with an env map reveals several fields of one login atomically", async () => {
    const key = await createSecret({
      type: "login",
      data: { username: "ws-user@example.com", password: "ws-login-pw", totp: "ws-totp-999" },
      modes: { plain: false, inject: true, browser: false },
      allowedBins: ["sh"],
    });
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 51, "secrets.inject", {
      key,
      env: { SITE_USER: "username", SITE_PASS: "password", SITE_TOTP: "totp" },
      command: "sh",
    });
    const frame = await opResponse<OkFrame>(connection, 51);
    expect(frame.type).toBe(MESSAGE_TYPE.RESULT);
    // The response shape: values per field plus the Hub-computed sensitive list
    // (password + totp for a login; username is not).
    expect(frame.result).toEqual({
      values: {
        username: "ws-user@example.com",
        password: "ws-login-pw",
        totp: "ws-totp-999",
      },
      sensitiveFields: ["password", "totp"],
    });

    // Two env names may map to one field: it is revealed once and the answer
    // still carries one value per field.
    sendOp(connection, 52, "secrets.inject", {
      key,
      env: { PW_ONE: "password", PW_TWO: "password" },
      command: "sh",
    });
    const deduped = await opResponse<OkFrame>(connection, 52);
    expect(deduped.result).toEqual({
      values: { password: "ws-login-pw" },
      sensitiveFields: ["password"],
    });

    connection.close();
    await connection.closed;
  });

  test("secrets.inject env map on a card marks only number/code sensitive", async () => {
    const key = await createSecret({
      type: "card",
      data: {
        number: "ws-card-4111",
        code: "ws-cvv-321",
        expMonth: "05",
        expYear: "2031",
        brand: "Visa",
        cardholderName: "Ws Holder",
      },
      modes: { plain: false, inject: true, browser: false },
      // 0.10.8 T22: empty allowed_bins is deny-all; opt in explicitly.
      allowedBins: ["curl"],
    });
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 53, "secrets.inject", {
      key,
      env: {
        NUM: "number",
        CVV: "code",
        MONTH: "expMonth",
        BRAND: "brand",
        HOLDER: "cardholderName",
      },
      command: "curl",
    });
    const frame = await opResponse<OkFrame>(connection, 53);
    expect(frame.type).toBe(MESSAGE_TYPE.RESULT);
    // number + code are sensitive; expMonth/brand/cardholderName are not.
    expect(frame.result.sensitiveFields).toEqual(["number", "code"]);
    expect(frame.result.values).toEqual({
      number: "ws-card-4111",
      code: "ws-cvv-321",
      expMonth: "05",
      brand: "Visa",
      cardholderName: "Ws Holder",
    });

    connection.close();
    await connection.closed;
  });

  test("secrets.inject env map is atomic: one missing or denied field fails the whole op with zero values", async () => {
    const key = await createSecret({
      type: "login",
      data: { username: "ws-atomic-user", password: "ws-atomic-pw" },
      modes: { plain: false, inject: true, browser: false },
      allowedBins: ["sh"],
    });
    const { connection } = await connectExclave(ctx);

    // totp is a legal login field but absent on this secret.
    sendOp(connection, 54, "secrets.inject", {
      key,
      env: { U: "username", T: "totp" },
      command: "sh",
    });
    const missing = await opResponse<ErrFrame>(connection, 54);
    expect(missing.type).toBe(MESSAGE_TYPE.ERROR);
    expect(missing.code).toBe("bad_request");
    expect(missing.details?.reason).toBe("field");
    expect(missing.details?.field).toBe("totp");
    expect(JSON.stringify(missing)).not.toContain("ws-atomic-user");
    expect(JSON.stringify(missing)).not.toContain("ws-atomic-pw");
    expect(JSON.stringify(missing)).not.toContain("values");

    // A field outside the type vocabulary is denied the same way.
    sendOp(connection, 55, "secrets.inject", {
      key,
      env: { U: "username", X: "number" },
      command: "sh",
    });
    const denied = await opResponse<ErrFrame>(connection, 55);
    expect(denied.code).toBe("bad_request");
    expect(JSON.stringify(denied)).not.toContain("ws-atomic-user");
    expect(JSON.stringify(denied)).not.toContain("ws-atomic-pw");

    // The binary gate still runs first and leaks nothing.
    sendOp(connection, 56, "secrets.inject", {
      key,
      env: { U: "username", P: "password" },
      command: "curl",
    });
    const gated = await opResponse<ErrFrame>(connection, 56);
    expect(gated.code).toBe("bin_not_allowed");
    expect(JSON.stringify(gated)).not.toContain("ws-atomic-pw");

    // The healthy op still works afterwards on the same socket.
    sendOp(connection, 57, "secrets.inject", {
      key,
      env: { U: "username", P: "password" },
      command: "sh",
    });
    const ok = await opResponse<OkFrame>(connection, 57);
    expect(ok.result.values).toEqual({ username: "ws-atomic-user", password: "ws-atomic-pw" });

    connection.close();
    await connection.closed;
  });

  test("secrets.inject env map answer is refused when it would exceed the ops result budget", async () => {
    // A secret's data is capped at 256 KiB in total (MAX_DATA_BYTES), so the
    // largest creatable secret sits exactly at that cap; its full inject
    // answer (the same values plus the sensitiveFields wrapper) then exceeds
    // the 256 KiB OpResult budget once the 64 B envelope headroom is added,
    // and the hub must refuse instead of emitting an unencodable (or
    // truncated, value-leaking) frame.
    const big = "b".repeat(48 * 1024);
    const data = {
      cardholderName: big,
      brand: big,
      number: big,
      expMonth: big,
      expYear: big,
      code: "",
    };
    // Top the last field up so the stored data JSON (which carries the
    // redundant "type" key, see validateSecretData) is exactly the 256 KiB
    // creation cap (accepted: the cap check is strict-greater-than).
    const stored = () => JSON.stringify({ type: "card", ...data });
    const baseBytes = Buffer.byteLength(stored(), "utf8");
    data.code = "b".repeat(256 * 1024 - baseBytes);
    expect(Buffer.byteLength(stored(), "utf8")).toBe(256 * 1024);
    const key = await createSecret({
      type: "card",
      data,
      modes: { plain: false, inject: true, browser: false },
      allowedBins: ["sh"],
    });
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 58, "secrets.inject", {
      key,
      env: {
        CARDHOLDER: "cardholderName",
        BRAND: "brand",
        NUMBER: "number",
        EXP_MONTH: "expMonth",
        EXP_YEAR: "expYear",
        CODE: "code",
      },
      command: "sh",
    });
    const frame = await opResponse<ErrFrame>(connection, 58);
    expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
    expect(frame.code).toBe("bad_request");
    expect(frame.details?.reason).toBe("too_large");
    expect(JSON.stringify(frame)).not.toContain(big.slice(0, 64));

    // A single field still fits and is served.
    sendOp(connection, 59, "secrets.inject", { key, env: { NUMBER: "number" }, command: "sh" });
    const ok = await opResponse<OkFrame>(connection, 59);
    expect(ok.type).toBe(MESSAGE_TYPE.RESULT);
    expect(ok.result.values).toEqual({ number: big });

    connection.close();
    await connection.closed;
  });

  test("an unknown method is unknown_op and the socket stays usable", async () => {
    const { connection } = await connectExclave(ctx);

    sendOp(connection, 31, "secrets.put", { key: "x" });
    const frame = await opResponse<ErrFrame>(connection, 31);
    expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
    expect(frame.code).toBe("unknown_op");

    // A mode name is not a method: `secrets.browser` is not in the catalog
    // either (browser fill rides `browser.fill_secret`).
    sendOp(connection, 32, "secrets.browser");
    const modeNameFrame = await opResponse<ErrFrame>(connection, 32);
    expect(modeNameFrame.code).toBe("unknown_op");

    connection.send({ type: MESSAGE_TYPE.PING, ts: 55 });
    const pong = await connection.waitFor<{ type: number; echo: number }>((message) =>
      isMessage(message, MESSAGE_TYPE.PONG),
    );
    expect(pong.echo).toBe(55);

    connection.close();
    await connection.closed;
  });

  test("a malformed op is bad_request", async () => {
    const { connection } = await connectExclave(ctx);

    // The v2 wire cannot carry an op-less frame: the handler's admission
    // answers a params-null op with bad_request, echoing its opId.
    connection.send({
      type: MESSAGE_TYPE.OP,
      opId: 1,
      method: "secrets.list",
      params: null,
      deadlineMs: TEST_OP_DEADLINE_MS,
    });
    const frame = await connection.waitFor<ErrFrame>((message) =>
      isMessage(message, MESSAGE_TYPE.ERROR),
    );
    expect(frame.code).toBe("bad_request");
    expect(frame.opId).toBe(1);

    connection.send({
      type: MESSAGE_TYPE.OP,
      opId: 41,
      method: "secrets.get",
      params: null,
      deadlineMs: TEST_OP_DEADLINE_MS,
    });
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
      (message) =>
        isMessage(message, MESSAGE_TYPE.ERROR) && (message as ErrFrame).code === "rate_limited",
    );
    expect(typeof limited.details?.retryAfterMs).toBe("number");
    expect(Number(limited.details?.retryAfterMs)).toBeGreaterThan(0);
    expect(Number(limited.details?.retryAfterMs)).toBeLessThanOrEqual(10_000);

    await connection.waitFor(
      (message) =>
        isMessage(message, MESSAGE_TYPE.ERROR) && (message as ErrFrame).code === "rate_limited",
    );
    // Drain: all 25 are answered and exactly 20 passed the window.
    const frames = await (async () => {
      const started = Date.now();
      while (Date.now() - started < 2_000) {
        const answered = connection.messages.filter(
          (message) =>
            isMessage(message, MESSAGE_TYPE.RESULT) || isMessage(message, MESSAGE_TYPE.ERROR),
        );
        if (answered.length >= 25) return answered;
        await Bun.sleep(5);
      }
      return connection.messages.filter(
        (message) =>
          isMessage(message, MESSAGE_TYPE.RESULT) || isMessage(message, MESSAGE_TYPE.ERROR),
      );
    })();
    expect(frames.filter((message) => isMessage(message, MESSAGE_TYPE.RESULT))).toHaveLength(20);
    expect(
      frames.filter(
        (message) =>
          isMessage(message, MESSAGE_TYPE.ERROR) && (message as ErrFrame).code === "rate_limited",
      ),
    ).toHaveLength(5);

    connection.close();
    await connection.closed;
  });

  test("responses echo the request opId", async () => {
    const key = await createSecret({
      value: "correlation-value",
      modes: { plain: true, inject: false, browser: false },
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
    // Short stale window + idle period: see the supersede test above.
    const shortLived = await makeTestServer({ sessionStaleMs: 100 });
    try {
      await shortLived.login();
      const built = await shortLived.buildMockExclave();
      const openedFirst = await openExclave(shortLived, built.credentials);
      const first = openedFirst.connection;
      const oldWelcome = openedFirst.welcome;

      await Bun.sleep(300);

      const openedSecond = await openExclave(shortLived, built.credentials);
      const second = openedSecond.connection;
      const newWelcome = openedSecond.welcome;
      expect(newWelcome.sessionId).not.toBe(oldWelcome.sessionId);

      try {
        sendOp(first, 900, "secrets.list");
      } catch {
        // The displaced socket may already be gone; the invariant is "no reply".
      }
      await Bun.sleep(120);
      const firstAnswers = first.messages.filter(
        (message) =>
          isMessage(message, MESSAGE_TYPE.RESULT) || isMessage(message, MESSAGE_TYPE.ERROR),
      );
      expect(firstAnswers).toHaveLength(0);

      sendOp(second, 901, "secrets.list");
      const answer = await opResponse<OkFrame>(second, 901);
      expect(answer.type).toBe(MESSAGE_TYPE.RESULT);

      second.close();
      await second.closed;
    } finally {
      await shortLived.cleanup();
    }
  });

  test("an oversized frame closes the tunnel", async () => {
    const { connection } = await connectExclave(ctx);

    // Over the OP entry's 128 KiB body cap the client codec itself refuses to
    // encode, so the frame travels raw; the hub's reader answers too_large
    // with a hard close (no bye), and the client only observes the drop.
    const padding = "x".repeat(131_072);
    connection.sendRaw(
      JSON.stringify({
        opId: 1,
        method: "secrets.list",
        params: { padding },
        deadlineMs: TEST_OP_DEADLINE_MS,
      }),
      MESSAGE_TYPE.OP,
    );

    const closed = await connection.closed;
    expect(closed.code).toBe(1006);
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
    // The browser path carries the session cookie AND a same-origin Origin
    // (the strict CSWSH guard refuses a cookie-auth upgrade without one).
    const admin = connectWs(adminWsUrl(ctx), {
      headers: { ...cookieHeaders(ctx), origin: ctx.baseUrl },
    });
    await admin.opened;
    const snapshot = await admin.waitFor<{ type: string }>((message) =>
      isType(message, "snapshot"),
    );
    expect(snapshot.type).toBe("snapshot");
    admin.close();
  });

  test("admin WebSocket refuses a cookie-auth upgrade without an Origin (CSWSH)", async () => {
    // A cross-site page riding the admin session cookie omits Origin on the
    // upgrade navigation; the strict guard answers 403 before the hijack.
    const response = await fetch(`${ctx.baseUrl}/ws/admin`, {
      headers: cookieHeaders(ctx),
    });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "Cross-site request blocked." });
  });

  test("admin WebSocket refuses a cookie-auth upgrade with a cross Origin (CSWSH)", async () => {
    const response = await fetch(`${ctx.baseUrl}/ws/admin`, {
      headers: { ...cookieHeaders(ctx), origin: "https://evil.example" },
    });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "Cross-site request blocked." });
  });

  test("admin WebSocket cookie-auth upgrade with a same-origin Origin reaches the upgrade", async () => {
    // Not a real WebSocket handshake (plain fetch), so a passed guard falls
    // through to the transport's honest 400 — distinct from the guard's 403.
    const response = await fetch(`${ctx.baseUrl}/ws/admin`, {
      headers: { ...cookieHeaders(ctx), origin: ctx.baseUrl },
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "Expected a WebSocket upgrade request." });
  });

  test("admin WebSocket Bearer upgrade needs no Origin (tool path)", async () => {
    // Tools authenticate with the Authorization header and carry no cookie;
    // the CSWSH guard does not apply to them.
    const response = await fetch(`${ctx.baseUrl}/ws/admin`, {
      headers: bearerHeaders(ctx.token),
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "Expected a WebSocket upgrade request." });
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
    admin.ws.send(JSON.stringify({ type: "resync", reqId: "refresh-1" }));
    const { frame } = await waitForFrame<{
      exclaves: { id: string; name: string }[];
      reqId?: unknown;
    }>(admin, startIndex, (message) => isType(message, "snapshot"), "a resync snapshot");
    expect(frame.exclaves.find((row) => row.id === built.exclave.id)?.name).toBe(
      "renamed-directly",
    );
    // The answer is correlated by id, not by "the next snapshot to arrive".
    expect(frame.reqId).toBe("refresh-1");

    admin.close();
  });

  test("resync inside the floor is refused with a routable reqId", async () => {
    const admin = await connectAdmin(ctx);

    const startIndex = admin.messages.length;
    admin.ws.send(JSON.stringify({ type: "resync", reqId: 1 }));
    await waitForFrame(admin, startIndex, (message) => isType(message, "snapshot"), "first resync");

    admin.ws.send(JSON.stringify({ type: "resync", reqId: 2 }));
    const { frame } = await waitForFrame<{ for: string; code: string; reqId?: unknown }>(
      admin,
      admin.messages.length,
      (message) =>
        isType(message, "admin.error") && (message as { code?: string }).code === "rate_limited",
      "a rate_limited resync",
    );
    expect(frame.for).toBe("resync");
    expect(frame.reqId).toBe(2);

    // The socket survives a refusal.
    admin.ws.send(JSON.stringify({ type: "ping", ts: 9 }));
    await waitForFrame(admin, admin.messages.length, (message) => isType(message, "pong"), "pong");

    admin.close();
  });

  test("logs.watch is fire-and-forget and needs no snapshot", async () => {
    const admin = await connectAdmin(ctx);

    const startIndex = admin.messages.length;
    admin.ws.send(JSON.stringify({ type: "logs.watch", exclaveId: "ex_1", status: "err" }));
    await Bun.sleep(50);

    expect(
      admin.messages.slice(startIndex).filter((message) => isType(message, "admin.error")),
    ).toHaveLength(0);

    admin.close();
  });

  test("a malformed logs.watch answers bad_request with its reqId", async () => {
    const admin = await connectAdmin(ctx);

    const startIndex = admin.messages.length;
    admin.ws.send(JSON.stringify({ type: "logs.watch", status: "pending", reqId: "w-1" }));
    const { frame } = await waitForFrame<{ for: string; code: string; reqId?: unknown }>(
      admin,
      startIndex,
      (message) =>
        isType(message, "admin.error") && (message as { for?: string }).for === "logs.watch",
      "a bad_request for logs.watch",
    );
    expect(frame.code).toBe("bad_request");
    expect(frame.reqId).toBe("w-1");

    admin.ws.send(JSON.stringify({ type: "ping", ts: 10 }));
    await waitForFrame(admin, admin.messages.length, (message) => isType(message, "pong"), "pong");

    admin.close();
  });

  test("the retired RPC frames are ignored silently, not answered", async () => {
    const admin = await connectAdmin(ctx);

    admin.ws.send(JSON.stringify({ type: "sessions.get", exclaveId: "ex_1" }));
    admin.ws.send(JSON.stringify({ type: "logs.subscribe", limit: 200 }));
    admin.ws.send(JSON.stringify({ type: "logs.more", before: 10 }));
    await Bun.sleep(50);

    // An old cached bundle must not receive an error frame it cannot handle,
    // and must not see a page it did not ask for in the new protocol.
    expect(admin.messages.some((message) => isType(message, "admin.error"))).toBe(false);
    expect(admin.messages.some((message) => isType(message, "logs.page"))).toBe(false);

    admin.ws.send(JSON.stringify({ type: "ping", ts: 11 }));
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

  test("REST log pages walk backwards on the exclusive before cursor", async () => {
    const built = await ctx.buildMockExclave();
    const { connection } = await openExclave(ctx, built.credentials);
    for (const opId of [4201, 4202, 4203]) {
      sendOp(connection, opId, "secrets.list");
      await opResponse(connection, opId);
    }

    const url = `/api/logs?exclaveId=${built.exclave.id}&limit=2`;
    const firstResponse = await ctx.api(url);
    expect(firstResponse.status).toBe(200);
    const first = (await firstResponse.json()) as TestLogEntry[];
    expect(first.map((entry) => entry.opId)).toEqual([4203, 4202]);

    const secondResponse = await ctx.api(`${url}&before=${first[1]?.id}`);
    expect(secondResponse.status).toBe(200);
    const second = (await secondResponse.json()) as TestLogEntry[];
    // Exclusive cursor: the boundary row never repeats.
    expect(second.map((entry) => entry.opId)).toEqual([4201]);

    const badResponse = await ctx.api(`${url}&before=nope`);
    expect(badResponse.status).toBe(400);

    connection.close();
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

/** Starts a tail and waits until the hub has accepted it (no ack frame). */
async function watchLogs(admin: WsConnection, filter: Record<string, unknown> = {}): Promise<void> {
  admin.ws.send(JSON.stringify({ type: "logs.watch", ...filter }));
  await Bun.sleep(25);
}

describe("admin WebSocket log tail", () => {
  test("watched ops stream as logs.entry with the stored shape", async () => {
    const built = await ctx.buildMockExclave();
    const { connection } = await openExclave(ctx, built.credentials);

    const admin = await connectAdmin(ctx);
    await watchLogs(admin, { exclaveId: built.exclave.id });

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

  test("the filter isolates exclaves and re-watching replaces it wholesale", async () => {
    const first = await ctx.buildMockExclave();
    const second = await ctx.buildMockExclave();
    const firstConn = (await openExclave(ctx, first.credentials)).connection;
    const secondConn = (await openExclave(ctx, second.credentials)).connection;

    const admin = await connectAdmin(ctx);
    await watchLogs(admin, { exclaveId: first.exclave.id });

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

    // Filter change: the second exclave's ops flow, the first one's do not.
    await watchLogs(admin, { exclaveId: second.exclave.id });
    const startIndex = admin.messages.length;
    sendOp(firstConn, 4122, "secrets.list");
    await opResponse(firstConn, 4122);
    sendOp(secondConn, 4123, "secrets.list");
    await opResponse(secondConn, 4123);

    const { frame } = await waitForFrame<{ entry: TestLogEntry }>(
      admin,
      startIndex,
      (message) =>
        isType(message, "logs.entry") &&
        (message as { entry?: { opId?: number } }).entry?.opId === 4123,
      "the new filter's tail entry",
    );
    expect(frame.entry.exclaveId).toBe(second.exclave.id);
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

  test("logs.unwatch stops the tail silently and a re-watch resumes it", async () => {
    const built = await ctx.buildMockExclave();
    const { connection } = await openExclave(ctx, built.credentials);

    const admin = await connectAdmin(ctx);
    await watchLogs(admin, { exclaveId: built.exclave.id });

    const startIndex = admin.messages.length;
    admin.ws.send(JSON.stringify({ type: "logs.unwatch" }));
    await Bun.sleep(50);
    // Unwatch is silent: no answer frame. Nothing says "done" because the
    // absence of entries is the only observable.
    expect(admin.messages.slice(startIndex)).toHaveLength(0);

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

    await watchLogs(admin, { exclaveId: built.exclave.id });
    const resumedIndex = admin.messages.length;
    sendOp(connection, 4142, "secrets.list");
    await opResponse(connection, 4142);
    await waitForFrame(
      admin,
      resumedIndex,
      (message) =>
        isType(message, "logs.entry") &&
        (message as { entry?: { opId?: number } }).entry?.opId === 4142,
      "the tail entry after re-watch",
    );

    admin.close();
    connection.close();
  });

  test("a rejected logs.watch keeps the old tail streaming", async () => {
    const built = await ctx.buildMockExclave();
    const { connection } = await openExclave(ctx, built.credentials);

    const admin = await connectAdmin(ctx);
    await watchLogs(admin, { exclaveId: built.exclave.id });

    const startIndex = admin.messages.length;
    admin.ws.send(JSON.stringify({ type: "logs.watch", status: "pending" }));
    const { frame } = await waitForFrame<{ for: string; code: string }>(
      admin,
      startIndex,
      (message) =>
        isType(message, "admin.error") && (message as { for?: string }).for === "logs.watch",
      "a bad_request for logs.watch",
    );
    expect(frame.code).toBe("bad_request");

    // A rejected filter must not clear or corrupt the accepted one.
    const tailIndex = admin.messages.length;
    sendOp(connection, 4151, "secrets.list");
    await opResponse(connection, 4151);
    const { frame: entry } = await waitForFrame<{ entry: TestLogEntry }>(
      admin,
      tailIndex,
      (message) =>
        isType(message, "logs.entry") &&
        (message as { entry?: { opId?: number } }).entry?.opId === 4151,
      "the still-live tail entry",
    );
    expect(entry.entry.exclaveId).toBe(built.exclave.id);

    admin.close();
    connection.close();
  });
});

describe("sessions query parsing", () => {
  test("a non-integer limit is a soft fallback to the page default, never a 400; active only maps true/false", async () => {
    const built = await ctx.buildMockExclave();
    const { connection, welcome } = await openExclave(ctx, built.credentials);

    const all = (await (await ctx.api("/api/sessions")).json()) as SessionRecord[];
    expect(all.length).toBeGreaterThan(0);

    // Non-integer limits fall back to 100 (the endpoint stays total, never a 400).
    for (const limit of ["abc", "1.5", "0x10zz"]) {
      const response = await ctx.api(`/api/sessions?limit=${encodeURIComponent(limit)}`);
      expect(response.status).toBe(200);
      expect(((await response.json()) as SessionRecord[]).length).toBe(all.length);
    }
    // Integer limits (even 0 or negative) pass through; the service clamps to 1.
    for (const limit of ["-3", ""]) {
      const response = await ctx.api(`/api/sessions?limit=${encodeURIComponent(limit)}`);
      expect(response.status).toBe(200);
      expect(((await response.json()) as SessionRecord[]).length).toBe(1);
    }
    // A valid limit caps the page; "" coerces to 0 and the service clamps to 1.
    const capped = (await (await ctx.api("/api/sessions?limit=1")).json()) as SessionRecord[];
    expect(capped).toHaveLength(1);
    // active=maybe is "no filter", not an error.
    const unfiltered = (await (
      await ctx.api(`/api/sessions?active=maybe`)
    ).json()) as SessionRecord[];
    expect(unfiltered.length).toBe(all.length);
    const active = (await (
      await ctx.api(`/api/sessions?exclaveId=${built.exclave.id}&active=true`)
    ).json()) as SessionRecord[];
    expect(active.some((session) => session.id === welcome.sessionId)).toBe(true);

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
        runtime: {
          clientCert?: string;
          clientKey?: string;
          enrollToken?: string;
          serverCert: string;
          exclaveTcpPort: number;
        };
      };

      // 0.10.10 T24b: the default artifact carries no client key — only an
      // enrollment token. Enroll a fresh keypair through the real endpoint,
      // exactly like the compiled binary does at first run.
      let clientCert = artifact.runtime.clientCert;
      let clientKey = artifact.runtime.clientKey;
      if (clientCert === undefined || clientKey === undefined) {
        const enrollToken = artifact.runtime.enrollToken;
        if (!enrollToken) throw new Error("artifact carries no enrollment token");
        const csr = createCsr({ cn: built.exclave.id, algorithm: "ml-dsa-65" });
        const enroll = await fetch(`${base}/api/exclaves/${built.exclave.id}/enroll`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${enrollToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ csr: csr.csrPem }),
        });
        if (enroll.status !== 200) {
          throw new Error(`enrollment failed: ${enroll.status} ${await enroll.text()}`);
        }
        clientCert = ((await enroll.json()) as { certificate: string }).certificate;
        clientKey = csr.keyPem;
      }

      const { connection, welcome } = await openExclave(
        { instance, tcpPort: instance.exclaveTcpPort } as TestContext,
        // The artifact runtime carries no exclaveId; the handshake reconciles
        // welcome.sessionId with the domain session row by it.
        {
          exclaveId: built.exclave.id,
          clientCert,
          clientKey,
          serverCert: artifact.runtime.serverCert,
          tcpPort: instance.exclaveTcpPort,
        },
      );
      sessionId = String(welcome.sessionId);

      // The socket must observe the graceful shutdown, not just the DB row:
      // the DRAIN settles the tunnel first, so the BYE the peer sees is the
      // kernel's drained farewell (the session row still records
      // `server_shutdown` — see `closeReasonFor`).
      const closed = connection.closed;
      await instance.stop();
      socketClose = await closed;
    } finally {
      await instance.stop();
    }

    expect(socketClose).toEqual({ code: 1000, reason: "drained" });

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
