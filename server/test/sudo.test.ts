import { afterEach, describe, expect, test } from "bun:test";
import type { ExclavePosture } from "@muzzle/protocol";
import type { SudoPublicKeyInfo } from "@muzzle/protocol/admin";
import { OPERATIONS_CAPABILITY } from "@muzzle/protocol/operations";
import type { SudoRequestResult } from "@muzzle/protocol/sudo";
import { MESSAGE_TYPE } from "@muzzle/wire";
import { decideOperation } from "../src/features/operations";
import { verifyGrantSignature } from "../src/features/sudo";
import {
  closeTrackedConnections,
  type ErrFrame,
  isMessage,
  type OkFrame,
  openExclave,
  opResponse,
  sendOp,
  type TcpConnection,
  type TestContext,
  trackConnection,
  useTestServer,
} from "./helpers";

/**
 * The sudo gate end-to-end on the real server (`useTestServer` →
 * `startMuzzleServer`) plus a real mTLS TCP exclave client, on the unified
 * operations plane (0.10.0 PR 2):
 *
 * 1. `Attest.posture` → `Ready.sudoEnabled`: a Linux posture + the operator
 *    switch opens the gate; macOS never does.
 * 2. `sudo.request` (policy `always`) → the sync approved branch: a signed
 *    grant in the `OpResult` (verified against the active signing key) with
 *    `operationId === requestId` (`op_<48hex>`), the `operations` +
 *    `sudo_executions` audit rows, and NO grant blob anywhere in the DB.
 * 3. Idempotency: a same-key replay after `consumed` answers
 *    `operation_already_consumed` (never a re-mint); different args under one
 *    key is `idempotency_mismatch`.
 * 4. Policy `approve`: an old client (no `operations.v1` in HELLO) is refused
 *    `approval_required_upgrade_client`; a capable client gets `waiting_human`,
 *    the human decides through the operations service, and `operations.claim`
 *    mints the grant (fresh jti, verifies, stamped on `sudo_executions`).
 * 5. `sudo.report` lands the telemetry on the execution row; a second report
 *    is `already_reported`.
 * 6. The operator revoke pushes the compact `sudo.revoke` nudge and closes the
 *    gate; the `4403` exclave revoke cascades.
 * 7. `secrets.*` and `sudo.*` spend one shared `opsLimit` window; a
 *    cross-site cookie mutation is blocked by the Origin guard.
 *
 * The REST-only surface (401/404/422 gates, audit list, signing keys,
 * rotation status) lives in `sudo-routes.test.ts`; the handler frames in
 * `features/sudo/ops.test.ts` — this file proves the composed system on a
 * live socket.
 *
 * NOTE: the approval-gated walk (4) needs the composition root to register
 * the `sudo.exec` claim materializer on the operations deps (see the PR 2
 * wiring notes); until then it fails at the claim step, not before.
 */

const ctx = useTestServer();
/** A second server with a 1-op window: the shared-budget proof below. */
const ctxLimited = useTestServer({ opsLimit: 1 });

afterEach(async () => {
  await closeTrackedConnections();
});

/**
 * The elevating Linux posture a real executor would attest, pinned to the
 * server's ACTIVE signing kid (fetched over REST): the mint gate refuses a
 * posture that does not pin it.
 */
async function linuxPosture(context: TestContext): Promise<ExclavePosture> {
  const response = await context.api("/api/sudo/signing-keys");
  const body = (await response.json()) as { active: { kid: string } };
  return {
    os: "linux",
    arch: "x86_64",
    agentUid: 1000,
    executor: {
      available: true,
      version: "2.0.0",
      hostId: "host-1234",
      pinnedGrantKids: [body.active.kid],
      callerUid: 1000,
    },
  };
}

/** macOS: a perfect executor, but the OS is not Linux — the gate stays shut. */
const DARWIN_POSTURE = {
  os: "darwin",
  arch: "arm64",
  agentUid: 1000,
  executor: {
    available: true,
    version: "2.0.0",
    hostId: "host-1234",
    pinnedGrantKids: ["0123456789abcdef"],
    callerUid: 1000,
  },
} satisfies ExclavePosture;

/** The `sudo.request` params every test request starts from (`echo ok`). */
function sudoRequestParams(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    command: "echo",
    execPath: "/bin/echo",
    binarySha256: "a".repeat(64),
    hostId: "host-1234",
    callerUid: 1000,
    args: ["ok"],
    cwd: "/",
    reason: "test",
    ...overrides,
  };
}

/** Builds a mock exclave, attests the posture and returns the live channel. */
async function connectWithPosture(
  context: TestContext,
  posture: ExclavePosture,
  helloCapabilities: readonly string[] = [],
): Promise<{ exclaveId: string; connection: TcpConnection }> {
  const built = await context.buildMockExclave();
  const { connection } = await openExclave(context, built.credentials, {
    posture,
    helloCapabilities,
  });
  trackConnection(connection);
  return { exclaveId: built.exclave.id, connection };
}

/** Same, with the Linux posture pinned to the server's active grant kid. */
async function connectWithLinuxPosture(
  context: TestContext,
  helloCapabilities: readonly string[] = [],
): Promise<{ exclaveId: string; connection: TcpConnection }> {
  return connectWithPosture(context, await linuxPosture(context), helloCapabilities);
}

/** Opens the sudo gate over REST (the posture must be attested first). */
async function enableSudo(context: TestContext, exclaveId: string, policy?: string): Promise<void> {
  const response = await context.api(`/api/exclaves/${exclaveId}/sudo`, {
    method: "PATCH",
    body: JSON.stringify({ enabled: true, ...(policy !== undefined ? { policy } : {}) }),
  });
  expect(response.status).toBe(200);
}

/** The approved branch of a `sudo.request` answer — the one carrying the grant. */
type ApprovedSudoRequest = Extract<SudoRequestResult, { status: "approved" }>;

/** Sends one `sudo.request` op and returns its approved answer. */
async function runSudoRequest(
  connection: TcpConnection,
  opId: number,
  idempotencyKey: string,
): Promise<ApprovedSudoRequest> {
  sendOp(connection, opId, "sudo.request", sudoRequestParams(), idempotencyKey);
  const ok = await opResponse<OkFrame>(connection, opId);
  const result = ok.result as SudoRequestResult;
  if (result.status !== "approved") {
    throw new Error(`sudo.request answered "${result.status}", expected "approved"`);
  }
  return result;
}

/** The `jti` inside a grant envelope's payload. */
function jtiOf(result: ApprovedSudoRequest): string {
  const payload = JSON.parse(
    Buffer.from(result.grant.payloadB64, "base64url").toString("utf8"),
  ) as { jti: string };
  return payload.jti;
}

/** The `sudo_executions` row of one operation, straight from SQLite. */
function executionRow(context: TestContext, operationId: string): Record<string, unknown> | null {
  return context.instance.db
    .query("SELECT * FROM sudo_executions WHERE operation_id = ?")
    .get(operationId) as Record<string, unknown> | null;
}

describe("posture → Ready.sudoEnabled", () => {
  test("Linux posture + operator enable: a reconnect attests sudoEnabled=true", async () => {
    const built = await ctx.buildMockExclave();

    // First connect: the posture attests, but the gate is still closed
    // (fail-closed — `sudo_enabled` starts at 0 for every exclave).
    const first = await openExclave(ctx, built.credentials, { posture: await linuxPosture(ctx) });
    trackConnection(first.connection);
    expect(first.ready.sudoEnabled).toBe(false);

    first.connection.close();
    await first.connection.closed;

    await enableSudo(ctx, built.exclave.id);

    // The reconnect attests the same posture; the gate is open now.
    const second = await openExclave(ctx, built.credentials, { posture: await linuxPosture(ctx) });
    trackConnection(second.connection);
    expect(second.ready.sudoEnabled).toBe(true);
  });

  test("macOS posture: enabling is 409 and Ready stays sudoEnabled=false", async () => {
    const built = await ctx.buildMockExclave();
    const { connection, ready } = await openExclave(ctx, built.credentials, {
      posture: DARWIN_POSTURE,
    });
    trackConnection(connection);
    expect(ready.sudoEnabled).toBe(false);

    const patch = await ctx.api(`/api/exclaves/${built.exclave.id}/sudo`, {
      method: "PATCH",
      body: JSON.stringify({ enabled: true }),
    });
    expect(patch.status).toBe(409);

    // The refusal changed nothing: the gate column is still 0.
    const row = ctx.instance.db
      .query("SELECT sudo_enabled FROM exclaves WHERE id = ?")
      .get(built.exclave.id) as { sudo_enabled: number } | null;
    expect(row?.sudo_enabled).toBe(0);
  });
});

describe("sudo.request end-to-end (sync always)", () => {
  test("an approved grant verifies; the operation + execution rows land; no grant in the DB", async () => {
    const { exclaveId, connection } = await connectWithLinuxPosture(ctx);
    await enableSudo(ctx, exclaveId);

    const requested = await runSudoRequest(connection, 11, "idem-1");
    expect(requested.status).toBe("approved");
    expect(requested.operationId).toMatch(/^op_[0-9a-f]{48}$/u);
    expect(requested.requestId).toBe(requested.operationId);
    expect(requested.timeoutMs).toBeGreaterThan(0);
    expect(Date.parse(requested.grantExpiresAt)).toBeGreaterThan(Date.now());

    // The envelope verifies against the server's ACTIVE signing key...
    const keys = (await (await ctx.api("/api/sudo/signing-keys")).json()) as {
      active: SudoPublicKeyInfo;
    };
    const payload = verifyGrantSignature(requested.grant, [keys.active]);
    expect(payload).not.toBeNull();
    if (payload === null) throw new Error("the grant envelope did not verify");
    expect(payload.exclaveId).toBe(exclaveId);
    expect(payload.hostId).toBe("host-1234");
    expect(payload.callerUid).toBe(1000);
    expect(payload.argv).toEqual(["ok"]);
    expect(payload.execPath).toBe("/bin/echo");
    expect(payload.binarySha256).toBe("a".repeat(64));
    expect(payload.cwd).toBe("/");
    expect(payload.requestId).toBe(requested.operationId);
    expect(payload.jti).toMatch(/^[0-9a-f-]{36}$/u);

    // ...and the audit trail carries it: a consumed operation with
    // decision_actor policy:always, plus the execution-context projection.
    const operation = ctx.instance.db
      .query("SELECT status, decision_actor, requires_approval, kind FROM operations WHERE id = ?")
      .get(requested.operationId) as {
      status: string;
      decision_actor: string;
      requires_approval: number;
      kind: string;
    } | null;
    expect(operation?.status).toBe("consumed");
    expect(operation?.decision_actor).toBe("policy:always");
    expect(operation?.requires_approval).toBe(0);
    expect(operation?.kind).toBe("sudo.exec");

    const execution = executionRow(ctx, requested.operationId);
    expect(execution?.jti).toBe(payload.jti);
    expect(execution?.grant_expires_at).toBe(requested.grantExpiresAt);
    expect(execution?.command).toBe("echo");
    expect(execution?.args_json).toBe(JSON.stringify(["ok"]));

    // The grant itself is NEVER persisted: neither envelope half appears in
    // any row of either table.
    const haystack = JSON.stringify({ operation, execution });
    expect(haystack).not.toContain(requested.grant.payloadB64);
    expect(haystack).not.toContain(requested.grant.sigB64);

    const logged = ctx.instance.db
      .query("SELECT status FROM ops_log WHERE exclave_id = ? AND method = 'sudo.request'")
      .all(exclaveId) as Array<{ status: string }>;
    expect(logged).toHaveLength(1);
    expect(logged[0]?.status).toBe("ok");
  });
});

describe("sudo.request idempotency", () => {
  test("a same-key replay after consumed answers operation_already_consumed; different args mismatch", async () => {
    const { exclaveId, connection } = await connectWithLinuxPosture(ctx);
    await enableSudo(ctx, exclaveId);

    const first = await runSudoRequest(connection, 21, "idem-dup");

    // Replay: same key, same params → the one-shot guard, never a re-mint.
    sendOp(connection, 22, "sudo.request", sudoRequestParams(), "idem-dup");
    const replay = await opResponse<ErrFrame>(connection, 22);
    expect(replay.code).toBe("operation_already_consumed");
    expect(replay.retryable).toBe(false);

    // Different args under the same key → idempotency_mismatch.
    sendOp(connection, 23, "sudo.request", sudoRequestParams({ args: ["other"] }), "idem-dup");
    const err = await opResponse<ErrFrame>(connection, 23);
    expect(err.code).toBe("bad_request");
    expect(err.retryable).toBe(false);
    expect((err.details as { reason?: string } | undefined)?.reason).toBe("idempotency_mismatch");

    // One operation, one execution row; the jti is untouched.
    const count = ctx.instance.db
      .query("SELECT COUNT(*) AS n FROM operations WHERE exclave_id = ?")
      .get(exclaveId) as { n: number };
    expect(count.n).toBe(1);
    expect(executionRow(ctx, first.operationId)?.jti).toBe(jtiOf(first));
  });
});

describe("sudo.request under the approve policy", () => {
  test("an old client (no operations.v1) is refused approval_required_upgrade_client", async () => {
    const { exclaveId, connection } = await connectWithLinuxPosture(ctx);
    await enableSudo(ctx, exclaveId, "approve");

    sendOp(connection, 31, "sudo.request", sudoRequestParams(), "idem-old");
    const err = await opResponse<ErrFrame>(connection, 31);
    expect(err.code).toBe("approval_required_upgrade_client");
    expect(err.retryable).toBe(false);

    // Fail closed: nothing was parked for a client that could never claim.
    const count = ctx.instance.db
      .query("SELECT COUNT(*) AS n FROM operations WHERE exclave_id = ?")
      .get(exclaveId) as { n: number };
    expect(count.n).toBe(0);
  });

  test("a capable client waits, the human decides, and operations.claim mints the grant", async () => {
    const { exclaveId, connection } = await connectWithLinuxPosture(ctx, [OPERATIONS_CAPABILITY]);
    await enableSudo(ctx, exclaveId, "approve");

    sendOp(connection, 41, "sudo.request", sudoRequestParams(), "idem-approve");
    const waiting = (await opResponse<OkFrame>(connection, 41)).result as SudoRequestResult;
    expect(waiting.status).toBe("waiting_human");
    if (waiting.status !== "waiting_human") throw new Error("expected the waiting branch");
    expect(waiting.operationId).toMatch(/^op_[0-9a-f]{48}$/u);
    expect(Date.parse(waiting.expiresAt)).toBeGreaterThan(Date.now());

    // The execution context is born with the operation; no grant yet.
    const parked = executionRow(ctx, waiting.operationId);
    expect(parked?.jti).toBeNull();
    expect(parked?.command).toBe("echo");

    // The human approves through the operations service (the admin REST
    // surface decides through the same call).
    const decided = decideOperation(ctx.instance.operations, {
      operationId: waiting.operationId,
      decision: "approve",
      actor: "admin-e2e",
    });
    expect(decided.status).toBe("ready");

    // The claim consumes atomically and mints the grant post-consume.
    sendOp(connection, 42, "operations.claim", { operationId: waiting.operationId });
    const claimed = (await opResponse<OkFrame>(connection, 42)).result as {
      operationId: string;
      kind: string;
      requestId: string;
      grant: { payloadB64: string; sigB64: string };
      timeoutMs: number;
      grantExpiresAt: string;
    };
    expect(claimed.operationId).toBe(waiting.operationId);
    expect(claimed.kind).toBe("sudo.exec");
    expect(claimed.requestId).toBe(waiting.operationId);

    // The claimed grant verifies and its fresh jti is stamped on the row.
    const keys = (await (await ctx.api("/api/sudo/signing-keys")).json()) as {
      active: SudoPublicKeyInfo;
    };
    const payload = verifyGrantSignature(claimed.grant, [keys.active]);
    expect(payload).not.toBeNull();
    if (payload === null) throw new Error("the claimed grant did not verify");
    expect(payload.requestId).toBe(waiting.operationId);
    const execution = executionRow(ctx, waiting.operationId);
    expect(execution?.jti).toBe(payload.jti);
    expect(execution?.grant_expires_at).toBe(claimed.grantExpiresAt);

    // A repeat claim answers the one-shot guard.
    sendOp(connection, 43, "operations.claim", { operationId: waiting.operationId });
    const again = await opResponse<ErrFrame>(connection, 43);
    expect(again.code).toBe("operation_already_consumed");
  });
});

describe("sudo.report", () => {
  test("the telemetry lands on the execution row; a second report is already_reported", async () => {
    const { exclaveId, connection } = await connectWithLinuxPosture(ctx);
    await enableSudo(ctx, exclaveId);

    const requested = await runSudoRequest(connection, 51, "idem-report");
    const report = {
      requestId: requested.requestId,
      jti: jtiOf(requested),
      exitCode: 0,
      signal: null,
      durationMs: 10,
      stdoutBytes: 3,
      stderrBytes: 0,
      truncated: false,
      outputSha256: "b".repeat(64),
    };
    sendOp(connection, 52, "sudo.report", report);
    const reported = (await opResponse<OkFrame>(connection, 52)).result;
    expect(reported).toEqual({ reported: true });

    const execution = executionRow(ctx, requested.operationId);
    expect(execution?.exit_code).toBe(0);
    expect(execution?.duration_ms).toBe(10);
    expect(execution?.reported_at).not.toBeNull();

    sendOp(connection, 53, "sudo.report", report);
    const again = await opResponse<ErrFrame>(connection, 53);
    expect(again.code).toBe("bad_request");
    expect((again.details as { reason?: string } | undefined)?.reason).toBe("already_reported");
  });
});

describe("the operator revoke", () => {
  test("POST .../sudo/revoke pushes sudo.revoke (auto-acked) and closes the gate", async () => {
    const { exclaveId, connection } = await connectWithLinuxPosture(ctx);
    await enableSudo(ctx, exclaveId);

    const response = await ctx.api(`/api/exclaves/${exclaveId}/sudo/revoke`, {
      method: "POST",
      body: JSON.stringify({ killInFlight: true }),
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ revoked: true, pushed: true });

    // The nudge rides a compact Event (the grant never rides it); the test
    // double auto-acked it with EVENT_ACK, exactly like the real client.
    const event = await connection.waitFor<{
      type: number;
      eventId: number;
      kind: string;
      payload: unknown;
    }>(
      (message) =>
        isMessage(message, MESSAGE_TYPE.EVENT) &&
        (message as { kind?: unknown }).kind === "sudo.revoke",
    );
    expect(event.payload).toEqual({ reason: "operator_revoked", killInFlight: true });

    const row = ctx.instance.db
      .query("SELECT sudo_enabled FROM exclaves WHERE id = ?")
      .get(exclaveId) as { sudo_enabled: number } | null;
    expect(row?.sudo_enabled).toBe(0);

    // The next request is refused: the gate is closed.
    sendOp(connection, 61, "sudo.request", sudoRequestParams());
    const err = await opResponse<ErrFrame>(connection, 61);
    expect(err.code).toBe("sudo_disabled");
    expect(err.retryable).toBe(false);
  });
});

describe("the 4403 exclave revoke", () => {
  test("closes the live session and revokes the exclave's active operations", async () => {
    const { exclaveId, connection } = await connectWithLinuxPosture(ctx, [OPERATIONS_CAPABILITY]);
    await enableSudo(ctx, exclaveId, "approve");

    sendOp(connection, 71, "sudo.request", sudoRequestParams(), "idem-4403");
    const waiting = (await opResponse<OkFrame>(connection, 71)).result as SudoRequestResult;
    expect(waiting.status).toBe("waiting_human");
    if (waiting.status !== "waiting_human") throw new Error("expected the waiting branch");

    const revoke = await ctx.api(`/api/exclaves/${exclaveId}/revoke`, { method: "POST" });
    expect(revoke.status).toBe(200);

    // The live socket is kicked with the frozen 4403 close.
    const closed = await connection.closed;
    expect(closed.code).toBe(4403);
    expect(closed.reason).toBe("revoked");

    // The cascade revoked the parked operation; the audit rows survive.
    const operation = ctx.instance.db
      .query("SELECT status FROM operations WHERE id = ?")
      .get(waiting.operationId) as { status: string } | null;
    expect(operation?.status).toBe("revoked");
    expect(executionRow(ctx, waiting.operationId)).not.toBeNull();

    // Re-revoking is idempotent: the second POST answers 200, not 500.
    const again = await ctx.api(`/api/exclaves/${exclaveId}/revoke`, { method: "POST" });
    expect(again.status).toBe(200);
    const record = (await again.json()) as { status: string; revokedAt?: string };
    expect(record.status).toBe("revoked");
    expect(record.revokedAt).toBeDefined();
  });
});

describe("the shared ops budget and the CSRF guard", () => {
  test("secrets.* and sudo.* spend one opsLimit window", async () => {
    // opsLimit=1: the first op of ANY method lands; the second is refused no
    // matter which feature owns it — `sudo.*` never doubles the budget.
    const built = await ctxLimited.buildMockExclave();
    const { connection } = await openExclave(ctxLimited, built.credentials, {
      posture: await linuxPosture(ctxLimited),
    });
    trackConnection(connection);
    await enableSudo(ctxLimited, built.exclave.id);

    const first = await runSudoRequest(connection, 81, "idem-limit");
    expect(first.status).toBe("approved");

    sendOp(connection, 82, "secrets.list");
    const second = await opResponse<ErrFrame>(connection, 82);
    expect(second.code).toBe("rate_limited");
    expect(second.retryable).toBe(true);
  });

  test("a cross-site cookie PATCH on the sudo route is blocked (403)", async () => {
    const built = await ctx.buildMockExclave();
    const response = await fetch(`${ctx.baseUrl}/api/exclaves/${built.exclave.id}/sudo`, {
      method: "PATCH",
      headers: {
        "content-type": "application/json",
        cookie: ctx.cookie,
        origin: "http://cross-site.example",
      },
      body: JSON.stringify({ enabled: true }),
    });
    expect(response.status).toBe(403);
  });
});
