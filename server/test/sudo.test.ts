import { afterEach, describe, expect, test } from "bun:test";
import type { ExclavePosture } from "@muzzle/protocol";
import type { SudoPublicKeyInfo } from "@muzzle/protocol/admin";
import type { SudoRequestResult, SudoStatusResult } from "@muzzle/protocol/sudo";
import { MESSAGE_TYPE } from "@muzzle/wire";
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
 * Step 1.5c — the sudo gate end-to-end: the real server (`useTestServer` →
 * `startMuzzleServer`) plus a real mTLS TCP exclave client (the helpers'
 * `openExclave`), driving the whole lifecycle over the wire:
 *
 * 1. `Attest.posture` → `Ready.sudoEnabled`: a Linux posture + the operator
 *    switch opens the gate for the next connection; macOS never does.
 * 2. `sudo.request` → a signed grant in the `OpResult` (verified against the
 *    active signing key) + the `sudo_requests`/`ops_log` audit rows.
 * 3. Idempotency: the same key and params replay the very same grant;
 *    different args under one key is `idempotency_mismatch`.
 * 4. `sudo.status` re-delivers the grant; `sudo.report` wipes it in the same
 *    write (wire answer and SQLite both).
 * 5. The operator revoke pushes the compact `sudo.revoke` nudge (auto-acked
 *    like the real client) and closes the gate.
 * 6. The `4403` exclave revoke cascades the grant scrub.
 * 7. `secrets.*` and `sudo.*` spend one shared `opsLimit` window; a
 *    cross-site cookie mutation is blocked by the Origin guard.
 *
 * The REST-only surface (401/404/422 gates, audit list, signing keys,
 * rotation status) lives in `sudo-routes.test.ts`; the handler frames in
 * `features/sudo/ops.test.ts` — this file proves the composed system on a
 * live socket.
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
 * posture that does not pin it (F47).
 */
async function linuxPosture(context: TestContext): Promise<ExclavePosture> {
  const response = await context.api("/api/sudo/signing-keys");
  const body = (await response.json()) as { active: { kid: string } };
  return {
    os: "linux",
    arch: "x86_64",
    executor: {
      available: true,
      version: "0.2.0",
      hostId: "host-1234",
      policyHash: "ph-abc123",
      pinnedGrantKids: [body.active.kid],
      callerUid: 1000,
    },
  };
}

/** macOS: a perfect executor, but the OS is not Linux — the gate stays shut. */
const DARWIN_POSTURE = {
  os: "darwin",
  arch: "arm64",
  executor: {
    available: true,
    version: "0.2.0",
    hostId: "host-1234",
    policyHash: "ph-abc123",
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
  posture: Record<string, unknown>,
): Promise<{ exclaveId: string; connection: TcpConnection }> {
  const built = await context.buildMockExclave();
  const { connection } = await openExclave(context, built.credentials, { posture });
  trackConnection(connection);
  return { exclaveId: built.exclave.id, connection };
}

/** Same, with the Linux posture pinned to the server's active grant kid. */
async function connectWithLinuxPosture(
  context: TestContext,
): Promise<{ exclaveId: string; connection: TcpConnection }> {
  return connectWithPosture(context, await linuxPosture(context));
}

/** Opens the sudo gate over REST (the posture must be attested first). */
async function enableSudo(context: TestContext, exclaveId: string): Promise<void> {
  const response = await context.api(`/api/exclaves/${exclaveId}/sudo`, {
    method: "PATCH",
    body: JSON.stringify({ enabled: true, allowedBins: ["echo"] }),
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

/** The `sudo_requests` rows of one exclave, straight from SQLite. */
function sudoRequestRows(context: TestContext, exclaveId: string): Array<Record<string, unknown>> {
  return context.instance.db
    .query("SELECT * FROM sudo_requests WHERE exclave_id = ?")
    .all(exclaveId) as Array<Record<string, unknown>>;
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

    const patch = await ctx.api(`/api/exclaves/${built.exclave.id}/sudo`, {
      method: "PATCH",
      body: JSON.stringify({ enabled: true, allowedBins: ["echo"] }),
    });
    expect(patch.status).toBe(200);
    const record = (await patch.json()) as { id: string; sudo?: { enabled?: boolean } };
    expect(record.id).toBe(built.exclave.id);
    expect(record.sudo?.enabled).toBe(true);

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

describe("sudo.request end-to-end", () => {
  test("an approved grant verifies against the active key; the audit rows land", async () => {
    const { exclaveId, connection } = await connectWithLinuxPosture(ctx);
    await enableSudo(ctx, exclaveId);

    const requested = await runSudoRequest(connection, 11, "idem-1");
    expect(requested.status).toBe("approved");
    expect(requested.requestId).toMatch(/^sr_/u);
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
    expect(payload.requestId).toBe(requested.requestId);
    expect(payload.jti).toMatch(/^[0-9a-f-]{36}$/iu);

    // ...and the audit trail carries it: an auto-approved row with the grant
    // persisted, plus the op in the ops log.
    const row = ctx.instance.db
      .query(
        "SELECT status, decision_actor, jti, grant_payload_b64 FROM sudo_requests WHERE id = ?",
      )
      .get(requested.requestId) as {
      status: string;
      decision_actor: string;
      jti: string | null;
      grant_payload_b64: string | null;
    };
    expect(row.status).toBe("approved");
    expect(row.decision_actor).toBe("auto");
    expect(row.jti).toBe(payload.jti);
    expect(row.grant_payload_b64).not.toBeNull();

    const logged = ctx.instance.db
      .query("SELECT status FROM ops_log WHERE exclave_id = ? AND method = 'sudo.request'")
      .all(exclaveId) as Array<{ status: string }>;
    expect(logged).toHaveLength(1);
    expect(logged[0]?.status).toBe("ok");
  });
});

describe("sudo.request idempotency", () => {
  test("the same key and params replay the same grant; different args is a mismatch", async () => {
    const { exclaveId, connection } = await connectWithLinuxPosture(ctx);
    await enableSudo(ctx, exclaveId);

    const first = await runSudoRequest(connection, 21, "idem-dup");
    expect(first.status).toBe("approved");

    // Replay: same key, same params → the very same envelope, no new jti.
    const replay = await runSudoRequest(connection, 22, "idem-dup");
    expect(replay.requestId).toBe(first.requestId);
    expect(replay.grant).toEqual(first.grant);
    expect(jtiOf(replay)).toBe(jtiOf(first));

    // One exclave, one audit row for the key.
    expect(sudoRequestRows(ctx, exclaveId)).toHaveLength(1);

    // Different args under the same key → idempotency_mismatch.
    sendOp(connection, 23, "sudo.request", sudoRequestParams({ args: ["other"] }), "idem-dup");
    const err = await opResponse<ErrFrame>(connection, 23);
    expect(err.code).toBe("bad_request");
    expect(err.retryable).toBe(false);
    expect((err.details as { reason?: string } | undefined)?.reason).toBe("idempotency_mismatch");

    // The mismatch spent nothing: the original grant is still the row's one.
    const rows = sudoRequestRows(ctx, exclaveId);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.jti).toBe(jtiOf(first));
  });
});

describe("sudo.status / sudo.report", () => {
  test("status re-delivers the grant; report wipes it in the answer and in SQLite", async () => {
    const { exclaveId, connection } = await connectWithLinuxPosture(ctx);
    await enableSudo(ctx, exclaveId);

    const requested = await runSudoRequest(connection, 31, "idem-status");
    expect(requested.status).toBe("approved");

    // Before the report: the very same grant rides back, never a re-mint.
    sendOp(connection, 32, "sudo.status", { requestId: requested.requestId });
    const statusBefore = (await opResponse<OkFrame>(connection, 32))
      .result as unknown as SudoStatusResult;
    expect(statusBefore.requestId).toBe(requested.requestId);
    expect(statusBefore.status).toBe("approved");
    expect(statusBefore.reported).toBe(false);
    expect(statusBefore.grant).toEqual(requested.grant);

    // The report: the audit half lands, the grant blob is wiped in the write.
    sendOp(connection, 33, "sudo.report", {
      requestId: requested.requestId,
      jti: jtiOf(requested),
      exitCode: 0,
      signal: null,
      durationMs: 10,
      stdoutBytes: 3,
      stderrBytes: 0,
      truncated: false,
      outputSha256: "b".repeat(64),
    });
    const reported = (await opResponse<OkFrame>(connection, 33)).result;
    expect(reported).toEqual({ reported: true });

    // After the report: no grant, reported true.
    sendOp(connection, 34, "sudo.status", { requestId: requested.requestId });
    const statusAfter = (await opResponse<OkFrame>(connection, 34))
      .result as unknown as SudoStatusResult;
    expect(statusAfter.reported).toBe(true);
    expect(statusAfter.grant).toBeNull();

    const [row] = sudoRequestRows(ctx, exclaveId);
    expect(row?.grant_payload_b64).toBeNull();
    expect(row?.grant_sig_b64).toBeNull();
    expect(row?.exit_code).toBe(0);
    expect(row?.reported_at).not.toBeNull();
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
    // The gate-open PATCH pushed its own `sudo.state` event earlier on the
    // same connection, so the wait matches the revoke kind, not the first
    // event.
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
    sendOp(connection, 41, "sudo.request", sudoRequestParams());
    const err = await opResponse<ErrFrame>(connection, 41);
    expect(err.code).toBe("sudo_disabled");
    expect(err.retryable).toBe(false);
  });
});

describe("the 4403 exclave revoke", () => {
  test("closes the live session and scrubs the exclave's grants", async () => {
    const { exclaveId, connection } = await connectWithLinuxPosture(ctx);
    await enableSudo(ctx, exclaveId);

    const requested = await runSudoRequest(connection, 51, "idem-4403");
    expect(requested.status).toBe("approved");

    const revoke = await ctx.api(`/api/exclaves/${exclaveId}/revoke`, { method: "POST" });
    expect(revoke.status).toBe(200);

    // The live socket is kicked with the frozen 4403 close.
    const closed = await connection.closed;
    expect(closed.code).toBe(4403);
    expect(closed.reason).toBe("revoked");

    // The cascade wiped the unused grant blob; the audit row survives.
    const rows = sudoRequestRows(ctx, exclaveId);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.status).toBe("approved");
    expect(rows[0]?.grant_payload_b64).toBeNull();
    expect(rows[0]?.grant_sig_b64).toBeNull();

    // Re-revoking is idempotent (F52): the second POST answers 200, not 500,
    // and the cascade runs again instead of being skipped.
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

    const first = await runSudoRequest(connection, 61, "idem-limit");
    expect(first.status).toBe("approved");

    sendOp(connection, 62, "secrets.list");
    const second = await opResponse<ErrFrame>(connection, 62);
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
