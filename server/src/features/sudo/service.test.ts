import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AdminEvent, ExclavePosture } from "@muzzle/protocol";
import { OPERATION_ID_RE, OPERATIONS_CAPABILITY } from "@muzzle/protocol/operations";
import type { SudoReportParams, SudoRequestParams, SudoRequestResult } from "@muzzle/protocol/sudo";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import type { ExclaveEventPort } from "../../core/ops";
import {
  decideOperation,
  getOperationById,
  handleOperationsClaim,
  handleOperationsGet,
  handleOperationsWait,
  OperationMaterializerRegistry,
  type OperationRow,
  OperationsError,
  type OperationsServiceDeps,
  WaiterHub,
} from "../operations";
import type { ExecdDistribution } from "./execd-dist";
import { getExclaveSudoRow, getSudoExecution, updateSudoPolicy } from "./repository";
import {
  createSudoExecMaterializer,
  evaluateSudoGate,
  getSudoRotationStatus,
  handleSudoExecdDownloadToken,
  handleSudoReport,
  handleSudoRequest,
  isExclaveSudoEnabled,
  isExclaveSudoReady,
  onExclaveRevoked,
  parseSudoGateState,
  revokeExclaveSudo,
  updateExclaveSudoPolicy,
} from "./service";
import { ensureSudoSigningKeys, type SudoGrantSigner, verifyGrantSignature } from "./signing";
import { SudoError, type SudoErrorCode, type SudoServiceDeps } from "./types";

/**
 * The sudo domain service against an in-memory database, on top of the unified
 * operations plane (0.10.0 PR 2): every gate branch, the sync `always` mint
 * (approved branch shape, grant verifies, grant NEVER in the DB, the
 * operation.created + operation.updated pair, the idempotency matrix answers),
 * the `approve` policy (waiting_human branch, the old-client fail-closed
 * refusal, the lease refusal), the two-phase claim materializer (pre-consume
 * TOCTOU failure → operation_failed + row failed; post-consume success mints a
 * fresh jti and the grant verifies), `sudo.report` (telemetry, already_reported,
 * jti mismatch, foreign not_found), the gate mutations (disable/revoke revoke
 * the active sudo.exec operations) and the rotation-status gate.
 */

const EXCLAVE_ID = "ex_1";
const EXCLAVE_B = "ex_2";

/**
 * One shared on-disk key pair for the whole file, so the fixtures can pin
 * the signer's real active kid (the mint gate refuses an unpinned kid).
 */
const SHARED_KEYS_DB = join(mkdtempSync(join(tmpdir(), "muzzle-sudo-service-test-")), "db.sqlite");
const PINNED_KID = ensureSudoSigningKeys({
  dbPath: SHARED_KEYS_DB,
  sudoSigningAlg: "ed25519",
}).active.kid;

const LINUX_POSTURE: ExclavePosture = {
  os: "linux",
  arch: "x86_64",
  agentUid: 1000,
  executor: {
    available: true,
    version: "2.0.0",
    hostId: "host-1234",
    pinnedGrantKids: [PINNED_KID],
    callerUid: 1000,
  },
};

const DARWIN_POSTURE: ExclavePosture = {
  os: "darwin",
  arch: "arm64",
  agentUid: 1000,
  executor: { ...LINUX_POSTURE.executor },
};

interface ExclaveSeed {
  sudoEnabled?: number;
  policy?: string;
  posture?: ExclavePosture | null;
  target?: string;
  revokedAt?: string | null;
}

/** Inserts one exclave with the sudo gate open by default (fail-open fixture). */
function insertExclave(db: Database, id: string, seed: ExclaveSeed = {}): void {
  const posture = seed.posture === undefined ? LINUX_POSTURE : seed.posture;
  db.query(
    `INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, created_at,
       sudo_enabled, sudo_policy, last_posture_json, last_posture_at, revoked_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    `exclave-${id}`,
    `hash-${id}`,
    "prefix1",
    "http://localhost:8081",
    seed.target ?? "bun-linux-x64",
    "2026-01-01T00:00:00.000Z",
    seed.sudoEnabled ?? 1,
    seed.policy ?? "always",
    posture === null ? null : JSON.stringify(posture),
    "2026-01-01T00:00:00.000Z",
    seed.revokedAt ?? null,
  );
}

interface Harness {
  db: Database;
  deps: SudoServiceDeps;
  operationsDeps: OperationsServiceDeps;
  signer: SudoGrantSigner;
  events: Array<{ exclaveId: string; kind: string; payload: unknown }>;
  /** The sudo plane's own admin events (exclave.updated). */
  broadcasts: AdminEvent[];
  /** The operations plane's admin events (operation.created / operation.updated). */
  operationEvents: AdminEvent[];
}

/** The deps bag: in-memory signer, fixed config, recorded event sinks. */
function makeHarness(db: Database): Harness {
  const signer = ensureSudoSigningKeys({ dbPath: SHARED_KEYS_DB, sudoSigningAlg: "ed25519" });
  const config = loadConfig(
    { dbPath: ":memory:", sudoGrantTtlSec: 60, sudoDefaultTimeoutMs: 60_000 },
    {},
  );
  const events: Array<{ exclaveId: string; kind: string; payload: unknown }> = [];
  const eventPort: ExclaveEventPort = {
    sendEvent(exclaveId, kind, payload) {
      events.push({ exclaveId, kind, payload });
      return events.length;
    },
  };
  const broadcasts: AdminEvent[] = [];
  const operationEvents: AdminEvent[] = [];
  const hub = new WaiterHub();
  const materializers = new OperationMaterializerRegistry();
  const operationsDeps: OperationsServiceDeps = {
    db,
    config,
    hub,
    materializers,
    adminEvents: { broadcast: (event) => void operationEvents.push(event) },
    projectOperation: (row: OperationRow) => ({
      operationId: row.id,
      exclaveId: row.exclave_id,
      kind: row.kind,
      status: row.status,
      requiresApproval: row.requires_approval === 1,
      summary: row.summary,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      expiresAt: row.expires_at,
      ...(row.decision_actor !== null ? { decisionActor: row.decision_actor } : {}),
      ...(row.error_code !== null ? { errorCode: row.error_code } : {}),
    }),
  };
  const deps: SudoServiceDeps = {
    db,
    config,
    signer,
    eventPort,
    adminEvents: { broadcast: (event) => void broadcasts.push(event) },
    operations: operationsDeps,
  };
  // The composition root registers the claim materializer the same way.
  materializers.register(createSudoExecMaterializer(deps));
  return { db, deps, operationsDeps, signer, events, broadcasts, operationEvents };
}

function requestParams(overrides: Partial<SudoRequestParams> = {}): SudoRequestParams {
  return {
    command: "echo",
    execPath: "/bin/echo",
    binarySha256: "ab".repeat(32),
    hostId: "host-1234",
    callerUid: 1000,
    args: ["hello"],
    cwd: "/home/operator",
    reason: "say hello",
    ...overrides,
  };
}

/** Runs one `sudo.request` against the harness. */
function runRequest(
  h: Harness,
  exclaveId: string = EXCLAVE_ID,
  overrides: Partial<SudoRequestParams> = {},
  idempotencyKey: string | null = null,
  helloCapabilities?: readonly string[],
): Promise<SudoRequestResult> {
  return handleSudoRequest(
    h.deps,
    exclaveId,
    "sess-1",
    requestParams(overrides),
    idempotencyKey,
    helloCapabilities,
  );
}

/** The approved branch of a `sudo.request` answer. */
type ApprovedResult = Extract<SudoRequestResult, { status: "approved" }>;
/** The waiting_human branch of a `sudo.request` answer. */
type WaitingResult = Extract<SudoRequestResult, { status: "waiting_human" }>;

function expectSudoError(run: () => unknown, code: SudoErrorCode, reason?: string): SudoError {
  let thrown: unknown;
  try {
    run();
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(SudoError);
  const error = thrown as SudoError;
  expect(error.code).toBe(code);
  if (reason !== undefined) expect(error.details?.reason).toBe(reason);
  return error;
}

async function expectAsyncSudoError(
  run: () => Promise<unknown>,
  code: SudoErrorCode,
  reason?: string,
): Promise<SudoError> {
  let thrown: unknown;
  try {
    await run();
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(SudoError);
  const error = thrown as SudoError;
  expect(error.code).toBe(code);
  if (reason !== undefined) expect(error.details?.reason).toBe(reason);
  return error;
}

async function expectOperationsError(
  run: () => Promise<unknown>,
  code: OperationsError["code"],
): Promise<OperationsError> {
  let thrown: unknown;
  try {
    await run();
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(OperationsError);
  const error = thrown as OperationsError;
  expect(error.code).toBe(code);
  return error;
}

/** The operations row of one request answer. */
function operationRow(h: Harness, operationId: string): OperationRow {
  const row = getOperationById(h.db, operationId);
  if (row === undefined) throw new Error(`operation ${operationId} not found`);
  return row;
}

/** The grant payload inside an approved answer, decoded without verifying. */
function grantPayloadOf(result: ApprovedResult): Record<string, unknown> {
  return JSON.parse(Buffer.from(result.grant.payloadB64, "base64url").toString("utf8")) as Record<
    string,
    unknown
  >;
}

function reportParams(overrides: Partial<SudoReportParams> = {}): SudoReportParams {
  return {
    requestId: "op_missing",
    jti: "jti-default",
    exitCode: 0,
    signal: null,
    durationMs: 12,
    stdoutBytes: 3,
    stderrBytes: 0,
    truncated: false,
    outputSha256: "cd".repeat(32),
    ...overrides,
  };
}

// --- the gate verdict -------------------------------------------------------------------------

describe("the gate verdict", () => {
  test("an unknown exclave is not_found", async () => {
    const h = makeHarness(openDatabase(":memory:"));
    await expectAsyncSudoError(() => runRequest(h, "ex_missing"), "not_found", "exclave");
  });

  test("a revoked exclave never mints", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { revokedAt: "2026-01-01T00:00:00.000Z" });
    const h = makeHarness(db);
    await expectAsyncSudoError(() => runRequest(h), "sudo_unavailable", "revoked");
  });

  test("no posture, a non-Linux os, an unavailable executor and a closed gate each refuse", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, "ex_no_posture", { posture: null });
    insertExclave(db, "ex_darwin", { posture: DARWIN_POSTURE });
    insertExclave(db, "ex_no_exec", {
      posture: { ...LINUX_POSTURE, executor: { ...LINUX_POSTURE.executor, available: false } },
    });
    insertExclave(db, "ex_disabled", { sudoEnabled: 0 });
    const h = makeHarness(db);
    await expectAsyncSudoError(
      () => runRequest(h, "ex_no_posture"),
      "sudo_unavailable",
      "no_posture",
    );
    await expectAsyncSudoError(
      () => runRequest(h, "ex_darwin"),
      "sudo_unavailable",
      "unsupported_os",
    );
    await expectAsyncSudoError(
      () => runRequest(h, "ex_no_exec"),
      "sudo_unavailable",
      "executor_unavailable",
    );
    await expectAsyncSudoError(() => runRequest(h, "ex_disabled"), "sudo_disabled", "disabled");
  });

  test("an executor version outside execdVersionAllowed refuses", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, {
      posture: { ...LINUX_POSTURE, execdVersionAllowed: "^9.0.0" },
    });
    const h = makeHarness(db);
    await expectAsyncSudoError(
      () => runRequest(h),
      "sudo_unavailable",
      "executor_version_not_allowed",
    );
  });

  test("the posture must confirm the requested identity (hostId, callerUid, agentUid)", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const hostMismatch = await expectAsyncSudoError(
      () => runRequest(h, EXCLAVE_ID, { hostId: "host-9999" }),
      "sudo_unavailable",
      "posture_mismatch",
    );
    expect(hostMismatch.details?.field).toBe("hostId");
    const uidMismatch = await expectAsyncSudoError(
      () => runRequest(h, EXCLAVE_ID, { callerUid: 1001 }),
      "sudo_unavailable",
      "posture_mismatch",
    );
    expect(uidMismatch.details?.field).toBe("callerUid");
    // A null agentUid fails closed even when host/caller match.
    const noAgentDb = openDatabase(":memory:");
    insertExclave(noAgentDb, EXCLAVE_ID, {
      posture: { ...LINUX_POSTURE, agentUid: null },
    });
    const noAgent = makeHarness(noAgentDb);
    const agentMismatch = await expectAsyncSudoError(
      () => runRequest(noAgent),
      "sudo_unavailable",
      "posture_mismatch",
    );
    expect(agentMismatch.details?.field).toBe("agentUid");
  });

  test("the executor must pin the active signing kid", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, {
      posture: {
        ...LINUX_POSTURE,
        executor: { ...LINUX_POSTURE.executor, pinnedGrantKids: ["0123456789abcdef"] },
      },
    });
    const h = makeHarness(db);
    await expectAsyncSudoError(() => runRequest(h), "sudo_unavailable", "kid_not_pinned");
  });

  test("evaluateSudoGate is exported pure: it throws SudoError, never writes", () => {
    expect(() =>
      evaluateSudoGate(
        parseSudoGateState({
          id: EXCLAVE_ID,
          sudo_enabled: 1,
          sudo_policy: "always",
          sudo_lease_expires_at: null,
          last_posture_json: null,
          last_posture_at: null,
          last_seen_at: null,
          revoked_at: null,
          target: "bun-linux-x64",
        }),
      ),
    ).toThrow(SudoError);
  });
});

// --- the sync `always` path ---------------------------------------------------------------------

describe("sudo.request — sync always path", () => {
  test("the approved branch: operationId === requestId (op_ prefix), the grant verifies", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);

    const result = (await runRequest(h, EXCLAVE_ID, {}, "idem-1")) as ApprovedResult;
    expect(result.status).toBe("approved");
    expect(result.operationId).toMatch(OPERATION_ID_RE);
    expect(result.requestId).toBe(result.operationId);
    expect(result.timeoutMs).toBe(60_000);
    expect(Date.parse(result.grantExpiresAt)).toBeGreaterThan(Date.now());

    // The envelope verifies against the ACTIVE signing key, and the payload
    // carries the operation id as its requestId.
    const keys = h.signer.publicKeys();
    const payload = verifyGrantSignature(result.grant, keys);
    expect(payload).not.toBeNull();
    if (payload === null) throw new Error("the grant did not verify");
    expect(payload.requestId).toBe(result.operationId);
    expect(payload.exclaveId).toBe(EXCLAVE_ID);
    expect(payload.hostId).toBe("host-1234");
    expect(payload.callerUid).toBe(1000);
    expect(payload.argv).toEqual(["hello"]);
    expect(payload.execPath).toBe("/bin/echo");
    expect(payload.kid).toBe(h.signer.active.kid);
  });

  test("the operation row is born consumed with decision_actor policy:always", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const result = (await runRequest(h, EXCLAVE_ID, {}, "idem-row")) as ApprovedResult;

    const row = operationRow(h, result.operationId);
    expect(row.kind).toBe("sudo.exec");
    expect(row.status).toBe("consumed");
    expect(row.requires_approval).toBe(0);
    expect(row.decision_actor).toBe("policy:always");
    expect(row.idempotency_key).toBe("idem-row");
    expect(row.consumed_at).not.toBeNull();

    // The sudo_executions projection carries the execution context + the grant
    // telemetry (jti + expiry) — and NOTHING of the grant itself.
    const execution = getSudoExecution(db, result.operationId);
    expect(execution).toBeDefined();
    if (execution === undefined) throw new Error("execution row missing");
    expect(execution.host_id).toBe("host-1234");
    expect(execution.caller_uid).toBe(1000);
    expect(execution.command).toBe("echo");
    expect(execution.exec_path).toBe("/bin/echo");
    expect(execution.args_json).toBe(JSON.stringify(["hello"]));
    expect(execution.timeout_ms).toBe(60_000);
    expect(execution.jti).toBe(grantPayloadOf(result).jti as string);
    expect(execution.grant_expires_at).toBe(result.grantExpiresAt);
    expect(execution.reported_at).toBeNull();
  });

  test("the grant is NEVER persisted: no grant columns, no envelope bytes in any row", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const result = (await runRequest(h, EXCLAVE_ID, {}, "idem-nostore")) as ApprovedResult;

    // Schema level: sudo_executions carries no grant blob columns at all.
    const columns = (
      db.query("PRAGMA table_info(sudo_executions)").all() as Array<{ name: string }>
    ).map((column) => column.name);
    expect(columns.some((name) => name.includes("grant_payload"))).toBe(false);
    expect(columns.some((name) => name.includes("grant_sig"))).toBe(false);

    // Row level: neither envelope half appears in the operation row or the
    // execution row.
    const operation = operationRow(h, result.operationId);
    const execution = getSudoExecution(db, result.operationId);
    const haystack = JSON.stringify({ operation, execution });
    expect(haystack).not.toContain(result.grant.payloadB64);
    expect(haystack).not.toContain(result.grant.sigB64);
  });

  test("the sync mint emits operation.created AND operation.updated after the commit", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const result = (await runRequest(h, EXCLAVE_ID, {}, "idem-events")) as ApprovedResult;

    const types = h.operationEvents.map((event) => event.type);
    expect(types).toEqual(["operation.created", "operation.updated"]);
    for (const event of h.operationEvents) {
      if (event.type !== "operation.created" && event.type !== "operation.updated") continue;
      expect(event.operation.operationId).toBe(result.operationId);
      expect(event.operation.kind).toBe("sudo.exec");
      expect(event.operation.status).toBe("consumed");
      expect(event.operation.requiresApproval).toBe(false);
    }
  });

  test("a same-key replay after consumed answers operation_already_consumed — never a re-mint", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const first = (await runRequest(h, EXCLAVE_ID, {}, "idem-replay")) as ApprovedResult;

    const error = await expectOperationsError(
      () => runRequest(h, EXCLAVE_ID, {}, "idem-replay"),
      "operation_already_consumed",
    );
    expect(error.details?.operationId).toBe(first.operationId);

    // Exactly one operation and one execution row exist; the jti is unchanged.
    const count = db.query("SELECT COUNT(*) AS n FROM operations").get() as { n: number };
    expect(count.n).toBe(1);
    const execution = getSudoExecution(db, first.operationId);
    expect(execution?.jti).toBe(grantPayloadOf(first).jti as string);
  });

  test("the same key with different params answers idempotency_mismatch", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    await runRequest(h, EXCLAVE_ID, {}, "idem-mismatch");
    const error = await expectOperationsError(
      () => runRequest(h, EXCLAVE_ID, { args: ["other"] }, "idem-mismatch"),
      "bad_request",
    );
    expect(error.details?.reason).toBe("idempotency_mismatch");
  });

  test("a legacy requestId without a frame key is ONLY an idempotency key", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const first = (await runRequest(
      h,
      EXCLAVE_ID,
      { requestId: "sr_legacy_1" },
      null,
    )) as ApprovedResult;
    // The operation id is Hub-generated, NOT the legacy requestId.
    expect(first.operationId).toMatch(OPERATION_ID_RE);
    expect(first.operationId).not.toBe("sr_legacy_1");
    expect(operationRow(h, first.operationId).idempotency_key).toBe("sr_legacy_1");

    // A retry carrying the same legacy id replays against the same key.
    await expectOperationsError(
      () => runRequest(h, EXCLAVE_ID, { requestId: "sr_legacy_1" }, null),
      "operation_already_consumed",
    );
  });

  test("without any key every call mints a fresh operation", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const a = (await runRequest(h)) as ApprovedResult;
    const b = (await runRequest(h)) as ApprovedResult;
    expect(a.operationId).not.toBe(b.operationId);
    expect(grantPayloadOf(a).jti).not.toBe(grantPayloadOf(b).jti);
  });
});

// --- the `approve` policy ------------------------------------------------------------------------

describe("sudo.request — approve policy", () => {
  test("the waiting_human branch: operation parked, execution context born, created event only", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);

    const result = (await runRequest(h, EXCLAVE_ID, {}, "idem-approve", [
      OPERATIONS_CAPABILITY,
    ])) as WaitingResult;
    expect(result.status).toBe("waiting_human");
    expect(result.operationId).toMatch(OPERATION_ID_RE);
    expect(Date.parse(result.expiresAt)).toBeGreaterThan(Date.now());
    expect(result.summary.length).toBeGreaterThan(0);

    const row = operationRow(h, result.operationId);
    expect(row.status).toBe("waiting_human");
    expect(row.requires_approval).toBe(1);
    expect(row.kind).toBe("sudo.exec");
    expect(row.decision_actor).toBeNull();

    // The execution context is born with the operation; the grant telemetry
    // stays null until the claim mint.
    const execution = getSudoExecution(db, result.operationId);
    expect(execution).toBeDefined();
    expect(execution?.jti).toBeNull();
    expect(execution?.grant_expires_at).toBeNull();
    expect(execution?.command).toBe("echo");

    // Only operation.created fires — no operation.updated for a fresh wait.
    expect(h.operationEvents.map((event) => event.type)).toEqual(["operation.created"]);
  });

  test("the evaluator's policyMeta is forwarded to operations.policy_meta_json (review S2)", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    // A future scoring evaluator replaces the static one at the composition
    // root; its metadata must ride into the parked operation row.
    const policyMeta = { evaluator: "risk-v1", score: 0.42, reasons: ["new-binary"] };
    h.deps.policyEvaluator = {
      evaluate: () => ({
        decision: "require_approval",
        summary: "sudo echo (scored)",
        details: { command: "echo" },
        policyMeta,
      }),
    };

    const result = (await runRequest(h, EXCLAVE_ID, {}, "idem-scored", [
      OPERATIONS_CAPABILITY,
    ])) as WaitingResult;
    expect(result.status).toBe("waiting_human");

    const row = operationRow(h, result.operationId);
    expect(row.policy_meta_json).toBe(JSON.stringify(policyMeta));

    // The static evaluator stores NULL (no synthesized metadata).
    const staticDb = openDatabase(":memory:");
    insertExclave(staticDb, EXCLAVE_ID, { policy: "approve" });
    const staticHarness = makeHarness(staticDb);
    const staticResult = (await runRequest(staticHarness, EXCLAVE_ID, {}, "idem-static", [
      OPERATIONS_CAPABILITY,
    ])) as WaitingResult;
    expect(operationRow(staticHarness, staticResult.operationId).policy_meta_json).toBeNull();
  });

  test("an old client (no operations.v1) is refused approval_required_upgrade_client, no row parked", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);

    // Absent capabilities.
    await expectAsyncSudoError(
      () => runRequest(h, EXCLAVE_ID, {}, "idem-old-1"),
      "approval_required_upgrade_client",
      "operations_capability_missing",
    );
    // Capabilities present but without the operations token.
    await expectAsyncSudoError(
      () => runRequest(h, EXCLAVE_ID, {}, "idem-old-2", ["browser_direct_media_v1"]),
      "approval_required_upgrade_client",
    );
    // Fail closed means NOTHING was parked.
    const count = db.query("SELECT COUNT(*) AS n FROM operations").get() as { n: number };
    expect(count.n).toBe(0);
    expect(h.operationEvents).toHaveLength(0);
  });

  test("an idempotent replay of an approval-gated request answers the same operation", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const first = (await runRequest(h, EXCLAVE_ID, {}, "idem-approve-replay", [
      OPERATIONS_CAPABILITY,
    ])) as WaitingResult;
    const replay = (await runRequest(h, EXCLAVE_ID, {}, "idem-approve-replay", [
      OPERATIONS_CAPABILITY,
    ])) as WaitingResult;
    expect(replay.status).toBe("waiting_human");
    expect(replay.operationId).toBe(first.operationId);
    // No duplicate row, no duplicate created event.
    const count = db.query("SELECT COUNT(*) AS n FROM operations").get() as { n: number };
    expect(count.n).toBe(1);
    expect(h.operationEvents.map((event) => event.type)).toEqual(["operation.created"]);
  });

  test("the lease policy refuses with the stable policy_not_supported reason", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "lease" });
    const h = makeHarness(db);
    await expectAsyncSudoError(
      () => runRequest(h, EXCLAVE_ID, {}, "idem-lease", [OPERATIONS_CAPABILITY]),
      "bad_request",
      "policy_not_supported",
    );
    const count = db.query("SELECT COUNT(*) AS n FROM operations").get() as { n: number };
    expect(count.n).toBe(0);
  });
});

// --- policy-change replays (approve -> always and back) ------------------------------------------

describe("sudo.request — idempotent replay across a policy change", () => {
  /** Parks one approval-gated operation and flips the gate policy. */
  async function parkThenFlip(
    h: Harness,
    key: string,
    flipTo: "always" | "approve",
  ): Promise<WaitingResult> {
    const parked = (await runRequest(h, EXCLAVE_ID, {}, key, [
      OPERATIONS_CAPABILITY,
    ])) as WaitingResult;
    expect(parked.status).toBe("waiting_human");
    updateSudoPolicy(h.db, EXCLAVE_ID, { policy: flipTo });
    return parked;
  }

  test("approve -> always replay of a waiting_human operation answers the waiting branch, not grant_not_minted", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const parked = await parkThenFlip(h, "idem-flip-waiting", "always");

    // The replay under the `always` policy must NOT answer server_error
    // grant_not_minted: the existing active operation is answered with the
    // waiting branch and its CURRENT row state.
    const replay = (await runRequest(h, EXCLAVE_ID, {}, "idem-flip-waiting")) as WaitingResult;
    expect(replay.status).toBe("waiting_human");
    expect(replay.operationId).toBe(parked.operationId);
    const row = operationRow(h, parked.operationId);
    const rowExpiry = row.expires_at;
    if (rowExpiry === null) throw new Error("expected the parked operation to carry an expiry");
    expect(replay.expiresAt).toBe(rowExpiry);
    expect(replay.summary).toBe(row.summary);

    // No duplicate row, no re-mint, no extra events: the grant telemetry
    // stays null until the claim.
    const count = db.query("SELECT COUNT(*) AS n FROM operations").get() as { n: number };
    expect(count.n).toBe(1);
    expect(getSudoExecution(db, parked.operationId)?.jti).toBeNull();
    expect(h.operationEvents.map((event) => event.type)).toEqual(["operation.created"]);
  });

  test("approve -> always replay of a ready operation drives the client to operations.claim", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const parked = await parkThenFlip(h, "idem-flip-ready", "always");
    decideOperation(h.operationsDeps, {
      operationId: parked.operationId,
      decision: "approve",
      actor: "admin-1",
    });
    const readyRow = operationRow(h, parked.operationId);
    expect(readyRow.status).toBe("ready");

    // The replay answers the waiting branch with the row's CURRENT (claim
    // TTL) expiry — the client's wait loop sees `ready` and claims.
    const replay = (await runRequest(h, EXCLAVE_ID, {}, "idem-flip-ready")) as WaitingResult;
    expect(replay.status).toBe("waiting_human");
    expect(replay.operationId).toBe(parked.operationId);
    const readyExpiry = readyRow.expires_at;
    if (readyExpiry === null) throw new Error("expected the ready operation to carry an expiry");
    expect(replay.expiresAt).toBe(readyExpiry);

    // The claim path still mints the grant under the claim-time re-checks.
    const claim = (await handleOperationsClaim(
      h.operationsDeps,
      EXCLAVE_ID,
      parked.operationId,
    )) as {
      requestId: string;
      grant: { payloadB64: string; sigB64: string };
    };
    expect(claim.requestId).toBe(parked.operationId);
    expect(verifyGrantSignature(claim.grant, h.signer.publicKeys())).not.toBeNull();
    expect(operationRow(h, parked.operationId).status).toBe("consumed");
  });

  test("approve -> always replay of a consumed operation answers operation_already_consumed", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const parked = await parkThenFlip(h, "idem-flip-consumed", "always");
    decideOperation(h.operationsDeps, {
      operationId: parked.operationId,
      decision: "approve",
      actor: "admin-1",
    });
    await handleOperationsClaim(h.operationsDeps, EXCLAVE_ID, parked.operationId);

    const error = await expectOperationsError(
      () => runRequest(h, EXCLAVE_ID, {}, "idem-flip-consumed"),
      "operation_already_consumed",
    );
    expect(error.details?.operationId).toBe(parked.operationId);
    // Never a re-mint: exactly one operation, the jti unchanged.
    const count = db.query("SELECT COUNT(*) AS n FROM operations").get() as { n: number };
    expect(count.n).toBe(1);
  });

  test("approve -> always replay of a denied operation answers operation_already_terminal", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const parked = await parkThenFlip(h, "idem-flip-denied", "always");
    decideOperation(h.operationsDeps, {
      operationId: parked.operationId,
      decision: "deny",
      actor: "admin-1",
    });

    const error = await expectOperationsError(
      () => runRequest(h, EXCLAVE_ID, {}, "idem-flip-denied"),
      "operation_already_terminal",
    );
    expect(error.details?.operationId).toBe(parked.operationId);
    expect(error.details?.status).toBe("denied");
  });

  test("approve -> always replay of an expired operation answers operation_already_terminal", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const parked = await parkThenFlip(h, "idem-flip-expired", "always");
    // Force the wait window closed; the replay's lazy expiry answers the
    // deterministic terminal error instead of a server_error.
    db.query("UPDATE operations SET expires_at = ? WHERE id = ?").run(
      "2020-01-01T00:00:00.000Z",
      parked.operationId,
    );

    const error = await expectOperationsError(
      () => runRequest(h, EXCLAVE_ID, {}, "idem-flip-expired"),
      "operation_already_terminal",
    );
    expect(error.details?.status).toBe("expired");
  });

  test("always -> approve replay of a consumed sync operation answers operation_already_consumed", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const first = (await runRequest(h, EXCLAVE_ID, {}, "idem-flip-back")) as ApprovedResult;
    updateSudoPolicy(db, EXCLAVE_ID, { policy: "approve" });

    // The reverse flip never re-mints either: the consumed sync operation
    // answers the deterministic one-shot guard.
    const error = await expectOperationsError(
      () => runRequest(h, EXCLAVE_ID, {}, "idem-flip-back", [OPERATIONS_CAPABILITY]),
      "operation_already_consumed",
    );
    expect(error.details?.operationId).toBe(first.operationId);
    const count = db.query("SELECT COUNT(*) AS n FROM operations").get() as { n: number };
    expect(count.n).toBe(1);
  });
});

// --- the two-phase claim materializer -------------------------------------------------------------

describe("the sudo.exec claim materializer", () => {
  /** Creates an approval-gated operation and returns its id. */
  async function createWaitingOperation(h: Harness, key: string): Promise<string> {
    const result = (await runRequest(h, EXCLAVE_ID, {}, key, [
      OPERATIONS_CAPABILITY,
    ])) as WaitingResult;
    expect(result.status).toBe("waiting_human");
    return result.operationId;
  }

  test("a claim before the human decision answers operation_not_ready", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const operationId = await createWaitingOperation(h, "idem-claim-early");
    await expectOperationsError(
      () => handleOperationsClaim(h.operationsDeps, EXCLAVE_ID, operationId),
      "operation_not_ready",
    );
  });

  test("decide-to-claim end to end: approve, claim, a fresh jti, the grant verifies", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const operationId = await createWaitingOperation(h, "idem-claim-e2e");

    // The human approves through the operations service.
    const decided = decideOperation(h.operationsDeps, {
      operationId,
      decision: "approve",
      actor: "admin-1",
    });
    expect(decided.status).toBe("ready");

    // The claim consumes atomically and mints the grant post-consume.
    const claim = (await handleOperationsClaim(h.operationsDeps, EXCLAVE_ID, operationId)) as {
      operationId: string;
      kind: string;
      requestId: string;
      grant: { payloadB64: string; sigB64: string };
      timeoutMs: number;
      grantExpiresAt: string;
    };
    expect(claim.operationId).toBe(operationId);
    expect(claim.kind).toBe("sudo.exec");
    expect(claim.requestId).toBe(operationId);
    expect(claim.timeoutMs).toBe(60_000);

    // The grant verifies and carries the operation id + a fresh jti that is
    // now stamped on the execution row.
    const payload = verifyGrantSignature(claim.grant, h.signer.publicKeys());
    expect(payload).not.toBeNull();
    if (payload === null) throw new Error("the claimed grant did not verify");
    expect(payload.requestId).toBe(operationId);
    expect(payload.jti).toMatch(/^[0-9a-f-]{36}$/u);
    const execution = getSudoExecution(db, operationId);
    expect(execution?.jti).toBe(payload.jti);
    expect(execution?.grant_expires_at).toBe(claim.grantExpiresAt);

    // The operation row is consumed; a repeat claim answers the one-shot guard.
    expect(operationRow(h, operationId).status).toBe("consumed");
    await expectOperationsError(
      () => handleOperationsClaim(h.operationsDeps, EXCLAVE_ID, operationId),
      "operation_already_consumed",
    );
  });

  test("a pre-consume gate failure answers operation_failed and stamps the row failed", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const operationId = await createWaitingOperation(h, "idem-claim-gate");
    decideOperation(h.operationsDeps, { operationId, decision: "approve", actor: "admin-1" });

    // The operator closes the gate between the approval and the claim (the
    // TOCTOU window) — directly on the gate column, so the operation itself
    // stays ready for the materializer's re-check to catch.
    updateSudoPolicy(db, EXCLAVE_ID, { enabled: false });

    const error = await expectOperationsError(
      () => handleOperationsClaim(h.operationsDeps, EXCLAVE_ID, operationId),
      "operation_failed",
    );
    expect(error.details?.reason).toBe("disabled");

    // The service transitioned ready → failed with the error stamped; the
    // operation was never consumed and no grant was minted.
    const row = operationRow(h, operationId);
    expect(row.status).toBe("failed");
    expect(row.error_code).toBe("operation_failed");
    const execution = getSudoExecution(db, operationId);
    expect(execution?.jti).toBeNull();
  });

  test("a pre-consume posture mismatch (stale attested identity) fails the claim", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const operationId = await createWaitingOperation(h, "idem-claim-posture");
    decideOperation(h.operationsDeps, { operationId, decision: "approve", actor: "admin-1" });

    // The exclave re-attests with a different host id before the claim.
    db.query("UPDATE exclaves SET last_posture_json = ? WHERE id = ?").run(
      JSON.stringify({
        ...LINUX_POSTURE,
        executor: { ...LINUX_POSTURE.executor, hostId: "host-9999" },
      }),
      EXCLAVE_ID,
    );

    const error = await expectOperationsError(
      () => handleOperationsClaim(h.operationsDeps, EXCLAVE_ID, operationId),
      "operation_failed",
    );
    expect(error.details?.reason).toBe("posture_mismatch");
    expect(operationRow(h, operationId).status).toBe("failed");
  });

  test("a revoked exclave fails the pre-consume re-check", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const operationId = await createWaitingOperation(h, "idem-claim-revoked");
    decideOperation(h.operationsDeps, { operationId, decision: "approve", actor: "admin-1" });
    db.query("UPDATE exclaves SET revoked_at = ? WHERE id = ?").run(
      "2026-01-01T00:00:00.000Z",
      EXCLAVE_ID,
    );

    const error = await expectOperationsError(
      () => handleOperationsClaim(h.operationsDeps, EXCLAVE_ID, operationId),
      "operation_failed",
    );
    expect(error.details?.reason).toBe("revoked");
    expect(operationRow(h, operationId).status).toBe("failed");
  });

  test("a foreign exclave cannot claim the operation (anti-IDOR)", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    insertExclave(db, EXCLAVE_B, { policy: "approve" });
    const h = makeHarness(db);
    const operationId = await createWaitingOperation(h, "idem-claim-foreign");
    decideOperation(h.operationsDeps, { operationId, decision: "approve", actor: "admin-1" });
    await expectOperationsError(
      () => handleOperationsClaim(h.operationsDeps, EXCLAVE_B, operationId),
      "not_found",
    );
  });
});

// --- sudo.report -----------------------------------------------------------------------------------

describe("sudo.report", () => {
  test("the telemetry lands on the execution row of the operation", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const result = (await runRequest(h, EXCLAVE_ID, {}, "idem-report")) as ApprovedResult;
    const jti = grantPayloadOf(result).jti as string;

    handleSudoReport(
      h.deps,
      EXCLAVE_ID,
      reportParams({ requestId: result.requestId, jti, exitCode: 0, durationMs: 42 }),
    );
    const execution = getSudoExecution(db, result.operationId);
    expect(execution?.exit_code).toBe(0);
    expect(execution?.duration_ms).toBe(42);
    expect(execution?.stdout_bytes).toBe(3);
    expect(execution?.reported_at).not.toBeNull();
  });

  test("a second report answers already_reported", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const result = (await runRequest(h, EXCLAVE_ID, {}, "idem-report-2")) as ApprovedResult;
    const jti = grantPayloadOf(result).jti as string;
    const report = reportParams({ requestId: result.requestId, jti });
    handleSudoReport(h.deps, EXCLAVE_ID, report);
    expectSudoError(
      () => handleSudoReport(h.deps, EXCLAVE_ID, report),
      "bad_request",
      "already_reported",
    );
  });

  test("a jti mismatch refuses the report", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const result = (await runRequest(h, EXCLAVE_ID, {}, "idem-report-3")) as ApprovedResult;
    expectSudoError(
      () =>
        handleSudoReport(
          h.deps,
          EXCLAVE_ID,
          reportParams({
            requestId: result.requestId,
            jti: "00000000-0000-0000-0000-000000000000",
          }),
        ),
      "bad_request",
      "jti_mismatch",
    );
    // The refusal wrote nothing.
    expect(getSudoExecution(db, result.operationId)?.reported_at).toBeNull();
  });

  test("0.10.4 T12: a report against a row with no stored jti is refused (fail-closed)", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const result = (await runRequest(h, EXCLAVE_ID, {}, "idem-report-nojti")) as ApprovedResult;
    const jti = grantPayloadOf(result).jti as string;
    // Simulate a row whose grant telemetry was never stamped.
    db.query(`UPDATE sudo_executions SET jti = NULL WHERE operation_id = ?`).run(
      result.operationId,
    );
    expectSudoError(
      () =>
        handleSudoReport(h.deps, EXCLAVE_ID, reportParams({ requestId: result.requestId, jti })),
      "bad_request",
      "jti_mismatch",
    );
    expect(getSudoExecution(db, result.operationId)?.reported_at).toBeNull();
  });

  test("0.10.4 T12: a report on a non-consumed operation is refused", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const result = (await runRequest(h, EXCLAVE_ID, {}, "idem-report-ready")) as ApprovedResult;
    const jti = grantPayloadOf(result).jti as string;
    // Simulate an operation whose grant was minted but never consumed.
    db.query(`UPDATE operations SET status = 'ready' WHERE id = ?`).run(result.operationId);
    expectSudoError(
      () =>
        handleSudoReport(h.deps, EXCLAVE_ID, reportParams({ requestId: result.requestId, jti })),
      "bad_request",
      "not_consumed",
    );
    expect(getSudoExecution(db, result.operationId)?.reported_at).toBeNull();
  });

  test("an unknown request id is not_found", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    expectSudoError(
      () => handleSudoReport(h.deps, EXCLAVE_ID, reportParams({ requestId: "op_unknown" })),
      "not_found",
      "request",
    );
  });

  test("a foreign exclave's report is not_found (anti-IDOR)", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    insertExclave(db, EXCLAVE_B);
    const h = makeHarness(db);
    const result = (await runRequest(h, EXCLAVE_ID, {}, "idem-report-foreign")) as ApprovedResult;
    expectSudoError(
      () => handleSudoReport(h.deps, EXCLAVE_B, reportParams({ requestId: result.requestId })),
      "not_found",
      "request",
    );
    expect(getSudoExecution(db, result.operationId)?.reported_at).toBeNull();
  });
});

// --- the gate mutations ------------------------------------------------------------------------------

describe("the gate mutations", () => {
  test("disabling the gate revokes the exclave's active sudo.exec operations", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const waiting = (await runRequest(h, EXCLAVE_ID, {}, "idem-disable", [
      OPERATIONS_CAPABILITY,
    ])) as WaitingResult;

    const record = updateExclaveSudoPolicy(h.deps, EXCLAVE_ID, { enabled: false });
    expect(record.sudo?.enabled).toBe(false);

    // The waiting operation is revoked, so a later claim answers terminally.
    expect(operationRow(h, waiting.operationId).status).toBe("revoked");
    // The revoke nudge and the state sync were pushed; the admin record broadcast.
    expect(h.events.map((event) => event.kind)).toEqual(["sudo.revoke", "sudo.state"]);
    expect(h.broadcasts.map((event) => event.type)).toEqual(["exclave.updated"]);
    // The operations plane learned the revocation too.
    expect(
      h.operationEvents.some(
        (event) => event.type === "operation.updated" && event.operation.status === "revoked",
      ),
    ).toBe(true);
  });

  test("the operator revoke pushes the nudge and closes the gate", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const result = revokeExclaveSudo(h.deps, EXCLAVE_ID, true);
    expect(result.pushed).toBe(true);
    expect(result.exclave.sudo?.enabled).toBe(false);
    expect(h.events[0]).toEqual({
      exclaveId: EXCLAVE_ID,
      kind: "sudo.revoke",
      payload: { reason: "operator_revoked", killInFlight: true },
    });
    // The next request is refused: the gate is closed.
    await expectAsyncSudoError(() => runRequest(h), "sudo_disabled", "disabled");
  });

  test("onExclaveRevoked closes the gate and revokes active operations silently", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const waiting = (await runRequest(h, EXCLAVE_ID, {}, "idem-4403", [
      OPERATIONS_CAPABILITY,
    ])) as WaitingResult;

    onExclaveRevoked(h.deps, EXCLAVE_ID);
    expect(getExclaveSudoRow(db, EXCLAVE_ID)?.sudo_enabled).toBe(0);
    expect(operationRow(h, waiting.operationId).status).toBe("revoked");
    // Best-effort state sync only — no admin record broadcast on this path.
    expect(h.events.map((event) => event.kind)).toEqual(["sudo.state"]);
    expect(h.broadcasts).toHaveLength(0);
  });

  test("closing the gate wakes a blocked operations.wait waiter promptly (0.10.7 T18)", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const waiting = (await runRequest(h, EXCLAVE_ID, {}, "idem-wake-close", [
      OPERATIONS_CAPABILITY,
    ])) as WaitingResult;

    // A client blocked in operations.wait on the still-active operation. The
    // waiter registers on the hub synchronously inside the first await, so
    // the gate close below always finds it.
    const started = Date.now();
    const blocked = handleOperationsWait(
      h.operationsDeps,
      EXCLAVE_ID,
      { operationId: waiting.operationId, waitMs: 60_000 },
      60_000,
    );
    updateExclaveSudoPolicy(h.deps, EXCLAVE_ID, { enabled: false });

    // Without the post-commit wake this would hang out the full 60 s slice;
    // the test timeout fails it long before that.
    const snapshot = await blocked;
    expect(Date.now() - started).toBeLessThan(10_000);
    // The woken waiter re-reads the DURABLE post-commit state.
    expect(snapshot.status).toBe("revoked");
    expect(snapshot.operationId).toBe(waiting.operationId);
  }, 15_000);

  test("onExclaveRevoked wakes a blocked operations.wait waiter promptly (0.10.7 T18)", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const waiting = (await runRequest(h, EXCLAVE_ID, {}, "idem-wake-4403", [
      OPERATIONS_CAPABILITY,
    ])) as WaitingResult;

    const started = Date.now();
    const blocked = handleOperationsWait(
      h.operationsDeps,
      EXCLAVE_ID,
      { operationId: waiting.operationId, waitMs: 60_000 },
      60_000,
    );
    onExclaveRevoked(h.deps, EXCLAVE_ID);

    const snapshot = await blocked;
    expect(Date.now() - started).toBeLessThan(10_000);
    expect(snapshot.status).toBe("revoked");
  }, 15_000);

  test("expires_at NULL carries 'no expiry' in the operations plane; the sudo waiting wire fails closed (0.10.7 T18)", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const waiting = (await runRequest(h, EXCLAVE_ID, {}, "idem-null-expiry", [
      OPERATIONS_CAPABILITY,
    ])) as WaitingResult;
    // A legacy/direct-write row with no expiry (createOperation itself always
    // stamps one — this pins the semantics for the row shape the column
    // admits).
    db.query("UPDATE operations SET expires_at = NULL WHERE id = ?").run(waiting.operationId);

    // Operations plane: NULL means "no expiry" — the read path never
    // lazy-expires the row and the snapshot carries expiresAt null.
    const snapshot = handleOperationsGet(h.operationsDeps, EXCLAVE_ID, waiting.operationId);
    expect(snapshot.status).toBe("waiting_human");
    expect(snapshot.expiresAt).toBeNull();

    // Sudo plane: the waiting wire requires a string expiresAt, so the
    // idempotent replay fails closed with operation_expiry_missing rather
    // than answer a waiting branch that misstates the row's lifetime — the
    // same answer the browser/vault adapters give.
    await expectAsyncSudoError(
      () => runRequest(h, EXCLAVE_ID, {}, "idem-null-expiry", [OPERATIONS_CAPABILITY]),
      "server_error",
      "operation_expiry_missing",
    );
  });

  test("re-opening a revoked exclave is refused", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { revokedAt: "2026-01-01T00:00:00.000Z" });
    const h = makeHarness(db);
    expectSudoError(
      () => updateExclaveSudoPolicy(h.deps, EXCLAVE_ID, { enabled: true }),
      "sudo_unavailable",
      "revoked",
    );
  });

  test("bootstrap: enabling without an elevating posture opens the gate (mints stay fail-closed)", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, "ex_no_posture", { sudoEnabled: 0, posture: null });
    const h = makeHarness(db);
    const record = updateExclaveSudoPolicy(h.deps, "ex_no_posture", { enabled: true });
    expect(record.sudo?.enabled).toBe(true);
    expect(isExclaveSudoEnabled(h.deps, "ex_no_posture")).toBe(true);
    expect(isExclaveSudoReady(h.deps, "ex_no_posture")).toBe(false);
  });

  test("the readiness probes read the live gate state", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    insertExclave(db, "ex_off", { sudoEnabled: 0 });
    const h = makeHarness(db);
    expect(isExclaveSudoReady(h.deps, EXCLAVE_ID)).toBe(true);
    expect(isExclaveSudoEnabled(h.deps, EXCLAVE_ID)).toBe(true);
    expect(isExclaveSudoReady(h.deps, "ex_off")).toBe(false);
    expect(isExclaveSudoReady(h.deps, "ex_missing")).toBe(false);
  });
});

// --- the rotation status --------------------------------------------------------------------------------

describe("getSudoRotationStatus", () => {
  test("an exclave pinning the expected kid is upgraded; a stale one is safe to rotate", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    insertExclave(db, "ex_stale", {
      posture: {
        ...LINUX_POSTURE,
        executor: { ...LINUX_POSTURE.executor, pinnedGrantKids: ["oldkid"] },
      },
    });
    // A stale exclave: last_seen_at far outside the rotation window.
    db.query("UPDATE exclaves SET last_seen_at = ? WHERE id = ?").run(
      "2020-01-01T00:00:00.000Z",
      "ex_stale",
    );
    const h = makeHarness(db);
    const status = getSudoRotationStatus(h.deps, PINNED_KID);
    expect(status.safeToRotate).toBe(true);
    const upgraded = status.exclaves.find((entry) => entry.id === EXCLAVE_ID);
    const stale = status.exclaves.find((entry) => entry.id === "ex_stale");
    expect(upgraded?.upgraded).toBe(true);
    expect(stale?.stale).toBe(true);
    expect(stale?.upgraded).toBe(false);
  });

  test("a live exclave on an old kid blocks the rotation", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, "ex_old", {
      posture: {
        ...LINUX_POSTURE,
        executor: { ...LINUX_POSTURE.executor, pinnedGrantKids: ["oldkid"] },
      },
    });
    db.query("UPDATE exclaves SET last_seen_at = ? WHERE id = ?").run(
      new Date().toISOString(),
      "ex_old",
    );
    const h = makeHarness(db);
    expect(getSudoRotationStatus(h.deps, PINNED_KID).safeToRotate).toBe(false);
  });
});

// --- the execd download token -----------------------------------------------------------------------------

describe("handleSudoExecdDownloadToken", () => {
  function stubDist(token: string): ExecdDistribution {
    return {
      async mintDownloadToken(target: string, _opts: { exclaveId: string }) {
        return {
          token,
          target,
          version: "2.0.0",
          sha256: "ab".repeat(32),
          url: "/api/execd/download",
          expiresAt: "2026-01-01T00:10:00.000Z",
        };
      },
    } as unknown as ExecdDistribution;
  }

  test("an unknown exclave is not_found; a disabled gate is sudo_disabled", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, "ex_off", { sudoEnabled: 0 });
    const h = makeHarness(db);
    await expectAsyncSudoError(
      () => handleSudoExecdDownloadToken(h.deps, "ex_missing", {}),
      "not_found",
      "exclave",
    );
    await expectAsyncSudoError(
      () => handleSudoExecdDownloadToken(h.deps, "ex_off", {}),
      "sudo_disabled",
      "disabled",
    );
  });

  test("the mint is bound to the exclave's build target", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const deps: SudoServiceDeps = { ...h.deps, execdDist: stubDist("tok-1") };
    await expectAsyncSudoError(
      () => handleSudoExecdDownloadToken(deps, EXCLAVE_ID, { target: "bun-linux-arm64" }),
      "bad_request",
      "target_mismatch",
    );
    const minted = await handleSudoExecdDownloadToken(deps, EXCLAVE_ID, {});
    expect(minted.token).toBe("tok-1");
    expect(minted.target).toBe("bun-linux-x64");
  });
});
