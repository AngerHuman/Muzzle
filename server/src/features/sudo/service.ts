import type { SudoRotationExclave, SudoRotationStatus } from "@muzzle/protocol/admin";
import { DEFAULT_EXECD_VERSION_ALLOWED, execdVersionSatisfies } from "@muzzle/protocol/execd";
import { OPERATION_LIMITS, OPERATIONS_CAPABILITY } from "@muzzle/protocol/operations";
import {
  canPostureElevate,
  type ExclavePosture,
  type ExclaveSudoState,
  SUDO_REQUEST_LIMITS,
  type SudoExecdDownloadTokenParams,
  type SudoExecdDownloadTokenResult,
  type SudoGrantEnvelope,
  type SudoGrantPayload,
  type SudoPolicy,
  type SudoReportParams,
  type SudoRequestParams,
  type SudoRequestResult,
  type SudoRevokeReason,
} from "@muzzle/protocol/sudo";
import type { BuildTarget } from "@muzzle/protocol/vocabulary";
import { HttpError } from "../../core/errors";
import { parseExclaveSudoState } from "../../core/sudo-state";
import { StaticCapabilityPolicyEvaluator } from "../approvals";
import { type ExclaveRecord, getExclaveRecord, type PresenceSource } from "../exclaves";
import {
  createOperation,
  emitOperationCreated,
  emitOperationUpdated,
  getOperationById,
  type OperationMaterializer,
  type OperationMaterializerContext,
  OperationsError,
} from "../operations";
import { EXECD_BUILD_TARGETS } from "./execd-dist";
import {
  getExclaveSudoRow,
  getSudoExecution,
  getSudoExecutionForExclave,
  getSudoOperationStatus,
  insertSudoExecution,
  listSudoEnabledExclaveRows,
  parseArgsJson,
  recordSudoReport,
  revokeActiveSudoOperations,
  stampSudoExecutionGrant,
  updateSudoPolicy,
} from "./repository";
import {
  type ExclaveSudoRow,
  type NewSudoExecutionRow,
  SudoError,
  type SudoExecutionRow,
  type SudoServiceDeps,
} from "./types";

/**
 * The sudo domain service: the gate verdict, the grant mint and the audit
 * lifecycle (`request` / `report`), composed from `SudoServiceDeps`. It holds
 * no SQL of its own — every read and write goes through `repository.ts` — and
 * no transport imports: pushes leave through the injected `eventPort` and the
 * admin events through the injected sinks.
 *
 * Since 0.10.0 PR 2 the request lifecycle is unified into the `operations`
 * plane: `sudo.request` creates a `sudo.exec` operation (sync `consumed` for
 * the `always` policy, `waiting_human` for the `approve` policy), the human
 * decision happens through the operations admin surface, and the grant is
 * minted either in the creation transaction (sync) or at `operations.claim`
 * time (approval-gated, via `createSudoExecMaterializer`). The signed grant is
 * never persisted — only its `jti` and expiry land in `sudo_executions`.
 *
 * Policies: `always` (auto-approve, sync mint) and `approve` (the unified
 * human approval queue) are open; `lease` is refused with the stable
 * `policy_not_supported` reason.
 */

/**
 * The gate state of one exclave, decoded from its `exclaves` row: the
 * `ExclaveSudoState` wire projection. v2 is allow-all — there is no bin
 * scope to decode or flag anymore.
 */
export type SudoGateState = ExclaveSudoState;

/**
 * One structured server-side log line for the sudo domain: the gate was
 * previously silent about mints, refusals and failed pushes. Fields are JSON
 * so the line stays greppable and never interpolates raw user text into the
 * message part. Never carries grant material.
 */
function warnSudo(event: string, fields: Record<string, unknown>): void {
  console.warn(`[sudo] ${event} ${JSON.stringify(fields)}`);
}

/**
 * Decodes the sudo-gate columns of an `exclaves` row through the shared
 * `core/sudo-state` decoder. Nothing here throws: an unknown policy falls
 * back to `always` (the default), and an absent or malformed posture
 * reads as `null` — the fail-closed shape of "no sudo yet".
 */
export function parseSudoGateState(row: ExclaveSudoRow): SudoGateState {
  return parseExclaveSudoState({
    enabled: row.sudo_enabled,
    policy: row.sudo_policy,
    leaseExpiresAt: row.sudo_lease_expires_at,
    postureJson: row.last_posture_json,
    postureAt: row.last_posture_at,
  });
}

/**
 * The gate verdict, in order: posture first (the exclave must have attested
 * and the executor must be able to elevate), then the operator switch.
 * v2 is an allow-all mediated channel: once the gate is open, every command
 * is allowed — the audit trail and the host's execd hardening carry the
 * risk, not a server-side bin list. Every failure is a `SudoError` with a
 * machine `reason`; returning normally means the command is allowed.
 */
export function evaluateSudoGate(state: SudoGateState): void {
  const posture = state.posture;
  if (posture === null) {
    throw new SudoError("sudo_unavailable", "no posture", { reason: "no_posture" });
  }
  if (posture.os !== "linux") {
    throw new SudoError("sudo_unavailable", "unsupported os", { reason: "unsupported_os" });
  }
  if (!canPostureElevate(posture)) {
    throw new SudoError("sudo_unavailable", "executor unavailable", {
      reason: "executor_unavailable",
    });
  }
  // The exclave reports the execd version range it accepts; an installed
  // executor outside that range is blocked here (the console shows it as
  // "outdated" with the manual update command). Absent field (older binary)
  // reads as "*" and blocks nothing.
  if (posture.executor.version !== null) {
    const allowed = posture.execdVersionAllowed ?? DEFAULT_EXECD_VERSION_ALLOWED;
    if (!execdVersionSatisfies(posture.executor.version, allowed)) {
      throw new SudoError(
        "sudo_unavailable",
        `executor version ${posture.executor.version} is outside execdVersionAllowed ${allowed}`,
        {
          reason: "executor_version_not_allowed",
          version: posture.executor.version,
          execdVersionAllowed: allowed,
        },
      );
    }
  }
  if (!state.enabled) {
    throw new SudoError("sudo_disabled", "sudo disabled", { reason: "disabled" });
  }
}

/**
 * One refusal for every identity comparison of `assertPostureMatchesIdentity`
 * below: `sudo_unavailable` (409 over REST), the `posture_mismatch` machine
 * reason and the attested `field` that disagreed. No value is echoed — the
 * field alone is what an operator needs to tell a stale posture from a buggy
 * agent, and the request's own ids are already in the audit trail.
 */
function postureMismatch(field: "hostId" | "callerUid" | "agentUid"): SudoError {
  return new SudoError("sudo_unavailable", `the attested posture does not confirm ${field}.`, {
    reason: "posture_mismatch",
    field,
  });
}

/**
 * The posture-vs-request identity gate: a grant asserts `hostId`/`callerUid`
 * from the request, so the attested posture has to confirm both before the Hub
 * signs anything. `executor.hostId` and `executor.callerUid` come from execd's
 * probe (the caller uid is the socket's `SO_PEERCRED`), and `agentUid` is the
 * agent's own `getuid()`; a disagreement means the request carries an identity
 * no local party attested — a stale posture after a host/uid change, or an
 * agent inflating its claim.
 *
 * The identity is read from the request params at `sudo.request` time and from
 * the stored `sudo_executions` execution context at claim time (the TOCTOU
 * re-check) — the same comparison either way. A null `agentUid` fails closed,
 * like the null `executor.hostId`/`callerUid` that `canPostureElevate` already
 * refuses.
 */
function assertPostureMatchesIdentity(
  posture: ExclavePosture | null,
  identity: { hostId: string; callerUid: number },
): asserts posture is ExclavePosture {
  if (posture === null) {
    throw new SudoError("sudo_unavailable", "no posture", { reason: "no_posture" });
  }
  if (posture.executor.hostId !== identity.hostId) {
    throw postureMismatch("hostId");
  }
  if (posture.executor.callerUid !== identity.callerUid) {
    throw postureMismatch("callerUid");
  }
  if (posture.agentUid === null || posture.agentUid !== identity.callerUid) {
    throw postureMismatch("agentUid");
  }
}

/**
 * The executor pins the grant-signing kids it accepts, so mint only when the
 * active kid is among them: after a rotation a stale posture would otherwise
 * buy grants the executor refuses as an unknown kid — the refusal is named
 * here, not masked as a bad signature downstream. Checked both at request time
 * and again at claim time (the rotation may land in between).
 */
function assertActiveKidPinned(deps: SudoServiceDeps, posture: ExclavePosture): void {
  if (!posture.executor.pinnedGrantKids.includes(deps.signer.active.kid)) {
    throw new SudoError("sudo_unavailable", "executor does not pin the active grant signing kid.", {
      reason: "kid_not_pinned",
    });
  }
}

// --- the execution context + grant mint -------------------------------------------------

/**
 * The execution context of one sudo run — the params at request time, the
 * stored `sudo_executions` row at claim time. Everything the grant signs and
 * the audit row carries, and nothing more.
 */
interface SudoExecContext {
  hostId: string;
  callerUid: number;
  command: string;
  execPath: string;
  binarySha256: string;
  args: string[];
  cwd: string;
  reason: string;
  timeoutMs: number;
}

/** The execution context of a validated `sudo.request` (timeout already clamped). */
function requestContextOf(params: SudoRequestParams, timeoutMs: number): SudoExecContext {
  return {
    hostId: params.hostId,
    callerUid: params.callerUid,
    command: params.command,
    execPath: params.execPath,
    binarySha256: params.binarySha256,
    args: params.args ?? [],
    cwd: params.cwd,
    reason: params.reason,
    timeoutMs,
  };
}

/** The execution context stored on one `sudo_executions` row. */
function executionContextOf(row: SudoExecutionRow): SudoExecContext {
  return {
    hostId: row.host_id,
    callerUid: row.caller_uid,
    command: row.command,
    execPath: row.exec_path,
    binarySha256: row.binary_sha256,
    args: parseArgsJson(row.args_json),
    cwd: row.cwd,
    reason: row.reason,
    timeoutMs: row.timeout_ms,
  };
}

/** The `sudo_executions` insert shape born with its operation. */
function newExecutionRow(
  operationId: string,
  ctx: SudoExecContext,
  jti: string | null,
  grantExpiresAt: string | null,
): NewSudoExecutionRow {
  return {
    operationId,
    hostId: ctx.hostId,
    callerUid: ctx.callerUid,
    // Legacy column, kept nullable: v2 signs no profile.
    profile: null,
    command: ctx.command,
    execPath: ctx.execPath,
    binarySha256: ctx.binarySha256,
    args: ctx.args,
    cwd: ctx.cwd,
    reason: ctx.reason,
    timeoutMs: ctx.timeoutMs,
    jti,
    grantExpiresAt,
  };
}

/** A freshly minted grant: the envelope (wire only), its `jti` and its expiry. */
interface MintedGrant {
  envelope: SudoGrantEnvelope;
  jti: string;
  grantExpiresAt: string;
}

/**
 * Mints one one-shot grant for the execution context: a fresh `jti`, the
 * prepared spec signed as-is (execPath, binarySha256, argv, cwd, the root
 * target, the timeout/output ceilings and the host/caller identity), and the
 * expiry. `requestId` carries the Hub-generated operation id (the field name
 * is kept for execd compatibility). The envelope is returned to the caller
 * and NEVER persisted — only `jti` + `grantExpiresAt` are written to
 * `sudo_executions`.
 */
function mintGrant(
  deps: SudoServiceDeps,
  requestId: string,
  exclaveId: string,
  ctx: SudoExecContext,
): MintedGrant {
  const iat = Math.floor(Date.now() / 1000);
  const exp = iat + deps.config.sudoGrantTtlSec;
  const jti = crypto.randomUUID();
  const payload: SudoGrantPayload = {
    v: 1,
    kid: deps.signer.active.kid,
    alg: deps.signer.active.alg,
    jti,
    requestId,
    exclaveId,
    hostId: ctx.hostId,
    callerUid: ctx.callerUid,
    execPath: ctx.execPath,
    binarySha256: ctx.binarySha256,
    argv: ctx.args,
    cwd: ctx.cwd,
    runAsUid: 0,
    runAsGid: 0,
    timeoutMs: ctx.timeoutMs,
    maxOutputBytes: SUDO_REQUEST_LIMITS.maxOutputBytes,
    iat,
    exp,
  };
  const envelope = deps.signer.signGrant(payload);
  return { envelope, jti, grantExpiresAt: new Date(exp * 1000).toISOString() };
}

// --- the operation metadata -----------------------------------------------------------------

/** The stateless 0.10.0 policy evaluator (no scoring; see features/approvals). */
const STATIC_POLICY_EVALUATOR = new StaticCapabilityPolicyEvaluator();

/**
 * The human summary of one sudo request, bounded to the operations summary
 * cap (the wire limits alone — command up to 1024 chars — could exceed it).
 */
function sudoRequestSummary(ctx: SudoExecContext): string {
  const summary = `Run ${ctx.command} as root on ${ctx.hostId} (uid ${ctx.callerUid})`;
  return summary.length <= OPERATION_LIMITS.maxSummaryLength
    ? summary
    : `${summary.slice(0, OPERATION_LIMITS.maxSummaryLength - 1)}…`;
}

/**
 * The sanitized non-secret metadata stored on the operation and echoed into
 * the approval queue: never the argv (the bounded admin projection reads its
 * count and preview from the `sudo_executions` row), never the grant.
 */
function sudoRequestDetails(ctx: SudoExecContext): Record<string, unknown> {
  return {
    command: ctx.command,
    execPath: ctx.execPath,
    binarySha256: ctx.binarySha256,
    hostId: ctx.hostId,
    callerUid: ctx.callerUid,
    argsCount: ctx.args.length,
    cwd: ctx.cwd,
    reason: ctx.reason,
    timeoutMs: ctx.timeoutMs,
  };
}

// --- sudo.request ----------------------------------------------------------------------------

/**
 * `sudo.request`: the gate verdict, then the capability policy decision on
 * top of the unified operations plane.
 *
 * The gate verdict also pins the identity the grant will claim: the attested
 * posture must confirm the request's `hostId`, `callerUid` and `agentUid`
 * (`posture_mismatch`) before any operation is created or grant signed, and
 * the executor must pin the active signing kid.
 *
 * The policy decision (features/approvals) then picks the path:
 *
 * - `allow` (policy `always`) — the SYNC path: ONE transaction creates the
 *   `sudo.exec` operation (born `consumed`, `decision_actor = "policy:always"`)
 *   and its `sudo_executions` row; the grant is signed inside the same
 *   transaction (the operation id is Hub-generated inside `createOperation`,
 *   so the `afterInsert` hook is the earliest point that knows it) and rides
 *   only the wire response. `operation.created` AND `operation.updated` are
 *   emitted after the commit so the console's live view refreshes. A same-key
 *   replay after `consumed` answers `operation_already_consumed` from the
 *   operations idempotency matrix — never a re-mint; a same-key replay of an
 *   operation still ACTIVE under a previous `approve` decision (waiting_human
 *   or ready) answers the waiting branch with the row's current expiry and
 *   summary, driving the client to `operations.wait` / `operations.claim`
 *   instead of a `grant_not_minted` server_error.
 * - `require_approval` (policy `approve`) — the approval-gated path: old
 *   clients (HELLO capabilities without `operations.v1`) are refused FIRST
 *   with `approval_required_upgrade_client` (fail closed — they could never
 *   claim the operation); otherwise a `waiting_human` operation is created
 *   and the grant is minted only at `operations.claim` time.
 * - `deny` (policy `lease`) — refused with the stable `policy_not_supported`
 *   wire reason.
 *
 * Idempotency is `(exclaveId, idempotencyKey ?? params.requestId)` and lives
 * entirely in `createOperation`: the legacy `requestId` is only ever a key,
 * never an `operations.id`, and is excluded from the hashed request payload so
 * a retry hashes identically no matter which field carried the key.
 */
export async function handleSudoRequest(
  deps: SudoServiceDeps,
  exclaveId: string,
  sessionId: string | null,
  params: SudoRequestParams,
  idempotencyKey: string | null,
  helloCapabilities?: readonly string[],
): Promise<SudoRequestResult> {
  const exclaveRow = getExclaveSudoRow(deps.db, exclaveId);
  if (exclaveRow === undefined) {
    throw new SudoError("not_found", `unknown exclave "${exclaveId}".`, {
      reason: "exclave",
      exclaveId,
    });
  }

  // Revocation outranks the gate: a 4403 should have torn this tunnel down
  // already, but a stale in-flight connection must never mint a new grant.
  if (exclaveRow.revoked_at !== null) {
    throw new SudoError("sudo_unavailable", "exclave revoked", {
      reason: "revoked",
      exclaveId,
    });
  }
  const gateState = parseSudoGateState(exclaveRow);
  try {
    evaluateSudoGate(gateState);
    // The attested posture must confirm the host/uid the request claims before
    // any operation is created or grant signed.
    const posture = gateState.posture;
    assertPostureMatchesIdentity(posture, {
      hostId: params.hostId,
      callerUid: params.callerUid,
    });
    assertActiveKidPinned(deps, posture);
  } catch (error) {
    // Every gate refusal is logged with its machine reason; a refusal that
    // names the conflicting identity field carries it too, so an operator can
    // tell a stale posture from a buggy agent without the wire frame.
    if (error instanceof SudoError) {
      const field = error.details?.field;
      warnSudo("gate refused", {
        exclaveId,
        reason: error.details?.reason ?? error.code,
        command: params.command,
        ...(typeof field === "string" ? { field } : {}),
      });
    }
    throw error;
  }

  // Validation already clamps `timeoutMs`; the clamp here keeps the grant
  // inside the wire bounds even if a future caller skips validation.
  const timeoutMs = Math.min(
    Math.max(
      params.timeoutMs ?? deps.config.sudoDefaultTimeoutMs,
      SUDO_REQUEST_LIMITS.minTimeoutMs,
    ),
    SUDO_REQUEST_LIMITS.maxTimeoutMs,
  );
  const ctx = requestContextOf(params, timeoutMs);
  // The frame key wins; a legacy `requestId` without one is ONLY an
  // idempotency key, never an operations id (ids are Hub-generated).
  const idemKey = idempotencyKey ?? params.requestId ?? null;
  // The canonical payload the idempotency hash runs over — the legacy
  // `requestId` is deliberately EXCLUDED, so a retry hashes identically no
  // matter which field carried the key.
  const requestPayload = {
    command: ctx.command,
    execPath: ctx.execPath,
    binarySha256: ctx.binarySha256,
    hostId: ctx.hostId,
    callerUid: ctx.callerUid,
    args: ctx.args,
    cwd: ctx.cwd,
    reason: ctx.reason,
    timeoutMs: ctx.timeoutMs,
  };
  const summary = sudoRequestSummary(ctx);
  const details = sudoRequestDetails(ctx);

  // The evaluator is injected (PR 2 review nit) so a future risk-scoring
  // evaluator replaces the static one at the composition root; deps that
  // omit it (tests) fall back to the static 0.10.0 evaluator.
  const decision = (deps.policyEvaluator ?? STATIC_POLICY_EVALUATOR).evaluate({
    kind: "sudo.exec",
    exclaveId,
    sudoPolicy: gateState.policy,
    summary,
    details,
  });

  if (decision.decision === "deny") {
    // `lease` (and any future refusal): the stable wire reason rides details.
    throw new SudoError("bad_request", decision.message, { reason: decision.code });
  }

  if (decision.decision === "require_approval") {
    // Fail closed for old clients FIRST: without operations.v1 the caller
    // could never claim the operation, so no row is parked for it.
    if (!(helloCapabilities ?? []).includes(OPERATIONS_CAPABILITY)) {
      throw new SudoError(
        "approval_required_upgrade_client",
        "This exclave's sudo policy requires human approval, which needs a client advertising the operations.v1 capability.",
        { reason: "operations_capability_missing", exclaveId },
      );
    }
    const outcome = createOperation(deps.operations, {
      exclaveId,
      sessionId,
      kind: "sudo.exec",
      requiresApproval: true,
      idempotencyKey: idemKey,
      requestPayload,
      summary: decision.summary,
      details: decision.details,
      policyMeta: decision.policyMeta ?? null,
      afterInsert: (row) => {
        // The execution context is born with the operation, in the same
        // transaction; the grant telemetry stays null until the claim mint.
        insertSudoExecution(deps.db, newExecutionRow(row.id, ctx, null, null));
      },
    });
    const row = outcome.operation;
    if (outcome.created) {
      // After the creation transaction committed (the projection row is
      // durable, so the bounded admin projection can read it).
      emitOperationCreated(deps.operations, row);
    }
    // 0.10.7 T18 — NULL expires_at semantics, aligned with the operations
    // plane: there NULL carries "no expiry" (the row never lazy-expires,
    // never sweeps, still counts toward the active limits and stays
    // claimable — the `expires_at IS NULL OR expires_at > ?` guards in
    // operations/repository.ts). createOperation stamps expires_at on every
    // row, so this branch is defense-in-depth; the sudo waiting wire
    // requires a string expiresAt (the browser/vault adapters answer the
    // same operation_expiry_missing), so a no-expiry row fails closed here
    // rather than answer a waiting branch that misstates its lifetime.
    if (row.expires_at === null) {
      throw new SudoError("server_error", "The created operation carries no expiry.", {
        reason: "operation_expiry_missing",
        operationId: row.id,
      });
    }
    // An idempotent replay of an approval-gated request answers the same
    // waiting branch with the row's CURRENT expiry — when the operation has
    // meanwhile moved to `ready`, this answer drives the client straight to
    // `operations.claim`, which is where the grant is minted.
    return {
      status: "waiting_human",
      operationId: row.id,
      expiresAt: row.expires_at,
      summary: row.summary,
    };
  }

  // allow (policy `always`): the SYNC path — one transaction creates the
  // operation (born `consumed`) and its `sudo_executions` row; the grant is
  // signed inside the same transaction and rides ONLY the wire response. The
  // holder object carries the mint out of the `afterInsert` closure (a plain
  // captured `let` would not narrow after the call).
  const minted: { grant: MintedGrant | null } = { grant: null };
  const outcome = createOperation(deps.operations, {
    exclaveId,
    sessionId,
    kind: "sudo.exec",
    requiresApproval: false,
    initialStatus: "consumed",
    decisionActor: "policy:always",
    idempotencyKey: idemKey,
    requestPayload,
    summary,
    details,
    policyMeta: decision.policyMeta ?? null,
    afterInsert: (row) => {
      const grant = mintGrant(deps, row.id, exclaveId, ctx);
      minted.grant = grant;
      insertSudoExecution(deps.db, newExecutionRow(row.id, ctx, grant.jti, grant.grantExpiresAt));
    },
  });
  const operation = outcome.operation;
  if (!outcome.created) {
    // Idempotent replay of an ACTIVE operation created under a different
    // policy decision (e.g. born `waiting_human` under `approve`, the policy
    // meanwhile flipped to `always`): `afterInsert` never ran, so no grant
    // exists here — and an approval-gated grant is minted only at
    // `operations.claim` anyway. Answer the same waiting branch the
    // require_approval path gives, with the row's CURRENT expiry and
    // summary: a `waiting_human` row keeps the client waiting, a `ready`
    // row drives it straight to `operations.claim`, where the grant is
    // minted under the claim-time TOCTOU re-checks. Terminal rows never
    // reach here — createOperation answered `operation_already_consumed` /
    // `operation_already_terminal`, never a re-mint.
    // 0.10.7 T18 — same aligned NULL semantics as the require_approval
    // branch above: the operations plane reads NULL expires_at as "no
    // expiry" (never lazy-expires, still claimable), while this waiting
    // wire requires a string expiresAt — so the replay fails closed with
    // operation_expiry_missing instead of answering a waiting branch that
    // misstates the row's lifetime (the browser/vault adapters agree).
    if (operation.expires_at === null) {
      throw new SudoError("server_error", "The existing operation carries no expiry.", {
        reason: "operation_expiry_missing",
        operationId: operation.id,
      });
    }
    return {
      status: "waiting_human",
      operationId: operation.id,
      expiresAt: operation.expires_at,
      summary: operation.summary,
    };
  }
  const grant = minted.grant;
  if (grant === null) {
    // Unreachable: a successful createOperation ran afterInsert exactly once.
    throw new SudoError("server_error", "The grant was not minted.", {
      reason: "grant_not_minted",
    });
  }
  // Both events fire AFTER the creation transaction committed: the console
  // re-reads over REST, and the live LogsPage refresh needs the pair.
  emitOperationCreated(deps.operations, operation);
  emitOperationUpdated(deps.operations, operation);
  // The mint is the security-relevant event of this feature: one structured
  // line per grant (never the grant material itself).
  warnSudo("grant minted", {
    exclaveId,
    operationId: operation.id,
    jti: grant.jti,
    kid: deps.signer.active.kid,
  });

  return {
    status: "approved",
    operationId: operation.id,
    requestId: operation.id,
    grant: grant.envelope,
    timeoutMs,
    grantExpiresAt: grant.grantExpiresAt,
  };
}

// --- sudo.report ------------------------------------------------------------------------------

/**
 * `sudo.report`: the audit half of the lifecycle. The telemetry lands on the
 * `sudo_executions` row of the operation the report names (`requestId` IS the
 * operation id), scoped to the calling exclave through the operations row —
 * an unknown OR foreign id answers the same `not_found`. One report per
 * operation (`already_reported` afterwards — the repository's
 * `reported_at IS NULL` stamp is the atomic guard, the pre-check the friendly
 * error). 0.10.4 T12: the echoed `jti` is REQUIRED and must match the stored
 * grant exactly, and the operation must be `consumed` — a report that proves
 * no grant possession stamps nothing.
 */
export function handleSudoReport(
  deps: SudoServiceDeps,
  exclaveId: string,
  report: SudoReportParams,
): void {
  const row = getSudoExecutionForExclave(deps.db, exclaveId, report.requestId);
  if (row === undefined) {
    throw new SudoError("not_found", `unknown sudo request "${report.requestId}".`, {
      reason: "request",
      requestId: report.requestId,
    });
  }
  if (row.reported_at !== null) {
    throw new SudoError("bad_request", "already reported", {
      reason: "already_reported",
      requestId: report.requestId,
    });
  }
  // 0.10.4 T12: the report must prove grant possession — the STORED jti is
  // non-null and matches the echoed one EXACTLY (a report that omits or
  // guesses the grant id is refused; the repository's `jti = ?` scope never
  // matches a NULL column either), and the operation must be consumed (the
  // grant was actually used, not merely minted).
  if (row.jti === null || row.jti !== report.jti) {
    throw new SudoError("bad_request", "jti mismatch", {
      reason: "jti_mismatch",
      requestId: report.requestId,
    });
  }
  if (getSudoOperationStatus(deps.db, exclaveId, report.requestId) !== "consumed") {
    throw new SudoError("bad_request", "operation is not consumed", {
      reason: "not_consumed",
      requestId: report.requestId,
    });
  }

  const changed = recordSudoReport(
    deps.db,
    exclaveId,
    report.requestId,
    report.jti,
    {
      exitCode: report.exitCode,
      signal: report.signal ?? null,
      durationMs: report.durationMs,
      stdoutBytes: report.stdoutBytes,
      stderrBytes: report.stderrBytes,
      truncated: report.truncated,
      outputSha256: report.outputSha256,
    },
    new Date().toISOString(),
  );
  // The pre-checks above read the row; only the stamping UPDATE is atomic. A
  // zero-change write here is the lost race against a concurrent report.
  if (changed === 0) {
    throw new SudoError("bad_request", "already reported", {
      reason: "already_reported",
      requestId: report.requestId,
    });
  }
}

// --- the operations.claim materializer (approval-gated path) -----------------------------------

/**
 * The pre-consume failure of the sudo claim: an `OperationsError` with the
 * stable `operation_failed` code, which the operations service answers by
 * transitioning the row `ready → failed` atomically. A module-level
 * declaration (not a captured arrow) so control-flow narrowing applies at
 * every call site.
 */
function failOperation(operationId: string, message: string, reason: string): never {
  throw new OperationsError("operation_failed", message, { operationId, reason });
}

/**
 * The `sudo.exec` claim materializer (0.10.0 PR 2): registers with the
 * operations `OperationMaterializerRegistry` so `operations.claim` can mint
 * the grant of an approved sudo operation without the operations service
 * knowing any sudo business.
 *
 * Two phases, per the operations claim contract:
 *
 * 1. `beforeConsume` — the TOCTOU re-check, run BEFORE the atomic consume:
 *    the exclave row is re-read (it may have been revoked or its gate closed
 *    since the request), the gate verdict is re-evaluated, the attested
 *    posture must still confirm the STORED execution context's identity, and
 *    the executor must still pin the active signing kid. Any failure throws
 *    `OperationsError("operation_failed", …, { reason })` — the operations
 *    service transitions the row `ready → failed` atomically and answers
 *    `operation_failed`; the operation is never consumed on a closed gate.
 * 2. `materialize` — run AFTER the atomic consume: mints a FRESH `jti`, signs
 *    the grant (`payload.requestId` = the operation id), stamps `jti` +
 *    `grant_expires_at` onto the `sudo_executions` row and returns the claim
 *    result. A failure here never reverts `consumed` — the service stamps the
 *    error onto the row and answers `operation_failed`.
 *
 * 0.10.7 T18 — claim-side stamp atomicity: the stamp is a single UPDATE
 * statement (jti + grant_expires_at together, one-shot guarded by
 * `jti IS NULL` — see stampSudoExecutionGrant), so the write itself is
 * already atomic. A fully atomic claim+stamp is deliberately NOT attempted:
 * the consume is owned by the operations service and this phase runs
 * post-consume under the two-phase contract above — folding the stamp into
 * the consume transaction would make a stamp failure revert `consumed`,
 * violating the contract. The mint (signing) stays in memory between the
 * read and the stamp; nothing else writes the row in between (the claim is
 * one-shot, so only one materialize ever runs for an operation).
 */
export function createSudoExecMaterializer(deps: SudoServiceDeps): OperationMaterializer {
  return {
    kind: "sudo.exec",

    async beforeConsume(ctx: OperationMaterializerContext): Promise<void> {
      const operationId = ctx.operation.id;
      // TOCTOU re-read of the exclave row: the gate may have closed, the
      // exclave revoked or the posture rotated since the request was made.
      const exclaveRow = getExclaveSudoRow(deps.db, ctx.exclaveId);
      if (exclaveRow === undefined) {
        failOperation(operationId, `unknown exclave "${ctx.exclaveId}".`, "exclave");
      }
      if (exclaveRow.revoked_at !== null) {
        failOperation(operationId, "exclave revoked", "revoked");
      }
      const execution = getSudoExecution(deps.db, operationId);
      if (execution === undefined) {
        failOperation(operationId, "The sudo execution context is missing.", "execution_missing");
      }
      const gateState = parseSudoGateState(exclaveRow);
      try {
        evaluateSudoGate(gateState);
        // The posture must still confirm the identity the operation was
        // created with — read from the stored execution context, not from any
        // claim-time input.
        const posture = gateState.posture;
        assertPostureMatchesIdentity(posture, {
          hostId: execution.host_id,
          callerUid: execution.caller_uid,
        });
        assertActiveKidPinned(deps, posture);
      } catch (error) {
        if (error instanceof SudoError) {
          const reason =
            typeof error.details?.reason === "string" ? error.details.reason : error.code;
          failOperation(operationId, error.message, reason);
        }
        throw error;
      }
    },

    async materialize(ctx: OperationMaterializerContext): Promise<Record<string, unknown>> {
      const operationId = ctx.operation.id;
      const execution = getSudoExecution(deps.db, operationId);
      if (execution === undefined) {
        throw new OperationsError("operation_failed", "The sudo execution context is missing.", {
          operationId,
          reason: "execution_missing",
        });
      }
      // Post-consume: a FRESH jti, signed now — never the request-time mint
      // (an approval-gated operation has no request-time grant at all).
      const grant = mintGrant(deps, operationId, ctx.exclaveId, executionContextOf(execution));
      const stamped = stampSudoExecutionGrant(
        deps.db,
        operationId,
        grant.jti,
        grant.grantExpiresAt,
      );
      if (stamped !== 1) {
        throw new OperationsError(
          "operation_failed",
          "The sudo execution row disappeared before the grant was stamped.",
          { operationId, reason: "execution_missing" },
        );
      }
      warnSudo("grant minted", {
        exclaveId: ctx.exclaveId,
        operationId,
        jti: grant.jti,
        kid: deps.signer.active.kid,
      });
      return {
        requestId: operationId,
        grant: grant.envelope,
        timeoutMs: execution.timeout_ms,
        grantExpiresAt: grant.grantExpiresAt,
      };
    },
  };
}

// --- the installer's one-shot download token mint ------------------------------------------------

/**
 * `sudo.execdDownloadToken`: the installer's one-shot mint. The mTLS
 * certificate already named the exclave (unknown/revoked never reach this
 * handler); only the gate state and target binding remain. The token is
 * bound to exclave+target, single-use, short-lived; the audit line
 * deliberately never carries it.
 */
export async function handleSudoExecdDownloadToken(
  deps: SudoServiceDeps,
  exclaveId: string,
  params: SudoExecdDownloadTokenParams,
): Promise<SudoExecdDownloadTokenResult> {
  const row = requireSudoGateRow(deps, exclaveId);
  // Revocation outranks everything: a token minted a second ago must not survive the revoke.
  if (row.revoked_at !== null) {
    throw new SudoError("sudo_unavailable", "exclave revoked", {
      reason: "revoked",
      exclaveId,
    });
  }
  if (row.sudo_enabled !== 1) {
    throw new SudoError("sudo_disabled", "sudo disabled", {
      reason: "disabled",
      exclaveId,
    });
  }
  // Bound to the exclave's own build target: absent defaults to it, present must match.
  const target = params.target ?? row.target;
  if (target !== row.target) {
    throw new SudoError("bad_request", "target does not match the exclave's build target.", {
      reason: "target_mismatch",
      exclaveId,
    });
  }
  if (!EXECD_BUILD_TARGETS.includes(target as BuildTarget)) {
    throw unsupportedTargetError(exclaveId, { target });
  }
  const execdDist = deps.execdDist;
  if (execdDist === undefined) {
    throw new SudoError("server_error", "execd distribution is not wired.", {
      reason: "execd_dist_missing",
    });
  }
  let minted: SudoExecdDownloadTokenResult;
  try {
    minted = await execdDist.mintDownloadToken(target, { exclaveId });
  } catch (error) {
    // A release-resolution failure (GitHub unreachable) is an unavailable download, not a defect.
    if (error instanceof HttpError) {
      throw new SudoError("sudo_unavailable", error.message, {
        reason: "download_unavailable",
        exclaveId,
      });
    }
    throw error;
  }
  // Structured audit line — deliberately WITHOUT the token.
  warnSudo("execd download token minted", {
    exclaveId,
    target: minted.target,
    version: minted.version,
    expiresAt: minted.expiresAt,
  });
  return minted;
}

/**
 * Whether one exclave may use sudo right now: the gate enabled, the exclave
 * not revoked, and a posture that can actually elevate. The hub's
 * `Ready.sudoEnabled` resolves through this, so it stays pure — no minting,
 * no writes.
 */
export function isExclaveSudoReady(deps: SudoServiceDeps, exclaveId: string): boolean {
  const row = getExclaveSudoRow(deps.db, exclaveId);
  if (row === undefined || row.sudo_enabled !== 1 || row.revoked_at !== null) return false;
  const posture = parseSudoGateState(row).posture;
  return posture !== null && canPostureElevate(posture);
}

/**
 * Defense-in-depth token check at validate/consume time: row exists, not
 * revoked, gate enabled — deliberately NOT elevatable-posture readiness
 * (the installer mints BEFORE execd is installed; docs/design/sudo-gate.md).
 */
export function isExclaveSudoEnabled(deps: SudoServiceDeps, exclaveId: string): boolean {
  const row = getExclaveSudoRow(deps.db, exclaveId);
  return row !== undefined && row.revoked_at === null && row.sudo_enabled === 1;
}

// --- the gate mutations ---------------------------------------------------------------------------

/**
 * The outcome of a gate-closing mutation: the refreshed admin record and
 * whether the `sudo.revoke` nudge actually reached a live exclave socket
 * (`sendEvent` answers `null` without one — an honest `pushed: false`).
 */
interface GateCloseOutcome {
  record: ExclaveRecord;
  pushed: boolean;
}

/**
 * Emits the post-commit `operation.updated` events of a gate-close cascade:
 * the admin plane learns each revoked operation after the transaction
 * committed (eventing never breaks the cascade — the emit helpers swallow
 * sink failures).
 */
function emitRevokedOperations(deps: SudoServiceDeps, operationIds: string[]): void {
  for (const id of operationIds) {
    const row = getOperationById(deps.db, id);
    if (row !== undefined) emitOperationUpdated(deps.operations, row);
  }
}

/**
 * The operator/policy half of the gate lifecycle: every mutation that closes
 * the gate runs the same pair — policy write, active-operation revoke — on one
 * caller clock, then pushes the `sudo.revoke` nudge, the final `sudo.state`
 * and broadcasts the refreshed admin record.
 *
 * Since 0.10.0 PR 2 there is no grant scrub anymore (grants are never
 * stored): the close pair is the policy write plus the revocation of the
 * exclave's still-active `sudo.exec` operations, so a later claim answers the
 * deterministic terminal error instead of minting on a closed gate.
 */
function closeGateAndBroadcast(
  deps: SudoServiceDeps,
  exclaveId: string,
  patch: { enabled?: boolean; policy?: SudoPolicy },
  revoke: { reason: SudoRevokeReason; killInFlight: boolean } | null,
  nowIso: string,
  presence: PresenceSource | undefined,
): GateCloseOutcome {
  // Crash-consistency: a half-done revoke would leave an enabled-looking row
  // with live operations. The two writes share one transaction; the push
  // stays outside it (it is not transactional).
  let revokedOperationIds: string[] = [];
  deps.db.transaction(() => {
    updateSudoPolicy(deps.db, exclaveId, patch);
    if (revoke !== null) {
      revokedOperationIds = revokeActiveSudoOperations(deps.db, exclaveId, nowIso);
    }
  })();
  // Post-commit wake (0.10.7 T18): the revoked rows are durable now, so a
  // woken operations.wait waiter re-reads the revoked state instead of
  // hanging out its full wait slice — the same post-commit pattern as
  // operations.revokeExclaveOperations. The admin events follow the wake.
  deps.operations.hub.notifyAll(revokedOperationIds);
  emitRevokedOperations(deps, revokedOperationIds);
  let pushed = false;
  if (revoke !== null) {
    pushed =
      deps.eventPort.sendEvent(exclaveId, "sudo.revoke", {
        reason: revoke.reason,
        killInFlight: revoke.killInFlight,
      }) !== null;
    if (!pushed) {
      // An offline exclave answers pushed:false honestly; the log says the
      // nudge was NOT delivered.
      warnSudo("revoke nudge not pushed", { exclaveId, reason: revoke.reason });
    }
  }

  const record = getExclaveRecord(deps.db, exclaveId, presence);
  if (record === undefined) {
    throw new SudoError("not_found", `unknown exclave "${exclaveId}".`, {
      reason: "exclave",
      exclaveId,
    });
  }
  // The live session learns the gate's final state through the event plane:
  // `Ready.sudoEnabled` is fixed at handshake time, so without this push a
  // PATCH would only take effect on the next connect. Sent after the revoke
  // nudge so a client that sees `sudo.revoke` first also sees the closed
  // state; `sendEvent` answers `null` without a live socket — an honest
  // no-op, never an error.
  deps.eventPort.sendEvent(exclaveId, "sudo.state", {
    enabled: record.sudo?.enabled ?? false,
  });
  deps.adminEvents.broadcast({ type: "exclave.updated", exclave: record });
  return { record, pushed };
}

/** The shared `unsupported_target` refusal: no execd artifact exists for the target/os. */
function unsupportedTargetError(
  exclaveId: string,
  extra: { target?: string; os?: string },
): SudoError {
  return new SudoError("sudo_unavailable", "unsupported target", {
    reason: "unsupported_target",
    exclaveId,
    ...extra,
  });
}

/** The exclave row a gate mutation pre-checks; unknown ids are 404, not silent no-ops. */
function requireSudoGateRow(deps: SudoServiceDeps, exclaveId: string): ExclaveSudoRow {
  const row = getExclaveSudoRow(deps.db, exclaveId);
  if (row === undefined) {
    throw new SudoError("not_found", `unknown exclave "${exclaveId}".`, {
      reason: "exclave",
      exclaveId,
    });
  }
  return row;
}

/**
 * `PATCH /api/exclaves/:id/sudo`: reshapes one exclave's gate. Opening it
 * (`enabled: true`) is the bootstrap step (docs/design/sudo-gate.md): the
 * operator may flip the switch BEFORE execd is installed or the posture is
 * elevatable — the installer mints its token over mTLS against this flag,
 * installs execd, and the posture arrives after. Still refused when opening:
 * a revoked exclave, a non-Linux target, an attested non-Linux posture.
 * Grants stay fail-closed — `evaluateSudoGate` still demands an elevatable
 * posture and an allowed execd version on every `sudo.request`. Closing it
 * (`enabled: false`) is the full revoke pair: the active `sudo.exec`
 * operations turned `revoked`, the exclave pushed
 * `sudo.revoke { reason: "policy_disabled", killInFlight: true }`.
 *
 * The policy patch itself admits `always` and `approve` (the approval queue);
 * `lease` stays refused at validation with `policy_not_supported`.
 */
export function updateExclaveSudoPolicy(
  deps: SudoServiceDeps,
  exclaveId: string,
  patch: { enabled?: boolean; policy?: SudoPolicy },
  presence?: PresenceSource,
): ExclaveRecord {
  const row = requireSudoGateRow(deps, exclaveId);

  if (patch.enabled === true) {
    // A revoked exclave keeps its gate row as audit history; re-opening it
    // would recreate the illegal `revoked_at AND sudo_enabled` state.
    if (row.revoked_at !== null) {
      throw new SudoError("sudo_unavailable", "exclave revoked", {
        reason: "revoked",
        exclaveId,
      });
    }
    // muzzle-execd is Linux-only: opening a gate on any other target is refused up front.
    if (!EXECD_BUILD_TARGETS.includes(row.target as BuildTarget)) {
      throw unsupportedTargetError(exclaveId, { target: row.target });
    }
    // An attested non-Linux posture contradicts the target; a missing posture is the bootstrap case.
    const posture = parseSudoGateState(row).posture;
    if (posture !== null && posture.os !== "linux") {
      throw unsupportedTargetError(exclaveId, { os: posture.os });
    }
  }

  return closeGateAndBroadcast(
    deps,
    exclaveId,
    patch,
    patch.enabled === false ? { reason: "policy_disabled", killInFlight: true } : null,
    new Date().toISOString(),
    presence,
  ).record;
}

/** The `POST /api/exclaves/:id/sudo/revoke` outcome: the refreshed record and delivery truth. */
export interface SudoRevokeResult {
  exclave: ExclaveRecord;
  /** The `sudo.revoke` nudge reached a live exclave socket. */
  pushed: boolean;
}

/**
 * `POST /api/exclaves/:id/sudo/revoke`: the operator switch-off. The gate
 * closes (the same pair as a policy disable), and the `sudo.revoke` nudge
 * carries the operator's `killInFlight` choice — the in-flight run dies only
 * when the operator said so. The result reports whether the nudge was actually
 * delivered, so an offline exclave answers `pushed: false` instead of a
 * pretend success.
 */
export function revokeExclaveSudo(
  deps: SudoServiceDeps,
  exclaveId: string,
  killInFlight: boolean,
  presence?: PresenceSource,
): SudoRevokeResult {
  requireSudoGateRow(deps, exclaveId);
  const { record, pushed } = closeGateAndBroadcast(
    deps,
    exclaveId,
    { enabled: false },
    { reason: "operator_revoked", killInFlight },
    new Date().toISOString(),
    presence,
  );
  return { exclave: record, pushed };
}

/**
 * The `4403` cascade hook: the exclave session is already gone, so this is
 * the silent half of the revoke pair — gate closed, active `sudo.exec`
 * operations `revoked`. No record, no broadcast; the `sudo.state` sync is
 * best-effort for a socket that outlives the cascade. (The composition root
 * additionally runs the operations-plane revocation cascade for the exclave's
 * other active operations.)
 */
export function onExclaveRevoked(deps: SudoServiceDeps, exclaveId: string): void {
  const nowIso = new Date().toISOString();
  let revokedOperationIds: string[] = [];
  try {
    deps.db.transaction(() => {
      updateSudoPolicy(deps.db, exclaveId, { enabled: false });
      revokedOperationIds = revokeActiveSudoOperations(deps.db, exclaveId, nowIso);
    })();
  } catch (error) {
    // The cascade must never take the revoke route down with it: the
    // transaction rolled back, so log and leave the row to the startup
    // reconcile (reconcileRevokedSudoGates) instead of answering 500.
    warnSudo("4403 cascade failed", {
      exclaveId,
      error: error instanceof Error ? error.message : String(error),
    });
    return;
  }
  // Post-commit wake (0.10.7 T18): same pattern as closeGateAndBroadcast —
  // the revoked rows are durable, so a woken waiter re-reads the revoked
  // state instead of hanging out its full slice.
  deps.operations.hub.notifyAll(revokedOperationIds);
  emitRevokedOperations(deps, revokedOperationIds);
  // Best-effort state sync: a live socket learns the gate is closed; the
  // usual 4403 case has no session left, and `sendEvent` answers `null`.
  deps.eventPort.sendEvent(exclaveId, "sudo.state", { enabled: false });
}

/**
 * The rotation gate: for every sudo-enabled, non-revoked exclave, is it
 * stale (never seen or last seen outside the window) or already upgraded to
 * the expected signing kid? Rotation is safe when every exclave answers yes
 * to one of the two; an empty population rotates freely.
 */
export function getSudoRotationStatus(
  deps: SudoServiceDeps,
  expectKid: string,
): SudoRotationStatus {
  const rows = listSudoEnabledExclaveRows(deps.db);
  const now = Date.now();
  const window = deps.config.rotationWindowMs;
  const exclaves: SudoRotationExclave[] = rows.map((row) => {
    const lastSeenAt = row.last_seen_at;
    const stale = lastSeenAt === null || now - Date.parse(lastSeenAt) > window;
    const posture = parseSudoGateState(row).posture;
    const upgraded = posture?.executor.pinnedGrantKids.includes(expectKid) ?? false;
    return { id: row.id, lastSeenAt, stale, upgraded };
  });
  // The GRANT-KEY rotation policy (distinct from the server-cert policy in
  // features/exclaves/routes.ts): an exclave is safe when it already pins the
  // expected kid, OR when it is stale — a stale exclave has not dialed within
  // the window, so it cannot be mid-session holding the old kid when the
  // rotation lands (it re-attests on its next dial). Liveness here reads
  // last_seen_at (the mTLS handshake stamp), not heartbeat presence.
  const grantKeySafeToRotate = exclaves.every((entry) => entry.stale || entry.upgraded);
  return {
    rotationWindowMs: window,
    expectKid,
    safeToRotate: grantKeySafeToRotate,
    exclaves,
  };
}

// The audit surface reads these through the service layer: the architecture
// test confines feature SQL to `repository.ts`, and `routes.ts` may import
// only the layer below it (the `features/exclaves` service re-export pattern).
export {
  getSudoRequestJoinRow,
  listSudoRequestRows,
  toSudoRequestListItem,
  toSudoRequestRecord,
} from "./repository";
