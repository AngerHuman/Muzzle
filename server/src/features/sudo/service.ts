import { SQLiteError } from "bun:sqlite";
import type { SudoRotationExclave, SudoRotationStatus } from "@muzzle/protocol/admin";
import { DEFAULT_EXECD_VERSION_ALLOWED, execdVersionSatisfies } from "@muzzle/protocol/execd";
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
  type SudoStatusResult,
} from "@muzzle/protocol/sudo";
import type { BuildTarget } from "@muzzle/protocol/vocabulary";
import { HttpError } from "../../core/errors";
import { parseExclaveSudoState } from "../../core/sudo-state";
import { type ExclaveRecord, getExclaveRecord, type PresenceSource } from "../exclaves";
import { EXECD_BUILD_TARGETS, type ExecdDownloadTokenResponse } from "./execd-dist";
import {
  createSudoRequest,
  findSudoRequestByIdempotency,
  getExclaveSudoRow,
  getSudoRequestById,
  getSudoRequestForExclave,
  listSudoEnabledExclaveRows,
  recordSudoReportAndScrubGrant,
  revokePendingForExclave,
  scrubExpiredGrantsForExclave,
  scrubGrantsForExclave,
  updateSudoPolicy,
} from "./repository";
import {
  type ExclaveSudoRow,
  type NewSudoRequestRow,
  SudoError,
  type SudoRequestRow,
  type SudoServiceDeps,
} from "./types";

/**
 * The sudo domain service: the gate verdict, the one-shot grant mint and the
 * audit lifecycle (`request` / `status` / `report`), composed from
 * `SudoServiceDeps`. It holds no SQL of its own — every read and write goes
 * through `repository.ts` — and no transport imports: pushes leave through the
 * injected `adminEvents` sink and the `expiry` re-arm hook.
 *
 * v1 opens only the `always` (auto-approve) policy; `approve`/`lease` are the
 * next slice. The operator/policy revoke flow, the `4403` cascade hook and the
 * rotation-status gate are implemented here.
 */

/**
 * The gate state of one exclave, decoded from its `exclaves` row: the
 * `ExclaveSudoState` wire projection. v2 is allow-all — there is no bin
 * scope to decode or flag anymore.
 */
export type SudoGateState = ExclaveSudoState;

/** Attempts to allocate a fresh request id before giving up (PK collisions). */
const REQUEST_ID_ATTEMPTS = 3;

/**
 * One structured server-side log line for the sudo domain (F53): the gate was
 * previously silent about mints, refusals and failed pushes. Fields are
 * JSON so the line stays greppable and never interpolates raw user text into
 * the message part.
 */
function warnSudo(event: string, fields: Record<string, unknown>): void {
  console.warn(`[sudo] ${event} ${JSON.stringify(fields)}`);
}

/**
 * The bun:sqlite primary-key violation: `sudo_requests.id` is the global PK,
 * so a concurrent writer taking the same id surfaces as
 * `SQLITE_CONSTRAINT_PRIMARYKEY` (errno 1555) at the insert, never as a
 * pre-checked miss.
 */
function isPrimaryKeyViolation(error: unknown): boolean {
  return (
    error instanceof SQLiteError &&
    (error.code === "SQLITE_CONSTRAINT_PRIMARYKEY" || error.errno === 1555)
  );
}

/** The `(exclave_id, idempotency_key)` unique index: a concurrent replay. */
function isUniqueViolation(error: unknown): boolean {
  return (
    error instanceof SQLiteError &&
    (error.code === "SQLITE_CONSTRAINT_UNIQUE" || error.errno === 2067)
  );
}

/**
 * The client-`requestId` conflict: the global PK already carries this id.
 * The answer is deliberately neutral — the id is not echoed back, so a
 * foreign exclave probing ids learns nothing beyond "taken" (F48).
 */
function requestIdConflict(): SudoError {
  return new SudoError("bad_request", "A request with this id already exists.", {
    reason: "request_id_conflict",
  });
}

/**
 * Decodes the sudo-gate columns of an `exclaves` row through the shared
 * `core/sudo-state` decoder. Nothing here throws: an unknown policy falls
 * back to `always` (the v1 default), and an absent or malformed posture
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
 * One refusal for every identity comparison of `assertPostureMatchesRequest`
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
 * A null `agentUid` fails closed, like the null `executor.hostId`/`callerUid`
 * that `canPostureElevate` already refuses. The gate only opens on Linux
 * (`evaluateSudoGate`), where `process.getuid()` always exists, so a null
 * `agentUid` cannot come from a legitimate elevating host — it is a malformed
 * or hand-built posture, and "cannot be checked" must not read as "matches".
 */
function assertPostureMatchesRequest(
  posture: ExclavePosture | null,
  params: SudoRequestParams,
): asserts posture is ExclavePosture {
  if (posture === null) {
    throw new SudoError("sudo_unavailable", "no posture", { reason: "no_posture" });
  }
  if (posture.executor.hostId !== params.hostId) {
    throw postureMismatch("hostId");
  }
  if (posture.executor.callerUid !== params.callerUid) {
    throw postureMismatch("callerUid");
  }
  if (posture.agentUid === null || posture.agentUid !== params.callerUid) {
    throw postureMismatch("agentUid");
  }
}

/**
 * `sudo.request`: the gate verdict, then one-shot grant minting.
 *
 * Idempotency is `(exclaveId, idempotencyKey ?? params.requestId)`: a replay
 * with the same host/uid/exec/sha/args/cwd/timeout returns the very same
 * grant (never a new `jti`), a replay with different params is a
 * `bad_request`, and a replay whose grant has expired, been reported or been
 * wiped is `sudo_expired` — the client mints a fresh request instead. A new
 * request is approved behind the v1 `always` policy: `decision_actor = "auto"`,
 * the grant blob persisted, the row broadcast as `sudo.resolved` and the expiry
 * coordinator re-armed.
 *
 * The gate verdict also pins the identity the grant will claim: the attested
 * posture must confirm the request's `hostId`, `callerUid` and `agentUid`
 * (`posture_mismatch`, 409) before the replay is served or a grant is signed.
 */
/**
 * The one "live grant" predicate (F41), shared by the idempotent replay and
 * the `sudo.status` answer: the row is approved, unreported, unexpired and
 * carries both blob halves. Returns the envelope that may ride back plus its
 * expiry, or `null` when the grant is spent, wiped or expired.
 */
function liveGrant(
  row: SudoRequestRow,
  nowMs: number,
): { envelope: SudoGrantEnvelope; grantExpiresAt: string } | null {
  if (
    row.status === "approved" &&
    row.grant_payload_b64 !== null &&
    row.grant_sig_b64 !== null &&
    row.reported_at === null &&
    row.grant_expires_at !== null &&
    nowMs < Date.parse(row.grant_expires_at)
  ) {
    return {
      envelope: { payloadB64: row.grant_payload_b64, sigB64: row.grant_sig_b64 },
      grantExpiresAt: row.grant_expires_at,
    };
  }
  return null;
}

/** Replays the stored grant of an idempotent retry, or reports why it cannot. */
function replayExistingRequest(
  existing: SudoRequestRow,
  params: SudoRequestParams,
  timeoutMs: number,
  nowMs: number,
): SudoRequestResult {
  const argsJson = JSON.stringify(params.args ?? []);
  const sameParams =
    existing.host_id === params.hostId &&
    existing.caller_uid === params.callerUid &&
    existing.exec_path === params.execPath &&
    existing.binary_sha256 === params.binarySha256 &&
    existing.args_json === argsJson &&
    existing.cwd === params.cwd &&
    // The timeout rides into the grant, so a replay with a different one is
    // a different request (F49), not a ride on the old envelope.
    existing.timeout_ms === timeoutMs;
  if (!sameParams) {
    throw new SudoError("bad_request", "idempotency mismatch", {
      reason: "idempotency_mismatch",
      requestId: existing.id,
    });
  }
  const grant = liveGrant(existing, nowMs);
  if (grant !== null) {
    // The same one-shot grant rides back verbatim; no new jti is minted.
    return {
      status: "approved",
      requestId: existing.id,
      grant: grant.envelope,
      timeoutMs: existing.timeout_ms,
      grantExpiresAt: grant.grantExpiresAt,
    };
  }
  throw new SudoError("sudo_expired", "grant expired", {
    reason: "grant_expired",
    requestId: existing.id,
  });
}

export async function handleSudoRequest(
  deps: SudoServiceDeps,
  exclaveId: string,
  sessionId: string | null,
  params: SudoRequestParams,
  idempotencyKey: string | null,
): Promise<SudoRequestResult> {
  const exclaveRow = getExclaveSudoRow(deps.db, exclaveId);
  if (exclaveRow === undefined) {
    throw new SudoError("not_found", `unknown exclave "${exclaveId}".`, {
      reason: "exclave",
      exclaveId,
    });
  }

  const nowMs = Date.now();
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
    // The attested posture must confirm the host/uid the request claims, and it
    // must do so before the idempotency replay and before any mint: a replay
    // rides the stored grant back, so a posture that has gone stale since the
    // first request would otherwise keep buying grants for an identity the
    // exclave no longer attests.
    const posture = gateState.posture;
    assertPostureMatchesRequest(posture, params);
    // The executor pins the grant-signing kids it accepts, so mint only when
    // the active kid is among them: after a rotation a stale posture would
    // otherwise buy grants the executor refuses as an unknown kid — the
    // refusal is named here, not masked as a bad signature downstream (F47).
    if (!posture.executor.pinnedGrantKids.includes(deps.signer.active.kid)) {
      throw new SudoError(
        "sudo_unavailable",
        "executor does not pin the active grant signing kid.",
        { reason: "kid_not_pinned" },
      );
    }
  } catch (error) {
    // Every gate refusal is logged with its machine reason (F53); a refusal
    // that names the conflicting identity field carries it too, so an operator
    // can tell a stale posture from a buggy agent without the wire frame.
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

  const nowIso = new Date(nowMs).toISOString();
  // Validation already clamps `timeoutMs`; the clamp here keeps the grant
  // inside the wire bounds even if a future caller skips validation. It is
  // computed before the idempotency replay so the replay compares the very
  // timeout the re-mint would have used (F49).
  const timeoutMs = Math.min(
    Math.max(
      params.timeoutMs ?? deps.config.sudoDefaultTimeoutMs,
      SUDO_REQUEST_LIMITS.minTimeoutMs,
    ),
    SUDO_REQUEST_LIMITS.maxTimeoutMs,
  );

  const idemKey = idempotencyKey ?? params.requestId ?? null;
  if (idemKey !== null) {
    const existing = findSudoRequestByIdempotency(deps.db, exclaveId, idemKey);
    if (existing !== undefined) return replayExistingRequest(existing, params, timeoutMs, nowMs);
  }

  // `sudo_requests.id` is the global PK, so a client-provided requestId must
  // not collide with ANY existing row — not even another exclave's. The
  // insert's PK-catch answers the same neutral conflict for the race window.
  const requestedId = params.requestId;
  if (requestedId !== undefined && getSudoRequestById(deps.db, requestedId) !== undefined) {
    throw requestIdConflict();
  }

  // The grant payload carries the requestId, so allocation, signing and the
  // insert are one retry unit: a generated id that loses the PK race at the
  // insert re-allocates and re-signs (up to REQUEST_ID_ATTEMPTS) — the PK
  // violation itself is the collision signal, no pre-SELECT needed (F42) —
  // while a client id that collides anyway answers the same neutral conflict
  // error, so the raw SQLiteError never escapes the service.
  let requestId = requestedId ?? "";
  let minted: { envelope: SudoGrantEnvelope; grantExpiresAt: string; jti: string } | null = null;
  for (let attempt = 0; attempt < REQUEST_ID_ATTEMPTS && minted === null; attempt += 1) {
    if (requestId === "") requestId = `sr_${crypto.randomUUID()}`;

    const iat = Math.floor(Date.now() / 1000);
    const exp = iat + deps.config.sudoGrantTtlSec;
    const jti = crypto.randomUUID();
    // The prepared spec is signed as-is: execPath, binarySha256, argv, cwd,
    // the root target, the timeout/output ceilings and the host/caller
    // identity. v2 has no profile — the allow-all channel audits instead of
    // scoping.
    const payload: SudoGrantPayload = {
      v: 1,
      kid: deps.signer.active.kid,
      alg: deps.signer.active.alg,
      jti,
      requestId,
      exclaveId,
      hostId: params.hostId,
      callerUid: params.callerUid,
      execPath: params.execPath,
      binarySha256: params.binarySha256,
      argv: params.args ?? [],
      cwd: params.cwd,
      runAsUid: 0,
      runAsGid: 0,
      timeoutMs,
      maxOutputBytes: SUDO_REQUEST_LIMITS.maxOutputBytes,
      iat,
      exp,
    };
    const envelope = deps.signer.signGrant(payload);
    const grantExpiresAt = new Date(exp * 1000).toISOString();

    const row: NewSudoRequestRow = {
      id: requestId,
      exclaveId,
      sessionId,
      idempotencyKey: idemKey,
      hostId: params.hostId,
      callerUid: params.callerUid,
      // Legacy column, kept nullable: v2 signs no profile.
      profile: null,
      command: params.command,
      execPath: params.execPath,
      binarySha256: params.binarySha256,
      args: params.args ?? [],
      cwd: params.cwd,
      reason: params.reason,
      status: "approved",
      decisionActor: "auto",
      decidedAt: nowIso,
      expiresAt: null,
      timeoutMs,
      jti,
      grantPayloadB64: envelope.payloadB64,
      grantSigB64: envelope.sigB64,
      grantExpiresAt,
      createdAt: nowIso,
    };
    try {
      createSudoRequest(deps.db, row);
      minted = { envelope, grantExpiresAt, jti };
    } catch (error) {
      if (isUniqueViolation(error) && idemKey !== null) {
        // A concurrent retry won the insert between our pre-check and this
        // one: the idempotent answer is the row it wrote.
        const existing = findSudoRequestByIdempotency(deps.db, exclaveId, idemKey);
        if (existing !== undefined)
          return replayExistingRequest(existing, params, timeoutMs, nowMs);
      }
      if (!isPrimaryKeyViolation(error)) throw error;
      if (requestedId !== undefined) throw requestIdConflict();
      requestId = "";
    }
  }
  if (minted === null) {
    throw new SudoError("server_error", "could not allocate a request id.", {
      reason: "request_id_collision",
    });
  }

  // The admin event is a minimal nudge (F63): `{ id, status }` — the console
  // re-reads the page over REST, so the (potentially large) audit record
  // never rides the WS. No post-INSERT SELECT is needed for it (F42).
  deps.adminEvents.broadcast({ type: "sudo.resolved", id: requestId, status: "approved" });
  // The mint is the security-relevant event of this feature: one structured
  // line per grant (F53).
  warnSudo("grant minted", {
    exclaveId,
    requestId,
    jti: minted.jti,
    kid: deps.signer.active.kid,
  });
  deps.expiry?.arm();

  return {
    status: "approved",
    requestId,
    grant: minted.envelope,
    timeoutMs,
    grantExpiresAt: minted.grantExpiresAt,
  };
}

/**
 * `sudo.status`: the request's lifecycle as the client sees it. An expired
 * grant blob is wiped lazily here (the ExpiryCoordinator does the active
 * sweep), so the answer never carries a stale grant. The grant rides back
 * while it is approved, unreported and unexpired — the same envelope the
 * request returned, never a re-mint.
 */
export function handleSudoStatus(
  deps: SudoServiceDeps,
  exclaveId: string,
  requestId: string,
): SudoStatusResult {
  let row = getSudoRequestForExclave(deps.db, exclaveId, requestId);
  if (row === undefined) {
    throw new SudoError("not_found", `unknown sudo request "${requestId}".`, {
      reason: "request",
      requestId,
    });
  }

  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  if (
    row.grant_payload_b64 !== null &&
    row.grant_expires_at !== null &&
    row.grant_expires_at <= nowIso
  ) {
    // Lazy scrub scoped to this exclave's rows only (F50): a status read
    // must not wipe other exclaves' grants.
    scrubExpiredGrantsForExclave(deps.db, exclaveId, nowIso);
    const reread = getSudoRequestForExclave(deps.db, exclaveId, requestId);
    if (reread !== undefined) row = reread;
  }

  return {
    requestId: row.id,
    status: row.status,
    grant: liveGrant(row, nowMs)?.envelope ?? null,
    timeoutMs: row.timeout_ms,
    grantExpiresAt: row.grant_expires_at,
    expiresAt: row.expires_at,
    reported: row.reported_at !== null,
  };
}

/**
 * `sudo.report`: the audit half of the lifecycle. Only an approved request is
 * reportable (`not_approved` on a pending/revoked row), one report per request
 * (`already_reported` afterwards — the repository's `reported_at IS NULL`
 * stamp is the atomic guard, the pre-check the friendly error), and when the
 * client echoes its `jti` the row must carry exactly that grant — a stale
 * report cannot land on a re-minted request. The repository write stamps
 * `reported_at` and wipes the grant blob in the same statement.
 */
export function handleSudoReport(
  deps: SudoServiceDeps,
  exclaveId: string,
  report: SudoReportParams,
): void {
  const row = getSudoRequestForExclave(deps.db, exclaveId, report.requestId);
  if (row === undefined) {
    throw new SudoError("not_found", `unknown sudo request "${report.requestId}".`, {
      reason: "request",
      requestId: report.requestId,
    });
  }
  if (row.reported_at !== null) {
    throw new SudoError("bad_request", "already reported", {
      reason: "already_reported",
      requestId: row.id,
    });
  }
  if (row.status !== "approved") {
    throw new SudoError("bad_request", "report requires an approved request", {
      reason: "not_approved",
      requestId: row.id,
    });
  }
  if (report.jti !== undefined && row.jti !== report.jti) {
    throw new SudoError("bad_request", "jti mismatch", {
      reason: "jti_mismatch",
      requestId: row.id,
    });
  }

  const reported = recordSudoReportAndScrubGrant(
    deps.db,
    exclaveId,
    report.requestId,
    report.jti ?? null,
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
  // The pre-checks above read the row; only the stamping UPDATE is atomic.
  // A zero-change write here is the lost race against a concurrent report.
  if (reported === undefined) {
    throw new SudoError("bad_request", "already reported", {
      reason: "already_reported",
      requestId: row.id,
    });
  }
}

/**
 * `sudo.execdDownloadToken`: the installer's one-shot download-token mint.
 * The mTLS client certificate already named the exclave (the ephemeral
 * pre-HELLO path resolves it before any frame is read, and unknown/revoked
 * certificates never reach this handler), so the remaining questions are the
 * gate state and the target binding. The minted token is bound to this
 * exclave and target, single-use and short-lived; the structured audit line
 * deliberately never carries it.
 */
export async function handleSudoExecdDownloadToken(
  deps: SudoServiceDeps,
  exclaveId: string,
  params: SudoExecdDownloadTokenParams,
): Promise<SudoExecdDownloadTokenResult> {
  const row = getExclaveSudoRow(deps.db, exclaveId);
  if (row === undefined) {
    throw new SudoError("not_found", `unknown exclave "${exclaveId}".`, {
      reason: "exclave",
      exclaveId,
    });
  }
  // Revocation outranks everything, exactly like the grant gate: a token
  // minted a second ago must not survive the revoke.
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
  // The mint is bound to the exclave's own build target: an absent param
  // defaults to it, a present one must match it exactly — the certificate
  // names the exclave, never an arbitrary target.
  const target = params.target ?? row.target;
  if (target !== row.target) {
    throw new SudoError("bad_request", "target does not match the exclave's build target.", {
      reason: "target_mismatch",
      exclaveId,
    });
  }
  if (!EXECD_BUILD_TARGETS.includes(target as BuildTarget)) {
    throw new SudoError("sudo_unavailable", "unsupported target", {
      reason: "unsupported_target",
      exclaveId,
      target,
    });
  }
  const execdDist = deps.execdDist;
  if (execdDist === undefined) {
    throw new SudoError("server_error", "execd distribution is not wired.", {
      reason: "execd_dist_missing",
    });
  }
  let minted: ExecdDownloadTokenResponse;
  try {
    minted = await execdDist.mintDownloadToken(target, { exclaveId });
  } catch (error) {
    // A release-resolution failure (GitHub unreachable, no asset) is an
    // unavailable download, not a defect: answer it with the domain code so
    // the installer can suggest the --execd-file fallback.
    if (error instanceof HttpError) {
      throw new SudoError("sudo_unavailable", error.message, {
        reason: "download_unavailable",
        exclaveId,
      });
    }
    throw error;
  }
  // Structured audit line (F53) — deliberately WITHOUT the token.
  warnSudo("execd download token minted", {
    exclaveId,
    target: minted.target,
    version: minted.version,
    expiresAt: minted.expiresAt,
  });
  return {
    token: minted.token,
    target: minted.target,
    version: minted.version,
    sha256: minted.sha256,
    url: minted.url,
    expiresAt: minted.expiresAt,
  };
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
 * Whether an exclave may hold a live download token right now: the row
 * exists, is not revoked and the gate is enabled. This is the
 * defense-in-depth check the execd distribution asks at token
 * validate/consume time — deliberately NOT the elevatable-posture readiness
 * of `isExclaveSudoReady`: the installer must be able to mint BEFORE execd
 * is installed (the bootstrap flow, docs/design/sudo-gate.md).
 */
export function isExclaveSudoEnabled(deps: SudoServiceDeps, exclaveId: string): boolean {
  const row = getExclaveSudoRow(deps.db, exclaveId);
  return row !== undefined && row.revoked_at === null && row.sudo_enabled === 1;
}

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
 * The operator/policy half of the gate lifecycle: every mutation that closes
 * the gate (or reshapes its scope) runs the same triple — policy write,
 * grant scrub, pending revoke — on one caller clock, then pushes the
 * `sudo.revoke` nudge, the final `sudo.state` and broadcasts the refreshed
 * admin record.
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
  // with un-scrubbed grants. The three writes share one transaction; the push
  // stays outside it (it is not transactional).
  deps.db.transaction(() => {
    updateSudoPolicy(deps.db, exclaveId, patch);
    if (revoke !== null) {
      scrubGrantsForExclave(deps.db, exclaveId);
      revokePendingForExclave(deps.db, exclaveId, nowIso);
    }
  })();
  let pushed = false;
  if (revoke !== null) {
    pushed =
      deps.eventPort.sendEvent(exclaveId, "sudo.revoke", {
        reason: revoke.reason,
        killInFlight: revoke.killInFlight,
      }) !== null;
    if (!pushed) {
      // An offline exclave answers pushed:false honestly; the log says the
      // nudge was NOT delivered (F53).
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
 * (`enabled: true`) is the bootstrap step of the installer flow
 * (docs/design/sudo-gate.md): the operator may flip the switch BEFORE
 * muzzle-execd is installed or the posture is elevatable — the installer
 * then mints its download token over mTLS against exactly this enabled
 * flag, installs execd, and the posture arrives afterwards. What stays
 * refused when opening: a revoked exclave, a non-Linux build target (no
 * execd artifact exists for it) and an attested non-Linux posture. Grants
 * remain fail-closed independently — `evaluateSudoGate` still demands an
 * elevatable posture and an allowed execd version on every `sudo.request`.
 * Closing it (`enabled: false`) is the full revoke triple: grants scrubbed,
 * pendings turned `revoked`, the exclave pushed
 * `sudo.revoke { reason: "policy_disabled", killInFlight: true }`.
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
    // muzzle-execd is Linux-only: a gate on any other build target could
    // never become elevatable, so opening it is refused up front.
    if (!EXECD_BUILD_TARGETS.includes(row.target as BuildTarget)) {
      throw new SudoError("sudo_unavailable", "unsupported target", {
        reason: "unsupported_target",
        exclaveId,
        target: row.target,
      });
    }
    // An attested non-Linux posture contradicts the Linux target; a missing
    // posture (execd not installed yet) is the bootstrap case and passes.
    const posture = parseSudoGateState(row).posture;
    if (posture !== null && posture.os !== "linux") {
      throw new SudoError("sudo_unavailable", "unsupported target", {
        reason: "unsupported_target",
        exclaveId,
        os: posture.os,
      });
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
 * closes (the same triple as a policy disable), and the `sudo.revoke` nudge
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
 * the silent half of the revoke triple — gate closed, grants wiped,
 * pendings `revoked`. No record, no broadcast; the `sudo.state` sync is
 * best-effort for a socket that outlives the cascade.
 */
export function onExclaveRevoked(deps: SudoServiceDeps, exclaveId: string): void {
  const nowIso = new Date().toISOString();
  try {
    deps.db.transaction(() => {
      updateSudoPolicy(deps.db, exclaveId, { enabled: false });
      scrubGrantsForExclave(deps.db, exclaveId);
      revokePendingForExclave(deps.db, exclaveId, nowIso);
    })();
  } catch (error) {
    // The cascade must never take the revoke route down with it (F52): the
    // transaction rolled back, so log and leave the row to the startup
    // reconcile (reconcileRevokedSudoGates) instead of answering 500.
    warnSudo("4403 cascade failed", {
      exclaveId,
      error: error instanceof Error ? error.message : String(error),
    });
    return;
  }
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
  return {
    rotationWindowMs: window,
    expectKid,
    safeToRotate: exclaves.every((entry) => entry.stale || entry.upgraded),
    exclaves,
  };
}

// The audit surface reads these through the service layer: the architecture
// test confines feature SQL to `repository.ts`, and `routes.ts` may import
// only the layer below it (the `features/exclaves` service re-export pattern).
export {
  getSudoRequestById,
  listSudoRequestRows,
  toSudoRequestListItem,
  toSudoRequestRecord,
} from "./repository";
