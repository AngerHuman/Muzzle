import type { Database } from "bun:sqlite";
import {
  FIELD_RE,
  isAllowedInjectEnvVar,
  MAX_ARGS,
  MAX_COMMAND_LENGTH,
  MAX_INJECT_ENV_FIELDS,
  MAX_INT31,
  MAX_LIST_ENTRIES,
  OPS_METHOD_NAMES,
  type OpsMethodName,
} from "@muzzle/protocol";
import { OPERATION_LIMITS, OPERATIONS_CAPABILITY } from "@muzzle/protocol/operations";
import {
  Custom,
  IsArrayOf,
  IsInt,
  IsNotEmpty,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Transform,
  Validator,
} from "@muzzle/validator";
import type { ServerConfig } from "../../core/config";
import type { ExclaveOpsDescriptor, ExclaveOpsHandler, OpOutcome, OpsPeer } from "../../core/ops";
import {
  buildOpsLimits,
  COMPOSE_ERROR_MESSAGES,
  clampOpResultBytes,
  createOpsResponder,
  dispatchOpFrame,
  OpsIdempotencyKeyError,
  readOpIdempotencyKey,
} from "../../core/ops";
import type { ProviderError, ProviderRegistry } from "../../core/providers/port";
import type { SingleFlight } from "../../core/providers/singleflight";
import { isRecord } from "../../core/validation";
import type { CapabilityPolicyEvaluator } from "../approvals";
import {
  type CreateOperationOutcome,
  createOperation,
  emitOperationCreated,
  OperationsError,
  type OperationsServiceDeps,
} from "../operations";
import { authorizeExclaveAccess, getSecretRowByKey, parseSecretKey } from "../secrets";
import { listVault, revealFieldsFromVault, revealFromVault, type VaultFailure } from "./read-model";
import {
  buildSecretOperationDetails,
  buildSecretOperationSummary,
  preflightSecretAccess,
  requestedFields,
  type SecretOperationRequest,
} from "./secret-approvals";

/** Paging offset cap — the same 2^31-1 window as op ids. */

/**
 * Ops answer a malformed frame with a fixed `bad_request` and no field detail
 * (the exclave is not trusted with a schema oracle), so these messages exist
 * only to make a unit-test failure readable.
 */

export type { OpsMethodName };
// The wire vocabulary lives in `@muzzle/protocol`: the gateway's capability
// list and the console's method filter read the same frozen list.
export { OPS_METHOD_NAMES };

export const OPS_ERROR_CODES = [
  "unknown_op",
  "bad_request",
  "not_found",
  "mode_forbidden",
  "bin_not_allowed",
  // 0.10.8 T22: the caller exclave holds no grant for the secret (per-exclave
  // ACL deny) — fail-closed, distinct from a disabled mode.
  "not_allowed",
  "secret_pending",
  "busy",
  "rate_limited",
  "server_error",
  "upstream_unavailable",
  "upstream_auth",
  "upstream_timeout",
  "upstream_rate_limited",
  // 0.10.0 PR 2 approval plane: an approval-gated secret asked by a client
  // without the operations.v1 capability fails closed here.
  "approval_required_upgrade_client",
  // A policy evaluator deny (the static evaluator never denies secret.*; the
  // code exists for future evaluators, e.g. the sudo 'lease' policy).
  "policy_not_supported",
  // The deterministic terminal answers of an idempotent replay of an
  // approval-gated request (createOperation's idempotency matrix).
  "operation_already_consumed",
  "operation_already_terminal",
] as const;
type OpErrorCode = (typeof OPS_ERROR_CODES)[number];

const CODE_MESSAGES: Record<OpErrorCode, string> = {
  // The shared codes (unknown_op/bad_request/rate_limited/server_error) come
  // from the single copy in `core/ops`; only the vault-specific texts live here.
  ...COMPOSE_ERROR_MESSAGES,
  not_found: "Secret not found.",
  mode_forbidden: "Secret mode is disabled for this key.",
  bin_not_allowed: "Command is not allowed for this secret.",
  not_allowed: "This exclave is not granted access to this secret.",
  secret_pending: "Secret is pending metadata from its external source.",
  busy: "Too many concurrent operations.",
  upstream_unavailable: "External secret source is unavailable.",
  upstream_auth: "External secret source authentication failed.",
  upstream_timeout: "External secret source timed out.",
  upstream_rate_limited: "External secret source rate-limited the request.",
  approval_required_upgrade_client:
    "This secret requires approval; upgrade the client to a version that supports operations.",
  policy_not_supported: "This access policy is not supported.",
  operation_already_consumed: "Operation was already consumed.",
  operation_already_terminal: "Operation is already terminal.",
};

interface OpContext {
  conn: OpsPeer;
  opId: number;
  params: Record<string, unknown>;
  /** The full op frame payload — carries the hub-internal `idempotencyKey`. */
  payload: Record<string, unknown>;
  /**
   * T21: the Hub-internal op-cancellation signal (deadline, peer OP_CANCEL,
   * slot release). Hub-internal only — never on the wire, never logged.
   */
  signal?: AbortSignal;
  registry?: ProviderRegistry;
  flight?: SingleFlight;
  /** The PR 2 approval plane; absent means no approval wiring (fail closed). */
  approvals?: VaultOpsApprovalDeps;
}

/**
 * The PR 2 approval plane the vault handler needs for approval-gated
 * secrets: the operations domain service deps (creation + admin events) and
 * the capability policy evaluator. Wired by the composition root (app.ts);
 * when absent, an approval-gated row fails closed with `server_error`
 * instead of ever revealing synchronously.
 */
export interface VaultOpsApprovalDeps {
  operations: OperationsServiceDeps;
  evaluator: CapabilityPolicyEvaluator;
}

/**
 * The shared responders (core/ops createOpsResponder) over the vault's
 * message table; the thin aliases keep the call-site signatures and attach
 * the sourceId outcome metadata.
 */
const respond = createOpsResponder(CODE_MESSAGES);

function sendOpOk(conn: OpsPeer, opId: number, result: unknown, sourceId?: string): OpOutcome {
  return respond.ok(conn, opId, result, sourceId ? { sourceId } : undefined);
}

function sendOpErr(
  conn: OpsPeer,
  opId: number | null,
  code: OpErrorCode,
  details?: Record<string, unknown>,
  sourceId?: string,
): OpOutcome {
  return respond.err(conn, opId, code, details, sourceId ? { sourceId } : undefined);
}

function sendProviderError(
  conn: OpsPeer,
  opId: number,
  code: ProviderError | "inflight_overflow",
  detail: string | undefined,
  sourceId: string,
): OpOutcome {
  const base = {
    reason: code,
    sourceId,
    ...(detail ? { provider: detail } : {}),
  };
  switch (code) {
    case "not_found":
      return sendOpErr(conn, opId, "not_found", base, sourceId);
    case "deleted":
      return sendOpErr(conn, opId, "not_found", { reason: "upstream_deleted", sourceId }, sourceId);
    case "revision_mismatch":
      return sendOpErr(conn, opId, "not_found", { reason: "revision_changed", sourceId }, sourceId);
    case "missing":
      return sendOpErr(conn, opId, "not_found", { reason: "upstream_missing", sourceId }, sourceId);
    case "locked":
    case "not_decryptable":
      return sendOpErr(conn, opId, "upstream_auth", base, sourceId);
    case "disabled":
      return sendOpErr(
        conn,
        opId,
        "upstream_unavailable",
        { reason: "source_disabled", sourceId },
        sourceId,
      );
    case "inflight_overflow":
      return sendOpErr(conn, opId, "rate_limited", { reason: "inflight", sourceId }, sourceId);
    case "upstream_unavailable":
    case "upstream_auth":
    case "upstream_timeout":
    case "upstream_rate_limited":
      return sendOpErr(conn, opId, code, base, sourceId);
    default:
      return sendOpErr(conn, opId, "server_error", base, sourceId);
  }
}

function sendRevealFailure(conn: OpsPeer, opId: number, failure: VaultFailure): OpOutcome {
  switch (failure.error) {
    case "not_found":
      return sendOpErr(conn, opId, "not_found");
    case "mode_forbidden":
      return sendOpErr(conn, opId, "mode_forbidden", { reason: "mode", mode: failure.mode });
    case "bin_not_allowed":
      return sendOpErr(conn, opId, "bin_not_allowed", {
        reason: "scope",
        scope: "bins",
        command: failure.command,
      });
    case "exclave_not_granted":
      // 0.10.8 T22: the per-exclave ACL deny — clear, and no value material.
      return sendOpErr(conn, opId, "not_allowed", { reason: "exclave_not_granted" });
    case "field_not_found":
      return sendOpErr(conn, opId, "bad_request", { reason: "field", field: failure.field });
    case "field_required":
      return sendOpErr(conn, opId, "bad_request", { reason: "field_required", type: failure.type });
    case "secret_pending":
      return sendOpErr(
        conn,
        opId,
        "secret_pending",
        {
          reason: failure.reason,
          sourceId: failure.sourceId,
          ...(failure.providerType ? { providerType: failure.providerType } : {}),
        },
        failure.sourceId,
      );
    case "scope_corrupt":
      console.warn("[secrets] unreadable allowed_bins; treating as deny-all");
      return sendOpErr(conn, opId, "server_error", { reason: "scope_corrupt", scope: "bins" });
    case "data_corrupt":
      console.warn("[secrets] unreadable data blob; refusing to reveal");
      return sendOpErr(conn, opId, "server_error", { reason: "data_corrupt" });
    case "external_error":
      return sendProviderError(conn, opId, failure.code, failure.detail, failure.sourceId);
  }
}

/** The idempotency key read of one op frame (the shared core/ops DTO reader). */
type IdempotencyKeyRead = { key: string | null } | { error: OpOutcome };

function readIdempotencyKey(
  conn: OpsPeer,
  opId: number,
  payload: Record<string, unknown>,
): IdempotencyKeyRead {
  try {
    return { key: readOpIdempotencyKey(payload) };
  } catch (error) {
    if (error instanceof OpsIdempotencyKeyError) {
      return {
        error: sendOpErr(conn, opId, "bad_request", {
          reason: "idempotencyKey",
          maxLength: OPERATION_LIMITS.maxIdempotencyKeyLength,
        }),
      };
    }
    throw error;
  }
}

/** Maps an operations-domain error code onto the vault wire vocabulary. */
function mapOperationErrorCode(code: string): OpErrorCode {
  switch (code) {
    case "bad_request":
      return "bad_request";
    case "not_found":
      return "not_found";
    case "rate_limited":
      return "rate_limited";
    case "operation_already_consumed":
      return "operation_already_consumed";
    case "operation_already_terminal":
      return "operation_already_terminal";
    default:
      return "server_error";
  }
}

/**
 * The PR 2 approval gate of `secrets.get` / `secrets.inject`.
 *
 * Returns null when the request continues on the sync fast-path (the row is
 * missing — the fast-path answers not_found itself — or `require_approval`
 * is 0, or the evaluator explicitly allows). Otherwise the settled outcome:
 * an error frame or the waiting_human answer.
 *
 * An approval-gated row is NEVER served synchronously: without the approval
 * plane wired, or for a client without the operations.v1 capability, the
 * gate fails closed instead of falling through to the reveal.
 */
async function runSecretApprovalGate(
  db: Database,
  ctx: OpContext,
  req: SecretOperationRequest,
  requestPayload: unknown,
): Promise<OpOutcome | null> {
  const row = getSecretRowByKey(db, req.key);
  if (row === undefined || row.require_approval !== 1) return null;

  // 0.10.8 T22: the per-exclave ACL gate runs FIRST — an ungranted caller is
  // denied with a clear not_allowed before any approval wiring or capability
  // check, and no operation is created for a denied request. (The shared
  // preflight below re-checks it, and the claim materializer re-checks it
  // pre-consume, so the paths cannot drift.)
  const acl = authorizeExclaveAccess(db, row, ctx.conn.identity.exclaveId);
  if ("error" in acl) return sendRevealFailure(ctx.conn, ctx.opId, acl);

  const approvals = ctx.approvals;
  if (approvals === undefined) {
    // Fail closed: an approval-gated row without the approval plane wired
    // must never fall through to the sync reveal.
    return sendOpErr(ctx.conn, ctx.opId, "server_error", { reason: "approvals_not_wired" });
  }
  // (a) Old-client check: without operations.v1 the client can neither wait
  // nor claim, so the request fails closed instead of creating an operation
  // nobody can finish.
  if (ctx.conn.helloCapabilities?.includes(OPERATIONS_CAPABILITY) !== true) {
    return sendOpErr(ctx.conn, ctx.opId, "approval_required_upgrade_client", {
      reason: "operations_capability_missing",
    });
  }

  // Request-time policy gates (zero provider I/O): the same preflight the
  // claim materializer re-runs pre-consume (TOCTOU). A request that would
  // fail anyway answers its existing error now, without burning an operation.
  const preflight = preflightSecretAccess(
    db,
    req.key,
    req.kind === "secret.plain" ? "plain" : "inject",
    req.command,
    requestedFields(req),
    ctx.conn.identity.exclaveId,
    row,
  );
  if (!preflight.ok) return sendRevealFailure(ctx.conn, ctx.opId, preflight.failure);

  const idempotency = readIdempotencyKey(ctx.conn, ctx.opId, ctx.payload);
  if ("error" in idempotency) return idempotency.error;

  const summary = buildSecretOperationSummary(req);
  const details = buildSecretOperationDetails(preflight.row, req);
  const decision = approvals.evaluator.evaluate({
    kind: req.kind,
    exclaveId: ctx.conn.identity.exclaveId,
    secretRequireApproval: true,
    summary,
    details,
  });

  // The evaluator owns the policy seam: an explicit allow (a future scoring
  // evaluator) returns to the sync fast-path; the static 0.10.0 evaluator
  // never allows an approval-gated row.
  if (decision.decision === "allow") return null;
  if (decision.decision === "deny") {
    return sendOpErr(ctx.conn, ctx.opId, "policy_not_supported", {
      reason: "policy_denied",
      policyCode: decision.code,
    });
  }

  // (b) require_approval: create (or idempotently replay) the operation. The
  // details ride metadata only — zero plaintext/ciphertext by construction.
  let outcome: CreateOperationOutcome;
  try {
    outcome = createOperation(approvals.operations, {
      exclaveId: ctx.conn.identity.exclaveId,
      sessionId: ctx.conn.sessionId ?? null,
      kind: req.kind,
      requiresApproval: true,
      idempotencyKey: idempotency.key,
      requestPayload,
      summary: decision.summary,
      details: decision.details,
      policyMeta: decision.policyMeta ?? null,
      initialStatus: "waiting_human",
    });
  } catch (error) {
    if (error instanceof OperationsError) {
      return sendOpErr(ctx.conn, ctx.opId, mapOperationErrorCode(error.code), {
        reason: error.message,
        ...(error.details ?? {}),
      });
    }
    throw error;
  }
  // The adapter emits operation.created itself, AFTER the creation
  // transaction committed (the operations service never emits it); an
  // idempotent replay of an active row does not re-emit.
  if (outcome.created) emitOperationCreated(approvals.operations, outcome.operation);
  const operation = outcome.operation;
  if (operation.expires_at === null) {
    // Unreachable — createOperation stamps expires_at on every row — but fail
    // closed rather than answer a waiting_human branch without an expiry.
    return sendOpErr(ctx.conn, ctx.opId, "server_error", { reason: "operation_expiry_missing" });
  }
  return sendOpOk(ctx.conn, ctx.opId, {
    status: "waiting_human",
    operationId: operation.id,
    expiresAt: operation.expires_at,
    summary: operation.summary,
  });
}

/** `secrets.list` params: absent means default, anything else must be in range. */
class ListParamsDto extends Validator {
  @Max(MAX_LIST_ENTRIES)
  @Min(1)
  @IsInt()
  @IsOptional()
  limit?: number;

  @Max(MAX_INT31)
  @Min(0)
  @IsInt()
  @IsOptional()
  offset?: number;
}

/**
 * `secrets.get` params. `key` goes through `parseSecretKey` — the same rule
 * REST uses, including its trim — and the transform output (`string | null`)
 * is what `@IsString` rejects, so ops and REST cannot drift apart.
 */
class SecretParamsDto extends Validator {
  @IsString()
  @Transform(parseSecretKey)
  key: string;

  @Matches(FIELD_RE)
  @IsOptional()
  field?: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

const isUnpadded = (value: unknown): boolean => typeof value === "string" && value.trim() === value;

/**
 * The `env: Record<envVar, field>` map of `secrets.inject`: a plain object of
 * 1..16 entries, every name allowed by the shared `@muzzle/protocol` policy
 * (syntax + denylist + never a prototype member) and every value a legal field
 * name. A non-string field is refused here too, so the shape the handler reads
 * is exactly the shape that was validated.
 *
 * Duplicate env names cannot survive JSON decoding (an object keeps one key),
 * so uniqueness holds by construction; the prototype-name guard is what a
 * decoded `{"__proto__": …}` actually needs, and `isAllowedInjectEnvVar` owns
 * it.
 */
const isValidInjectEnvMap = (value: unknown): boolean => {
  if (!isRecord(value)) return false;
  const entries = Object.entries(value);
  if (entries.length < 1 || entries.length > MAX_INJECT_ENV_FIELDS) return false;
  for (const [envVar, field] of entries) {
    if (!isAllowedInjectEnvVar(envVar)) return false;
    if (typeof field !== "string" || !FIELD_RE.test(field) || field in Object.prototype) {
      return false;
    }
  }
  return true;
};

/**
 * `secrets.inject` params: one secret key, the `env` map of environment
 * variables to reveal into, and the exec envelope the hub gates on. There is no
 * single-variable form — the map is the only inject shape.
 */
class InjectParamsDto extends Validator {
  @IsString()
  @Transform(parseSecretKey)
  key: string;

  @Custom(isValidInjectEnvMap)
  env: Record<string, string>;

  // A command is executed as-is, so padding is a client bug, not a path to trim.
  @Custom(isUnpadded)
  @MaxLength(MAX_COMMAND_LENGTH)
  @IsNotEmpty()
  command: string;

  @IsArrayOf("string", { maxSize: MAX_ARGS })
  @IsOptional()
  args?: string[];

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

async function opSecretsList(
  db: Database,
  ctx: OpContext,
  config: ServerConfig,
): Promise<OpOutcome> {
  const params = ListParamsDto.validate(ctx.params);
  if (!params.ok) return sendOpErr(ctx.conn, ctx.opId, "bad_request");
  return sendOpOk(
    ctx.conn,
    ctx.opId,
    listVault(db, params.value, clampOpResultBytes(config.opsFrameBytes)),
  );
}

async function opSecretsGet(db: Database, ctx: OpContext): Promise<OpOutcome> {
  const params = SecretParamsDto.validate(ctx.params);
  if (!params.ok) return sendOpErr(ctx.conn, ctx.opId, "bad_request");
  const { key, field } = params.value;

  // PR 2 approval gate: an approval-gated row never reaches the sync reveal.
  // The request payload (for the idempotency hash) is the normalized params.
  const request: SecretOperationRequest = {
    kind: "secret.plain",
    key,
    ...(field !== undefined ? { field } : {}),
  };
  const gate = await runSecretApprovalGate(db, ctx, request, request);
  if (gate !== null) return gate;

  const revealed = await revealFromVault(
    db,
    ctx.registry,
    key,
    ctx.conn.identity.exclaveId,
    "plain",
    undefined,
    field,
    ctx.flight,
    ctx.signal,
  );
  if ("error" in revealed) return sendRevealFailure(ctx.conn, ctx.opId, revealed);
  return sendOpOk(ctx.conn, ctx.opId, { value: revealed.value }, revealed.sourceId);
}

async function opSecretsInject(
  db: Database,
  ctx: OpContext,
  config: ServerConfig,
): Promise<OpOutcome> {
  const params = InjectParamsDto.validate(ctx.params);
  if (!params.ok) return sendOpErr(ctx.conn, ctx.opId, "bad_request");
  // `args` is validated but not forwarded: the hub gates on the command, the
  // exclave builds the argv.
  const { key, env, command, args } = params.value;

  // PR 2 approval gate: an approval-gated row never reaches the sync reveal.
  // The request payload (for the idempotency hash) is the normalized params.
  const gate = await runSecretApprovalGate(
    db,
    ctx,
    { kind: "secret.inject", key, command, env },
    { key, env, command, ...(args !== undefined ? { args } : {}) },
  );
  if (gate !== null) return gate;

  // One atomic op: every mapped field is authorized and read from the same
  // snapshot; a single failure returns the error and zero values. Two env names
  // may map to one field, so the request is deduplicated.
  const fields = [...new Set(Object.values(env))];
  const revealed = await revealFieldsFromVault(
    db,
    ctx.registry,
    key,
    ctx.conn.identity.exclaveId,
    "inject",
    command,
    fields,
    ctx.flight,
    ctx.signal,
  );
  if ("error" in revealed) return sendRevealFailure(ctx.conn, ctx.opId, revealed);

  const result = { values: revealed.values, sensitiveFields: revealed.sensitiveFields };
  // The answer must fit the ops result budget like any other result: refuse
  // (without any value) rather than emit a frame the wire would reject.
  const budget = clampOpResultBytes(config.opsFrameBytes);
  // Headroom for the RESULT envelope (opId + durationMs + punctuation).
  if (Buffer.byteLength(JSON.stringify(result), "utf8") + 64 > budget) {
    return sendOpErr(ctx.conn, ctx.opId, "bad_request", { reason: "too_large", maxBytes: budget });
  }
  return sendOpOk(ctx.conn, ctx.opId, result, revealed.sourceId);
}

type OpsHandler = (db: Database, ctx: OpContext, config: ServerConfig) => Promise<OpOutcome>;

/**
 * The vault's dispatch table: only the secrets methods. `OPS_METHOD_NAMES` is
 * the cross-feature catalog (the `sudo.*` methods join with the sudo feature),
 * so a catalog method absent from this table answers `unknown_op` until its
 * own handler is composed in next to it.
 */
const OPS_METHODS: Partial<Record<OpsMethodName, OpsHandler>> = {
  "secrets.list": opSecretsList,
  "secrets.get": opSecretsGet,
  "secrets.inject": opSecretsInject,
};

function describeOps(config: ServerConfig): ExclaveOpsDescriptor {
  return {
    // Advertise exactly what this handler dispatches: the sudo methods ride
    // `OPS_METHOD_NAMES` (the cross-feature catalog) but enter the wire
    // capabilities with composeExclaveOps, once their handler is composed in.
    capabilities: Object.keys(OPS_METHODS),
    limits: buildOpsLimits(config),
  };
}

export function createVaultOpsHandler(
  db: Database,
  config: ServerConfig,
  registry?: ProviderRegistry,
  flight?: SingleFlight,
  approvals?: VaultOpsApprovalDeps,
): ExclaveOpsHandler {
  // No rate gate here: `composeExclaveOps` applies the one shared
  // `opsLimit / opsWindowMs` window across every composed handler, so a
  // vault handler composed into it must not charge the budget twice.
  return {
    describe: () => describeOps(config),
    async handle(conn, payload): Promise<OpOutcome> {
      // The shared dispatch shell (core/ops dispatchOpFrame); the vault's own
      // error texts ride through sendOpErr.
      // T21: the Hub ports attach the op-cancellation signal to the payload
      // (hub-internal — never on the wire); thread it into the op context so
      // a cancelled op stops its upstream work.
      const signal = payload.signal instanceof AbortSignal ? payload.signal : undefined;
      return dispatchOpFrame(
        conn,
        payload,
        OPS_METHODS,
        (c, id, code) => sendOpErr(c, id, code),
        (handler, admitted) =>
          handler(
            db,
            {
              conn,
              opId: admitted.opId,
              params: admitted.params,
              payload,
              signal,
              registry,
              flight,
              approvals,
            },
            config,
          ),
      );
    },
  };
}
