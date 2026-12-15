import type { Database } from "bun:sqlite";
import {
  ENV_VAR_RE,
  FIELD_RE,
  isAllowedInjectEnvMapKey,
  isDeniedInjectEnvVar,
  MAX_ARGS,
  MAX_COMMAND_LENGTH,
  MAX_INJECT_ENV_FIELDS,
  MAX_INT31,
  MAX_LIST_ENTRIES,
  OPS_METHOD_NAMES,
  type OpsMethodName,
} from "@muzzle/protocol";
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
  Transform,
} from "@muzzle/validator";
import { OP_FRAME_MAX_BYTES } from "@muzzle/wire";
import type { ServerConfig } from "../../core/config";
import type { ExclaveOpsDescriptor, ExclaveOpsHandler, OpOutcome, OpsPeer } from "../../core/ops";
import {
  buildOpsLimits,
  COMPOSE_ERROR_MESSAGES,
  EXCLAVE_PROTOCOL_VERSION,
  parseOpId,
  sendOpsError,
  sendOpsOk,
} from "../../core/ops";
import type { ProviderError, ProviderRegistry } from "../../core/providers/port";
import type { SingleFlight } from "../../core/providers/singleflight";
import { compileDto, isRecord } from "../../core/validation";
import { parseSecretKey } from "../secrets";
import { listVault, revealFieldsFromVault, revealFromVault, type VaultFailure } from "./read-model";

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
  "secret_pending",
  "busy",
  "rate_limited",
  "server_error",
  "upstream_unavailable",
  "upstream_auth",
  "upstream_timeout",
  "upstream_rate_limited",
] as const;
type OpErrorCode = (typeof OPS_ERROR_CODES)[number];

const CODE_MESSAGES: Record<OpErrorCode, string> = {
  // The shared codes (unknown_op/bad_request/rate_limited/server_error) come
  // from the single copy in `core/ops`; only the vault-specific texts live here.
  ...COMPOSE_ERROR_MESSAGES,
  not_found: "Secret not found.",
  mode_forbidden: "Secret mode is disabled for this key.",
  bin_not_allowed: "Command is not allowed for this secret.",
  secret_pending: "Secret is pending metadata from its external source.",
  busy: "Too many concurrent operations.",
  upstream_unavailable: "External secret source is unavailable.",
  upstream_auth: "External secret source authentication failed.",
  upstream_timeout: "External secret source timed out.",
  upstream_rate_limited: "External secret source rate-limited the request.",
};

interface OpContext {
  conn: OpsPeer;
  opId: number;
  params: Record<string, unknown>;
  registry?: ProviderRegistry;
  flight?: SingleFlight;
}

/**
 * Thin wrappers over the shared `core/ops` frame senders: they add the
 * `OpOutcome` the hub logs. The frame shape and the shared error texts are
 * owned by `core/ops`.
 */
function sendOpOk(conn: OpsPeer, opId: number, result: unknown, sourceId?: string): OpOutcome {
  sendOpsOk(conn, opId, result);
  return { status: "ok", errorCode: null, ...(sourceId ? { sourceId } : {}) };
}

function sendOpErr(
  conn: OpsPeer,
  opId: number | null,
  code: OpErrorCode,
  details?: Record<string, unknown>,
  sourceId?: string,
): OpOutcome {
  sendOpsError(conn, opId, code, CODE_MESSAGES[code], details);
  return { status: "err", errorCode: code, ...(sourceId ? { sourceId } : {}) };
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

/** `secrets.list` params: absent means default, anything else must be in range. */
class ListParamsDto {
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

  static readonly validator = compileDto(ListParamsDto);
}

/**
 * The envelope `secrets.get` and `secrets.inject` share. `key` goes through
 * `parseSecretKey` — the same rule REST uses, including its trim — and the
 * transform output (`string | null`) is what `@IsString` rejects, so ops and
 * REST cannot drift apart.
 */
class SecretParamsDto {
  @IsString()
  @Transform(parseSecretKey)
  key: string;

  @Matches(FIELD_RE)
  @IsOptional()
  field?: string;

  static readonly validator = compileDto(SecretParamsDto);
}

const isUnpadded = (value: unknown): boolean => typeof value === "string" && value.trim() === value;

/**
 * `@Matches(ENV_VAR_RE)` only checks syntax: a well-formed `LD_PRELOAD` would
 * hand the secret to the child's loader instead of to the command, so the
 * shared denylist runs on top. A non-string is left to `@Matches` so the same
 * bad value is not reported twice.
 */
const isNotDeniedEnvVar = (value: unknown): boolean =>
  typeof value !== "string" || !isDeniedInjectEnvVar(value);

/**
 * The multi-field `env: Record<envVar, field>` map: a plain object of 1..16
 * entries, every env name allowed by the shared policy (syntax + denylist +
 * never a prototype member) and every field name a legal field identifier.
 * Duplicate env names cannot survive JSON decoding (an object keeps one key),
 * so uniqueness holds by construction; the prototype-member guard is what a
 * decoded `{"__proto__": …}` actually needs.
 */
const isValidInjectEnvMap = (value: unknown): boolean => {
  if (!isRecord(value)) return false;
  const entries = Object.entries(value);
  if (entries.length < 1 || entries.length > MAX_INJECT_ENV_FIELDS) return false;
  for (const [envVar, field] of entries) {
    if (!isAllowedInjectEnvMapKey(envVar)) return false;
    if (typeof field !== "string" || !FIELD_RE.test(field) || field in Object.prototype) {
      return false;
    }
  }
  return true;
};

/**
 * `secrets.inject` adds the exec envelope the hub gates on. Two additive,
 * mutually exclusive forms share it: the legacy `envVar` (+ optional `field`)
 * and the multi-field `env` map — the handler rejects a mix or neither.
 */
class InjectParamsDto extends SecretParamsDto {
  @Custom(isNotDeniedEnvVar)
  @Matches(ENV_VAR_RE)
  @IsOptional()
  envVar?: string;

  @Custom(isValidInjectEnvMap)
  @IsOptional()
  env?: Record<string, string>;

  // A command is executed as-is, so padding is a client bug, not a path to trim.
  @Custom(isUnpadded)
  @MaxLength(MAX_COMMAND_LENGTH)
  @IsNotEmpty()
  command: string;

  @IsArrayOf("string", { maxSize: MAX_ARGS })
  @IsOptional()
  args?: string[];

  static override readonly validator = compileDto(InjectParamsDto);
}

async function opSecretsList(
  db: Database,
  ctx: OpContext,
  config: ServerConfig,
): Promise<OpOutcome> {
  const params = ListParamsDto.validator.validate(ctx.params);
  if (!params.ok) return sendOpErr(ctx.conn, ctx.opId, "bad_request");
  return sendOpOk(
    ctx.conn,
    ctx.opId,
    listVault(db, params.value, Math.min(config.opsFrameBytes, OP_FRAME_MAX_BYTES)),
  );
}

async function opSecretsGet(db: Database, ctx: OpContext): Promise<OpOutcome> {
  const params = SecretParamsDto.validator.validate(ctx.params);
  if (!params.ok) return sendOpErr(ctx.conn, ctx.opId, "bad_request");
  const { key, field } = params.value;
  const revealed = await revealFromVault(
    db,
    ctx.registry,
    key,
    "plain",
    undefined,
    field,
    ctx.flight,
  );
  if ("error" in revealed) return sendRevealFailure(ctx.conn, ctx.opId, revealed);
  return sendOpOk(ctx.conn, ctx.opId, { value: revealed.value }, revealed.sourceId);
}

async function opSecretsInject(
  db: Database,
  ctx: OpContext,
  config: ServerConfig,
): Promise<OpOutcome> {
  const params = InjectParamsDto.validator.validate(ctx.params);
  if (!params.ok) return sendOpErr(ctx.conn, ctx.opId, "bad_request");
  // `args` is validated but not forwarded: the hub gates on the command, the
  // exclave builds the argv.
  const { key, command, field, envVar, env } = params.value;
  // Exactly one injection form: the legacy `envVar` (+ optional `field`) or the
  // multi-field `env` map. Both together or neither is a bad_request.
  if ((env !== undefined) === (envVar !== undefined)) {
    return sendOpErr(ctx.conn, ctx.opId, "bad_request");
  }
  if (env !== undefined && field !== undefined) return sendOpErr(ctx.conn, ctx.opId, "bad_request");

  if (env !== undefined) {
    // One atomic op: every field is authorized and read from the same
    // snapshot; a single failure returns the error and zero values.
    const fields = [...new Set(Object.values(env))];
    const revealed = await revealFieldsFromVault(
      db,
      ctx.registry,
      key,
      "inject",
      command,
      fields,
      ctx.flight,
    );
    if ("error" in revealed) return sendRevealFailure(ctx.conn, ctx.opId, revealed);
    const result = {
      values: revealed.values,
      type: revealed.type,
      sensitiveFields: revealed.sensitiveFields,
    };
    // The answer must fit the ops frame budget like any other result: refuse
    // (without any value) rather than emit a frame the wire would reject.
    const budget = Math.min(config.opsFrameBytes, OP_FRAME_MAX_BYTES);
    const resultBytes = Buffer.byteLength(JSON.stringify(result), "utf8");
    // Headroom for the RESULT envelope (opId + durationMs + punctuation).
    if (resultBytes + 64 > budget) {
      return sendOpErr(ctx.conn, ctx.opId, "bad_request", {
        reason: "too_large",
        maxBytes: budget,
      });
    }
    return sendOpOk(ctx.conn, ctx.opId, result, revealed.sourceId);
  }

  const revealed = await revealFromVault(
    db,
    ctx.registry,
    key,
    "inject",
    command,
    field,
    ctx.flight,
  );
  if ("error" in revealed) return sendRevealFailure(ctx.conn, ctx.opId, revealed);
  return sendOpOk(ctx.conn, ctx.opId, { value: revealed.value }, revealed.sourceId);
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
    protocolVersion: EXCLAVE_PROTOCOL_VERSION,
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
): ExclaveOpsHandler {
  // No rate gate here: `composeExclaveOps` applies the one shared
  // `opsLimit / opsWindowMs` window across every composed handler, so a
  // vault handler composed into it must not charge the budget twice.
  return {
    describe: () => describeOps(config),
    async handle(conn, payload): Promise<OpOutcome> {
      const opId = parseOpId(payload.opId);
      try {
        const method = payload.method;
        const params = payload.params;
        if (opId === null || typeof method !== "string" || !isRecord(params)) {
          return sendOpErr(conn, opId, "bad_request");
        }

        const handler = Object.hasOwn(OPS_METHODS, method)
          ? OPS_METHODS[method as OpsMethodName]
          : undefined;
        if (!handler) {
          return sendOpErr(conn, opId, "unknown_op");
        }

        return await handler(db, { conn, opId, params, registry, flight }, config);
      } catch {
        return sendOpErr(conn, opId, "server_error");
      }
    },
    oversize(conn, bytes) {
      sendOpErr(conn, null, "bad_request", {
        reason: "too_large",
        maxBytes: Math.min(config.opsFrameBytes, OP_FRAME_MAX_BYTES),
        bytes,
      });
    },
  };
}
