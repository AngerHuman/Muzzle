import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import type { ExclaveOpsDescriptor, ExclaveOpsHandler, OpOutcome, OpsPeer } from "../../core/ops";
import type { ProviderError, ProviderRegistry } from "../../core/providers/port";
import type { SingleFlight } from "../../core/providers/singleflight";
import { isRecord } from "../../core/validation";
import { parseSecretKey } from "../secrets";
import { listVault, revealFromVault, type VaultFailure } from "./read-model";

const EXCLAVE_PROTOCOL_VERSION = 1;
const MAX_OP_ID = 2 ** 31 - 1;
const MAX_LIST_ENTRIES = 100;
const ENV_VAR_RE = /^[A-Za-z_][A-Za-z0-9_]{0,255}$/;
const FIELD_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const MAX_COMMAND_LENGTH = 1024;
const MAX_ARGS = 128;

export const OPS_METHOD_NAMES = ["secrets.list", "secrets.get", "secrets.inject"] as const;
export type OpsMethodName = (typeof OPS_METHOD_NAMES)[number];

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
  unknown_op: "Unknown operation.",
  bad_request: "Malformed operation request.",
  not_found: "Secret not found.",
  mode_forbidden: "Secret mode is disabled for this key.",
  bin_not_allowed: "Command is not allowed for this secret.",
  secret_pending: "Secret is pending metadata from its external source.",
  busy: "Too many concurrent operations.",
  rate_limited: "Operation rate limit exceeded.",
  server_error: "Internal server error.",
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

type OpWindows = Map<string, number[]>;

function parseOpId(raw: unknown): number | null {
  return typeof raw === "number" && Number.isInteger(raw) && raw >= 1 && raw <= MAX_OP_ID
    ? raw
    : null;
}

function recentOps(
  opWindows: OpWindows,
  windowMs: number,
  exclaveId: string,
  now: number,
): number[] {
  const timestamps = opWindows.get(exclaveId) ?? [];
  const recent = timestamps.filter((ts) => now - ts < windowMs);
  if (recent.length === 0) opWindows.delete(exclaveId);
  else opWindows.set(exclaveId, recent);
  return recent;
}

function rateGate(
  opWindows: OpWindows,
  config: ServerConfig,
  conn: OpsPeer,
  now: number,
): number | null {
  const exclaveId = conn.identity.exclaveId;
  const recent = recentOps(opWindows, config.opsWindowMs, exclaveId, now);
  if (recent.length < config.opsLimit) {
    opWindows.set(exclaveId, [...recent, now]);
    return null;
  }
  const oldest = recent[0] ?? now;
  return Math.max(1, config.opsWindowMs - (now - oldest));
}

function sendOpOk(conn: OpsPeer, opId: number, result: unknown, sourceId?: string): OpOutcome {
  conn.send({ type: "ok", opId, result });
  return { status: "ok", errorCode: null, ...(sourceId ? { sourceId } : {}) };
}

function sendOpErr(
  conn: OpsPeer,
  opId: number | null,
  code: OpErrorCode,
  details?: Record<string, unknown>,
  sourceId?: string,
): OpOutcome {
  const frame: Record<string, unknown> = {
    type: "err",
    opId,
    code,
    message: CODE_MESSAGES[code],
  };
  if (details) frame.details = details;
  conn.send(frame);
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

function parsePagingParam(value: unknown, min: number, max: number): number | undefined | null {
  if (value === undefined) return undefined;
  return typeof value === "number" && Number.isInteger(value) && value >= min && value <= max
    ? value
    : null;
}

function parseFieldParam(value: unknown): string | undefined | null {
  if (value === undefined) return undefined;
  return typeof value === "string" && FIELD_RE.test(value) ? value : null;
}

function isValidEnvVar(value: unknown): value is string {
  return typeof value === "string" && ENV_VAR_RE.test(value);
}

function isValidCommand(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= MAX_COMMAND_LENGTH &&
    value.trim() === value
  );
}

function isValidArgs(value: unknown): value is string[] | undefined {
  if (value === undefined) return true;
  return (
    Array.isArray(value) &&
    value.length <= MAX_ARGS &&
    value.every((entry) => typeof entry === "string")
  );
}

async function opSecretsList(
  db: Database,
  ctx: OpContext,
  config: ServerConfig,
): Promise<OpOutcome> {
  const limit = parsePagingParam(ctx.params.limit, 1, MAX_LIST_ENTRIES);
  const offset = parsePagingParam(ctx.params.offset, 0, MAX_OP_ID);
  if (limit === null || offset === null) {
    return sendOpErr(ctx.conn, ctx.opId, "bad_request");
  }
  return sendOpOk(ctx.conn, ctx.opId, listVault(db, { limit, offset }, config.opsFrameBytes));
}

async function opSecretsGet(db: Database, ctx: OpContext): Promise<OpOutcome> {
  const key = parseSecretKey(ctx.params.key);
  const field = parseFieldParam(ctx.params.field);
  if (key === null || field === null) {
    return sendOpErr(ctx.conn, ctx.opId, "bad_request");
  }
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

async function opSecretsInject(db: Database, ctx: OpContext): Promise<OpOutcome> {
  const { key, envVar, command, args, field } = ctx.params;
  const parsedKey = parseSecretKey(key);
  const parsedField = parseFieldParam(field);
  if (
    parsedKey === null ||
    parsedField === null ||
    !isValidEnvVar(envVar) ||
    !isValidCommand(command) ||
    !isValidArgs(args)
  ) {
    return sendOpErr(ctx.conn, ctx.opId, "bad_request");
  }
  const revealed = await revealFromVault(
    db,
    ctx.registry,
    parsedKey,
    "inject",
    command,
    parsedField,
    ctx.flight,
  );
  if ("error" in revealed) return sendRevealFailure(ctx.conn, ctx.opId, revealed);
  return sendOpOk(ctx.conn, ctx.opId, { value: revealed.value }, revealed.sourceId);
}

type OpsHandler = (db: Database, ctx: OpContext, config: ServerConfig) => Promise<OpOutcome>;

const OPS_METHODS: Record<OpsMethodName, OpsHandler> = {
  "secrets.list": opSecretsList,
  "secrets.get": opSecretsGet,
  "secrets.inject": opSecretsInject,
};

function describeOps(config: ServerConfig): ExclaveOpsDescriptor {
  return {
    protocolVersion: EXCLAVE_PROTOCOL_VERSION,
    capabilities: [...OPS_METHOD_NAMES],
    limits: {
      maxOpFrameBytes: config.opsFrameBytes,
      maxConcurrentOps: config.opsMaxConcurrent,
      opsPerWindow: config.opsLimit,
      windowMs: config.opsWindowMs,
      sessionStaleMs: config.sessionStaleMs,
    },
  };
}

export function createVaultOpsHandler(
  db: Database,
  config: ServerConfig,
  registry?: ProviderRegistry,
  flight?: SingleFlight,
): ExclaveOpsHandler {
  const opWindows: OpWindows = new Map();

  return {
    describe: () => describeOps(config),
    async handle(conn, payload): Promise<OpOutcome> {
      const opId = parseOpId(payload.opId);
      try {
        const retryAfterMs = rateGate(opWindows, config, conn, Date.now());
        if (retryAfterMs !== null) {
          return sendOpErr(conn, opId, "rate_limited", { retryAfterMs });
        }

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
        maxBytes: config.opsFrameBytes,
        bytes,
      });
    },
  };
}
