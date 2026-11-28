import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import type { ExclaveOpsDescriptor, ExclaveOpsHandler, OpOutcome, OpsPeer } from "../../core/ops";
import { isRecord } from "../../core/validation";
import {
  listSecretSummaries,
  MAX_LIST_ENTRIES,
  revealSecret,
  type SecretRevealResult,
} from "./service";
import { parseSecretKey } from "./validation";

/**
 * The M2 op envelope over an exclave WS session (docs/protocol-v1.md "Ops v1"):
 *
 *   exclave → server  {"type":"op","opId":1,"method":"secrets.get","params":{...}}
 *   server → exclave  {"type":"ok","opId":1,"result":{...}}
 *   server → exclave  {"type":"err","opId":1,"code":"…","message":"…","details":{…}}
 *
 * Exactly one response per op. Unknown methods, bad schemas and rate-limit
 * rejections answer with `err`; the connection is never closed from this path —
 * only the hub's frozen CloseReason table closes sockets.
 */

const EXCLAVE_PROTOCOL_VERSION = 1;
const MAX_OP_ID = 2 ** 31 - 1;
const ENV_VAR_RE = /^[A-Za-z_][A-Za-z0-9_]{0,255}$/;
// The 128 KiB frame cap dominates in practice: 1024-char commands and 128 args
// only exist to stop pathological payloads that still fit under it.
const MAX_COMMAND_LENGTH = 1024;
const MAX_ARGS = 128;

/**
 * The frozen M2 method catalog. Exported for the executable contract matrix's
 * completeness check; `OPS_METHODS` and dispatch both derive from this list.
 */
export const OPS_METHOD_NAMES = ["secrets.list", "secrets.get", "secrets.inject"] as const;
export type OpsMethodName = (typeof OPS_METHOD_NAMES)[number];

/**
 * The frozen error registry (docs/protocol-v1.md). Additive only; clients
 * render unknown codes verbatim. `busy` is reserved for the M3 async rest
 * proxy, and `server_error` has dedicated fault tests outside the matrix.
 */
export const OPS_ERROR_CODES = [
  "unknown_op",
  "bad_request",
  "not_found",
  "mode_forbidden",
  "bin_not_allowed",
  "busy",
  "rate_limited",
  "server_error",
] as const;
type OpErrorCode = (typeof OPS_ERROR_CODES)[number];

const CODE_MESSAGES: Record<OpErrorCode, string> = {
  unknown_op: "Unknown operation.",
  bad_request: "Malformed operation request.",
  not_found: "Secret not found.",
  mode_forbidden: "Secret mode is disabled for this key.",
  bin_not_allowed: "Command is not allowed for this secret.",
  // Part of the frozen registry, reserved for M3 async `secrets.rest`:
  // synchronous M2 ops never hold more than one slot per frame.
  busy: "Too many concurrent operations.",
  rate_limited: "Operation rate limit exceeded.",
  server_error: "Internal server error.",
};

interface OpContext {
  conn: OpsPeer;
  opId: number;
  params: Record<string, unknown>;
}

/** Sliding rate window per exclave id (same shape as `Auth.failedAttempts`). */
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
  const recent = timestamps.filter((timestamp) => now - timestamp < windowMs);

  if (recent.length === 0) opWindows.delete(exclaveId);
  else opWindows.set(exclaveId, recent);

  return recent;
}

/** Returns the ms to wait when limited, or null after charging the window. */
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

function sendOpOk(conn: OpsPeer, opId: number, result: unknown): OpOutcome {
  conn.send({ type: "ok", opId, result });
  return { status: "ok", errorCode: null };
}

function sendOpErr(
  conn: OpsPeer,
  opId: number | null,
  code: OpErrorCode,
  details?: Record<string, unknown>,
): OpOutcome {
  const frame: Record<string, unknown> = {
    type: "err",
    opId,
    code,
    message: CODE_MESSAGES[code],
  };
  if (details) frame.details = details;
  conn.send(frame);
  return { status: "err", errorCode: code };
}

/** One shared, exhaustive mapping from `revealSecret` failures to op errors. */
function sendRevealError(
  conn: OpsPeer,
  opId: number,
  revealed: Extract<SecretRevealResult, { error: string }>,
): OpOutcome {
  switch (revealed.error) {
    case "not_found":
      return sendOpErr(conn, opId, "not_found");
    case "mode_forbidden":
      return sendOpErr(conn, opId, "mode_forbidden", { reason: "mode", mode: revealed.mode });
    case "bin_not_allowed":
      return sendOpErr(conn, opId, "bin_not_allowed", {
        reason: "scope",
        scope: "bins",
        command: revealed.command,
      });
    case "field_not_found":
      return sendOpErr(conn, opId, "bad_request", { reason: "field", field: revealed.field });
    case "field_required":
      return sendOpErr(conn, opId, "bad_request", {
        reason: "field_required",
        type: revealed.type,
      });
    case "scope_corrupt":
      console.warn("[secrets] unreadable allowed_bins; treating as deny-all");
      return sendOpErr(conn, opId, "server_error", { reason: "scope_corrupt", scope: "bins" });
    case "data_corrupt":
      console.warn("[secrets] unreadable data blob; refusing to reveal");
      return sendOpErr(conn, opId, "server_error", { reason: "data_corrupt" });
    default: {
      const never: never = revealed;
      void never;
      return sendOpErr(conn, opId, "server_error");
    }
  }
}

/** Sends the revealed value, mapping any failure to the frozen error registry. */
function sendRevealed(
  db: Database,
  conn: OpsPeer,
  opId: number,
  key: string,
  mode: "plain" | "inject",
  command?: string,
  field?: string,
): OpOutcome {
  const revealed = revealSecret(db, key, mode, command, field);
  if ("error" in revealed) {
    return sendRevealError(conn, opId, revealed);
  }
  return sendOpOk(conn, opId, { value: revealed.value });
}

function opSecretsList(db: Database, ctx: OpContext, config: ServerConfig): OpOutcome {
  const limit = parsePagingParam(ctx.params.limit, 1, MAX_LIST_ENTRIES);
  const offset = parsePagingParam(ctx.params.offset, 0, MAX_OP_ID);
  if (limit === null || offset === null) {
    return sendOpErr(ctx.conn, ctx.opId, "bad_request");
  }
  return sendOpOk(
    ctx.conn,
    ctx.opId,
    listSecretSummaries(db, { limit, offset }, config.opsFrameBytes),
  );
}

/**
 * Optional paging integers: absent = default, malformed or out of range =
 * `bad_request`. `limit` runs 1..`MAX_LIST_ENTRIES` (the page cap), `offset`
 * 0..`MAX_OP_ID`.
 */
function parsePagingParam(value: unknown, min: number, max: number): number | undefined | null {
  if (value === undefined) return undefined;
  return typeof value === "number" && Number.isInteger(value) && value >= min && value <= max
    ? value
    : null;
}

const FIELD_RE = /^[A-Za-z0-9_.-]{1,64}$/;

/** `undefined` = absent (default `value` for single-field types), `null` = malformed. */
function parseFieldParam(value: unknown): string | undefined | null {
  if (value === undefined) return undefined;
  return typeof value === "string" && FIELD_RE.test(value) ? value : null;
}

function opSecretsGet(db: Database, ctx: OpContext): OpOutcome {
  const key = parseSecretKey(ctx.params.key);
  // Optional `field` selects a typed payload field (e.g. "username" of a
  // login); multi-field types require it, text/note default to `value`.
  const field = parseFieldParam(ctx.params.field);
  if (key === null || field === null) {
    return sendOpErr(ctx.conn, ctx.opId, "bad_request");
  }
  return sendRevealed(db, ctx.conn, ctx.opId, key, "plain", undefined, field);
}

function isValidEnvVar(value: unknown): value is string {
  return typeof value === "string" && ENV_VAR_RE.test(value);
}

function isValidCommand(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= MAX_COMMAND_LENGTH;
}

function isValidArgs(value: unknown): value is string[] | undefined {
  return (
    value === undefined ||
    (Array.isArray(value) &&
      value.length <= MAX_ARGS &&
      value.every((item) => typeof item === "string" && item.length <= MAX_COMMAND_LENGTH))
  );
}

function opSecretsInject(db: Database, ctx: OpContext): OpOutcome {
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

  return sendRevealed(db, ctx.conn, ctx.opId, parsedKey, "inject", command, parsedField);
}

/**
 * The single source of both `welcome.capabilities` and dispatch: a method
 * cannot be advertised without a handler here, and vice versa. The record
 * type makes a catalog entry without a handler a compile error.
 */
type OpsHandler = (db: Database, ctx: OpContext, config: ServerConfig) => OpOutcome;

const OPS_METHODS: Record<OpsMethodName, OpsHandler> = {
  "secrets.list": opSecretsList,
  "secrets.get": opSecretsGet,
  "secrets.inject": opSecretsInject,
};

function dispatchOp(
  db: Database,
  conn: OpsPeer,
  opId: number,
  method: string,
  params: Record<string, unknown>,
  config: ServerConfig,
): OpOutcome {
  // Own-property lookup: `toString`/`__proto__` must be unknown ops, not
  // Object.prototype members silently answering nothing.
  const handler = Object.hasOwn(OPS_METHODS, method)
    ? OPS_METHODS[method as OpsMethodName]
    : undefined;
  if (!handler) {
    // `secrets.rest` is deliberately absent from the M2 catalog: its spec is
    // frozen in docs/protocol-v1.md, but M3 ships the code.
    return sendOpErr(conn, opId, "unknown_op");
  }

  return handler(db, { conn, opId, params }, config);
}

function handleOps(
  db: Database,
  opWindows: OpWindows,
  config: ServerConfig,
  conn: OpsPeer,
  payload: Record<string, unknown>,
): OpOutcome {
  const opId = parseOpId(payload.opId);

  // Admission order matters: every `op` frame — valid or not — consumes the
  // window, and a rate-limited frame never extends it.
  const now = Date.now();
  const retryAfterMs = rateGate(opWindows, config, conn, now);
  if (retryAfterMs !== null) {
    return sendOpErr(conn, opId, "rate_limited", { retryAfterMs });
  }

  const method = payload.method;
  const params = payload.params;
  if (opId === null || typeof method !== "string" || !isRecord(params)) {
    return sendOpErr(conn, opId, "bad_request");
  }

  try {
    return dispatchOp(db, conn, opId, method, params, config);
  } catch {
    return sendOpErr(conn, opId, "server_error");
  }
}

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

export function createSecretsOpsHandler(db: Database, config: ServerConfig): ExclaveOpsHandler {
  const opWindows: OpWindows = new Map();

  return {
    describe: () => describeOps(config),
    handle(conn, payload) {
      try {
        return handleOps(db, opWindows, config, conn, payload);
      } catch {
        // Best-effort last line of defence: a defect must neither escape nor
        // close the socket. `handleOps` itself already answers server_error
        // for dispatch failures; this only covers the admission path.
        try {
          sendOpErr(conn, null, "server_error");
        } catch {
          // The port contract says send() never throws; even if it did, the
          // socket is the transport's problem, not the ops handler's.
        }
        return { status: "err", errorCode: "server_error" };
      }
    },
    oversize(conn, _bytes) {
      sendOpErr(conn, null, "bad_request", {
        reason: "too_large",
        maxBytes: config.opsFrameBytes,
      });
    },
  };
}
