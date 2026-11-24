import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import { isRecord } from "../../core/validation";
import { type EnclaveConnection, type EnclaveOpsDescriptor, type EnclaveOpsHandler } from "../hub";
import { listSecretSummaries, revealSecret, type SecretRevealResult } from "./service";
import { parseSecretKey } from "./validation";

/**
 * The M2 op envelope over an enclave WS session (server/README.md §8 "Ops v1"):
 *
 *   enclave → server  {"type":"op","opId":1,"method":"secrets.get","params":{...}}
 *   server → enclave  {"type":"ok","opId":1,"result":{...}}
 *   server → enclave  {"type":"err","opId":1,"code":"…","message":"…","details":{…}}
 *
 * Exactly one response per op. Unknown methods, bad schemas and rate-limit
 * rejections answer with `err`; the connection is never closed from this path —
 * only the hub's frozen CloseReason table closes sockets.
 */

const ENCLAVE_PROTOCOL_VERSION = 1;
const MAX_OP_ID = 2 ** 31 - 1;
const ENV_VAR_RE = /^[A-Za-z_][A-Za-z0-9_]{0,255}$/;
// The 128 KiB frame cap dominates in practice: 1024-char commands and 128 args
// only exist to stop pathological payloads that still fit under it.
const MAX_COMMAND_LENGTH = 1024;
const MAX_ARGS = 128;

/**
 * The frozen M2 method catalog. Exported for the executable contract matrix's
 * completeness check; `describe()` and dispatch both derive from this list.
 */
export const OPS_METHOD_NAMES = ["secrets.list", "secrets.get", "secrets.inject"] as const;
export type OpsMethodName = (typeof OPS_METHOD_NAMES)[number];

/**
 * The frozen error registry (server/README.md §8). Additive only; clients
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
  conn: EnclaveConnection;
  opId: number;
  params: Record<string, unknown>;
}

export function createSecretsOpsHandler(db: Database, config: ServerConfig): EnclaveOpsHandler {
  /** Sliding rate window per enclave id (same shape as `Auth.failedAttempts`). */
  const opWindows = new Map<string, number[]>();

  const recentOps = (enclaveId: string, now: number): number[] => {
    const timestamps = opWindows.get(enclaveId) ?? [];
    const recent = timestamps.filter((timestamp) => now - timestamp < config.opsWindowMs);

    if (recent.length === 0) opWindows.delete(enclaveId);
    else opWindows.set(enclaveId, recent);

    return recent;
  };

  const sendOk = (conn: EnclaveConnection, opId: number, result: unknown): void => {
    conn.send({ type: "ok", opId, result });
  };

  const sendErr = (
    conn: EnclaveConnection,
    opId: number | null,
    code: OpErrorCode,
    details?: Record<string, unknown>,
  ): void => {
    const frame: Record<string, unknown> = {
      type: "err",
      opId,
      code,
      message: CODE_MESSAGES[code],
    };
    if (details) frame.details = details;
    conn.send(frame);
  };

  /** One shared, exhaustive mapping from `revealSecret` failures to op errors. */
  const sendRevealError = (
    conn: EnclaveConnection,
    opId: number,
    revealed: Extract<SecretRevealResult, { error: string }>,
  ): void => {
    switch (revealed.error) {
      case "not_found":
        sendErr(conn, opId, "not_found");
        return;
      case "mode_forbidden":
        sendErr(conn, opId, "mode_forbidden", { reason: "mode", mode: revealed.mode });
        return;
      case "bin_not_allowed":
        sendErr(conn, opId, "bin_not_allowed", {
          reason: "scope",
          scope: "bins",
          command: revealed.command,
        });
        return;
      case "scope_corrupt":
        console.warn("[secrets] unreadable allowed_bins; treating as deny-all");
        sendErr(conn, opId, "server_error", { reason: "scope_corrupt", scope: "bins" });
        return;
      default: {
        const never: never = revealed;
        void never;
        sendErr(conn, opId, "server_error");
      }
    }
  };

  const rateGate = (conn: EnclaveConnection, now: number): number | null => {
    const enclaveId = conn.identity.enclaveId;
    const recent = recentOps(enclaveId, now);

    if (recent.length >= config.opsLimit) {
      const oldest = recent[0] ?? now;
      return Math.max(1, config.opsWindowMs - (now - oldest));
    }

    opWindows.set(enclaveId, [...recent, now]);
    return null;
  };

  /**
   * The single source of both `welcome.capabilities` and dispatch: a method
   * cannot be advertised without a handler here, and vice versa. The record
   * type makes a catalog entry without a handler a compile error.
   */
  const OPS_METHODS: Record<OpsMethodName, (ctx: OpContext) => void> = {
    "secrets.list": ({ conn, opId }) => {
      sendOk(conn, opId, listSecretSummaries(db));
    },

    "secrets.get": ({ conn, opId, params }) => {
      const key = parseSecretKey(params.key);
      if (key === null) {
        sendErr(conn, opId, "bad_request");
        return;
      }

      const revealed = revealSecret(db, key, "plain");
      if ("error" in revealed) {
        sendRevealError(conn, opId, revealed);
        return;
      }

      sendOk(conn, opId, { value: revealed.value });
    },

    "secrets.inject": ({ conn, opId, params }) => {
      const { key, envVar, command, args } = params;
      const parsedKey = parseSecretKey(key);
      const validEnvVar = typeof envVar === "string" && ENV_VAR_RE.test(envVar);
      const validCommand =
        typeof command === "string" && command.length > 0 && command.length <= MAX_COMMAND_LENGTH;
      const validArgs =
        args === undefined ||
        (Array.isArray(args) &&
          args.length <= MAX_ARGS &&
          args.every((item) => typeof item === "string" && item.length <= MAX_COMMAND_LENGTH));

      if (parsedKey === null || !validEnvVar || !validCommand || !validArgs) {
        sendErr(conn, opId, "bad_request");
        return;
      }

      const revealed = revealSecret(db, parsedKey, "inject", command);
      if ("error" in revealed) {
        sendRevealError(conn, opId, revealed);
        return;
      }

      sendOk(conn, opId, { value: revealed.value });
    },
  };

  const CAPABILITIES = [...OPS_METHOD_NAMES];

  const dispatch = (
    conn: EnclaveConnection,
    opId: number,
    method: string,
    params: Record<string, unknown>,
  ): void => {
    // Own-property lookup: `toString`/`__proto__` must be unknown ops, not
    // Object.prototype members silently answering nothing.
    const handler = Object.hasOwn(OPS_METHODS, method)
      ? OPS_METHODS[method as OpsMethodName]
      : undefined;
    if (!handler) {
      // `secrets.rest` is deliberately absent from the M2 catalog: its spec is
      // frozen in README §8, but M3 ships the code.
      sendErr(conn, opId, "unknown_op");
      return;
    }

    handler({ conn, opId, params });
  };

  const handle = (conn: EnclaveConnection, payload: Record<string, unknown>): void => {
    const rawOpId = payload.opId;
    const opId =
      typeof rawOpId === "number" &&
      Number.isInteger(rawOpId) &&
      rawOpId >= 1 &&
      rawOpId <= MAX_OP_ID
        ? rawOpId
        : null;

    // Admission order matters: every `op` frame — valid or not — consumes the
    // window, and a rate-limited frame never extends it.
    const now = Date.now();
    const retryAfterMs = rateGate(conn, now);
    if (retryAfterMs !== null) {
      sendErr(conn, opId, "rate_limited", { retryAfterMs });
      return;
    }

    const method = payload.method;
    const params = payload.params;
    if (opId === null || typeof method !== "string" || !isRecord(params)) {
      sendErr(conn, opId, "bad_request");
      return;
    }

    try {
      dispatch(conn, opId, method, params);
    } catch {
      sendErr(conn, opId, "server_error");
    }
  };

  const describe = (): EnclaveOpsDescriptor => ({
    protocolVersion: ENCLAVE_PROTOCOL_VERSION,
    capabilities: [...CAPABILITIES],
    limits: {
      maxOpFrameBytes: config.opsFrameBytes,
      maxConcurrentOps: config.opsMaxConcurrent,
      opsPerWindow: config.opsLimit,
      windowMs: config.opsWindowMs,
      sessionStaleMs: config.sessionStaleMs,
    },
  });

  return {
    describe,
    handle(conn, payload) {
      try {
        handle(conn, payload);
      } catch {
        // Best-effort last line of defence: a defect must neither escape nor
        // close the socket. `handle` itself already answers server_error for
        // dispatch failures; this only covers the admission path.
        try {
          sendErr(conn, null, "server_error");
        } catch {
          // The port contract says send() never throws; even if it did, the
          // socket is the transport's problem, not the ops handler's.
        }
      }
    },
    oversize(conn, _bytes) {
      sendErr(conn, null, "bad_request", {
        reason: "too_large",
        maxBytes: config.opsFrameBytes,
      });
    },
  };
}
