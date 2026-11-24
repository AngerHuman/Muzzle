import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import { isRecord } from "../../core/validation";
import {
  ENCLAVE_OPS_CAPABILITIES,
  ENCLAVE_PROTOCOL_VERSION,
  type EnclaveConnection,
  type EnclaveOpsDescriptor,
  type EnclaveOpsHandler,
} from "../hub";
import { listSecrets, revealSecret, type SecretRevealResult } from "./service";
import { parseSecretKey } from "./validation";

/**
 * The M2 op envelope over an enclave WS session (server/README.md §8 "Ops v1"):
 *
 *   enclave → server  {"type":"op","opId":1,"method":"secrets.get","params":{...}}
 *   server → enclave  {"type":"ok","opId":1,"result":{...}}
 *   server → enclave  {"type":"err","opId":1,"code":"…","message":"…","details":{…}}
 *
 * Exactly one response per op. Unknown methods, bad schemas, rate-limit and
 * in-flight rejections answer with `err`; the connection is never closed from
 * this path — only the hub's frozen CloseReason table closes sockets.
 */

const MAX_OP_ID = 2 ** 31 - 1;
const ENV_VAR_RE = /^[A-Za-z_][A-Za-z0-9_]{0,255}$/;
// The 128 KiB frame cap dominates in practice: 1024-char commands and 128 args
// only exist to stop pathological payloads that still fit under it.
const MAX_COMMAND_LENGTH = 1024;
const MAX_ARGS = 128;

const CODE_MESSAGES = {
  unknown_op: "Unknown operation.",
  bad_request: "Malformed operation request.",
  not_found: "Secret not found.",
  mode_forbidden: "Secret mode is disabled for this key.",
  bin_not_allowed: "Command is not allowed for this secret.",
  busy: "Too many concurrent operations.",
  rate_limited: "Operation rate limit exceeded.",
  server_error: "Internal server error.",
} as const;

type OpErrorCode = keyof typeof CODE_MESSAGES;

interface Envelope {
  opId: number;
  method: string;
  params: Record<string, unknown>;
}

export function createSecretsOpsHandler(db: Database, config: ServerConfig): EnclaveOpsHandler {
  /** Sliding rate window per enclave id (same shape as `Auth.failedAttempts`). */
  const opWindows = new Map<string, number[]>();
  /** Active ops per connection; structural until M3's async `secrets.rest`. */
  const inFlight = new Map<EnclaveConnection, number>();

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

  const dispatch = (conn: EnclaveConnection, envelope: Envelope): void => {
    const { opId, method, params } = envelope;

    if (method === "secrets.list") {
      const secrets = listSecrets(db).map((record) => ({
        key: record.key,
        modes: {
          plain: record.modes.plain,
          inject: record.modes.inject,
          rest: record.modes.rest,
        },
      }));
      sendOk(conn, opId, { secrets, total: secrets.length, truncated: false });
      return;
    }

    if (method === "secrets.get") {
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
      return;
    }

    if (method === "secrets.inject") {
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
      return;
    }

    // `secrets.rest` is deliberately absent from the M2 catalog: its spec is
    // frozen in README §8, but M3 ships the code.
    sendErr(conn, opId, "unknown_op");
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

    const active = inFlight.get(conn) ?? 0;
    if (active >= config.opsMaxConcurrent) {
      sendErr(conn, opId, "busy");
      return;
    }

    inFlight.set(conn, active + 1);
    try {
      dispatch(conn, { opId, method, params });
    } catch {
      sendErr(conn, opId, "server_error");
    } finally {
      const remaining = (inFlight.get(conn) ?? 1) - 1;
      if (remaining <= 0) inFlight.delete(conn);
      else inFlight.set(conn, remaining);
    }
  };

  const describe = (): EnclaveOpsDescriptor => ({
    protocolVersion: ENCLAVE_PROTOCOL_VERSION,
    capabilities: [...ENCLAVE_OPS_CAPABILITIES],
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
        // `handle` already answers server_error; this is the last line of
        // defence so a defect can never close (or crash) the socket.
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
