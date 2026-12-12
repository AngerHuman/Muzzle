import { SUDO_REQUEST_LIMITS } from "@muzzle/protocol/sudo";
import { OP_FRAME_MAX_BYTES } from "@muzzle/wire";
import type { ExclaveOpsDescriptor, ExclaveOpsHandler, OpOutcome, OpsPeer } from "../../core/ops";
import {
  buildOpsLimits,
  EXCLAVE_PROTOCOL_VERSION,
  parseOpId,
  sendOpsError,
  sendOpsOk,
} from "../../core/ops";
import { isRecord } from "../../core/validation";
import { handleSudoReport, handleSudoRequest, handleSudoStatus } from "./service";
import { SudoError, type SudoServiceDeps } from "./types";
import {
  validateSudoReportParams,
  validateSudoRequestParams,
  validateSudoStatusParams,
} from "./validation";

/**
 * The sudo ops handler: routes `sudo.request` / `sudo.status` / `sudo.report`
 * frames to the domain service and answers with `OpResult` / `ErrorMessage`
 * frames. Two deliberate omissions, both owned elsewhere:
 *
 * - **No rate gate.** `composeExclaveOps` applies one shared sliding window
 *   (`opsLimit / opsWindowMs`) across every composed handler, so `sudo.*`
 *   shares the `secrets.*` budget instead of doubling it.
 * - **No `retryable` flag.** The hub's error matrix (`ports-v2.ts`) stamps it
 *   on every `ErrorMessage`; the frame here carries code + message + details.
 *
 * The wire contract (protocol version, op-id admission, advertised limits,
 * frame shape) is shared from `core/ops`, so this feature cannot drift from
 * the vault handler's without the shared helpers changing.
 */

/** Exactly the methods this handler dispatches; `composeExclaveOps` unions them into `welcome`. */
const SUDO_OP_METHODS = ["sudo.request", "sudo.status", "sudo.report"] as const;

/**
 * Messages for the errors this handler itself raises. `SudoError` frames carry
 * the domain service's own message; everything else answers a fixed text (the
 * exclave is not trusted with a schema oracle).
 */
const CODE_MESSAGES = {
  unknown_op: "Unknown operation.",
  bad_request: "Malformed operation request.",
  server_error: "Internal server error.",
} as const;

/** Thin wrappers over the shared `core/ops` frame senders: they add the `OpOutcome` the hub logs. */
function sendOpOk(conn: OpsPeer, opId: number, result: unknown): OpOutcome {
  sendOpsOk(conn, opId, result);
  return { status: "ok", errorCode: null };
}

function sendOpErr(
  conn: OpsPeer,
  opId: number | null,
  code: string,
  message: string,
  details?: Record<string, unknown>,
): OpOutcome {
  sendOpsError(conn, opId, code, message, details);
  return { status: "err", errorCode: code };
}

/**
 * Builds the `sudo.*` ops handler from a `SudoServiceDeps` bag. Validation
 * throws `SudoError` (its `details` carry the machine `reason`), and any
 * non-`SudoError` defect becomes a fixed `server_error` — the handler never
 * rejects, matching the `ExclaveOpsHandler` contract.
 */
export function createSudoOpsHandler(deps: SudoServiceDeps): ExclaveOpsHandler {
  const config = deps.config;

  return {
    describe(): ExclaveOpsDescriptor {
      return {
        protocolVersion: EXCLAVE_PROTOCOL_VERSION,
        capabilities: [...SUDO_OP_METHODS],
        limits: buildOpsLimits(config),
      };
    },
    async handle(conn, payload): Promise<OpOutcome> {
      const opId = parseOpId(payload.opId);
      try {
        const method = payload.method;
        const params = payload.params;
        if (opId === null || typeof method !== "string" || !isRecord(params)) {
          return sendOpErr(conn, opId, "bad_request", CODE_MESSAGES.bad_request);
        }

        switch (method) {
          case "sudo.request": {
            const validated = validateSudoRequestParams(params);
            const rawIdempotencyKey = payload.idempotencyKey;
            // An empty or whitespace-only key is no key at all: `""` must not
            // become the replay bucket every keyless request of an exclave
            // would share. A present key is bounded like `requestId` — it is
            // written into an indexed column and kept for the retention
            // window, so an unbounded one is a storage DoS.
            let idempotencyKey: string | null = null;
            if (typeof rawIdempotencyKey === "string" && rawIdempotencyKey.trim() !== "") {
              if (rawIdempotencyKey.length > SUDO_REQUEST_LIMITS.maxRequestIdLength) {
                return sendOpErr(conn, opId, "bad_request", "Idempotency key is too long.", {
                  reason: "idempotencyKey",
                  maxLength: SUDO_REQUEST_LIMITS.maxRequestIdLength,
                });
              }
              idempotencyKey = rawIdempotencyKey;
            }
            const result = await handleSudoRequest(
              deps,
              conn.identity.exclaveId,
              conn.sessionId ?? null,
              validated,
              idempotencyKey,
            );
            return sendOpOk(conn, opId, result);
          }
          case "sudo.status": {
            const validated = validateSudoStatusParams(params);
            const result = handleSudoStatus(deps, conn.identity.exclaveId, validated.requestId);
            return sendOpOk(conn, opId, result);
          }
          case "sudo.report": {
            const validated = validateSudoReportParams(params);
            handleSudoReport(deps, conn.identity.exclaveId, validated);
            return sendOpOk(conn, opId, { reported: true });
          }
          default:
            return sendOpErr(conn, opId, "unknown_op", CODE_MESSAGES.unknown_op);
        }
      } catch (error) {
        if (error instanceof SudoError) {
          return sendOpErr(conn, opId, error.code, error.message, error.details);
        }
        return sendOpErr(conn, opId, "server_error", CODE_MESSAGES.server_error);
      }
    },
    oversize(conn, bytes) {
      sendOpErr(conn, null, "bad_request", CODE_MESSAGES.bad_request, {
        reason: "too_large",
        maxBytes: Math.min(config.opsFrameBytes, OP_FRAME_MAX_BYTES),
        bytes,
      });
    },
  };
}
