import { SUDO_REQUEST_LIMITS } from "@muzzle/protocol/sudo";
import type { ExclaveOpsDescriptor, ExclaveOpsHandler, OpOutcome, OpsPeer } from "../../core/ops";
import {
  buildOpsLimits,
  COMPOSE_ERROR_MESSAGES,
  parseOpId,
  sendOpsError,
  sendOpsOk,
} from "../../core/ops";
import { isRecord } from "../../core/validation";
import {
  handleSudoExecdDownloadToken,
  handleSudoReport,
  handleSudoRequest,
  handleSudoStatus,
} from "./service";
import { SudoError, type SudoServiceDeps } from "./types";
import {
  validateSudoExecdDownloadTokenParams,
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
 * The wire contract (op-id admission, advertised limits, frame shape) is
 * shared from `core/ops`, so this feature cannot drift from the vault
 * handler's without the shared helpers changing.
 */

/** Exactly the methods this handler dispatches; `composeExclaveOps` unions them into `welcome`. */
const SUDO_OP_METHODS = [
  "sudo.request",
  "sudo.status",
  "sudo.report",
  "sudo.execdDownloadToken",
] as const;

/**
 * The methods allowed as the FIRST frame of a connection, before any HELLO
 * (the tunnel kernel's `ephemeralOps`): the installer's one-shot token mint.
 * It needs no session — the mTLS certificate names the exclave — so it rides
 * the ephemeral pre-HELLO path outside the session slot and never contends
 * for the 4409 slot while the agent tunnel is live. The composition root
 * passes this list to the exclave TCP transport.
 */
export const SUDO_EPHEMERAL_OP_METHODS: readonly string[] = ["sudo.execdDownloadToken"];

/**
 * The errors this handler itself raises reuse the shared
 * `COMPOSE_ERROR_MESSAGES` from `core/ops` (the exclave is not trusted with
 * a schema oracle, so the texts are fixed); `SudoError` frames carry the
 * domain service's own message.
 */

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
          return sendOpErr(conn, opId, "bad_request", COMPOSE_ERROR_MESSAGES.bad_request);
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
          case "sudo.execdDownloadToken": {
            // The installer's one-shot mint. On the ephemeral pre-HELLO path
            // `conn.sessionId` is absent — this op never reads it; on an
            // admitted tunnel it behaves identically (same authz).
            const validated = validateSudoExecdDownloadTokenParams(params);
            const result = await handleSudoExecdDownloadToken(
              deps,
              conn.identity.exclaveId,
              validated,
            );
            return sendOpOk(conn, opId, result);
          }
          default:
            return sendOpErr(conn, opId, "unknown_op", COMPOSE_ERROR_MESSAGES.unknown_op);
        }
      } catch (error) {
        if (error instanceof SudoError) {
          return sendOpErr(conn, opId, error.code, error.message, error.details);
        }
        return sendOpErr(conn, opId, "server_error", COMPOSE_ERROR_MESSAGES.server_error);
      }
    },
    // No `oversize`: `composeExclaveOps` forwards oversize frames to the
    // first composed handler (the vault one), which owns the frame cap.
  };
}
