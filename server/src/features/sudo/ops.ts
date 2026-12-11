import { MAX_OP_ID, OP_FRAME_MAX_BYTES } from "@muzzle/wire";
import type { ExclaveOpsDescriptor, ExclaveOpsHandler, OpOutcome, OpsPeer } from "../../core/ops";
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
 * The `EXCLAVE_PROTOCOL_VERSION` mirror: the vault handler keeps its own
 * module-local constant, so this feature does the same rather than importing
 * across the feature boundary for one number.
 */

const EXCLAVE_PROTOCOL_VERSION = 1;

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

/** Frame admission stays hand-written, like the vault handler: `opId` echoes `null` when unusable. */
function parseOpId(raw: unknown): number | null {
  return typeof raw === "number" && Number.isInteger(raw) && raw >= 1 && raw <= MAX_OP_ID
    ? raw
    : null;
}

function sendOpOk(conn: OpsPeer, opId: number, result: unknown): OpOutcome {
  conn.send({ type: "ok", opId, result });
  return { status: "ok", errorCode: null };
}

function sendOpErr(
  conn: OpsPeer,
  opId: number | null,
  code: string,
  message: string,
  details?: Record<string, unknown>,
): OpOutcome {
  const frame: Record<string, unknown> = { type: "err", opId, code, message };
  if (details) frame.details = details;
  conn.send(frame);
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
        limits: {
          maxOpFrameBytes: Math.min(config.opsFrameBytes, OP_FRAME_MAX_BYTES),
          maxConcurrentOps: config.opsMaxConcurrent,
          opsPerWindow: config.opsLimit,
          windowMs: config.opsWindowMs,
          sessionStaleMs: config.sessionStaleMs,
        },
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
            const idempotencyKey =
              typeof payload.idempotencyKey === "string" ? payload.idempotencyKey : null;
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
