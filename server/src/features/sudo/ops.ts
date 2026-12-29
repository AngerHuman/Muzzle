import { SUDO_REQUEST_LIMITS } from "@muzzle/protocol/sudo";
import type { ExclaveOpsDescriptor, ExclaveOpsHandler, OpOutcome, OpsPeer } from "../../core/ops";
import {
  buildOpsLimits,
  COMPOSE_ERROR_MESSAGES,
  dispatchOpFrame,
  sendOpsError,
  sendOpsOk,
} from "../../core/ops";
import { OperationsError } from "../operations";
import { handleSudoExecdDownloadToken, handleSudoReport, handleSudoRequest } from "./service";
import { SudoError, type SudoServiceDeps } from "./types";
import {
  validateSudoExecdDownloadTokenParams,
  validateSudoReportParams,
  validateSudoRequestParams,
} from "./validation";

/**
 * The sudo ops handler: routes `sudo.request` / `sudo.report` frames to the
 * domain service and answers with `OpResult` / `ErrorMessage` frames. Two
 * deliberate omissions, both owned elsewhere:
 *
 * - **No rate gate.** `composeExclaveOps` applies one shared sliding window
 *   (`opsLimit / opsWindowMs`) across every composed handler, so `sudo.*`
 *   shares the `secrets.*` budget instead of doubling it.
 * - **No `retryable` flag.** The hub's error matrix (`ports-v2.ts`) stamps it
 *   on every `ErrorMessage`; the frame here carries code + message + details.
 *
 * Since 0.10.0 PR 2 `sudo.status` is RETIRED: the request lifecycle lives in
 * the unified operations plane (`operations.get` / `operations.wait` /
 * `operations.claim`), and the method is removed from this table (a frame
 * naming it answers `unknown_op`).
 *
 * The wire contract (op-id admission, advertised limits, frame shape) is
 * shared from `core/ops`, so this feature cannot drift from the vault
 * handler's without the shared helpers changing.
 */

/** Exactly the methods this handler dispatches; `composeExclaveOps` unions them into `welcome`. */
const SUDO_OP_METHODS = ["sudo.request", "sudo.report", "sudo.execdDownloadToken"] as const;

/**
 * Methods allowed as the FIRST frame pre-HELLO (the kernel's `ephemeralOps`):
 * the installer's one-shot token mint — the mTLS certificate names the
 * exclave, so no session is needed and no 4409 slot is contended.
 */
export const SUDO_EPHEMERAL_OP_METHODS: readonly string[] = ["sudo.execdDownloadToken"];

/**
 * The errors this handler itself raises reuse the shared
 * `COMPOSE_ERROR_MESSAGES` from `core/ops` (the exclave is not trusted with
 * a schema oracle, so the texts are fixed); `SudoError` frames carry the
 * domain service's own message. Frames go out through the shared
 * `core/ops` outcome primitives (`sendOpsOk`/`sendOpsError`).
 */

/**
 * Builds the `sudo.*` ops handler from a `SudoServiceDeps` bag. Validation
 * throws `SudoError` (its `details` carry the machine `reason`); the shared
 * dispatch shell's error mapper turns it into the domain service's own
 * frame, and any non-`SudoError` defect becomes a fixed `server_error` — the
 * handler never rejects, matching the `ExclaveOpsHandler` contract.
 *
 * The mapper also answers `OperationsError` directly (0.10.0 PR 2): the
 * unified idempotency matrix of `createOperation` throws them (e.g.
 * `operation_already_consumed` on a same-key replay after a consumed sync
 * mint, `bad_request`/`idempotency_mismatch` on a key reused with different
 * params), and their codes are the wire codes the operations plane owns.
 */
export function createSudoOpsHandler(deps: SudoServiceDeps): ExclaveOpsHandler {
  const config = deps.config;

  type SudoMethod = (typeof SUDO_OP_METHODS)[number];
  type SudoMethodHandler = (
    conn: OpsPeer,
    opId: number,
    params: Record<string, unknown>,
    payload: Record<string, unknown>,
  ) => Promise<OpOutcome>;

  // The method table the shared dispatch shell (core/ops dispatchOpFrame)
  // admits against; the Record typing keeps it exactly SUDO_OP_METHODS.
  const methods: Record<SudoMethod, SudoMethodHandler> = {
    "sudo.request": async (conn, opId, params, payload) => {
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
          return sendOpsError(conn, opId, "bad_request", "Idempotency key is too long.", {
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
        // The caller's HELLO capabilities gate the approval path: an old
        // client (no operations.v1) is refused up front instead of parking
        // an operation it could never claim.
        conn.helloCapabilities,
      );
      return sendOpsOk(conn, opId, result);
    },
    "sudo.report": async (conn, opId, params, _payload) => {
      const validated = validateSudoReportParams(params);
      handleSudoReport(deps, conn.identity.exclaveId, validated);
      return sendOpsOk(conn, opId, { reported: true });
    },
    "sudo.execdDownloadToken": async (conn, opId, params, _payload) => {
      // The one-shot mint; it never reads `conn.sessionId` (absent pre-HELLO).
      const validated = validateSudoExecdDownloadTokenParams(params);
      const result = await handleSudoExecdDownloadToken(deps, conn.identity.exclaveId, validated);
      return sendOpsOk(conn, opId, result);
    },
  };

  return {
    describe(): ExclaveOpsDescriptor {
      return {
        capabilities: [...SUDO_OP_METHODS],
        limits: buildOpsLimits(config),
      };
    },
    async handle(conn, payload): Promise<OpOutcome> {
      return dispatchOpFrame(
        conn,
        payload,
        methods,
        (c, id, code) => sendOpsError(c, id, code, COMPOSE_ERROR_MESSAGES[code]),
        (handler, admitted) => handler(conn, admitted.opId, admitted.params, payload),
        (error, c, id) => {
          if (error instanceof SudoError) {
            return sendOpsError(c, id, error.code, error.message, error.details);
          }
          if (error instanceof OperationsError) {
            return sendOpsError(c, id, error.code, error.message, error.details);
          }
          return undefined;
        },
      );
    },
  };
}
