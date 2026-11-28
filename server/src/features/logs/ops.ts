import type { Database } from "bun:sqlite";
import type { OpsPeer } from "../../core/ops";
import { insertOpLog } from "./repository";
import type { OpLogStatus } from "./types";

/** `error_code` used when the dispatch produced no `ok`/`err` frame at all. */
export const NO_RESPONSE_CODE = "unanswered";

/**
 * Runs one `op` frame with the peer's `send` wrapped, so the op's single response
 * frame (`ok`/`err`) is observed, then writes the `ops_log` row.
 *
 * - Only the request side is recorded: `secrets.get` answers with the secret value
 *   in `result`, and `result` is never stored. `params` is stored as the exclave
 *   sent it — for `secrets.inject` that includes `command`/`args`, which the agent
 *   controls — capped to `OPS_PARAMS_BYTES`.
 * - The response is matched as "the first `ok`/`err` frame of this dispatch", not
 *   by `opId`: the handler answers malformed requests with `opId: null`, which
 *   cannot match a numeric request id, and a client may send an id the parser
 *   rejects (`opId: 0`). The request `opId` is stored verbatim so both sides can
 *   still be correlated.
 * - `delivered` reflects the transport: an `ok` the channel refused to write
 *   (`send()` → false, dead or full) is not a successful op for the client.
 * - A failed audit write must not disturb the op: the row was already answered, so
 *   the insert is best-effort and its failure is only logged.
 */
export function runOpLogged(
  db: Database,
  conn: OpsPeer & { readonly sessionId?: string },
  payload: Record<string, unknown>,
  respond: (peer: OpsPeer) => void,
): void {
  const startedAt = performance.now();
  // Stamp at receipt: the op is answered synchronously, but the row must say when
  // the request arrived, not when the insert happened.
  const ts = new Date().toISOString();
  const opId =
    typeof payload.opId === "number" && Number.isSafeInteger(payload.opId) ? payload.opId : null;

  let status: OpLogStatus = "err";
  let errorCode: string | null = NO_RESPONSE_CODE;
  let answered = false;
  let delivered = true;

  const peer: OpsPeer = {
    identity: conn.identity,
    send(message) {
      let isResponse = false;
      if (!answered && typeof message === "object" && message !== null && !Array.isArray(message)) {
        const frame = message as Record<string, unknown>;
        if (frame.type === "ok" || frame.type === "err") {
          answered = true;
          isResponse = true;
          status = frame.type;
          errorCode = typeof frame.code === "string" ? frame.code : null;
          const frameOpId = typeof frame.opId === "number" ? frame.opId : null;
          if (frameOpId !== null && opId !== null && frameOpId !== opId) {
            console.warn(`[ops-log] response opId ${frameOpId} != request opId ${opId}`);
          }
        }
      }
      const written = conn.send(message);
      if (isResponse && !written) delivered = false;
      return written;
    },
  };

  try {
    respond(peer);
  } finally {
    try {
      const params =
        typeof payload.params === "object" &&
        payload.params !== null &&
        !Array.isArray(payload.params)
          ? (payload.params as Record<string, unknown>)
          : null;
      insertOpLog(db, {
        ts,
        exclaveId: conn.identity.exclaveId,
        sessionId: conn.sessionId ?? null,
        opId,
        method: typeof payload.method === "string" ? payload.method : null,
        params,
        status,
        errorCode,
        delivered,
        durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
      });
    } catch (error) {
      console.warn("[ops-log] failed to record op:", (error as Error).message);
    }
  }
}
