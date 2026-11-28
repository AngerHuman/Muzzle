import type { Database } from "bun:sqlite";
import type { OpsPeer } from "../../core/ops";
import { insertOpLog } from "./repository";

/**
 * Runs one `op` frame with the peer's `send` wrapped, so the op's single
 * response frame (`ok`/`err` carrying the same `opId`) is observed, then
 * writes the `ops_log` row. Only the request side is logged — the result
 * payload may carry a secret value and is never recorded.
 */
export function runOpLogged(
  db: Database,
  conn: OpsPeer & { readonly sessionId?: string },
  payload: Record<string, unknown>,
  respond: (peer: OpsPeer) => void,
): void {
  const startedAt = performance.now();
  const opId = typeof payload.opId === "number" ? payload.opId : null;
  let status: "ok" | "err" = "ok";
  let errorCode: string | null = null;
  let answered = false;

  const peer: OpsPeer = {
    identity: conn.identity,
    send(message) {
      if (
        !answered &&
        typeof message === "object" &&
        message !== null &&
        !Array.isArray(message)
      ) {
        const frame = message as Record<string, unknown>;
        if (
          (frame.type === "ok" || frame.type === "err") &&
          frame.opId === opId &&
          !answered
        ) {
          answered = true;
          status = frame.type;
          errorCode = typeof frame.code === "string" ? frame.code : null;
        }
      }
      return conn.send(message);
    },
  };

  try {
    respond(peer);
  } finally {
    if (!answered) {
      status = "err";
      errorCode = "unanswered";
    }
    insertOpLog(db, {
      ts: new Date().toISOString(),
      exclaveId: conn.identity.exclaveId,
      sessionId: conn.sessionId ?? null,
      method: typeof payload.method === "string" ? payload.method : null,
      params:
        typeof payload.params === "object" &&
        payload.params !== null &&
        !Array.isArray(payload.params)
          ? JSON.stringify(payload.params)
          : null,
      status,
      errorCode,
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    });
  }
}
