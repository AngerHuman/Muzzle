import { isRecord } from "@muzzle/protocol/guards";
import type {
  OperationMaterializer,
  OperationMaterializerContext,
  OperationRow,
} from "../operations";

/**
 * HITP Phase 1 PR 3: the `browser.takeover` claim materializer.
 *
 * VALUE-FREE by construction: the operator already released control before
 * the operation became ready (the release transitions the row
 * `waiting_human → ready` via decideOperation), so the claim carries no
 * artifact — only the session id from the sanitized details metadata and
 * the release identity/timestamp the decision stamped on the row
 * (decision_actor / decided_at). No input, pixels, coordinates, typed text,
 * tickets or secrets can ride the result.
 *
 * `beforeConsume` is deliberately absent: control was already released
 * before the row became ready, so there is no secret, grant or live lease
 * to re-verify pre-consume (the two-phase contract's phase 1 is a no-op for
 * this kind).
 */
export function createBrowserTakeoverMaterializer(): OperationMaterializer {
  return {
    kind: "browser.takeover",
    async materialize(ctx: OperationMaterializerContext): Promise<Record<string, unknown>> {
      const details = parseDetailsJson(ctx.operation);
      return {
        sessionId: typeof details?.sessionId === "string" ? details.sessionId : null,
        releasedBy: ctx.operation.decision_actor,
        releasedAt: ctx.operation.decided_at,
      };
    },
  };
}

/** The parsed details_json metadata, or undefined when absent/unreadable. */
function parseDetailsJson(row: OperationRow): Record<string, unknown> | undefined {
  try {
    const parsed: unknown = JSON.parse(row.details_json);
    if (isRecord(parsed) && Object.keys(parsed).length > 0) return parsed;
  } catch {
    // An unreadable details blob costs the metadata field, never the answer.
  }
  return undefined;
}
