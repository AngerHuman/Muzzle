import type { Database } from "bun:sqlite";
import type { AdminOperationProjection } from "@muzzle/protocol/admin";
import { isRecord } from "@muzzle/protocol/guards";
import { argsPreview, parseArgsJson } from "../../core/args";
import type { OperationRow } from "../operations";
import { type ApprovalListRow, getSudoExecutionArgsJson } from "./repository";

/**
 * The bounded, value-free admin projection of one operation (0.10.0 PR 2).
 * It rides `operation.created` / `operation.updated` admin events, the
 * snapshot's `pendingApprovals` and the `GET /api/approvals` list. NO
 * secrets, grants, revealed values or full CLI argv ever ride here:
 *
 * - `sudo.exec` → `{ argsCount, argsPreview }` read from the
 *   `sudo_executions.args_json` blob (joined argv capped at 200 chars, like
 *   the sudo audit list) — never the full argv, never `details_json`;
 * - `secret.plain` / `secret.inject` → the `details_json` metadata
 *   passthrough (the adapters write sanitized non-secret metadata only);
 * - `secret.browser` → only `{ secretKey, expectedHost, field }` picked from
 *   `details_json`;
 * - `browser.takeover` (HITP Phase 1 PR 3) → only `{ sessionId, reason }`
 *   picked from `details_json` (the release identity/timestamp ride the
 *   projection's own decisionActor field, not details);
 * - any other kind → no `details` at all (fail closed on the value-free
 *   guarantee).
 *
 * Every `details` blob is additionally size-capped: a projection whose
 * serialized details exceed `DETAILS_MAX_CHARS` drops the field entirely, so
 * one event stays far below `ADMIN_EVENT_MAX_BYTES` (65 536) by construction.
 */

/**
 * Serialized-size cap of one projection's `details` (chars, UTF-8 JSON).
 * Metadata blobs the adapters write are far smaller; anything beyond this is
 * dropped rather than trusted onto the admin wire.
 */
const DETAILS_MAX_CHARS = 4_096;

/** The `secret.browser` whitelist: the only details keys that may ride the admin wire. */
const BROWSER_DETAIL_KEYS = ["secretKey", "expectedHost", "field"] as const;

/** The `browser.takeover` whitelist (HITP Phase 1 PR 3): metadata only. */
const BROWSER_TAKEOVER_DETAIL_KEYS = ["sessionId", "reason"] as const;

/** The parsed `details_json` metadata, or undefined when absent/unreadable/not an object. */
function parseDetailsJson(detailsJson: string): Record<string, unknown> | undefined {
  try {
    const parsed: unknown = JSON.parse(detailsJson);
    if (isRecord(parsed) && Object.keys(parsed).length > 0) return parsed;
  } catch {
    // An unreadable details blob costs the metadata field, never the answer.
  }
  return undefined;
}

/** Applies the serialized-size cap: an oversized blob is dropped, never truncated mid-JSON. */
function boundedDetails(
  details: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
  if (details === undefined) return undefined;
  return JSON.stringify(details).length <= DETAILS_MAX_CHARS ? details : undefined;
}

/**
 * The per-kind `details` of the projection. `sudoArgsJson` is the joined
 * `sudo_executions.args_json` blob for `sudo.exec` rows (null when the row
 * has no sudo projection); every other kind reads only `details_json`.
 */
function projectDetails(
  row: OperationRow,
  sudoArgsJson: string | null,
): Record<string, unknown> | undefined {
  switch (row.kind) {
    case "sudo.exec": {
      if (sudoArgsJson === null) return undefined;
      const args = parseArgsJson(sudoArgsJson);
      return {
        argsCount: args.length,
        argsPreview: argsPreview(args),
      };
    }
    case "secret.plain":
    case "secret.inject":
      // Metadata passthrough: the adapters write sanitized non-secret
      // metadata only (secretId, key, mode, field, bin, envKeys — zero
      // plaintext/ciphertext), and the size cap bounds the rest.
      return boundedDetails(parseDetailsJson(row.details_json));
    case "secret.browser": {
      const details = parseDetailsJson(row.details_json);
      if (details === undefined) return undefined;
      const picked: Record<string, unknown> = {};
      for (const key of BROWSER_DETAIL_KEYS) {
        if (key in details) picked[key] = details[key];
      }
      return boundedDetails(Object.keys(picked).length > 0 ? picked : undefined);
    }
    case "browser.takeover": {
      // HITP Phase 1 PR 3: the takeover projection exposes the safe
      // metadata only (sessionId, reason) — never lease ids, operator
      // input, pixels or tickets. requires_approval = 0 keeps the row out
      // of GET /api/approvals and pendingApprovals entirely; this case only
      // shapes the admin event projection.
      const details = parseDetailsJson(row.details_json);
      if (details === undefined) return undefined;
      const picked: Record<string, unknown> = {};
      for (const key of BROWSER_TAKEOVER_DETAIL_KEYS) {
        if (key in details) picked[key] = details[key];
      }
      return boundedDetails(Object.keys(picked).length > 0 ? picked : undefined);
    }
    default:
      // Unknown kind: no details on the admin wire. The value-free guarantee
      // outranks metadata completeness for a kind this release does not know.
      return undefined;
  }
}

/**
 * Projects one row (with its already-joined sudo args blob) into the bounded
 * admin shape. Shared by the single-row projector and the list reads.
 */
function projectRow(row: OperationRow, sudoArgsJson: string | null): AdminOperationProjection {
  const details = projectDetails(row, sudoArgsJson);
  return {
    operationId: row.id,
    exclaveId: row.exclave_id,
    kind: row.kind,
    status: row.status,
    requiresApproval: row.requires_approval === 1,
    summary: row.summary,
    ...(details !== undefined ? { details } : {}),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    expiresAt: row.expires_at,
    ...(row.decision_actor !== null ? { decisionActor: row.decision_actor } : {}),
    ...(row.decision_note !== null ? { decisionNote: row.decision_note } : {}),
    ...(row.error_code !== null ? { errorCode: row.error_code } : {}),
  };
}

/**
 * The single-row projector the operations service calls for every admin
 * event (`deps.projectOperation`): reads the sudo args blob for `sudo.exec`
 * rows, then projects. Eventing never breaks the state machine — the
 * operations service swallows and logs a projector failure.
 */
export function projectOperationForAdmin(
  db: Database,
  row: OperationRow,
): AdminOperationProjection {
  const sudoArgsJson = row.kind === "sudo.exec" ? getSudoExecutionArgsJson(db, row.id) : null;
  return projectRow(row, sudoArgsJson);
}

/**
 * The list-read projector: the row already carries the joined
 * `sudo_args_json` blob (one LEFT JOIN per page, no N+1), so no extra query
 * runs per row.
 */
export function projectApprovalRow(row: ApprovalListRow): AdminOperationProjection {
  return projectRow(row, row.kind === "sudo.exec" ? row.sudo_args_json : null);
}
