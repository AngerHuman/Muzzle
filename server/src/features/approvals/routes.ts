import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import { readJsonObject } from "../../core/http/body";
import { originAbsentOrCross } from "../../core/http/origin";
import { errorJson, json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import { type Auth, withAdmin } from "../auth";
import { OperationsError, type OperationsServiceDeps } from "../operations";
import {
  type ApprovalsServiceDeps,
  decideApproval,
  getApprovalSnapshot,
  listApprovals,
} from "./service";
import { parseApprovalsQuery, parseDecideBody } from "./validation";

/**
 * The approvals REST surface (0.10.0 PR 2): the admin's view of the unified
 * approval queue and the human decision.
 *
 * - `GET /api/approvals?status=&before=&limit=` → one page of
 *   `requires_approval = 1` rows through the bounded value-free projection
 *   (`ApprovalsListResponse`), keyset-paged on `(created_at, id)`;
 * - `GET /api/approvals/:id` → the full `OperationSnapshot` of one operation;
 * - `POST /api/approvals/:id/decide` `{ decision: "approve"|"deny", note? }` →
 *   the updated `OperationSnapshot`.
 *
 * Every route is admin-only (`withAdmin`). The decide is a cookie-auth
 * state change, so it carries the STRICT CSRF guard (final review C2): when
 * the request carries a cookie header, a non-empty same-origin `Origin` is
 * required (`originAbsentOrCross` — the lenient `crossSiteMutation` in the
 * composition root lets a missing Origin through, which is exactly the gap a
 * cross-site page riding the admin session cookie exploits). Bearer/Basic
 * tool calls carry no cookie and skip the check.
 *
 * The domain answers `OperationsError` (from `decideOperation`); this file
 * owns its HTTP mapping: `not_found` → 404, `operation_conflict` → 409 with
 * the current status in the JSON body, anything else → 400. DTO violations
 * lift through the shared `parseDto` into the composition root's 422.
 */

export interface ApprovalsRouteDeps {
  db: Database;
  auth: Auth;
  config: ServerConfig;
  /** The operations service bag the decide delegates to (state machine owner). */
  operations: OperationsServiceDeps;
}

export function registerApprovalsRoutes(router: Router, deps: ApprovalsRouteDeps): void {
  const service: ApprovalsServiceDeps = { db: deps.db, operations: deps.operations };

  router.add("/api/approvals", {
    GET: withAdmin(deps.auth, (_req, ctx) =>
      withApprovalsErrors(() => {
        const query = parseApprovalsQuery(ctx.url.searchParams);
        return json(listApprovals(service, query));
      }),
    ),
  });

  router.add("/api/approvals/:id", {
    GET: withAdmin(deps.auth, (_req, ctx) =>
      withApprovalsErrors(() => {
        const id = decodeParam(ctx.params.id);
        const snapshot = getApprovalSnapshot(deps.db, id);
        if (snapshot === null) {
          return errorJson("Operation not found.", 404);
        }
        return json(snapshot);
      }),
    ),
  });

  router.add("/api/approvals/:id/decide", {
    POST: withAdmin(deps.auth, async (req, ctx, identity) =>
      withApprovalsErrors(async () => {
        // Strict CSRF guard (final review C2): a cookie-carrying request must
        // prove a non-empty same-origin Origin. Requests without a cookie
        // header (Bearer/Basic tools) skip the check entirely.
        if (
          req.headers.get("cookie") !== null &&
          originAbsentOrCross(req, ctx.url, deps.config.corsOrigins)
        ) {
          return errorJson("Cross-site request blocked.", 403);
        }
        const id = decodeParam(ctx.params.id);
        const body = parseDecideBody(await readJsonObject(req));
        const snapshot = decideApproval(service, {
          operationId: id,
          decision: body.decision,
          actor: identity.user.name,
          note: body.note ?? null,
        });
        return json(snapshot);
      }),
    ),
  });
}

/**
 * Runs one route body, mapping the operations domain's `OperationsError` to
 * the REST statuses above. Anything else (the auth guard's `HttpError`, a
 * DTO 422, a genuine defect) rethrows into the composition root's
 * `errorResponse`.
 *
 * The 409 body carries the current status: a decide that lost the race
 * against a concurrent decide, a cancel or the expiry sweeper is answered
 * with the committed state, so the console can re-render instead of
 * retrying blindly.
 */
async function withApprovalsErrors(run: () => Response | Promise<Response>): Promise<Response> {
  try {
    return await run();
  } catch (error) {
    if (error instanceof OperationsError) {
      switch (error.code) {
        case "not_found":
          return errorJson(error.message, 404);
        case "operation_conflict":
          return json(
            {
              error: error.message,
              code: error.code,
              ...(error.details ?? {}),
            },
            409,
          );
        default:
          return errorJson(error.message, 400);
      }
    }
    throw error;
  }
}
