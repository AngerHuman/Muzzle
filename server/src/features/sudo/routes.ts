import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import { readJsonObject } from "../../core/http/body";
import { errorJson, json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import { type Auth, requireAdmin } from "../auth";
import type { PresenceSource } from "../exclaves";
import {
  getSudoRotationStatus,
  listSudoRequestRows,
  revokeExclaveSudo,
  toSudoRequestRecord,
  updateExclaveSudoPolicy,
} from "./service";
import { SudoError, type SudoServiceDeps } from "./types";
import { parseRequestsQuery, validatePolicyPatch, validateRevokeBody } from "./validation";

/**
 * The sudo gate's REST surface: the operator mutations (policy patch, revoke)
 * and the three read surfaces (audit history, signing keys, rotation status).
 * Every route is admin-only (`requireAdmin`), and the mutations ride the
 * existing cross-site Origin guard in `MuzzleApp` — the routes themselves add
 * no transport of their own; pushes leave through the service's event port.
 *
 * The domain answers `SudoError`; this file owns its HTTP mapping:
 * `not_found` → 404, `sudo_unavailable` → 409, the v1 policy refusal
 * (`bad_request` with `reason: "policy_not_supported"`) → 422, any other
 * `bad_request` → 400 and `server_error` → 500.
 */

export interface SudoRouteDeps {
  db: Database;
  auth: Auth;
  config: ServerConfig;
  /** The domain service bag: signer, event port, admin events, expiry, config, db. */
  sudo: SudoServiceDeps;
  /** Projects live presence into the refreshed records; the composition root injects the hub. */
  presence?: PresenceSource;
}

export function registerSudoRoutes(router: Router, deps: SudoRouteDeps): void {
  router.add("/api/exclaves/:id/sudo", {
    PATCH: (req, ctx) =>
      withSudoErrors(async () => {
        await requireAdmin(req, deps.auth, ctx.ip);
        const id = decodeParam(ctx.params.id);
        const patch = validatePolicyPatch(await readJsonObject(req));
        return json(updateExclaveSudoPolicy(deps.sudo, id, patch, deps.presence));
      }),
  });

  router.add("/api/exclaves/:id/sudo/revoke", {
    POST: (req, ctx) =>
      withSudoErrors(async () => {
        await requireAdmin(req, deps.auth, ctx.ip);
        const id = decodeParam(ctx.params.id);
        const { killInFlight } = validateRevokeBody(await readRevokeBody(req));
        const result = revokeExclaveSudo(deps.sudo, id, killInFlight, deps.presence);
        return json({ revoked: true, pushed: result.pushed });
      }),
  });

  router.add("/api/sudo/requests", {
    GET: (req, ctx) =>
      withSudoErrors(async () => {
        await requireAdmin(req, deps.auth, ctx.ip);
        const query = parseRequestsQuery(ctx.url.searchParams);
        const requests = listSudoRequestRows(deps.db, query).map(toSudoRequestRecord);
        return json({ requests });
      }),
  });

  router.add("/api/sudo/signing-keys", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const { signer } = deps.sudo;
      return json({
        active: signer.active,
        staged: signer.staged ?? null,
        grantKeysJson: signer.grantKeysJson(),
      });
    },
  });

  router.add("/api/sudo/rotation-status", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const kid = ctx.url.searchParams.get("kid");
      if (kid === null || kid.trim() === "") {
        return errorJson("The kid query parameter is required.", 400);
      }
      return json(getSudoRotationStatus(deps.sudo, kid));
    },
  });
}

/**
 * The REST status of a domain `SudoError`. `policy_not_supported` (the v1
 * gate on `approve`/`lease`) is the one 422; every other `bad_request` is a
 * 400. Codes the REST surface cannot raise fall back to 400 — a domain error
 * that reaches a route is always a client mistake.
 */
function sudoErrorStatus(error: SudoError): number {
  switch (error.code) {
    case "not_found":
      return 404;
    case "sudo_unavailable":
      return 409;
    case "bad_request":
      return error.details?.reason === "policy_not_supported" ? 422 : 400;
    case "server_error":
      return 500;
    default:
      return 400;
  }
}

/**
 * Runs one route body, mapping its `SudoError` to the REST status above.
 * Anything else (the auth guard's `HttpError`, a genuine defect) rethrows into
 * the composition root's `errorResponse`.
 */
async function withSudoErrors(run: () => Response | Promise<Response>): Promise<Response> {
  try {
    return await run();
  } catch (error) {
    if (error instanceof SudoError) return errorJson(error.message, sudoErrorStatus(error));
    throw error;
  }
}

/**
 * The revoke body is optional: a POST with no body is the operator's bare
 * "revoke now" (`killInFlight` defaults to true), so an empty stream reads as
 * `{}` instead of the 400 `readJsonObject` answers a non-JSON body. The text
 * is read first because a programmatically constructed Request can carry a
 * body without a `content-length` header; the parsed record then goes through
 * `readJsonObject`'s validation (size cap, JSON shape).
 */
async function readRevokeBody(req: Request): Promise<Record<string, unknown>> {
  const text = (await req.text()).trim();
  if (text === "") return {};
  return readJsonObject(new Request(req.url, { method: "POST", body: text }));
}
