import type { Database } from "bun:sqlite";
import type {
  ExecdLatestResponse,
  SudoRequestsResponse,
  SudoRevokeResponse,
  SudoSigningKeysResponse,
} from "@muzzle/protocol/admin";
import type { ServerConfig } from "../../core/config";
import { readJsonObject } from "../../core/http/body";
import { errorJson, json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import { type Auth, requireAdmin } from "../auth";
import type { PresenceSource } from "../exclaves";
import { type ExecdDistribution, type ExecdDownloadTokenResponse } from "./execd-dist";
import {
  getSudoRequestById,
  getSudoRotationStatus,
  listSudoRequestRows,
  revokeExclaveSudo,
  toSudoRequestListItem,
  toSudoRequestRecord,
  updateExclaveSudoPolicy,
} from "./service";
import { SudoError, type SudoServiceDeps } from "./types";
import {
  encodeCursor,
  parseDownloadTokenQuery,
  parseRequestsQuery,
  validatePolicyPatch,
  validateRevokeBody,
} from "./validation";

/**
 * The sudo gate's REST surface: the operator mutations (policy patch, revoke),
 * the read surfaces (audit history, signing keys, rotation status) and the
 * execd distribution pair (`POST /api/execd/download-token` admin-only,
 * `GET /api/execd/download` token-only — the token is the credential).
 * Every session route is admin-only (`requireAdmin`), and the mutations ride
 * the existing cross-site Origin guard in `MuzzleApp` — the routes themselves
 * add no transport of their own; pushes leave through the service's event port.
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
  /** Execd binary distribution (public-release download + token-authenticated serving). */
  execdDist: ExecdDistribution;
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
        // The body is optional: a bare POST is the operator's "revoke now"
        // (killInFlight defaults to true), so an empty stream reads as `{}`.
        const { killInFlight } = validateRevokeBody(
          await readJsonObject(req, { allowEmpty: true }),
        );
        const result = revokeExclaveSudo(deps.sudo, id, killInFlight, deps.presence);
        const body: SudoRevokeResponse = { revoked: true, pushed: result.pushed };
        return json(body);
      }),
  });

  router.add("/api/sudo/requests", {
    GET: (req, ctx) =>
      withSudoErrors(async () => {
        await requireAdmin(req, deps.auth, ctx.ip);
        const query = parseRequestsQuery(ctx.url.searchParams);
        // Detail read (F63): one full record — the only surface carrying the
        // complete argv — answered in the same envelope.
        if (query.requestId !== undefined) {
          const row = getSudoRequestById(deps.db, query.requestId);
          if (row === undefined) {
            throw new SudoError("not_found", "Unknown sudo request.", {
              reason: "request",
              requestId: query.requestId,
            });
          }
          const body: SudoRequestsResponse = {
            requests: [toSudoRequestRecord(row)],
            nextBefore: null,
          };
          return json(body);
        }
        // Fetch limit+1 to learn whether another page exists (F64): the
        // cursor is only sent when the history actually continues past this
        // page, so an exactly-full last page answers nextBefore: null.
        const rows = listSudoRequestRows(deps.db, { ...query, limit: query.limit + 1 });
        const hasMore = rows.length > query.limit;
        const page = hasMore ? rows.slice(0, query.limit) : rows;
        // List rows carry argsCount + a bounded argsPreview, never the full
        // argv (F63), so a full page stays a small response.
        const requests = page.map(toSudoRequestListItem);
        const last = hasMore ? page.at(-1) : undefined;
        const nextBefore =
          last === undefined ? null : encodeCursor({ createdAt: last.created_at, id: last.id });
        const body: SudoRequestsResponse = { requests, nextBefore };
        return json(body);
      }),
  });

  router.add("/api/sudo/signing-keys", {
    GET: async (req, ctx) => {
      // The host's `--sudo-gate` presents the Console download token it was
      // given; the keys are public, and the token is admin-minted and
      // short-lived. An admin session still works.
      const authorization = req.headers.get("authorization");
      const bearer = authorization?.startsWith("Bearer ")
        ? authorization.slice("Bearer ".length).trim()
        : null;
      if (bearer === null || !deps.execdDist.validateDownloadToken(bearer)) {
        await requireAdmin(req, deps.auth, ctx.ip);
      }
      const { signer } = deps.sudo;
      const body: SudoSigningKeysResponse = {
        active: signer.active,
        staged: signer.staged ?? null,
        grantKeysJson: signer.grantKeysJson(),
      };
      return json(body);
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

  // Execd distribution. The token mint is admin-only; the downloads
  // themselves are authenticated by the token alone, because the fetching
  // host runs `curl` with no admin cookie — the token IS the credential.
  // The executor and the fd-exec shim are served as a pair (each half
  // single-use per token).
  // `GET /api/execd/latest` is the additive read for the console's
  // "update available" badge: the newest public `execd-v*` release.
  router.add("/api/execd/latest", {
    GET: async (req, ctx) =>
      withSudoErrors(async () => {
        await requireAdmin(req, deps.auth, ctx.ip);
        const latest: ExecdLatestResponse = await deps.execdDist.latestRelease();
        return json(latest);
      }),
  });

  router.add("/api/execd/download-token", {
    POST: (req, ctx) =>
      withSudoErrors(async () => {
        await requireAdmin(req, deps.auth, ctx.ip);
        const body = await readJsonObject(req);
        const target = body.target;
        if (typeof target !== "string" || target === "") {
          return errorJson("target must be a build target string.", 400);
        }
        const token: ExecdDownloadTokenResponse = await deps.execdDist.mintDownloadToken(target);
        return json(token);
      }),
  });

  router.add("/api/execd/download", {
    GET: (_req, ctx) =>
      withSudoErrors(() => {
        // Validated through the DTO (validation.ts): absent or empty answers
        // the exact 400 "The token query parameter is required." the
        // hand-rolled check produced; anything else reaches the lookup.
        const token = parseDownloadTokenQuery(ctx.url.searchParams);
        // Single-use per artifact: consuming the executor half here is the
        // whole point — a replayed or leaked URL is dead on first use.
        const pending = deps.execdDist.consumeDownloadToken(token, "execd");
        if (pending === null) {
          return errorJson("Invalid, expired or already-used download token.", 401);
        }
        const file = Bun.file(pending.path);
        return new Response(file, {
          headers: {
            "content-type": "application/octet-stream",
            "content-length": String(file.size),
            "content-disposition": `attachment; filename="muzzle-execd-${pending.target}"`,
            "x-execd-sha256": pending.sha256,
            "cache-control": "no-store",
          },
        });
      }),
  });

  // The fd-exec shim half of the pair. The daemon fails closed without it, so
  // a token install fetches both artifacts; each half is single-use per token.
  // A live token whose release predates the shim asset gets a DEDICATED answer
  // (x-execd-shim-status: not-required) instead of a bare 401, so installers
  // never have to guess whether a refusal means "legacy release" or "bad
  // token".
  router.add("/api/execd/download-shim", {
    GET: (_req, ctx) =>
      withSudoErrors(() => {
        const token = parseDownloadTokenQuery(ctx.url.searchParams);
        const live = deps.execdDist.peekDownloadToken(token);
        if (live === null) {
          return errorJson("Invalid, expired or already-used download token.", 401);
        }
        if (live.shimPath === null || live.shimSha256 === null) {
          // Legacy release: its executor predates the shim and does not require
          // one. Say so explicitly — a bare 401 would read as a bad token.
          return new Response(
            JSON.stringify({
              error: "shim_not_required",
              message:
                `release execd-v${live.version} predates the fd-exec shim; ` +
                "its executor does not require one",
            }),
            {
              status: 404,
              headers: {
                "content-type": "application/json",
                "x-execd-shim-status": "not-required",
                "cache-control": "no-store",
              },
            },
          );
        }
        const pending = deps.execdDist.consumeDownloadToken(token, "shim");
        if (pending === null || pending.shimPath === null || pending.shimSha256 === null) {
          return errorJson("Invalid, expired or already-used download token.", 401);
        }
        const file = Bun.file(pending.shimPath);
        return new Response(file, {
          headers: {
            "content-type": "application/octet-stream",
            "content-length": String(file.size),
            "content-disposition": `attachment; filename="muzzle-execd-shim-${pending.target}"`,
            "x-execd-sha256": pending.shimSha256,
            "cache-control": "no-store",
          },
        });
      }),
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
