/**
 * Browser feature: the operator-admin surfaces.
 *
 * 1. The artifact relay (Phase 1 binary streaming, ticket
 *    bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq):
 *    `GET /api/browser/sessions/:sessionId/artifacts/:artifactId` — the
 *    secured, operator-authenticated BACKEND CONTRACT a future Phase 2 UI/API
 *    client will call (no Web UI consumer yet; do not remove it as "dead
 *    code"). The Hub proxies the navigator's CONTROL-API artifact route with
 *    Range (RFC 9110) passthrough, streaming the body through without
 *    buffering (the one documented raw-Response exception in this file).
 *
 * 2. The HITP Phase 1 PR 4 operator live-view admin surfaces (no Web UI
 *    consumer yet — PR 5 ships it; these routes fix the secured backend
 *    contract now):
 *    - `GET /api/browser/sessions` — the safe metadata projection of every
 *      live browser session (hostname only, takeover projection + viewerCount;
 *      no raw BrowserSession, no secrets);
 *    - `POST /api/browser/sessions/:sessionId/live-ticket` — mints a
 *      single-use, session- and operator-bound live-view ticket (30 s TTL,
 *      256-bit random; returned once in the response body, never in a URL or
 *      log);
 *    - `POST /api/browser/sessions/:sessionId/takeover/claim` — claims the
 *      exclusive operator lease (structured 404/409 conflicts);
 *    - `POST /api/browser/sessions/:sessionId/takeover/release` — releases
 *      the lease (idempotent; structured not-active conflict).
 *
 *    All four are withAdmin; the mutations additionally carry the strict
 *    cookie-CSRF Origin guard and the authorizeSessionAccess seam. Every
 *    input is @muzzle/validator DTO-validated (AGENTS.md); answers use the
 *    json/errorJson helpers; audit is metadata-only.
 *
 * The artifact relay contract in detail:
 * NO Web UI consumer is implemented yet. This route is the secured,
 * operator-authenticated BACKEND CONTRACT a future Phase 2 UI/API client
 * will call — it ships now (deliberately, since 0.7.9) so the contract is
 * fixed, tested and audit-shaped before any consumer exists. Do not remove
 * it as "dead code": the closed-recording access state and the navigator
 * fetchArtifactStream primitive it depends on are part of that contract.
 *
 * Endpoint: `GET /api/browser/sessions/:sessionId/artifacts/:artifactId` —
 * operator-authenticated (withAdmin, same convention as every /api
 * admin route; no open unauthenticated route exists). An operator console
 * cannot dial the navigator itself, so the Hub proxies the navigator's
 * CONTROL-API artifact route (`GET /sessions/:id/artifacts/:id` on :9300,
 * Bearer control token, Hub-only network) with Range (RFC 9110) passthrough:
 * 200 whole-artifact, 206 single range with Content-Range, 416 with an
 * unsatisfiable Content-Range (star slash total), 404 unknown session/artifact.
 *
 * Contract:
 * - the Hub NEVER buffers the whole artifact: the navigator's response body
 *   is streamed through (`new Response(upstream.body, ...)`), bounded by a
 *   whole-request timeout (MEDIA_RELAY_TIMEOUT_MS);
 * - policy/ownership: the (sessionId, artifactId) pair must belong to a
 *   known browser session — an active session, or a closed session whose
 *   recording descriptor matches the artifactId (bounded closed-recording
 *   window; see service.lookupArtifactAccess). A miss answers 404 so
 *   existence does not leak;
 * - audit is metadata ONLY — sessionId, artifactId, status, range, length;
 *   never bytes, never content (service.recordArtifactRelay);
 * - path segments and the Range header are DTO-validated (AGENTS.md);
 * - the navigator remains the authority, but only its 200/206/416 answers
 *   pass through (Content-Range, Accept-Ranges, Content-Length, Content-Type
 *   relayed verbatim); 404 maps to 404, every other upstream status cancels
 *   the upstream body and maps to 502 so raw navigator error bodies never
 *   leak; the body streams under one whole-relay deadline
 *   (MEDIA_RELAY_TIMEOUT_MS) that also covers a stalled body, and a downstream
 *   client abort is forwarded upstream.
 *
 * No Web UI consumer is implemented yet — this is the secured backend
 * contract for a future Phase 2 UI or API client (operator-authenticated
 * admin relay; see the header note above).
 */
import { MediaRangeHeaderDto } from "@muzzle/protocol/egress-dto";
import { MEDIA_ARTIFACT_ID_RE } from "@muzzle/protocol/egress-policy";
import { ID_SEGMENT_RE } from "@muzzle/protocol/wire-shapes";
import { IsString, Matches, STRICT_VALIDATE_OPTIONS, Validator } from "@muzzle/validator";
import type { ServerConfig } from "../../core/config";
import { HttpError } from "../../core/errors";
import { readJsonObject } from "../../core/http/body";
import { originAbsentOrCross } from "../../core/http/origin";
import { errorJson, json } from "../../core/http/response";
import { decodeParam, type RouteContext, type Router } from "../../core/http/router";
import { parseDto } from "../../core/validation";
import { type AdminIdentity, type Auth, withAdmin } from "../auth";
import { BROWSER_ERROR_MESSAGES, BrowserServiceError } from "./error-catalog";
import { NavigatorError } from "./navigator-client";
import type { BrowserService } from "./service";
import {
  authorizeSessionAccess,
  LEASE_ID_MESSAGE,
  LEASE_ID_RE,
  type LiveTicketStore,
} from "./takeover-auth";

/** Whole-relay deadline (bounded): a 20 MiB artifact streams well inside this. */
export const MEDIA_RELAY_TIMEOUT_MS = 120_000;

// Alnum-first (the shared @muzzle/protocol/wire-shapes ID_SEGMENT_RE — the
// navigator's SESSION_ID_RE imports the same constant): a leading dot would
// make "."/".." valid path segments. Minted ids (bs_<uuid>) start alphanumeric.
const SESSION_ID_RE = ID_SEGMENT_RE;

/** Path params of the relay route (structured input — DTO, AGENTS.md). */
class ArtifactPathDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  @Matches(MEDIA_ARTIFACT_ID_RE)
  @IsString()
  artifactId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

// --- HITP Phase 1 PR 4: the operator live-view admin surfaces -------------------

/** The session-id path param of the live-ticket/claim/release routes. */
class SessionPathDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * The live-ticket and claim bodies: `{}` — every field is optional and
 * STRICT options reject unknown keys, so a body carrying smuggled fields
 * fails validation instead of being ignored.
 */
class EmptyMutationBodyDto extends Validator {
  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** The release body: the lease id to release (strict shape). */
class ReleaseBodyDto extends Validator {
  @Matches(LEASE_ID_RE, LEASE_ID_MESSAGE)
  @IsString(LEASE_ID_MESSAGE)
  leaseId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** Response headers relayed from the navigator (never anything content-derived). */
const RELAYED_HEADERS = [
  "content-type",
  "content-length",
  "content-range",
  "accept-ranges",
  "x-content-type-options",
] as const;

export interface BrowserRouteDeps {
  auth: Auth;
  /** Null when the browser feature is disabled — the routes answer 404. */
  service: BrowserService | null;
  /** The server config (corsOrigins feed the strict Origin guard). */
  config: ServerConfig;
  /** HITP Phase 1 PR 4: the single-use live-view ticket store. */
  tickets: LiveTicketStore;
  /**
   * HITP Phase 1 PR 4: the live relay's viewer-count accessor (the sessions
   * list projection carries it). Wired to () => 0 when no relay exists.
   */
  viewerCount: (sessionId: string) => number;
}

export function registerBrowserRoutes(router: Router, deps: BrowserRouteDeps): void {
  router.add("/api/browser/sessions/:sessionId/artifacts/:artifactId", {
    GET: withAdmin(deps.auth, async (req, ctx) => {
      if (deps.service === null) {
        throw new HttpError(404, "Not found.");
      }
      const service = deps.service;
      // A malformed id can never name a live session — 404, never a dial.
      const parsedPath = ArtifactPathDto.validate({
        sessionId: decodeParam(ctx.params.sessionId),
        artifactId: decodeParam(ctx.params.artifactId),
      });
      if (!parsedPath.ok) {
        throw new HttpError(404, "Not found.");
      }
      const { sessionId, artifactId } = parsedPath.value;
      const parsedRange = MediaRangeHeaderDto.validate({
        range: req.headers.get("range") ?? undefined,
      });
      if (!parsedRange.ok) {
        throw new HttpError(400, "Malformed Range header.");
      }
      // Ownership/policy check: the artifact must belong to a known session
      // (active, or a closed recording matching the artifactId).
      const access = service.lookupArtifactAccess(sessionId, artifactId);
      if (access === null) {
        throw new HttpError(404, "Not found.");
      }
      let upstream: Response;
      try {
        upstream = await service.navigator.fetchArtifactStream(sessionId, artifactId, {
          range: parsedRange.value.range,
          timeoutMs: MEDIA_RELAY_TIMEOUT_MS,
          // A downstream client disconnect aborts the upstream fetch and
          // releases the relay deadline immediately.
          signal: req.signal,
        });
      } catch (error) {
        if (error instanceof NavigatorError) {
          if (error.code === "timeout")
            throw new HttpError(504, "Navigator artifact relay timed out.");
          if (error.code === "bad_request") throw new HttpError(400, "Malformed artifact request.");
          if (error.code === "aborted") throw new HttpError(499, "Client closed request.");
          throw new HttpError(502, "Navigator unavailable.");
        }
        throw error;
      }
      // Only the navigator's 200/206/416 answers pass through — a raw upstream
      // error body (401/404/429/500 JSON) must never leak to the relay client.
      // Anything else cancels the upstream body (which also releases the relay
      // deadline) and maps to a sanitized status.
      if (upstream.status !== 200 && upstream.status !== 206 && upstream.status !== 416) {
        await upstream.body?.cancel().catch(() => {});
        if (upstream.status === 404) throw new HttpError(404, "Not found.");
        throw new HttpError(502, "Navigator unavailable.");
      }
      // Relay status + framing headers verbatim; stream the body through
      // without buffering. Metadata-only access record — never bytes.
      const headers = new Headers();
      for (const name of RELAYED_HEADERS) {
        const value = upstream.headers.get(name);
        if (value !== null) headers.set(name, value);
      }
      headers.set("cache-control", "no-store");
      service.recordArtifactRelay(sessionId, artifactId, {
        status: upstream.status,
        ...(parsedRange.value.range !== undefined ? { range: parsedRange.value.range } : {}),
        ...(upstream.headers.get("content-length") !== null
          ? { byteLength: Number(upstream.headers.get("content-length")) }
          : {}),
      });
      return new Response(upstream.body, { status: upstream.status, headers });
    }),
  });

  // -------------------------------------------------------------------------
  // HITP Phase 1 PR 4: the operator live-view admin surfaces.
  // Every route is withAdmin; every mutation additionally carries the strict
  // cookie-CSRF Origin guard (originAbsentOrCross when a cookie is present —
  // the global strictCookieMutationBlocked already guards /api, this is the
  // route-level defense in depth the approvals decide route applies) and the
  // authorizeSessionAccess seam. All input is DTO-validated; answers use the
  // json/errorJson helpers (no raw new Response outside the streaming relay
  // above); audit/logging is metadata-only — tickets, input payloads, pixels
  // and coordinates never appear in any log line.
  // -------------------------------------------------------------------------

  router.add("/api/browser/sessions", {
    GET: withAdmin(deps.auth, () => {
      if (deps.service === null) {
        throw new HttpError(404, "Not found.");
      }
      // The service-safe projection plus the relay-sourced viewerCount — the
      // raw BrowserSession never leaves the service.
      const sessions = deps.service.listAdminProjections().map((projection) => ({
        ...projection,
        takeover: {
          ...projection.takeover,
          viewerCount: deps.viewerCount(projection.sessionId),
        },
      }));
      return json({ sessions });
    }),
  });

  router.add("/api/browser/sessions/:sessionId/live-ticket", {
    POST: withAdmin(deps.auth, async (req, ctx, identity) => {
      if (deps.service === null) {
        throw new HttpError(404, "Not found.");
      }
      const sessionId = parseSessionPath(ctx);
      const blocked = liveMutationBlocked(req, ctx, deps, identity, sessionId);
      if (blocked !== null) return blocked;
      // The body is {} (absent reads as {}); unknown keys are rejected.
      parseDto(EmptyMutationBodyDto, await readJsonObject(req, { allowEmpty: true }));
      if (!deps.service.isSessionActive(sessionId)) {
        throw new HttpError(404, "Not found.");
      }
      // The ticket is returned exactly once, in this response body — never in
      // a URL, never in a log line.
      const minted = deps.tickets.mint(sessionId, identity.user.name);
      return json({ ticket: minted.ticket, expiresAt: minted.expiresAt });
    }),
  });

  router.add("/api/browser/sessions/:sessionId/takeover/claim", {
    POST: withAdmin(deps.auth, async (req, ctx, identity) =>
      withBrowserLiveErrors(async () => {
        if (deps.service === null) {
          throw new HttpError(404, "Not found.");
        }
        const sessionId = parseSessionPath(ctx);
        const blocked = liveMutationBlocked(req, ctx, deps, identity, sessionId);
        if (blocked !== null) return blocked;
        parseDto(EmptyMutationBodyDto, await readJsonObject(req, { allowEmpty: true }));
        // The stable operator identity string: the SessionUser name (the
        // configured admin username / the session row's user_name).
        const claim = await deps.service.claimTakeover(sessionId, identity.user.name);
        return json({
          leaseId: claim.leaseId,
          status: claim.status,
          operationId: claim.operationId,
          expiresAt: new Date(claim.activeMaxExpiresAt).toISOString(),
          claimedBy: claim.claimedBy,
          takeover: deps.service.takeoverProjectionFor(sessionId),
        });
      }),
    ),
  });

  router.add("/api/browser/sessions/:sessionId/takeover/release", {
    POST: withAdmin(deps.auth, async (req, ctx, identity) =>
      withBrowserLiveErrors(async () => {
        if (deps.service === null) {
          throw new HttpError(404, "Not found.");
        }
        const sessionId = parseSessionPath(ctx);
        const blocked = liveMutationBlocked(req, ctx, deps, identity, sessionId);
        if (blocked !== null) return blocked;
        const body = parseDto(ReleaseBodyDto, await readJsonObject(req));
        if (!deps.service.isSessionActive(sessionId)) {
          throw new HttpError(404, "Not found.");
        }
        // The lease must be this session's live active lease — a lease id
        // naming another session (or no live lease) is a structured conflict,
        // never a cross-session release.
        const takeover = deps.service.getTakeover(sessionId);
        if (
          takeover === null ||
          takeover.status !== "active" ||
          takeover.leaseId !== body.leaseId
        ) {
          throw new BrowserServiceError(
            "takeover_not_active",
            BROWSER_ERROR_MESSAGES.takeover_not_active,
          );
        }
        const released = await deps.service.releaseTakeover(body.leaseId, identity.user.name);
        return json({
          ok: true,
          released: true,
          operationId: released.operationId,
          takeover: deps.service.takeoverProjectionFor(sessionId),
        });
      }),
    ),
  });
}

/** Parses the :sessionId path param; a malformed id answers 404 (never a dial). */
function parseSessionPath(ctx: RouteContext): string {
  const parsed = SessionPathDto.validate({ sessionId: decodeParam(ctx.params.sessionId) });
  if (!parsed.ok) {
    throw new HttpError(404, "Not found.");
  }
  return parsed.value.sessionId;
}

/**
 * The mutation guard shared by the live-ticket/claim/release routes: the
 * strict cookie-CSRF Origin check (a cookie-carrying request must prove a
 * non-empty same-origin Origin; Bearer/Basic tool calls carry no cookie and
 * skip it) and the authorizeSessionAccess seam. Returns the 403 response
 * when blocked, null when the request may proceed.
 */
function liveMutationBlocked(
  req: Request,
  ctx: RouteContext,
  deps: BrowserRouteDeps,
  identity: AdminIdentity,
  sessionId: string,
): Response | null {
  if (
    req.headers.get("cookie") !== null &&
    originAbsentOrCross(req, ctx.url, deps.config.corsOrigins)
  ) {
    return errorJson("Cross-site request blocked.", 403);
  }
  const access = authorizeSessionAccess(identity.user, sessionId);
  if (!access.allow) {
    return errorJson("Not authorized for this browser session.", 403);
  }
  return null;
}

/**
 * Maps the browser domain's structured errors onto the REST statuses: unknown
 * or inactive sessions answer 404 (existence does not leak), lease conflicts
 * answer 409 with the structured code, navigator failures answer 502. The
 * body carries the Hub-controlled catalog text — never a stack, never the
 * navigator's raw text. Anything else (the auth guard's HttpError, a DTO 422,
 * a genuine defect) rethrows into the composition root's errorResponse.
 */
async function withBrowserLiveErrors(run: () => Response | Promise<Response>): Promise<Response> {
  try {
    return await run();
  } catch (error) {
    if (error instanceof BrowserServiceError) {
      const status = BROWSER_LIVE_ERROR_STATUS[error.code] ?? 400;
      return json({ error: error.code, message: error.message }, status);
    }
    if (error instanceof NavigatorError) {
      return json(
        { error: "navigator_error", message: BROWSER_ERROR_MESSAGES.navigator_error },
        502,
      );
    }
    throw error;
  }
}

/** The REST status of each structured browser-live error code. */
const BROWSER_LIVE_ERROR_STATUS: Readonly<Record<string, number>> = {
  session_not_found: 404,
  session_terminated: 404,
  takeover_already_claimed: 409,
  takeover_not_active: 409,
  navigator_unavailable: 502,
  navigator_error: 502,
  navigator_timeout: 502,
};
