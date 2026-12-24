/**
 * Browser feature: the operator-admin artifact relay (Phase 1 binary
 * streaming, ticket bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq).
 *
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
import { HttpError } from "../../core/errors";
import { decodeParam, type Router } from "../../core/http/router";
import { type Auth, withAdmin } from "../auth";
import { NavigatorError } from "./navigator-client";
import type { BrowserService } from "./service";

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
  /** Null when the browser feature is disabled — the route answers 404. */
  service: BrowserService | null;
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
}
