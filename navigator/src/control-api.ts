import { timingSafeEqual } from "node:crypto";
import { normalizeSnapshotCompanion } from "@muzzle/protocol/browser-dto";
import { MediaRangeHeaderDto } from "@muzzle/protocol/egress-dto";
import {
  mediaContentRange,
  mediaUnsatisfiableContentRange,
  resolveMediaRange,
} from "@muzzle/protocol/egress-policy";
import { readBoundedJsonBody } from "@muzzle/protocol/http-body";
import type { ValidatorClass } from "@muzzle/validator";
import {
  ActDto,
  ArtifactIdDto,
  CloseSessionDto,
  EmptyBodyDto,
  FillSecretDto,
  GcProfilesDto,
  NavigateDto,
  OpenSessionDto,
  ProfilePathDto,
  ReloadDto,
  RevokeStaleDto,
  SessionPathDto,
  SnapshotDto,
} from "./dto";
import type { SessionService } from "./session-service";
import { logLine, type NavigateResult, NavigatorError, UnknownSessionError } from "./sessions";
import { NAVIGATOR_VERSION } from "./version";

/**
 * Narrow authenticated HTTP control API between the Hub and this navigator.
 * The agent never talks to this port directly and never gets raw
 * CDP/Playwright — only the whitelisted routes below.
 *
 * Every request (including /health) requires "authorization: Bearer <token>"
 * with token === NAVIGATOR_CONTROL_TOKEN. Bodies are validated with the DTOs in
 * ./dto; log lines carry method/path/status only — never bodies, query
 * strings or tokens. Body reading (byte cap + JSON decode) is the shared
 * @muzzle/protocol/http-body reader — one limit and one error contract with
 * the Hub's API surface.
 */

type GlobalRouteName = "health" | "openSession" | "killAll" | "revokeStale" | "gcProfiles";
type SessionRouteName =
  | "navigate"
  | "reload"
  | "snapshot"
  | "act"
  | "fillSecret"
  | "screenshot"
  | "screenshotArtifact"
  | "closeSession"
  | "getUrl"
  | "downloads";
/** GET /sessions/:sessionId/artifacts/:artifactId — Hub-only artifact relay. */
type ArtifactRouteName = "artifact";
/** DELETE /profiles/:profileId — Hub-driven saved-profile delete (Phase 1). */
type ProfileRouteName = "deleteProfile";
type RouteName = GlobalRouteName | SessionRouteName | ArtifactRouteName | ProfileRouteName;

type MatchedRoute =
  | { name: GlobalRouteName; sessionId: null }
  | { name: SessionRouteName; sessionId: string }
  | { name: ArtifactRouteName; sessionId: string; artifactId: string }
  | { name: ProfileRouteName; sessionId: null; profileId: string };

const ROUTE_METHODS: Record<RouteName, string> = {
  health: "GET",
  openSession: "POST",
  navigate: "POST",
  reload: "POST",
  snapshot: "POST",
  act: "POST",
  fillSecret: "POST",
  screenshot: "POST",
  screenshotArtifact: "POST",
  closeSession: "POST",
  getUrl: "POST",
  downloads: "POST",
  killAll: "POST",
  revokeStale: "POST",
  gcProfiles: "POST",
  artifact: "GET",
  deleteProfile: "DELETE",
};

const SESSION_ACTION_ROUTES: Record<string, SessionRouteName> = {
  navigate: "navigate",
  reload: "reload",
  snapshot: "snapshot",
  act: "act",
  "fill-secret": "fillSecret",
  screenshot: "screenshot",
  "screenshot-artifact": "screenshotArtifact",
  close: "closeSession",
  url: "getUrl",
  downloads: "downloads",
};

function matchRoute(pathname: string): MatchedRoute | null {
  if (pathname === "/health") return { name: "health", sessionId: null };
  if (pathname === "/sessions") return { name: "openSession", sessionId: null };
  if (pathname === "/admin/kill") return { name: "killAll", sessionId: null };
  if (pathname === "/admin/revoke-stale") return { name: "revokeStale", sessionId: null };
  // Phase 1: Hub startup orphan GC for saved profiles.
  if (pathname === "/admin/gc-profiles") return { name: "gcProfiles", sessionId: null };
  // Phase 1: Hub-driven saved-profile delete (secret/exclave cascades,
  // browser_profile_delete). DELETE /profiles/:profileId.
  const profileMatch = /^\/profiles\/([^/]+)$/.exec(pathname);
  if (profileMatch !== null) {
    const profileId = profileMatch[1];
    if (profileId === undefined) return null;
    return { name: "deleteProfile", sessionId: null, profileId };
  }
  const match = /^\/sessions\/([^/]+)\/([a-z-]+)$/.exec(pathname);
  if (match !== null) {
    const rawId = match[1];
    const rawAction = match[2];
    if (rawId === undefined || rawAction === undefined) return null;
    const name = SESSION_ACTION_ROUTES[rawAction];
    if (name === undefined) return null;
    return { name, sessionId: rawId };
  }
  // Phase 1 admin artifact relay: GET /sessions/:sessionId/artifacts/:artifactId
  // (control-token auth, Hub-only — operators reach artifacts only through
  // the Hub proxying this route; no Web UI consumer exists yet, this is the
  // backend contract for a future Phase 2 UI/API client).
  const artifactMatch = /^\/sessions\/([^/]+)\/artifacts\/([^/]+)$/.exec(pathname);
  if (artifactMatch !== null) {
    const sessionId = artifactMatch[1];
    const artifactId = artifactMatch[2];
    if (sessionId === undefined || artifactId === undefined) return null;
    return { name: "artifact", sessionId, artifactId };
  }
  return null;
}

function json(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function authorize(req: Request, expectedToken: string): boolean {
  const header = req.headers.get("authorization") ?? "";
  const presented = header.startsWith("Bearer ") ? header.slice("Bearer ".length) : "";
  // Handwritten (AGENTS.md documented exception): a constant-time credential
  // comparison is byte-level wire logic, not DTO-shaped structured input.
  const presentedBuf = Buffer.from(presented, "utf8");
  const expectedBuf = Buffer.from(expectedToken, "utf8");
  if (presentedBuf.length !== expectedBuf.length) return false;
  return timingSafeEqual(presentedBuf, expectedBuf);
}

type BodyResult<T> = { ok: true; value: T } | { ok: false; response: Response };

async function readValidatedBody<T>(req: Request, Dto: ValidatorClass<T>): Promise<BodyResult<T>> {
  // The shared reader owns the byte cap and JSON decoding (one contract with
  // the Hub); this wrapper only maps its error kinds to the control API's
  // answers and runs the DTO. Auth already ran in handle() — an
  // unauthenticated request never reaches the body read (401 first).
  const body = await readBoundedJsonBody(req);
  if (!body.ok) {
    return body.error === "payload_too_large"
      ? { ok: false, response: json(413, { error: "payload_too_large" }) }
      : { ok: false, response: json(422, { error: "bad_request" }) };
  }
  // An empty body reads as {} — the DTO decides whether that is acceptable.
  const raw: unknown = body.empty ? {} : body.value;
  const parsed = Dto.validate<T>(raw);
  return parsed.ok
    ? { ok: true, value: parsed.value }
    : { ok: false, response: json(422, { error: "bad_request" }) };
}

function navigatorErrorResponse(err: unknown): Response {
  if (err instanceof UnknownSessionError) {
    return json(404, { error: "unknown_session" });
  }
  if (err instanceof NavigatorError) {
    // NavigatorError messages are sanitized by construction in sessions.ts.
    // The structured code is serialized so the Hub can map by code, not
    // message substring (e.g. screenshot_too_large).
    return json(500, {
      error: err.code ?? "navigator_error",
      message: err.message,
    });
  }
  // Unexpected errors are never echoed: they can embed page content or values.
  return json(500, { error: "navigator_error", message: "internal error" });
}

/**
 * Serialize a NavigateResult-shaped answer — shared by the navigate and
 * reload (0.9.19) routes, which return the same result shape.
 */
function navigationResultJson(result: NavigateResult): Response {
  return json(200, {
    ok: true,
    url: result.url,
    title: result.title,
    challenge: result.challenge,
    // Round-5 finding 9: surface the HTTP status of the main-frame
    // response (a 4xx/5xx error page is a successful navigation).
    ...(result.httpStatus !== undefined ? { httpStatus: result.httpStatus } : {}),
    // SpeedUp Phase 2: opt-in includeSnapshot — the bounded post-op
    // snapshot, or a structured omission reason (never a failure of
    // the navigation itself).
    ...(result.snapshot !== undefined ? { snapshot: result.snapshot } : {}),
    ...(result.snapshotOmitted !== undefined ? { snapshotOmitted: result.snapshotOmitted } : {}),
    // 0.9.21: the effective mode of the included snapshot (audit metadata).
    ...(result.snapshotModeEffective !== undefined
      ? { snapshotModeEffective: result.snapshotModeEffective }
      : {}),
    // 0.9.3: opt-in inline screenshot — the bounded inline JPEG, its
    // structured omission reason, or the auto-mode dedup marker.
    ...(result.screenshot !== undefined ? { screenshot: result.screenshot } : {}),
    ...(result.screenshotOmitted !== undefined
      ? { screenshotOmitted: result.screenshotOmitted }
      : {}),
    ...(result.screenshotUnchanged === true ? { screenshotUnchanged: true } : {}),
    // A navigation that triggered a file download carries its
    // metadata-only descriptor (bytes over the direct :9444 path).
    ...(result.download !== undefined ? { download: result.download } : {}),
  });
}

async function handle(
  req: Request,
  url: URL,
  token: string,
  service: SessionService,
  revokeStale: (hubBootId: string) => Promise<number>,
): Promise<Response> {
  if (!authorize(req, token)) {
    return json(401, { error: "unauthorized" });
  }
  const route = matchRoute(url.pathname);
  if (route === null) {
    return json(404, { error: "not_found" });
  }
  if (req.method !== ROUTE_METHODS[route.name]) {
    return json(405, { error: "method_not_allowed" });
  }
  if (route.sessionId !== null) {
    // A malformed id can never name a live session; SessionPathDto is a
    // non-transforming check, so the raw segment remains the validated value.
    const parsedId = SessionPathDto.validate({ sessionId: route.sessionId });
    if (!parsedId.ok) {
      return json(404, { error: "unknown_session" });
    }
  }

  try {
    switch (route.name) {
      case "health":
        // The shared product version owner (./version.ts reads the root
        // version.txt) — never a hardcoded literal.
        return json(200, {
          ok: true,
          sessions: service.sessionCount(),
          version: NAVIGATOR_VERSION,
        });
      case "openSession": {
        const body = await readValidatedBody(req, OpenSessionDto);
        if (!body.ok) return body.response;
        const result = await service.openSession(body.value);
        return json(201, {
          ok: true,
          sessionId: body.value.sessionId,
          // Phase 1: a profile-bound open answers its restore status.
          ...(result.profileStatus !== undefined ? { profileStatus: result.profileStatus } : {}),
        });
      }
      case "navigate": {
        const body = await readValidatedBody(req, NavigateDto);
        if (!body.ok) return body.response;
        // 0.9.7: a snapshotMode with includeSnapshot omitted implies the
        // snapshot — normalize to includeSnapshot: true so the mode reaches
        // the capture (an explicit false + mode was rejected by the DTO).
        const navigateInput = normalizeSnapshotCompanion(body.value);
        const result = await service.navigate(route.sessionId, navigateInput.url, {
          ...(navigateInput.waitUntil !== undefined ? { waitUntil: navigateInput.waitUntil } : {}),
          ...(navigateInput.includeSnapshot !== undefined
            ? { includeSnapshot: navigateInput.includeSnapshot }
            : {}),
          ...(navigateInput.snapshotMode !== undefined
            ? { snapshotMode: navigateInput.snapshotMode }
            : {}),
          ...(navigateInput.includeScreenshot !== undefined
            ? { includeScreenshot: navigateInput.includeScreenshot }
            : {}),
        });
        return navigationResultJson(result);
      }
      case "reload": {
        // 0.9.19: browser.reload — reloads the CURRENT document in place
        // (page.reload). The body is the shared browser_reload contract
        // WITHOUT a url (STRICT: a url key is rejected with 422); the
        // navigator refuses a non-HTTPS current document with not_allowed
        // before reloading.
        const body = await readValidatedBody(req, ReloadDto);
        if (!body.ok) return body.response;
        // 0.9.7: a snapshotMode with includeSnapshot omitted implies the
        // snapshot — normalize to includeSnapshot: true so the mode reaches
        // the capture (an explicit false + mode was rejected by the DTO).
        const reloadInput = normalizeSnapshotCompanion(body.value);
        const result = await service.reload(route.sessionId, {
          ...(reloadInput.waitUntil !== undefined ? { waitUntil: reloadInput.waitUntil } : {}),
          ...(reloadInput.includeSnapshot !== undefined
            ? { includeSnapshot: reloadInput.includeSnapshot }
            : {}),
          ...(reloadInput.snapshotMode !== undefined
            ? { snapshotMode: reloadInput.snapshotMode }
            : {}),
          ...(reloadInput.includeScreenshot !== undefined
            ? { includeScreenshot: reloadInput.includeScreenshot }
            : {}),
        });
        return navigationResultJson(result);
      }
      case "snapshot": {
        // 0.9.2: the body carries the shared snapshot fields (optional mode
        // "full" default / "compact" / "interactive" and maxDepth 1..32);
        // {} remains valid (backward-compatible "full").
        const body = await readValidatedBody(req, SnapshotDto);
        if (!body.ok) return body.response;
        const result = await service.snapshot(route.sessionId, {
          ...(body.value.mode !== undefined ? { mode: body.value.mode } : {}),
          ...(body.value.maxDepth !== undefined ? { maxDepth: body.value.maxDepth } : {}),
        });
        return json(200, {
          ok: true,
          snapshot: result.snapshot,
          challenge: result.challenge,
          // 0.9.21: the effective mode (a requested "diff" may have fallen
          // back to "compact") — metadata for the Hub's ops_log telemetry.
          ...(result.modeEffective !== undefined ? { modeEffective: result.modeEffective } : {}),
        });
      }
      case "act": {
        const body = await readValidatedBody(req, ActDto);
        if (!body.ok) return body.response;
        // SpeedUp Phase 2: the body carries either a single action (the
        // pre-SpeedUp shape — failures throw and answer a coded 500, exactly
        // as before) or a batched actions[] (fail-fast with per-action
        // statuses in a well-formed ok:false result), plus the opt-in
        // includeSnapshot. 0.9.7: a snapshotMode with includeSnapshot omitted
        // implies the snapshot — normalize to includeSnapshot: true so the
        // mode reaches the capture (an explicit false + mode was rejected by
        // the DTO).
        const result = await service.act(route.sessionId, normalizeSnapshotCompanion(body.value));
        return json(200, {
          ok: result.ok,
          url: result.url,
          title: result.title,
          urlChanged: result.urlChanged,
          ...(result.actions !== undefined ? { actions: result.actions } : {}),
          ...(result.stoppedReason !== undefined ? { stoppedReason: result.stoppedReason } : {}),
          ...(result.snapshot !== undefined ? { snapshot: result.snapshot } : {}),
          ...(result.snapshotOmitted !== undefined
            ? { snapshotOmitted: result.snapshotOmitted }
            : {}),
          // 0.9.21: the effective mode of the included snapshot (audit metadata).
          ...(result.snapshotModeEffective !== undefined
            ? { snapshotModeEffective: result.snapshotModeEffective }
            : {}),
          // 0.9.3: opt-in inline screenshot pass-through (the request
          // fields ride inside the shared ActDto body automatically).
          ...(result.screenshot !== undefined ? { screenshot: result.screenshot } : {}),
          ...(result.screenshotOmitted !== undefined
            ? { screenshotOmitted: result.screenshotOmitted }
            : {}),
          ...(result.screenshotUnchanged === true ? { screenshotUnchanged: true } : {}),
          // An action that triggered a file download carries its
          // metadata-only descriptor (bytes over the direct :9444 path).
          ...(result.download !== undefined ? { download: result.download } : {}),
        });
      }
      case "fillSecret": {
        const body = await readValidatedBody(req, FillSecretDto);
        if (!body.ok) return body.response;
        const result = await service.fillSecret(route.sessionId, body.value);
        return json(200, {
          ok: true,
          filled: result.filled,
          status: result.status,
          ...(result.challenge !== undefined ? { challenge: result.challenge } : {}),
        });
      }
      case "screenshot": {
        const body = await readValidatedBody(req, EmptyBodyDto);
        if (!body.ok) return body.response;
        const result = await service.screenshot(route.sessionId);
        return json(200, {
          ok: true,
          imageBase64: result.imageBase64,
          mimeType: result.mimeType,
        });
      }
      case "screenshotArtifact": {
        // Binary streaming Phase 0: the capture is stored in the
        // session-scoped ArtifactStore and answered as a metadata-only
        // descriptor — the Hub passes it to capable clients, which fetch the
        // raw bytes over the direct :9444 media path. No base64 here.
        const body = await readValidatedBody(req, EmptyBodyDto);
        if (!body.ok) return body.response;
        const result = await service.screenshotArtifact(route.sessionId);
        return json(200, { ok: true, artifact: result.artifact });
      }
      case "getUrl": {
        const body = await readValidatedBody(req, EmptyBodyDto);
        if (!body.ok) return body.response;
        const url = service.getCurrentUrl(route.sessionId);
        return json(200, { ok: true, url });
      }
      case "downloads": {
        // browser.downloads: the session's completed download descriptors
        // (bounded ring buffer, chronological oldest-first). Metadata only —
        // the bytes are fetched over the direct :9444 media path.
        const body = await readValidatedBody(req, EmptyBodyDto);
        if (!body.ok) return body.response;
        return json(200, { ok: true, downloads: service.listDownloads(route.sessionId) });
      }
      case "closeSession": {
        // Phase 1: the close body carries saveProfile — FAIL-CLOSED: absent
        // reads as no save. The Hub always sends an explicit value (true
        // only for the agent's explicit browser.close, which auto-saves a
        // profile-bound session; false for every forced path).
        const body = await readValidatedBody(req, CloseSessionDto);
        if (!body.ok) return body.response;
        // Phase 1: the close answer carries the finalized recording
        // descriptor (metadata only) when the session recorded video, and
        // profileSaved when a profile-bound session was committed back.
        const result = await service.closeSession(route.sessionId, {
          ...(body.value.saveProfile !== undefined ? { saveProfile: body.value.saveProfile } : {}),
        });
        return json(200, {
          ok: true,
          ...(result.recording !== null ? { recording: result.recording } : {}),
          ...(result.profileSaved ? { profileSaved: true } : {}),
        });
      }
      case "artifact": {
        // Phase 1: Hub-only artifact download with Range (RFC 9110) support.
        // Control-token auth ran in handle(); the path ids are DTO-validated
        // (a malformed id can never name anything — 404). The artifact must
        // be bound to the session (active session or closed recording); the
        // ArtifactStore re-checks the (sessionId, exclaveId, hubBootId)
        // binding on every get. Active streams are bounded per session and
        // destroyed on close/revoke. Logs carry ids/sizes only — never bytes.
        const parsedArtifactId = ArtifactIdDto.validate({ artifactId: route.artifactId });
        if (!parsedArtifactId.ok) {
          return json(404, { error: "not_found" });
        }
        const artifact = service.lookupControlArtifact(
          route.sessionId,
          parsedArtifactId.value.artifactId,
        );
        if (artifact === null) {
          return json(404, { error: "not_found" });
        }
        const rangeParsed = MediaRangeHeaderDto.validate({
          range: req.headers.get("range") ?? undefined,
        });
        if (!rangeParsed.ok) {
          return json(400, { error: "bad_request" });
        }
        const resolution = resolveMediaRange(rangeParsed.value.range, artifact.byteLength);
        if (resolution.kind === "syntax") {
          return json(400, { error: "bad_request" });
        }
        if (resolution.kind === "multi" || resolution.kind === "unsatisfiable") {
          return new Response(null, {
            status: 416,
            headers: {
              "content-range": mediaUnsatisfiableContentRange(artifact.byteLength),
              "accept-ranges": "bytes",
              "cache-control": "no-store",
              "x-content-type-options": "nosniff",
            },
          });
        }
        const body =
          resolution.kind === "range"
            ? artifact.data.subarray(resolution.start, resolution.end + 1)
            : artifact.data;
        const opened = service.openControlArtifactStream(route.sessionId, body);
        if (opened === null) {
          return json(429, { error: "media_stream_cap" });
        }
        const headers = new Headers({
          "content-type": artifact.mimeType,
          "x-content-type-options": "nosniff",
          "cache-control": "no-store",
          "accept-ranges": "bytes",
        });
        if (resolution.kind === "range") {
          headers.set(
            "content-range",
            mediaContentRange(resolution.start, resolution.end, artifact.byteLength),
          );
          headers.set("content-length", String(resolution.end - resolution.start + 1));
        } else {
          headers.set("content-length", String(artifact.byteLength));
        }
        logLine({
          event: "control.media.open",
          sessionId: route.sessionId,
          artifactId: parsedArtifactId.value.artifactId,
          byteLength: artifact.byteLength,
          ...(resolution.kind === "range"
            ? { range: `${resolution.start}-${resolution.end}` }
            : {}),
        });
        return new Response(opened.stream, {
          status: resolution.kind === "range" ? 206 : 200,
          headers,
        });
      }
      case "killAll": {
        const body = await readValidatedBody(req, EmptyBodyDto);
        if (!body.ok) return body.response;
        await service.killAll();
        return json(200, { ok: true });
      }
      case "revokeStale": {
        // Hub startup after a restart — close every session registered
        // under an older hubBootId (browser sessions + ingress registrations).
        const body = await readValidatedBody(req, RevokeStaleDto);
        if (!body.ok) return body.response;
        const closed = await revokeStale(body.value.hubBootId);
        return json(200, { ok: true, revoked: closed });
      }
      case "gcProfiles": {
        // Phase 1: Hub startup orphan GC — delete every saved profile not in
        // the Hub's live list and wipe .staging leftovers. Live and
        // in-flight sessions are always protected (gcSavedProfiles passes
        // their ids through to the store).
        const body = await readValidatedBody(req, GcProfilesDto);
        if (!body.ok) return body.response;
        const removed = service.gcSavedProfiles(body.value.keepProfileIds);
        logLine({
          event: "profiles.gc",
          removed: removed.removedProfiles.length,
        });
        return json(200, { ok: true, removed: removed.removedProfiles.length });
      }
      case "deleteProfile": {
        // Phase 1: Hub-driven saved-profile delete (secret/exclave cascade,
        // browser_profile_delete). Best-effort by construction: the Hub
        // has already deleted its registry row (fail-closed), so an absent
        // profile is not an error here.
        const parsedId = ProfilePathDto.validate({ profileId: route.profileId });
        if (!parsedId.ok) {
          return json(422, { error: "bad_request" });
        }
        const deleted = service.deleteSavedProfile(parsedId.value.profileId);
        logLine({
          event: "profiles.delete",
          profileId: parsedId.value.profileId,
          deleted,
        });
        return json(200, { ok: true, deleted });
      }
    }
  } catch (err) {
    return navigatorErrorResponse(err);
  }
}

export interface ControlApiOptions {
  port: number;
  token: string;
  /**
   * The constructor-injected session service (session-service.ts) owning the
   * session registries and the egress-ingress/artifact-store/profile-store
   * dependencies. Required — the control API never falls back to module-level
   * session state.
   */
  service: SessionService;
  /**
   * Bind address. The control API must be reachable ONLY from the
   * navigator_net side (the Hub) — never from egress_net peers. Compose pins
   * this to the navigator's static navigator_net address; the default is
   * loopback (local development), so an unconfigured bind can never expose
   * the control channel on a shared network.
   */
  hostname?: string;
  /**
   * TLS key/cert for the control channel. When both are provided, the
   * API serves HTTPS only — plaintext HTTP is rejected. When absent, the API
   * serves plain HTTP (development only; production MUST set these).
   */
  tlsKeyPath?: string;
  tlsCertPath?: string;
  /**
   * Hub-startup stale-session revoke hook. Closes browser sessions AND
   * ingress registrations whose grant hubBootId differs from the given one.
   * Wired by main.ts to service.revokeStaleHubSessions +
   * EgressIngress.revokeStaleSessions.
   */
  onRevokeStale?: (hubBootId: string) => Promise<number>;
}

export function startControlApi(options: ControlApiOptions): ReturnType<typeof Bun.serve> {
  if (options.token.length === 0) {
    throw new Error("control token must not be empty");
  }
  // TLS is all-or-nothing — providing only one of key/cert is a
  // misconfiguration and fails closed.
  const hasKey = options.tlsKeyPath !== undefined && options.tlsKeyPath !== "";
  const hasCert = options.tlsCertPath !== undefined && options.tlsCertPath !== "";
  if (hasKey !== hasCert) {
    throw new Error("tlsKeyPath and tlsCertPath must both be set or both be absent");
  }
  const tls =
    hasKey && hasCert
      ? {
          key: Bun.file(options.tlsKeyPath as string),
          cert: Bun.file(options.tlsCertPath as string),
        }
      : undefined;
  return Bun.serve({
    port: options.port,
    hostname: options.hostname ?? "127.0.0.1",
    // Max Bun idleTimeout (255s) — the 10s default would kill long ops
    // (browser open up to 120s, screenshot 60s) mid-flight.
    idleTimeout: 255,
    ...(tls !== undefined ? { tls } : {}),
    async fetch(req) {
      const started = performance.now();
      const url = new URL(req.url);
      let response: Response;
      try {
        response = await handle(
          req,
          url,
          options.token,
          options.service,
          options.onRevokeStale ?? (async () => 0),
        );
      } catch {
        // Never echo unexpected errors: they can embed page content or values.
        response = json(500, { error: "navigator_error", message: "internal error" });
      }
      // One structured line per request; path only, never query or bodies.
      logLine({
        event: "http",
        method: req.method,
        path: url.pathname,
        status: response.status,
        ms: Math.round(performance.now() - started),
      });
      return response;
    },
  });
}
