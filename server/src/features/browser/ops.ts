/**
 * Browser feature: agent-facing browser ops on the exclave ops plane.
 *
 * Action-only surface: open / navigate / snapshot / act / fill_secret /
 * screenshot / close. No raw cookies, no CDP, no evaluate, no network
 * interception, no file://, no arbitrary browser commands — the navigator API
 * itself only accepts this whitelist, and the Hub re-checks policy
 * (session binding, well-formed HTTPS targets, the secret's own fill policy) before
 * every navigator call. There is no domain allowlist: which sites the agent
 * visits is the agent's decision; the exclave policy dialer still enforces
 * port 443 and the SSRF/public-IP rule on every egress CONNECT (redirects
 * and subresources included).
 *
 * Fail-closed: while the feature is disabled or misconfigured the handler
 * advertises NO capabilities (the methods do not exist on the wire) and
 * answers browser_disabled if called directly.
 *
 * Audit: one shared policy object suppresses the per-action spam
 * (browser.act / browser.snapshot record no rows) and tears down the
 * sessions bound to a Hub tunnel session when that tunnel ends.
 */
import type { Database } from "bun:sqlite";
import {
  BROWSER_DIRECT_MEDIA_CAPABILITY,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import {
  IsBoolean,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Transform,
  Validator,
} from "@muzzle/validator";
import type { ServerConfig } from "../../core/config";
import type {
  ExclaveOpsDescriptor,
  ExclaveOpsHandler,
  OpAuditContext,
  OpAuditPolicy,
  OpAuditRow,
  OpOutcome,
  OpsPeer,
} from "../../core/ops";
import {
  buildOpsLimits,
  COMPOSE_ERROR_MESSAGES,
  ordinaryAuditRow,
  parseOpId,
  sendOpsError,
  sendOpsOk,
} from "../../core/ops";
import type { ProviderRegistry } from "../../core/providers/port";
import type { SingleFlight } from "../../core/providers/singleflight";
import { isRecord } from "../../core/validation";
import { parseSecretKey } from "../secrets";
import { resolveBrowserFill } from "./fill-policy";
import { NavigatorError, type NavigatorFillSecret } from "./navigator-client";
import { asBrowserServiceError, BrowserService, type BrowserSession } from "./service";

export const BROWSER_METHODS = [
  "browser.open",
  "browser.navigate",
  "browser.snapshot",
  "browser.act",
  "browser.fill_secret",
  "browser.screenshot",
  "browser.close",
] as const;
export type BrowserMethod = (typeof BROWSER_METHODS)[number];

type BrowserErrorCode =
  | keyof typeof COMPOSE_ERROR_MESSAGES
  | "browser_disabled"
  | "session_not_found"
  | "session_terminated"
  | "record_video_disabled"
  | "record_video_unavailable"
  | "not_allowed"
  | "not_found"
  | "secret_unsupported"
  | "secret_pending"
  | "human_required"
  | "navigator_error"
  | "screenshot_too_large"
  | "artifact_too_large"
  | "screenshot_blocked_sensitive"
  | "screenshot_unmaskable"
  | "snapshot_unredactable"
  | "upstream_unavailable"
  | "upstream_auth"
  | "upstream_timeout"
  | "upstream_rate_limited";

// Agent-facing error texts. None of these may contain substrings that MCP
// client heuristics treat as dead-transport markers (e.g. "session not found",
// "session terminated", "connection closed", "broken pipe") — a tool error
// must never be misread as a transport failure and trigger a client restart.
// server/test/browser-error-messages.test.ts scans every message here.
export const CODE_MESSAGES: Record<BrowserErrorCode, string> = {
  ...COMPOSE_ERROR_MESSAGES,
  browser_disabled: "Browser is disabled.",
  session_not_found: "Browser session is no longer open.",
  session_terminated: "Browser lost connection to this session; close it and open a new one.",
  record_video_disabled: "Video recording is disabled on this Hub.",
  record_video_unavailable:
    "Video recording is unavailable on the navigator (ffmpeg binary missing).",
  not_allowed: "Target is not allowed by the browser egress policy.",
  not_found: "Secret not found.",
  secret_unsupported: "Secret cannot be used for browser fill.",
  secret_pending: "Secret is pending metadata from its external source.",
  human_required: "This secret carries MFA/TOTP material, which browser fill does not handle.",
  navigator_error: "Navigator request failed.",
  screenshot_too_large: "Screenshot cannot fit the ops frame budget even at minimum quality.",
  artifact_too_large: "Screenshot exceeds the 2 MiB media artifact limit.",
  screenshot_blocked_sensitive:
    "Screenshot refused: a filled password is visible in plain text. Hide it or navigate away before taking a screenshot.",
  screenshot_unmaskable:
    "Screenshot refused: a page frame could not be verified for password masking.",
  snapshot_unredactable:
    "Snapshot refused: the page's editable content could not be safely cleared for capture.",
  upstream_unavailable: "External secret source is unavailable.",
  upstream_auth: "External secret source authentication failed.",
  upstream_timeout: "External secret source timed out.",
  upstream_rate_limited: "External secret source rate-limited the request.",
};

// --- params DTOs (AGENTS.md: structured op input goes through Validator) -----

const SESSION_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
// Snapshot ref: "e12" in the main frame, "f1e2" frame-qualified inside an
// iframe (the aria snapshot pierces iframe documents — see the navigator DTO).
const REF_RE = /^(?:f[0-9]+)?e[0-9]+$/;
// https://host[:port][/path][?query][#frag] — no credentials, no whitespace.
const HTTPS_URL_RE = /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:[/?#][^\s]*)?$/;

class SessionParamsDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * `browser.open` params (Phase 1): optional recordVideo opt-in. Absent keeps
 * the existing browser_open({}) behavior unchanged (no recording).
 */
class OpenParamsDto extends Validator {
  @IsBoolean()
  @IsOptional()
  recordVideo?: boolean;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

class NavigateParamsDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  @Matches(HTTPS_URL_RE)
  @MaxLength(2048)
  @IsString()
  url: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * Absolute cap for one `click_at` viewport coordinate — a wire-shape bound
 * only; the navigator fail-closes against the live viewport (the real bound).
 */
const MAX_CLICK_COORD = 100_000;

class ActParamsDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  @IsIn(["click", "fill", "type", "press", "click_at"])
  @IsString()
  action: "click" | "fill" | "type" | "press" | "click_at";

  // Decorator order is bottom-up: @IsOptional sits closest to the field so an
  // absent value short-circuits before the type/constraint checks run.
  @Matches(REF_RE)
  @IsString()
  @IsOptional()
  ref?: string;

  @MaxLength(4096)
  @IsString()
  @IsOptional()
  text?: string;

  @MaxLength(64)
  @IsString()
  @IsOptional()
  key?: string;

  // Viewport pixel coordinates for click_at (top-left origin). Non-negative
  // integers bounded by MAX_CLICK_COORD; required/forbidden per action is the
  // actCompanionsOk domain rule below.
  @Max(MAX_CLICK_COORD)
  @Min(0)
  @IsInt()
  @IsOptional()
  x?: number;

  @Max(MAX_CLICK_COORD)
  @Min(0)
  @IsInt()
  @IsOptional()
  y?: number;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

class FillSecretParamsDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  @IsString()
  @Transform(parseSecretKey)
  secretKey: string;

  @Matches(REF_RE)
  @IsString()
  @IsOptional()
  ref?: string;

  @IsIn(["username", "password"])
  @IsString()
  @IsOptional()
  field?: "username" | "password";

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * action/companion requirements are domain logic on top of the DTO shapes.
 * click_at is the coordinate fallback for elements rendered but absent from
 * the aria snapshot (shadow-DOM/unevaluable challenge widgets): it needs x+y
 * and no ref/text/key. The ref actions must not carry x/y (they were unknown
 * keys — rejected by the strict options — before click_at existed).
 */
function actCompanionsOk(
  action: string,
  ref?: string,
  text?: string,
  key?: string,
  x?: number,
  y?: number,
): boolean {
  switch (action) {
    case "click":
      return ref !== undefined && x === undefined && y === undefined;
    case "fill":
    case "type":
      return ref !== undefined && text !== undefined && x === undefined && y === undefined;
    case "press":
      return ref !== undefined && key !== undefined && x === undefined && y === undefined;
    case "click_at":
      return (
        x !== undefined &&
        y !== undefined &&
        ref === undefined &&
        text === undefined &&
        key === undefined
      );
    default:
      return false;
  }
}

interface OpContext {
  conn: OpsPeer;
  opId: number;
  params: Record<string, unknown>;
}

type OpsHandlerFn = (db: Database, ctx: OpContext) => Promise<OpOutcome>;

function sendOk(conn: OpsPeer, opId: number, result: unknown): OpOutcome {
  sendOpsOk(conn, opId, result);
  return { status: "ok", errorCode: null };
}

function sendErr(
  conn: OpsPeer,
  opId: number | null,
  code: BrowserErrorCode,
  details?: Record<string, unknown>,
): OpOutcome {
  sendOpsError(conn, opId, code, CODE_MESSAGES[code], details);
  return { status: "err", errorCode: code };
}

function sendServiceError(conn: OpsPeer, opId: number, error: unknown): OpOutcome {
  const mapped = asBrowserServiceError(error);
  return sendErr(conn, opId, mapped.code, { reason: mapped.message });
}

type SessionGate = { ok: true; session: BrowserSession } | { ok: false; outcome: OpOutcome };

/**
 * The session binding gate every session-scoped op runs: the session must
 * exist, belong to this exclave AND this Hub tunnel session, and be active.
 * A binding mismatch answers not-found so existence does not leak across
 * exclaves or tunnels.
 */
function requireSession(
  service: BrowserService,
  conn: OpsPeer,
  opId: number,
  sessionId: string,
): SessionGate {
  const session = service.getForCaller(sessionId, conn.identity.exclaveId, conn.sessionId ?? "");
  if (!session) {
    return { ok: false, outcome: sendErr(conn, opId, "session_not_found") };
  }
  // grantExpiresAt is the session lifetime bound — an expired grant
  // terminates the session on first touch (the idle sweep also catches it).
  if (session.grantExpiresAt <= Date.now()) {
    void service.close(sessionId, "grant_expired").catch(() => {});
    return { ok: false, outcome: sendErr(conn, opId, "session_terminated") };
  }
  if (session.status !== "active") {
    return { ok: false, outcome: sendErr(conn, opId, "session_terminated") };
  }
  return { ok: true, session };
}

/**
 * Host of an already-DTO-validated https URL, or null when the URL is not a
 * well-formed HTTPS URL (wrong scheme, credentials, unparseable). Port
 * membership is deliberately NOT checked here: the exclave policy dialer is
 * the single owner of port-443 enforcement (it receives the grant's
 * allowedPorts), so the Hub only validates the scheme/shape.
 */
function urlHost(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:" || parsed.username !== "" || parsed.password !== "") {
      return null;
    }
    return parsed.hostname;
  } catch {
    return null;
  }
}

/**
 * The one audit policy object shared by every browser.* method:
 * - browser.act / browser.snapshot record NO row (no per-click spam);
 * - the lifecycle ops (open, navigate, fill_secret, screenshot, close) record
 *   the ordinary row — their params carry sessionId/secretKey/url only,
 *   never secret or cookie values;
 * - onTeardown destroys the browser sessions bound to the ending Hub tunnel
 *   session and emits one synthetic browser.close row per destroyed session.
 */
/**
 * Sanitized observation a successful artifact-mode browser.screenshot attaches
 * to its outcome: the descriptor METADATA only (artifactId, mimeType,
 * byteLength, sha256, expiresAt) — never bytes or base64 — so the audit row
 * records what was stored BEFORE the exclave fetches the bytes.
 */
class ScreenshotArtifactObservation {
  constructor(readonly artifact: MediaArtifactDescriptor) {}

  /** The metadata-only shape written into the audit row's params. */
  metadata(): Record<string, unknown> {
    return {
      artifactId: this.artifact.artifactId,
      mimeType: this.artifact.mimeType,
      byteLength: this.artifact.byteLength,
      sha256: this.artifact.sha256,
      expiresAt: this.artifact.expiresAt,
    };
  }
}

/**
 * Phase 1: a closed recording session's browser.close carries the finalized
 * recording descriptor. Audit records the METADATA only — never bytes.
 */
class RecordingArtifactObservation {
  constructor(readonly artifact: MediaArtifactDescriptor) {}

  metadata(): Record<string, unknown> {
    return {
      artifactId: this.artifact.artifactId,
      mimeType: this.artifact.mimeType,
      byteLength: this.artifact.byteLength,
      sha256: this.artifact.sha256,
      expiresAt: this.artifact.expiresAt,
    };
  }
}

class BrowserAuditPolicy implements OpAuditPolicy {
  constructor(private readonly service: BrowserService | null) {}

  onOp(ctx: OpAuditContext): OpAuditRow[] {
    if (ctx.method === "browser.act" || ctx.method === "browser.snapshot") {
      return [];
    }
    // Artifact-mode screenshot: record the descriptor metadata (never bytes)
    // alongside the sessionId params, before the exclave fetches the artifact.
    if (
      ctx.method === "browser.screenshot" &&
      ctx.outcome.audit instanceof ScreenshotArtifactObservation
    ) {
      const observation = ctx.outcome.audit;
      const params =
        isRecord(ctx.params) && typeof ctx.params.sessionId === "string"
          ? { sessionId: ctx.params.sessionId }
          : {};
      return [
        {
          opId: ctx.opId,
          params: { ...params, artifact: observation.metadata() },
          status: ctx.outcome.status,
          errorCode: ctx.outcome.errorCode,
          durationMs: Math.max(0, Math.round(performance.now() - ctx.startedAt)),
        },
      ];
    }
    // Phase 1: browser.close with a recording — the audit row records the
    // descriptor metadata only (never bytes/base64).
    if (
      ctx.method === "browser.close" &&
      ctx.outcome.audit instanceof RecordingArtifactObservation
    ) {
      const observation = ctx.outcome.audit;
      const params =
        isRecord(ctx.params) && typeof ctx.params.sessionId === "string"
          ? { sessionId: ctx.params.sessionId }
          : {};
      return [
        {
          opId: ctx.opId,
          params: { ...params, recording: observation.metadata() },
          status: ctx.outcome.status,
          errorCode: ctx.outcome.errorCode,
          durationMs: Math.max(0, Math.round(performance.now() - ctx.startedAt)),
        },
      ];
    }
    return [ordinaryAuditRow(ctx)];
  }

  onTeardown(
    ctx: { exclaveId: string; sessionId: string | null; reason: string },
    emit: (method: string, row: OpAuditRow) => void,
  ): void {
    if (this.service === null || ctx.sessionId === null) return;
    const service = this.service;
    const bound = service
      .listSessions()
      .filter((s) => s.exclaveId === ctx.exclaveId && s.hubSessionId === ctx.sessionId);
    // ALWAYS run the teardown, even when no session is registered yet —
    // teardownHubSession also cancels IN-FLIGHT opens for this Hub session
    // (listSessions excludes them, so gating on bound.length made that
    // cancellation dead code and orphaned mid-open sessions).
    void service.teardownHubSession(ctx.exclaveId, ctx.sessionId, ctx.reason).catch(() => {});
    // `bound` is used only for the synthetic audit rows.
    for (const session of bound) {
      emit("browser.close", {
        opId: null,
        params: { sessionId: session.sessionId, trigger: "hub_session_end", reason: ctx.reason },
        status: "ok",
        errorCode: null,
        durationMs: 0,
      });
    }
  }
}

export function createBrowserOpsHandler(
  db: Database,
  config: ServerConfig,
  service: BrowserService | null,
  registry?: ProviderRegistry,
  flight?: SingleFlight,
): ExclaveOpsHandler {
  const readiness = service?.ready();
  const ready = readiness?.ok === true;
  const auditPolicy = new BrowserAuditPolicy(service);
  // Narrowed once here: the method tables below never need a non-null
  // assertion because a not-ready feature gets the disabled table instead.
  let METHODS: Record<BrowserMethod, OpsHandlerFn> = buildDisabledMethods(service);
  if (readiness?.ok === true && service !== null) {
    METHODS = buildMethods(service, { registry, flight });
  }

  return {
    describe(): ExclaveOpsDescriptor {
      const descriptor: ExclaveOpsDescriptor = {
        // Fail-closed advertisement: a disabled/misconfigured browser feature
        // puts no browser.* method on the wire at all.
        capabilities: ready ? [...BROWSER_METHODS] : [],
        limits: buildOpsLimits(config),
      };
      if (ready) {
        descriptor.auditPolicies = Object.fromEntries(
          BROWSER_METHODS.map((method) => [method, auditPolicy]),
        );
      }
      return descriptor;
    },
    async handle(conn, payload): Promise<OpOutcome> {
      const opId = parseOpId(payload.opId);
      try {
        const method = payload.method;
        const params = payload.params;
        if (opId === null || typeof method !== "string" || !isRecord(params)) {
          return sendErr(conn, opId, "bad_request");
        }
        if (!Object.hasOwn(METHODS, method)) {
          return sendErr(conn, opId, "unknown_op");
        }
        return await METHODS[method as BrowserMethod](db, { conn, opId, params });
      } catch {
        return sendErr(conn, opId, "server_error");
      }
    },
  };
}

/** Every method answers browser_disabled while the feature is not ready. */
function buildDisabledMethods(service: BrowserService | null): Record<BrowserMethod, OpsHandlerFn> {
  const disabled: OpsHandlerFn = async (_db, ctx) => {
    const ready = service?.ready();
    const reason = ready && !ready.ok ? ready.reason : "disabled";
    return sendErr(ctx.conn, ctx.opId, "browser_disabled", { reason });
  };
  return {
    "browser.open": disabled,
    "browser.navigate": disabled,
    "browser.snapshot": disabled,
    "browser.act": disabled,
    "browser.fill_secret": disabled,
    "browser.screenshot": disabled,
    "browser.close": disabled,
  };
}

function buildMethods(
  service: BrowserService,
  providers: { registry?: ProviderRegistry; flight?: SingleFlight },
): Record<BrowserMethod, OpsHandlerFn> {
  /**
   * Session-op failure mapping: when the navigator is unreachable the session is
   * marked terminated immediately (fail closed) and the op answers
   * session_terminated, so a crashed navigator cannot leave sessions looking
   * alive until the next health-timer beat.
   *
   * A `timeout` error (the navigator is alive but slow) does NOT
   * terminate the session — only `unreachable` (connection failed) does.
   * The timeout is surfaced as navigator_error so the agent can retry.
   */
  const failOp = (ctx: OpContext, session: BrowserSession, error: unknown): OpOutcome => {
    if (error instanceof NavigatorError && error.code === "unreachable") {
      service.markTerminated(session.sessionId, "navigator unreachable");
      return sendErr(ctx.conn, ctx.opId, "session_terminated");
    }
    return sendServiceError(ctx.conn, ctx.opId, error);
  };

  return {
    "browser.open": async (_db, ctx) => {
      // Browser sessions bind to a live Hub tunnel session; the ephemeral
      // pre-HELLO path has none.
      if (!ctx.conn.sessionId) {
        return sendErr(ctx.conn, ctx.opId, "bad_request", { reason: "no_hub_session" });
      }
      // Phase 1: optional recordVideo opt-in (DTO-validated; absent = the
      // existing no-recording behavior).
      const openParams = OpenParamsDto.validate(ctx.params);
      if (!openParams.ok) return sendErr(ctx.conn, ctx.opId, "bad_request");
      try {
        const { session, grant } = await service.open(
          ctx.conn.identity.exclaveId,
          ctx.conn.sessionId,
          { recordVideo: openParams.value.recordVideo === true },
        );
        // The grant rides ONLY inside this internal op result, consumed by
        // the exclave client's TcpApi (which starts the egress tunnel and
        // waits for the first READY before answering). The MCP tool result
        // and the audit row carry only the sessionId — never the token.
        return sendOk(ctx.conn, ctx.opId, { sessionId: session.sessionId, grant });
      } catch (error) {
        return sendServiceError(ctx.conn, ctx.opId, error);
      }
    },

    "browser.navigate": async (_db, ctx) => {
      const params = NavigateParamsDto.validate(ctx.params);
      if (!params.ok) return sendErr(ctx.conn, ctx.opId, "bad_request");
      const { sessionId, url } = params.value;
      const gate = requireSession(service, ctx.conn, ctx.opId, sessionId);
      if (!gate.ok) return gate.outcome;
      // Hub-side shape check BEFORE the navigator ever sees the URL: a
      // well-formed https:// URL (scheme + no credentials). There is no host
      // allowlist and no Hub-side port check — which sites the agent visits
      // is the agent's decision, and port membership (443) plus the
      // SSRF/public-IP rule are enforced solely by the exclave policy dialer
      // on every egress CONNECT (redirects and subresources included).
      if (urlHost(url) === null) {
        return sendErr(ctx.conn, ctx.opId, "bad_request", { reason: "url" });
      }
      try {
        const result = await service.navigator.navigate(sessionId, url);
        // The final URL after redirects must be a well-formed HTTPS URL. No
        // host allowlist and no port check is enforced on redirect targets —
        // a redirect to another host or port is followed, and every egress
        // CONNECT it triggers still passes the exclave policy dialer (port
        // 443 + SSRF/public-IP, single owner). Fail-closed: a non-HTTPS or
        // unparseable final URL CLEARS the cached host (no fallback that
        // would fail open).
        const finalHost = urlHost(result.url);
        if (finalHost === null) {
          service.touch(gate.session, null);
          return sendErr(ctx.conn, ctx.opId, "not_allowed", {
            reason: "final_url_not_https",
          });
        }
        service.recordNavigation(gate.session, finalHost);
        return sendOk(ctx.conn, ctx.opId, {
          url: result.url,
          title: result.title,
          challenge: result.challenge,
        });
      } catch (error) {
        return failOp(ctx, gate.session, error);
      }
    },

    "browser.snapshot": async (_db, ctx) => {
      const params = SessionParamsDto.validate(ctx.params);
      if (!params.ok) return sendErr(ctx.conn, ctx.opId, "bad_request");
      const gate = requireSession(service, ctx.conn, ctx.opId, params.value.sessionId);
      if (!gate.ok) return gate.outcome;
      try {
        const result = await service.navigator.snapshot(params.value.sessionId);
        service.touch(gate.session);
        // The navigator returns an aria snapshot with input values redacted
        // (raw aria snapshots include form control values) plus the
        // challenge state of the page.
        return sendOk(ctx.conn, ctx.opId, {
          snapshot: result.snapshot,
          challenge: result.challenge,
        });
      } catch (error) {
        // Fail-closed: the navigator refuses snapshots it cannot safely
        // capture (editable content that could not be cleared/verified) —
        // pass the structured code through so the agent sees the refusal,
        // not a generic failure.
        if (error instanceof NavigatorError && error.code === "snapshot_unredactable") {
          return sendErr(ctx.conn, ctx.opId, "snapshot_unredactable");
        }
        return failOp(ctx, gate.session, error);
      }
    },

    "browser.act": async (_db, ctx) => {
      const params = ActParamsDto.validate(ctx.params);
      if (!params.ok) return sendErr(ctx.conn, ctx.opId, "bad_request");
      const { sessionId, action, ref, text, key, x, y } = params.value;
      if (!actCompanionsOk(action, ref, text, key, x, y)) {
        return sendErr(ctx.conn, ctx.opId, "bad_request", { reason: "action_companions" });
      }
      const gate = requireSession(service, ctx.conn, ctx.opId, sessionId);
      if (!gate.ok) return gate.outcome;
      try {
        // click_at coordinates are viewport pixels, not sensitive content —
        // they ride the op params to the navigator like ref/text/key do, and
        // browser.act records no audit row (metadata-only audit conventions
        // unchanged: coordinates are not secrets and never reach a log row).
        const result = await service.navigator.act(sessionId, { action, ref, text, key, x, y });
        service.touch(gate.session);
        // Post-action page state (Phase 0 feedback) instead of a bare
        // {ok:true}: the agent can see whether the action navigated.
        return sendOk(ctx.conn, ctx.opId, {
          ok: true,
          url: result.url,
          title: result.title,
          urlChanged: result.urlChanged,
        });
      } catch (error) {
        return failOp(ctx, gate.session, error);
      }
    },

    "browser.fill_secret": async (db, ctx) => {
      const params = FillSecretParamsDto.validate(ctx.params);
      if (!params.ok) return sendErr(ctx.conn, ctx.opId, "bad_request");
      const { sessionId, secretKey, ref, field } = params.value;
      if (ref !== undefined && field === undefined) {
        return sendErr(ctx.conn, ctx.opId, "bad_request", { reason: "field_required_with_ref" });
      }
      const gate = requireSession(service, ctx.conn, ctx.opId, sessionId);
      if (!gate.ok) return gate.outcome;

      // TOCTOU protection: do NOT trust the cached session.currentHost.
      // Fetch the LIVE page URL from the navigator and re-validate it before
      // resolving any secret material. A client-side redirect or history
      // manipulation between the last navigate and this fill must not bypass
      // the policy: the live page must be a well-formed HTTPS URL (no Hub-side
      // port check — the dialer owns port enforcement), the secret's own
      // `allowed_domains` policy is checked against the live host in
      // resolveBrowserFill, and the navigator re-checks the live host against
      // expectedHost immediately before injecting.
      let liveHost: string;
      try {
        const liveUrlResult = await service.navigator.getCurrentUrl(sessionId);
        const liveHostOrNull = urlHost(liveUrlResult.url);
        if (liveHostOrNull === null) {
          // Mirror the navigate policy: a live URL that fails the shape check
          // CLEARS the cached host — the page no longer reflects the last
          // recorded navigation, and a stale host must not linger in audit rows.
          service.touch(gate.session, null);
          return sendErr(ctx.conn, ctx.opId, "not_allowed", {
            reason: "live_url_not_https",
          });
        }
        liveHost = liveHostOrNull;
        // Update the cached host to the live value for audit accuracy.
        service.touch(gate.session, liveHost);
      } catch (error) {
        return failOp(ctx, gate.session, error);
      }

      const resolution = await resolveBrowserFill(
        db,
        secretKey,
        liveHost,
        {
          registry: providers.registry,
          flight: providers.flight,
        },
        field,
      );
      if (!resolution.ok) {
        return sendErr(ctx.conn, ctx.opId, resolution.error.code, {
          reason: resolution.error.message,
        });
      }
      // Provider resolution can await network I/O; a policy or
      // credential change may terminate this session in the meantime. Re-check
      // the session gate immediately before sending any secret material to the
      // navigator — never inject into a session terminated while resolving.
      const stillActive = requireSession(service, ctx.conn, ctx.opId, sessionId);
      if (!stillActive.ok) return stillActive.outcome;
      try {
        // Field minimization: when ref+field (or just field) targets a single
        // field, send ONLY that field's value to the navigator — never both
        // username+password. Generic fill (no ref, no field) sends both.
        // The answer carries field names, never values.
        const fillRequest: NavigatorFillSecret = { ref, field, expectedHost: liveHost };
        if (field === "username") {
          if (resolution.values.username === undefined) {
            return sendErr(ctx.conn, ctx.opId, "secret_unsupported", {
              reason: "no_username",
            });
          }
          fillRequest.username = resolution.values.username;
        } else if (field === "password") {
          if (resolution.values.password === undefined) {
            return sendErr(ctx.conn, ctx.opId, "secret_unsupported", {
              reason: "no_password",
            });
          }
          fillRequest.password = resolution.values.password;
        } else {
          // Generic fill: both fields (whichever exist). Password is always
          // required for generic fills (enforced by the resolver).
          if (resolution.values.username !== undefined) {
            fillRequest.username = resolution.values.username;
          }
          if (resolution.values.password !== undefined) {
            fillRequest.password = resolution.values.password;
          }
        }
        const result = await service.navigator.fillSecret(sessionId, fillRequest);
        service.recordFillSecret(gate.session, secretKey, result.filled);
        // Field names only, never values — plus the fill status so a
        // challenge page ("not ready") is distinguishable from "no form".
        return sendOk(ctx.conn, ctx.opId, {
          filled: result.filled,
          status: result.status,
          ...(result.challenge !== undefined ? { challenge: result.challenge } : {}),
        });
      } catch (error) {
        return failOp(ctx, gate.session, error);
      }
    },

    "browser.screenshot": async (_db, ctx) => {
      const params = SessionParamsDto.validate(ctx.params);
      if (!params.ok) return sendErr(ctx.conn, ctx.opId, "bad_request");
      const gate = requireSession(service, ctx.conn, ctx.opId, params.value.sessionId);
      if (!gate.ok) return gate.outcome;
      // Hybrid compatibility (Phase 0 binary streaming): a client that
      // advertised `browser_direct_media_v1` in HELLO gets a metadata-only
      // artifact descriptor (no base64 in the op result) and fetches the raw
      // bytes itself over the direct :9444 media path; the Hub never relays
      // media bytes. A client without the capability keeps the legacy inline
      // base64 answer (<= 96 KiB ops-frame budget).
      const directMedia =
        ctx.conn.helloCapabilities?.includes(BROWSER_DIRECT_MEDIA_CAPABILITY) === true;
      try {
        if (directMedia) {
          // The navigator stores the capture (up to 2 MiB) in its
          // session-scoped ArtifactStore and answers the descriptor. The
          // descriptor metadata is recorded (audit row + lifecycle log)
          // BEFORE the exclave fetches the bytes — never bytes/base64.
          const result = await service.navigator.screenshotArtifact(params.value.sessionId);
          service.recordScreenshotArtifact(gate.session, result.artifact);
          const outcome = sendOk(ctx.conn, ctx.opId, { artifact: result.artifact });
          outcome.audit = new ScreenshotArtifactObservation(result.artifact);
          return outcome;
        }
        // Legacy inline path: the navigator compresses adaptively (bounded
        // JPEG quality ladder) to fit the ops frame budget. If even the
        // minimum quality cannot fit, it throws NavigatorError with code
        // "screenshot_too_large" — mapped by structured code, not substring.
        const result = await service.navigator.screenshot(params.value.sessionId);
        service.touch(gate.session);
        return sendOk(ctx.conn, ctx.opId, {
          imageBase64: result.imageBase64,
          mimeType: result.mimeType,
        });
      } catch (error) {
        if (error instanceof NavigatorError && error.code === "screenshot_too_large") {
          return sendErr(ctx.conn, ctx.opId, "screenshot_too_large");
        }
        if (error instanceof NavigatorError && error.code === "artifact_too_large") {
          return sendErr(ctx.conn, ctx.opId, "artifact_too_large");
        }
        if (error instanceof NavigatorError && error.code === "screenshot_blocked_sensitive") {
          // The navigator refused the capture: a filled password is visible
          // in plain text (Show-password toggle, page JS copying the value
          // into rendered text) or the reveal scan could not run. Emit the
          // audit event (session id only — never page content or secrets)
          // and pass the structured code through so the agent sees the
          // refusal, not a generic failure.
          service.recordScreenshotBlocked(gate.session);
          return sendErr(ctx.conn, ctx.opId, "screenshot_blocked_sensitive");
        }
        if (error instanceof NavigatorError && error.code === "screenshot_unmaskable") {
          // The navigator could not verify the page's frames for password
          // masking (e.g. a wedged challenge iframe with committed content)
          // and refused the capture — pass the structured code through so
          // the agent sees the refusal, not a generic failure.
          return sendErr(ctx.conn, ctx.opId, "screenshot_unmaskable");
        }
        return failOp(ctx, gate.session, error);
      }
    },

    "browser.close": async (_db, ctx) => {
      const params = SessionParamsDto.validate(ctx.params);
      if (!params.ok) return sendErr(ctx.conn, ctx.opId, "bad_request");
      // Close also accepts terminated sessions: tearing down the local state
      // must stay possible after a navigator loss (the navigator call is
      // best-effort inside service.close).
      const session = service.getForCaller(
        params.value.sessionId,
        ctx.conn.identity.exclaveId,
        ctx.conn.sessionId ?? "",
      );
      if (!session) return sendErr(ctx.conn, ctx.opId, "session_not_found");
      // Phase 1: a recording session's close answer carries the finalized
      // recording descriptor (metadata only — never bytes). It rides the op
      // result ONLY to clients that advertised browser_direct_media_v1.
      const directMedia =
        ctx.conn.helloCapabilities?.includes(BROWSER_DIRECT_MEDIA_CAPABILITY) === true;
      const outcome = await service.close(params.value.sessionId, "closed by agent");
      const recording = outcome !== false ? outcome.recording : null;
      if (recording !== null && directMedia) {
        const ok = sendOk(ctx.conn, ctx.opId, { ok: true, recording });
        ok.audit = new RecordingArtifactObservation(recording);
        return ok;
      }
      return sendOk(ctx.conn, ctx.opId, { ok: true });
    },
  };
}
