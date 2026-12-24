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
  BROWSER_REF_RE,
  BrowserActFieldsDto,
  BrowserOpenProfileFieldsDto,
  BrowserProfileNameFieldsDto,
} from "@muzzle/protocol/browser-dto";
import {
  BROWSER_DIRECT_MEDIA_CAPABILITY,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import {
  IsBoolean,
  IsIn,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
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
import {
  asBrowserServiceError,
  BrowserService,
  BrowserServiceError,
  type BrowserSession,
} from "./service";

export const BROWSER_METHODS = [
  "browser.open",
  "browser.navigate",
  "browser.snapshot",
  "browser.act",
  "browser.fill_secret",
  "browser.screenshot",
  "browser.close",
  "browser.profiles.list",
  "browser.profile.delete",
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
  | "navigator_unavailable"
  | "navigator_launch_failed"
  | "navigator_setup_failed"
  | "snapshot_too_large"
  | "snapshot_timeout"
  | "screenshot_timeout"
  | "click_at_out_of_viewport"
  | "screenshot_too_large"
  | "artifact_too_large"
  | "screenshot_blocked_sensitive"
  | "screenshot_unmaskable"
  | "snapshot_unredactable"
  | "snapshot_blocked_sensitive"
  | "snapshot_not_settled"
  | "snapshot_capture_failed"
  | "act_timeout"
  | "act_fill_disabled"
  | "act_fill_not_fillable"
  | "act_dialog_auto_dismissed"
  | "act_native_shortcut"
  | "act_native_control"
  | "fill_cross_origin_target"
  | "fill_target_unresolvable"
  | "upstream_unavailable"
  | "upstream_auth"
  | "upstream_timeout"
  | "upstream_rate_limited"
  | "profile_in_use"
  | "profile_unrestorable"
  | "profile_quota_exceeded"
  | "profile_storage_disabled"
  | "profile_io"
  | "navigator_timeout";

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
  // Round-5 finding 3: structured codes for navigator unavailability and
  // non-profile launch/setup failures. Keep in sync with service.ts
  // (STRUCTURED_NAVIGATOR_ERROR_TEXT); scanned by
  // server/test/browser-error-messages.test.ts.
  navigator_unavailable: "Navigator is unavailable; retry shortly.",
  navigator_launch_failed: "Browser launch failed on the navigator; retry the open.",
  navigator_setup_failed: "Browser session setup failed on the navigator; retry the open.",
  snapshot_too_large:
    "Snapshot exceeds the ops frame size budget; try a lighter page or a screenshot instead.",
  snapshot_timeout: "Snapshot timed out while capturing the page.",
  screenshot_timeout: "Screenshot timed out while capturing the page.",
  click_at_out_of_viewport: "Click coordinates are outside the current page viewport.",
  screenshot_too_large: "Screenshot cannot fit the ops frame budget even at minimum quality.",
  artifact_too_large: "Screenshot exceeds the 2 MiB media artifact limit.",
  screenshot_blocked_sensitive:
    "Screenshot refused: a filled password is visible in plain text. Hide it or navigate away before taking a screenshot.",
  screenshot_unmaskable:
    "Screenshot refused: a page frame could not be verified for password masking.",
  snapshot_unredactable:
    "Snapshot refused: the page's editable content could not be safely cleared for capture.",
  snapshot_blocked_sensitive:
    "Snapshot refused: a filled password is visible in plain text. Hide it or navigate away before taking a snapshot.",
  snapshot_not_settled:
    "Snapshot is empty because the page did not settle into renderable content; retry shortly.",
  snapshot_capture_failed: "Snapshot capture failed on the page.",
  act_timeout:
    "Browser action timed out; it may already have been applied — take a snapshot before retrying.",
  act_fill_disabled: "Fill target is disabled or read-only.",
  act_fill_not_fillable: "Fill target is not a fillable element.",
  act_dialog_auto_dismissed:
    "Action triggered a JavaScript dialog, which was auto-dismissed; dialog flows are unsupported.",
  act_native_shortcut:
    "Key targets native browser UI (tab or window management, tab switching, zoom, or chrome focus); browser-chrome shortcuts are unsupported.",
  act_native_control:
    "Click target is a native picker control (date, time, color, or file input); native picker dialogs are unsupported.",
  fill_cross_origin_target: "Fill target is in a cross-origin frame.",
  fill_target_unresolvable: "Fill target could not be resolved on the page.",
  upstream_unavailable: "External secret source is unavailable.",
  upstream_auth: "External secret source authentication failed.",
  upstream_timeout: "External secret source timed out.",
  upstream_rate_limited: "External secret source rate-limited the request.",
  profile_in_use: "Profile is in use by an open browser session; close that session first.",
  profile_unrestorable:
    "Stored browser profile could not be restored; delete it with browser_profile_delete and open a new session.",
  profile_quota_exceeded:
    "Profile limit reached for this exclave; delete an unused profile with browser_profile_delete first.",
  profile_storage_disabled: "Persistent browser profiles are disabled on this Hub.",
  // Round-4 finding 7: profile storage IO failures and open/lifecycle
  // timeouts get stable, actionable texts instead of the generic
  // navigator_error. Keep in sync with service.ts (STRUCTURED_NAVIGATOR_
  // ERROR_TEXT / NAVIGATOR_TIMEOUT_MESSAGE); scanned by
  // server/test/browser-error-messages.test.ts.
  profile_io:
    "Persistent browser profile storage failed; retry the open, or delete the profile with browser_profile_delete if it keeps failing.",
  navigator_timeout: "Navigator request timed out; retry.",
};

// --- params DTOs (AGENTS.md: structured op input goes through Validator) -----

// Alnum-first (mirrors the navigator's SESSION_ID_RE): a leading dot would
// make "."/".." valid ids. Minted session ids (bs_<uuid>) start alphanumeric.
const SESSION_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
// https://host[:port][/path][?query][#frag] — no credentials, no whitespace,
// no C0 control characters or DEL (WHATWG URL parsing would silently strip
// them, hiding malformed input instead of rejecting it). Keeps in sync with
// the exclave client tool and the navigator control DTO.
// biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the point — they must be rejected
const HTTPS_URL_RE = /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:[/?#][^\s\x00-\x1f\x7f]*)?$/;

class SessionParamsDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * `browser.open` params (Phase 1): optional recordVideo opt-in and optional
 * persistent `profile` name. The profile field constraint is the SHARED
 * contract (@muzzle/protocol/browser-dto BrowserOpenProfileFieldsDto) this
 * class extends, so the Hub and the exclave client tool cannot drift. Absent
 * fields keep the existing browser_open({}) behavior unchanged.
 */
class OpenParamsDto extends BrowserOpenProfileFieldsDto {
  @IsBoolean()
  @IsOptional()
  recordVideo?: boolean;
}

/** `browser.profiles.list` params: none (strict empty object). */
class ProfilesListParamsDto extends Validator {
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
 * `browser.act` params: the SHARED browser_act contract
 * (@muzzle/protocol/browser-dto BrowserActFieldsDto — action whitelist, ref
 * shape, coordinate caps, text/key caps and the companion rule) plus this
 * surface's sessionId. The companion rule runs inside the shared DTO, so a
 * missing/conflicting companion answers bad_request here instead of reaching
 * the navigator (which enforces the same contract on its control DTO).
 */
class ActParamsDto extends BrowserActFieldsDto {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;
}

class FillSecretParamsDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  @IsString()
  @Transform(parseSecretKey)
  secretKey: string;

  @Matches(BROWSER_REF_RE)
  @IsString()
  @IsOptional()
  ref?: string;

  @IsIn(["username", "password"])
  @IsString()
  @IsOptional()
  field?: "username" | "password";

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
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
  // Round-4 finding 6: a BrowserServiceError carries a Hub-controlled,
  // context-specific message (constructed in service.ts) that can be more
  // precise than the shared CODE_MESSAGES text for its code — the profile
  // delete's "Profile not found." vs the generic not_found "Secret not
  // found.". When the service error refines the generic text for not_found,
  // the refined message is what the agent should see; the CODE stays
  // not_found for client compatibility, and the secret fill/vault not_found
  // text ("Secret not found.") is untouched (it does not come through this
  // path). Scoped to not_found deliberately: other service codes either
  // mirror CODE_MESSAGES or carry reason-style text (browser_disabled)
  // that must stay in details.reason. Navigator-mapped errors keep the
  // whitelisted CODE_MESSAGES text.
  if (
    error instanceof BrowserServiceError &&
    mapped.code === "not_found" &&
    mapped.message !== CODE_MESSAGES.not_found
  ) {
    sendOpsError(conn, opId, mapped.code, mapped.message, { reason: mapped.message });
    return { status: "err", errorCode: mapped.code };
  }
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
 * Sanitized observation a successful artifact-mode op attaches to its
 * outcome: the descriptor METADATA only (artifactId, mimeType, byteLength,
 * sha256, expiresAt) — never bytes or base64 — so the audit row records what
 * was stored BEFORE the exclave fetches the bytes. `key` is the audit-row
 * params key the op writes: "artifact" for browser.screenshot (the stored
 * capture) and "recording" for a Phase 1 browser.close carrying a finalized
 * recording — exactly the row shape each op wrote before the two observation
 * classes were merged into this one.
 */
class ArtifactObservation {
  constructor(
    readonly artifact: MediaArtifactDescriptor,
    readonly key: "artifact" | "recording",
  ) {}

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
 * The one audit policy object shared by every browser.* method:
 * - browser.act / browser.snapshot record NO row (no per-click spam);
 * - the lifecycle ops (open, navigate, fill_secret, screenshot, close) record
 *   the ordinary row — their params carry sessionId/secretKey/url only,
 *   never secret or cookie values;
 * - onTeardown destroys the browser sessions bound to the ending Hub tunnel
 *   session and emits one synthetic browser.close row per destroyed session.
 */
class BrowserAuditPolicy implements OpAuditPolicy {
  constructor(private readonly service: BrowserService | null) {}

  onOp(ctx: OpAuditContext): OpAuditRow[] {
    if (ctx.method === "browser.act" || ctx.method === "browser.snapshot") {
      return [];
    }
    // Artifact-mode ops attach an ArtifactObservation: record the descriptor
    // metadata (never bytes) under the op's key — "artifact" for
    // browser.screenshot, "recording" for browser.close with a Phase 1
    // recording — alongside the sessionId params, before the exclave
    // fetches the artifact. The method must match the observation's key so a
    // stray observation can never leak into another op's row.
    const observation = ctx.outcome.audit;
    if (observation instanceof ArtifactObservation) {
      const methodKey =
        ctx.method === "browser.screenshot"
          ? "artifact"
          : ctx.method === "browser.close"
            ? "recording"
            : null;
      if (methodKey !== null && methodKey === observation.key) {
        const params =
          isRecord(ctx.params) && typeof ctx.params.sessionId === "string"
            ? { sessionId: ctx.params.sessionId }
            : {};
        return [
          {
            opId: ctx.opId,
            params: { ...params, [methodKey]: observation.metadata() },
            status: ctx.outcome.status,
            errorCode: ctx.outcome.errorCode,
            durationMs: Math.max(0, Math.round(performance.now() - ctx.startedAt)),
          },
        ];
      }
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
    "browser.profiles.list": disabled,
    "browser.profile.delete": disabled,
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
   * The timeout is surfaced as the structured navigator_timeout error
   * (round-4 finding 7) so the agent can retry.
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
      // Phase 1: optional recordVideo opt-in and persistent profile name
      // (DTO-validated; absent = the existing behavior).
      const openParams = OpenParamsDto.validate(ctx.params);
      if (!openParams.ok) return sendErr(ctx.conn, ctx.opId, "bad_request");
      try {
        const { session, grant, profileStatus } = await service.open(
          ctx.conn.identity.exclaveId,
          ctx.conn.sessionId,
          {
            recordVideo: openParams.value.recordVideo === true,
            ...(openParams.value.profile !== undefined
              ? { profile: openParams.value.profile }
              : {}),
          },
        );
        // The grant rides ONLY inside this internal op result, consumed by
        // the exclave client's TcpApi (which starts the egress tunnel and
        // waits for the first READY before answering). The MCP tool result
        // and the audit row carry only the sessionId — never the token.
        return sendOk(ctx.conn, ctx.opId, {
          sessionId: session.sessionId,
          grant,
          // Phase 1: profile echo + the navigator's created/restored status.
          ...(openParams.value.profile !== undefined
            ? {
                profile: openParams.value.profile,
                ...(profileStatus !== undefined ? { profileStatus } : {}),
              }
            : {}),
        });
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
          // Round-5 finding 9: surface the HTTP status so the agent can
          // distinguish an error page (4xx/5xx) from a normal page.
          ...(result.httpStatus !== undefined ? { httpStatus: result.httpStatus } : {}),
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
        // Round-5 findings 2+7: recordFillSecret is fail-closed — it re-checks
        // the session is still active and the profile not revoked (a cascade
        // may have run during the fill await), and refuses to report success
        // when the secret-link insert fails (revoking the profile instead).
        const recorded = service.recordFillSecret(gate.session, secretKey, result.filled);
        if (!recorded.ok) {
          return sendErr(ctx.conn, ctx.opId, recorded.code, {
            reason:
              recorded.code === "session_terminated"
                ? "Session was terminated during the fill."
                : "Profile secret link could not be recorded; the profile was revoked.",
          });
        }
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
      // media bytes on this agent ops path (the separate operator-authenticated
      // admin relay in features/browser/routes.ts streams artifact bytes to
      // the Web UI). A client without the capability keeps the legacy inline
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
          outcome.audit = new ArtifactObservation(result.artifact, "artifact");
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
      // Phase 1 persistent profile: the agent's EXPLICIT close is the one
      // path that auto-saves a profile-bound session (saveProfile: true);
      // every forced close path leaves the default false.
      const outcome = await service.close(params.value.sessionId, "closed by agent", {
        saveProfile: true,
      });
      const recording = outcome !== false ? outcome.recording : null;
      const profileSaved = outcome !== false && outcome.profileSaved;
      if (recording !== null && directMedia) {
        const ok = sendOk(ctx.conn, ctx.opId, {
          ok: true,
          recording,
          ...(profileSaved ? { profileSaved: true } : {}),
        });
        ok.audit = new ArtifactObservation(recording, "recording");
        return ok;
      }
      return sendOk(ctx.conn, ctx.opId, {
        ok: true,
        ...(profileSaved ? { profileSaved: true } : {}),
      });
    },

    "browser.profiles.list": async (_db, ctx) => {
      // Phase 1: list the CALLING exclave's saved profiles (scoped by the
      // mTLS identity — one exclave never sees another's profiles).
      const params = ProfilesListParamsDto.validate(ctx.params);
      if (!params.ok) return sendErr(ctx.conn, ctx.opId, "bad_request");
      try {
        const profiles = service.listProfiles(ctx.conn.identity.exclaveId);
        return sendOk(ctx.conn, ctx.opId, { profiles });
      } catch (error) {
        return sendServiceError(ctx.conn, ctx.opId, error);
      }
    },

    "browser.profile.delete": async (_db, ctx) => {
      // Phase 1: delete one of the calling exclave's saved profiles by name.
      // The profile name constraint is the SHARED contract
      // (BrowserProfileNameFieldsDto) the exclave tool validates against.
      const params = BrowserProfileNameFieldsDto.validate(ctx.params);
      if (!params.ok) return sendErr(ctx.conn, ctx.opId, "bad_request");
      try {
        service.deleteProfile(ctx.conn.identity.exclaveId, params.value.profile);
        return sendOk(ctx.conn, ctx.opId, { ok: true });
      } catch (error) {
        return sendServiceError(ctx.conn, ctx.opId, error);
      }
    },
  };
}
