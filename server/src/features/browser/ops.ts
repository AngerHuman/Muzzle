/**
 * Browser feature: agent-facing browser ops on the exclave ops plane.
 *
 * Action-only surface: open / navigate / reload / snapshot / act / fill_secret /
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
 * Audit: one shared policy object records one metadata-only row per
 * browser.act / browser.snapshot call (the FACT of the op — sessionId,
 * action name(s), safe option flags; never text/key/ref/coordinates or
 * snapshot content) and tears down the sessions bound to a Hub tunnel
 * session when that tunnel ends.
 */
import type { Database } from "bun:sqlite";
import {
  BrowserProfileNameFieldsDto,
  normalizeSnapshotCompanion,
} from "@muzzle/protocol/browser-dto";
import { BROWSER_DIRECT_MEDIA_CAPABILITY } from "@muzzle/protocol/egress-policy";
import { OPERATION_LIMITS, OPERATIONS_CAPABILITY } from "@muzzle/protocol/operations";
import { OPS_METHOD_NAMES, type OpsMethodName } from "@muzzle/protocol/vocabulary";
import type { ServerConfig } from "../../core/config";
import type { ExclaveOpsDescriptor, ExclaveOpsHandler, OpOutcome, OpsPeer } from "../../core/ops";
import {
  buildOpsLimits,
  COMPOSE_ERROR_MESSAGES,
  createOpsResponder,
  dispatchOpFrame,
  OpsIdempotencyKeyError,
  readOpIdempotencyKey,
  sendOpsError,
} from "../../core/ops";
import type { ProviderRegistry } from "../../core/providers/port";
import type { SingleFlight } from "../../core/providers/singleflight";
import type { CapabilityPolicyEvaluator } from "../approvals";
import {
  type CreateOperationOutcome,
  createOperation,
  emitOperationCreated,
  OperationsError,
  type OperationsServiceDeps,
} from "../operations";
import { BROWSER_ERROR_MESSAGES } from "./error-catalog";
import { preflightBrowserFill, resolveBrowserFill } from "./fill-policy";
import { NavigatorError, type NavigatorFillSecret } from "./navigator-client";
import { ArtifactObservation, BrowserAuditPolicy, BrowserResultObservation } from "./ops-audit";
import {
  ActParamsDto,
  FillSecretParamsDto,
  NavigateParamsDto,
  OpenParamsDto,
  ProfilesListParamsDto,
  ReloadParamsDto,
  SessionParamsDto,
  SnapshotParamsDto,
} from "./ops-validation";
import {
  asBrowserServiceError,
  BrowserService,
  BrowserServiceError,
  type BrowserSession,
} from "./service";

/**
 * The browser.* slice of the shared ops method catalog — derived, not copied
 * (F13), so the dispatch table cannot drift from OPS_METHOD_NAMES (which the
 * console's ops-log method filter reads). The `Record<BrowserMethod, …>`
 * dispatch tables below still fail to compile when a catalog method lacks a
 * handler, and server/test/browser-method-catalog.test.ts pins the two
 * catalogs together at runtime.
 */
export type BrowserMethod = Extract<OpsMethodName, `browser.${string}`>;
export const BROWSER_METHODS: readonly BrowserMethod[] = OPS_METHOD_NAMES.filter(
  (name): name is BrowserMethod => name.startsWith("browser."),
);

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
  | "approval_required_upgrade_client"
  | "policy_not_supported"
  | "operation_already_consumed"
  | "operation_already_terminal"
  | "fill_aborted"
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
  | "act_target_unresolvable"
  | "drag_out_of_viewport"
  | "drag_timeout"
  | "drag_failed"
  | "reload_timeout"
  | "reload_failed"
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
  | "navigator_timeout"
  | "download_too_large"
  | "download_timeout"
  | "download_failed"
  | "artifact_quota_exceeded"
  | "download_unsupported";

// Agent-facing error texts: the single owned catalog (error-catalog.ts) both
// browser surfaces read from, so the wording cannot drift between copies.
// The Record annotation keeps the catalog complete against BrowserErrorCode.
// None of these texts may contain substrings that MCP client heuristics treat
// as dead-transport markers (e.g. "session not found", "connection closed") —
// a tool error must never be misread as a transport failure and trigger a
// client restart. server/test/browser-error-messages.test.ts scans every text.
export const CODE_MESSAGES: Record<BrowserErrorCode, string> = BROWSER_ERROR_MESSAGES;

interface OpContext {
  conn: OpsPeer;
  opId: number;
  params: Record<string, unknown>;
  /** The full op frame payload — carries the hub-internal `idempotencyKey`. */
  payload: Record<string, unknown>;
  /**
   * F05: the Hub's op-deadline cancellation signal (hub-internal — it rides
   * the payload, never the wire). Threaded into the navigator calls so a
   * Hub-enforced deadline aborts the in-flight browser work; absent when
   * the op did not arrive through the deadline-enforcing ports.
   */
  signal?: AbortSignal;
}

/**
 * The PR 3 approval plane the browser handler needs for approval-gated
 * secrets: the operations domain service deps (creation + admin events) and
 * the capability policy evaluator. Wired by the composition root (app.ts);
 * when absent, an approval-gated row fails closed with `server_error`
 * instead of ever filling synchronously.
 */
export interface BrowserOpsApprovalDeps {
  operations: OperationsServiceDeps;
  evaluator: CapabilityPolicyEvaluator;
}

type OpsHandlerFn = (db: Database, ctx: OpContext) => Promise<OpOutcome>;

/**
 * F05: the trailing navigator opts carry the Hub op-deadline signal ONLY
 * when one is present — a signal-less op keeps the exact pre-F05 call shape
 * (existing tests and mocks compare call args exactly).
 */
function signalOpts(ctx: OpContext): [] | [{ signal: AbortSignal }] {
  return ctx.signal === undefined ? [] : [{ signal: ctx.signal }];
}

// The shared responders (core/ops createOpsResponder) over this feature's
// message table: sendOk/sendErr keep their call-site signatures.
const respond = createOpsResponder(CODE_MESSAGES);
const sendOk = respond.ok;
const sendErr = respond.err;

function sendServiceError(conn: OpsPeer, opId: number, error: unknown): OpOutcome {
  const mapped = asBrowserServiceError(error);
  // Round-4 finding 6 + 0.9.8 session caps + 0.9.17 profile_in_use recovery:
  // a BrowserServiceError carries a Hub-controlled, context-specific message
  // (constructed in the service layer from the single owned catalog) that can
  // be more precise than the shared CODE_MESSAGES text for its code — the
  // profile delete's "Profile not found." vs the generic not_found "Secret not
  // found.", the 0.9.8 session-cap rate_limited texts vs the generic ops-window
  // "Operation rate limit exceeded.", and the 0.9.17 same-caller profile_in_use
  // recovery text naming the caller's own sessionId vs the opaque catalog
  // default. When the service error refines the generic text for one of the
  // contextual codes, the refined message is what the agent should see; the
  // CODE stays unchanged for client compatibility, and the service's structured
  // details (e.g. the cap kind/limit, the recovered sessionId) ride the frame's
  // details alongside reason. Scoped to not_found, rate_limited and
  // profile_in_use deliberately: other service codes either mirror
  // CODE_MESSAGES or carry reason-style text (browser_disabled) that must stay
  // in details.reason, and the ops-window rate_limited never comes through this
  // path (the composer's rate gate answers it directly with the generic text +
  // retryAfterMs). The profile_in_use refinement only ever fires for the
  // same-caller recovery text — the opaque default equals CODE_MESSAGES and
  // falls through to the generic branch unchanged. Navigator-mapped errors keep
  // the whitelisted CODE_MESSAGES text.
  if (
    error instanceof BrowserServiceError &&
    (mapped.code === "not_found" ||
      mapped.code === "rate_limited" ||
      mapped.code === "profile_in_use") &&
    mapped.message !== CODE_MESSAGES[mapped.code]
  ) {
    return sendOpsError(conn, opId, mapped.code, mapped.message, {
      reason: mapped.message,
      ...(error.details ?? {}),
    });
  }
  return sendErr(conn, opId, mapped.code, { reason: mapped.message });
}

type SessionGate = { ok: true; session: BrowserSession } | { ok: false; outcome: OpOutcome };

/** Maps an operations-domain error code onto the browser wire vocabulary. */
function mapOperationErrorCode(code: string): BrowserErrorCode {
  switch (code) {
    case "bad_request":
      return "bad_request";
    case "not_found":
      return "not_found";
    case "rate_limited":
      return "rate_limited";
    case "operation_already_consumed":
      return "operation_already_consumed";
    case "operation_already_terminal":
      return "operation_already_terminal";
    default:
      return "server_error";
  }
}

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
 *
 * Exported for the secret.browser claim materializer (fill-approvals.ts),
 * which re-fetches the live URL pre-consume and strictly matches its host
 * against the approved one.
 */
export function urlHost(url: string): string | null {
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

export function createBrowserOpsHandler(
  db: Database,
  config: ServerConfig,
  service: BrowserService | null,
  registry?: ProviderRegistry,
  flight?: SingleFlight,
  approvals?: BrowserOpsApprovalDeps,
): ExclaveOpsHandler {
  const readiness = service?.ready();
  const ready = readiness?.ok === true;
  const auditPolicy = new BrowserAuditPolicy(service);
  // Narrowed once here: the method tables below never need a non-null
  // assertion because a not-ready feature gets the disabled table instead.
  let METHODS: Record<BrowserMethod, OpsHandlerFn> = buildDisabledMethods(service);
  if (readiness?.ok === true && service !== null) {
    METHODS = buildMethods(service, { registry, flight }, approvals);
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
      // F05: the Hub ports attach the op-deadline cancellation signal to the
      // hub-internal payload; thread it into every handler ctx so the
      // navigator calls below can be aborted when the Hub deadline fires.
      const signal = payload.signal instanceof AbortSignal ? payload.signal : undefined;
      // The shared dispatch shell (core/ops dispatchOpFrame) over the METHODS table.
      return dispatchOpFrame(
        conn,
        payload,
        METHODS,
        (c, id, code) => sendErr(c, id, code),
        (handler, admitted) =>
          handler(db, { conn, opId: admitted.opId, params: admitted.params, payload, signal }),
      );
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
    "browser.reload": disabled,
    "browser.snapshot": disabled,
    "browser.act": disabled,
    "browser.fill_secret": disabled,
    "browser.screenshot": disabled,
    "browser.downloads": disabled,
    "browser.close": disabled,
    "browser.profiles.list": disabled,
    "browser.profile.delete": disabled,
  };
}

function buildMethods(
  service: BrowserService,
  providers: { registry?: ProviderRegistry; flight?: SingleFlight },
  approvals?: BrowserOpsApprovalDeps,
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
            // 0.9.3: explicit autoScreenshot wins; absent lets the service
            // resolve the Hub default (MUZZLE_BROWSER_AUTO_SCREENSHOT).
            ...(openParams.value.autoScreenshot !== undefined
              ? { autoScreenshot: openParams.value.autoScreenshot }
              : {}),
            // 0.9.18: the exclave's resolved egress identity (validated by
            // OpenParamsDto above) rides into the per-session open opts.
            ...(openParams.value.egressLocale !== undefined
              ? { egressLocale: openParams.value.egressLocale }
              : {}),
            ...(openParams.value.egressTimezone !== undefined
              ? { egressTimezone: openParams.value.egressTimezone }
              : {}),
            // F05: the Hub op-deadline signal cancels the in-flight open.
            signal: ctx.signal,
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
      // 0.9.7: a snapshotMode with includeSnapshot omitted implies the
      // snapshot — normalize to includeSnapshot: true so the mode reaches
      // the navigator capture (an explicit false + mode was rejected above).
      const { sessionId, url, waitUntil, includeSnapshot, snapshotMode, includeScreenshot } =
        normalizeSnapshotCompanion(params.value);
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
      // Navigator file download support: a download descriptor rides the
      // answer ONLY for direct-media clients — a client without the
      // capability cannot fetch the bytes over the direct :9444 media path,
      // so the op fails explicitly instead of silently dropping it.
      const directMedia =
        ctx.conn.helloCapabilities?.includes(BROWSER_DIRECT_MEDIA_CAPABILITY) === true;
      try {
        // SpeedUp Phase 2: optional waitUntil (default "load" navigator-side,
        // backward-compatible) and opt-in includeSnapshot ride the request;
        // 0.9.2: snapshotMode compacts the included capture; 0.9.3:
        // includeScreenshot requests the bounded inline JPEG.
        const result = await service.navigator.navigate(sessionId, url, {
          ...(waitUntil !== undefined ? { waitUntil } : {}),
          ...(includeSnapshot !== undefined ? { includeSnapshot } : {}),
          ...(snapshotMode !== undefined ? { snapshotMode } : {}),
          ...(includeScreenshot !== undefined ? { includeScreenshot } : {}),
          signal: ctx.signal,
        });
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
        if (result.download !== undefined && !directMedia) {
          return sendErr(ctx.conn, ctx.opId, "download_unsupported");
        }
        const outcome = sendOk(ctx.conn, ctx.opId, {
          url: result.url,
          title: result.title,
          challenge: result.challenge,
          // Round-5 finding 9: surface the HTTP status so the agent can
          // distinguish an error page (4xx/5xx) from a normal page.
          ...(result.httpStatus !== undefined ? { httpStatus: result.httpStatus } : {}),
          // SpeedUp Phase 2: opt-in includeSnapshot pass-through — the
          // bounded snapshot or its structured omission reason.
          ...(result.snapshot !== undefined ? { snapshot: result.snapshot } : {}),
          ...(result.snapshotOmitted !== undefined
            ? { snapshotOmitted: result.snapshotOmitted }
            : {}),
          // 0.9.3: opt-in inline screenshot pass-through — the bounded
          // inline JPEG, its structured omission reason, or the auto-mode
          // dedup marker. The base64 rides the op result to the exclave;
          // it NEVER reaches logs or audit rows (metadata only below).
          ...(result.screenshot !== undefined ? { screenshot: result.screenshot } : {}),
          ...(result.screenshotOmitted !== undefined
            ? { screenshotOmitted: result.screenshotOmitted }
            : {}),
          ...(result.screenshotUnchanged === true ? { screenshotUnchanged: true } : {}),
          // Navigator file download support: metadata-only descriptor (never
          // bytes) for direct-media clients.
          ...(result.download !== undefined ? { download: result.download } : {}),
        });
        // 0.9.13: when a snapshot/screenshot capture was requested or rode
        // the result, attach the metadata-only observation so the audit row
        // records safe result telemetry — never snapshot text or imageBase64.
        const snapshotRequested = includeSnapshot === true;
        const screenshotRequested = includeScreenshot === true;
        const hasSnapshotResult =
          result.snapshot !== undefined || result.snapshotOmitted !== undefined;
        const hasScreenshotResult =
          result.screenshot !== undefined ||
          result.screenshotOmitted !== undefined ||
          result.screenshotUnchanged === true;
        if (snapshotRequested || screenshotRequested || hasSnapshotResult || hasScreenshotResult) {
          outcome.audit = new BrowserResultObservation(
            snapshotRequested || hasSnapshotResult
              ? {
                  attached: result.snapshot !== undefined,
                  ...(result.snapshot !== undefined
                    ? { bytes: Buffer.byteLength(result.snapshot, "utf8") }
                    : {}),
                  ...(result.snapshotOmitted !== undefined
                    ? { omitted: result.snapshotOmitted }
                    : {}),
                  ...(snapshotRequested
                    ? { modeEffective: result.snapshotModeEffective ?? snapshotMode ?? "full" }
                    : {}),
                  delivery: "inline",
                }
              : undefined,
            screenshotRequested || hasScreenshotResult
              ? {
                  attached: result.screenshot !== undefined,
                  ...(result.screenshot !== undefined ? { bytes: result.screenshot.bytes } : {}),
                  ...(result.screenshotOmitted !== undefined
                    ? { omitted: result.screenshotOmitted }
                    : {}),
                  ...(result.screenshotUnchanged === true ? { unchanged: true } : {}),
                  delivery: "inline",
                }
              : undefined,
          );
        }
        return outcome;
      } catch (error) {
        return failOp(ctx, gate.session, error);
      }
    },

    "browser.reload": async (_db, ctx) => {
      // 0.9.19: reload the session's CURRENT page (page.reload navigator-
      // side) — a separate op from browser.navigate with NO url field (the
      // shared BrowserReloadFieldsDto is STRICT: a url key answers
      // bad_request). The pre-reload current-document policy (a non-HTTPS
      // document — about:blank, about:srcdoc, data:, file:, http — is
      // refused with not_allowed BEFORE the reload) is enforced navigator-
      // side, which knows the live URL; the Hub re-checks the FINAL URL
      // after the reload/redirects below, mirroring browser.navigate.
      const params = ReloadParamsDto.validate(ctx.params);
      if (!params.ok) return sendErr(ctx.conn, ctx.opId, "bad_request");
      // 0.9.7 companion normalization, same as navigate/act: a snapshotMode
      // with includeSnapshot omitted implies the snapshot (an explicit
      // false + mode was rejected by the shared DTO above).
      const { sessionId, waitUntil, includeSnapshot, snapshotMode, includeScreenshot } =
        normalizeSnapshotCompanion(params.value);
      const gate = requireSession(service, ctx.conn, ctx.opId, sessionId);
      if (!gate.ok) return gate.outcome;
      // Navigator file download support: same direct-media gate as navigate —
      // a client without the capability cannot fetch the bytes, so a download
      // descriptor in the answer fails the op explicitly.
      const directMedia =
        ctx.conn.helloCapabilities?.includes(BROWSER_DIRECT_MEDIA_CAPABILITY) === true;
      try {
        const result = await service.navigator.reload(sessionId, {
          ...(waitUntil !== undefined ? { waitUntil } : {}),
          ...(includeSnapshot !== undefined ? { includeSnapshot } : {}),
          ...(snapshotMode !== undefined ? { snapshotMode } : {}),
          ...(includeScreenshot !== undefined ? { includeScreenshot } : {}),
          signal: ctx.signal,
        });
        // The final URL after the reload/redirects must be a well-formed
        // HTTPS URL — the same fail-closed post-check browser.navigate runs
        // (a reload can land on a redirected non-HTTPS target). A non-HTTPS
        // or unparseable final URL CLEARS the cached host (no fallback that
        // would fail open).
        const finalHost = urlHost(result.url);
        if (finalHost === null) {
          service.touch(gate.session, null);
          return sendErr(ctx.conn, ctx.opId, "not_allowed", {
            reason: "final_url_not_https",
          });
        }
        service.recordNavigation(gate.session, finalHost);
        if (result.download !== undefined && !directMedia) {
          return sendErr(ctx.conn, ctx.opId, "download_unsupported");
        }
        // NavigateResult-shaped pass-through, same fields as browser.navigate.
        const outcome = sendOk(ctx.conn, ctx.opId, {
          url: result.url,
          title: result.title,
          challenge: result.challenge,
          ...(result.httpStatus !== undefined ? { httpStatus: result.httpStatus } : {}),
          ...(result.snapshot !== undefined ? { snapshot: result.snapshot } : {}),
          ...(result.snapshotOmitted !== undefined
            ? { snapshotOmitted: result.snapshotOmitted }
            : {}),
          ...(result.screenshot !== undefined ? { screenshot: result.screenshot } : {}),
          ...(result.screenshotOmitted !== undefined
            ? { screenshotOmitted: result.screenshotOmitted }
            : {}),
          ...(result.screenshotUnchanged === true ? { screenshotUnchanged: true } : {}),
          // Navigator file download support: metadata-only descriptor (never
          // bytes) for direct-media clients.
          ...(result.download !== undefined ? { download: result.download } : {}),
        });
        // 0.9.13: when a snapshot/screenshot capture was requested or rode
        // the result, attach the metadata-only observation so the audit row
        // records safe result telemetry — never snapshot text or imageBase64.
        const snapshotRequested = includeSnapshot === true;
        const screenshotRequested = includeScreenshot === true;
        const hasSnapshotResult =
          result.snapshot !== undefined || result.snapshotOmitted !== undefined;
        const hasScreenshotResult =
          result.screenshot !== undefined ||
          result.screenshotOmitted !== undefined ||
          result.screenshotUnchanged === true;
        if (snapshotRequested || screenshotRequested || hasSnapshotResult || hasScreenshotResult) {
          outcome.audit = new BrowserResultObservation(
            snapshotRequested || hasSnapshotResult
              ? {
                  attached: result.snapshot !== undefined,
                  ...(result.snapshot !== undefined
                    ? { bytes: Buffer.byteLength(result.snapshot, "utf8") }
                    : {}),
                  ...(result.snapshotOmitted !== undefined
                    ? { omitted: result.snapshotOmitted }
                    : {}),
                  ...(snapshotRequested
                    ? { modeEffective: result.snapshotModeEffective ?? snapshotMode ?? "full" }
                    : {}),
                  delivery: "inline",
                }
              : undefined,
            screenshotRequested || hasScreenshotResult
              ? {
                  attached: result.screenshot !== undefined,
                  ...(result.screenshot !== undefined ? { bytes: result.screenshot.bytes } : {}),
                  ...(result.screenshotOmitted !== undefined
                    ? { omitted: result.screenshotOmitted }
                    : {}),
                  ...(result.screenshotUnchanged === true ? { unchanged: true } : {}),
                  delivery: "inline",
                }
              : undefined,
          );
        }
        return outcome;
      } catch (error) {
        return failOp(ctx, gate.session, error);
      }
    },

    "browser.snapshot": async (_db, ctx) => {
      const params = SnapshotParamsDto.validate(ctx.params);
      if (!params.ok) return sendErr(ctx.conn, ctx.opId, "bad_request");
      const gate = requireSession(service, ctx.conn, ctx.opId, params.value.sessionId);
      if (!gate.ok) return gate.outcome;
      try {
        // 0.9.2: optional mode/maxDepth ride the request; the navigator
        // compacts the already-redacted snapshot navigator-side.
        const result = await service.navigator.snapshot(params.value.sessionId, {
          ...(params.value.mode !== undefined ? { mode: params.value.mode } : {}),
          ...(params.value.maxDepth !== undefined ? { maxDepth: params.value.maxDepth } : {}),
          signal: ctx.signal,
        });
        service.touch(gate.session);
        // The navigator returns an aria snapshot with input values redacted
        // (raw aria snapshots include form control values) plus the
        // challenge state of the page.
        const outcome = sendOk(ctx.conn, ctx.opId, {
          snapshot: result.snapshot,
          challenge: result.challenge,
        });
        // 0.9.13: attach the metadata-only observation so the audit row
        // records safe result telemetry (attached flag, UTF-8 byte length,
        // effective mode, standalone delivery) — never the snapshot text.
        outcome.audit = new BrowserResultObservation({
          attached: true,
          bytes: Buffer.byteLength(result.snapshot, "utf8"),
          modeEffective: result.modeEffective ?? params.value.mode ?? "full",
          delivery: "standalone",
        });
        return outcome;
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
      // 0.9.7: a snapshotMode with includeSnapshot omitted implies the
      // snapshot — normalize to includeSnapshot: true so the mode reaches
      // the navigator capture (an explicit false + mode was rejected above).
      const {
        sessionId,
        action,
        ref,
        text,
        key,
        x,
        y,
        from,
        to,
        steps,
        actions,
        includeSnapshot,
        snapshotMode,
        includeScreenshot,
      } = normalizeSnapshotCompanion(params.value);
      const gate = requireSession(service, ctx.conn, ctx.opId, sessionId);
      if (!gate.ok) return gate.outcome;
      // Navigator file download support: same direct-media gate as navigate —
      // a client without the capability cannot fetch the bytes, so a download
      // descriptor in the answer fails the op explicitly.
      const directMedia =
        ctx.conn.helloCapabilities?.includes(BROWSER_DIRECT_MEDIA_CAPABILITY) === true;
      try {
        // click_at coordinates are viewport pixels, not sensitive content —
        // they ride the op params to the navigator like ref/text/key do.
        // The audit row records metadata only (sessionId + action name via
        // actSnapshotAuditParams): coordinates, text, key, ref and the 0.9.19
        // drag from/to/steps never reach a log row.
        // SpeedUp Phase 2: a batched actions[] rides the same op (one
        // round-trip for many actions); includeSnapshot is opt-in; 0.9.3:
        // includeScreenshot requests the bounded inline JPEG. 0.9.19: the
        // drag action's from/to endpoints and optional steps hint ride the
        // same body (validated by the shared DTO above).
        const result = await service.navigator.act(
          sessionId,
          {
            ...(action !== undefined ? { action } : {}),
            ...(ref !== undefined ? { ref } : {}),
            ...(text !== undefined ? { text } : {}),
            ...(key !== undefined ? { key } : {}),
            ...(x !== undefined ? { x } : {}),
            ...(y !== undefined ? { y } : {}),
            ...(from !== undefined ? { from } : {}),
            ...(to !== undefined ? { to } : {}),
            ...(steps !== undefined ? { steps } : {}),
            ...(actions !== undefined ? { actions } : {}),
            ...(includeSnapshot !== undefined ? { includeSnapshot } : {}),
            ...(snapshotMode !== undefined ? { snapshotMode } : {}),
            ...(includeScreenshot !== undefined ? { includeScreenshot } : {}),
          },
          ...signalOpts(ctx),
        );
        // 0.9.3: post-action URL policy re-check (review fix: runs whenever
        // the result carries a URL, not only when THIS act changed it). An
        // act can navigate (a click-initiated navigation), and an earlier
        // act — or a client-side redirect between acts — may have left the
        // page on a non-HTTPS/unparseable URL while this act reports
        // urlChanged=false. The live URL therefore goes through the SAME
        // host policy as browser.navigate on every act: a non-HTTPS/
        // unparseable URL clears the cached host fail-closed and any
        // attached screenshot is STRIPPED (pixels of a page whose URL
        // failed the policy check never reach the agent); a well-formed
        // HTTPS host is recorded when the act changed the URL. The action
        // itself already succeeded, so the op still answers ok (failing it
        // would invite a retry of an action that landed). fill_secret
        // re-fetches the live URL independently, so a stale cached host on
        // the no-change path is audit-only.
        let stripScreenshot = false;
        const finalHost = urlHost(result.url);
        if (finalHost === null) {
          service.touch(gate.session, null);
          stripScreenshot = result.screenshot !== undefined;
        } else if (result.urlChanged === true) {
          service.recordNavigation(gate.session, finalHost);
        } else {
          service.touch(gate.session);
        }
        if (result.download !== undefined && !directMedia) {
          return sendErr(ctx.conn, ctx.opId, "download_unsupported");
        }
        // Post-action page state (Phase 0 feedback) instead of a bare
        // {ok:true}: the agent can see whether the action navigated.
        // SpeedUp Phase 2 batch mode: the navigator answers a well-formed
        // result with per-action statuses (ok false when the batch stopped
        // early) — passed through as a successful op result so the agent
        // sees exactly which item failed and why; single-action failures
        // still throw navigator-side and answer a coded op error below.
        const outcome = sendOk(ctx.conn, ctx.opId, {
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
          // 0.9.3: inline screenshot pass-through (stripped fail-closed when
          // the post-action URL failed the host policy check).
          ...(result.screenshot !== undefined && !stripScreenshot
            ? { screenshot: result.screenshot }
            : {}),
          ...(stripScreenshot
            ? { screenshotOmitted: "screenshot_failed" }
            : result.screenshotOmitted !== undefined
              ? { screenshotOmitted: result.screenshotOmitted }
              : {}),
          ...(result.screenshotUnchanged === true ? { screenshotUnchanged: true } : {}),
          // Navigator file download support: metadata-only descriptor (never
          // bytes) for direct-media clients.
          ...(result.download !== undefined ? { download: result.download } : {}),
        });
        // 0.9.13: when a snapshot/screenshot capture was requested or rode
        // the result, attach the metadata-only observation so the audit row
        // records safe result telemetry — never snapshot text or imageBase64.
        // The fail-closed stripScreenshot path is recorded as the
        // "screenshot_failed" omission reason.
        const snapshotRequested = includeSnapshot === true;
        const screenshotRequested = includeScreenshot === true;
        const hasSnapshotResult =
          result.snapshot !== undefined || result.snapshotOmitted !== undefined;
        const hasScreenshotResult =
          result.screenshot !== undefined ||
          result.screenshotOmitted !== undefined ||
          result.screenshotUnchanged === true ||
          stripScreenshot;
        if (snapshotRequested || screenshotRequested || hasSnapshotResult || hasScreenshotResult) {
          outcome.audit = new BrowserResultObservation(
            snapshotRequested || hasSnapshotResult
              ? {
                  attached: result.snapshot !== undefined,
                  ...(result.snapshot !== undefined
                    ? { bytes: Buffer.byteLength(result.snapshot, "utf8") }
                    : {}),
                  ...(result.snapshotOmitted !== undefined
                    ? { omitted: result.snapshotOmitted }
                    : {}),
                  ...(snapshotRequested
                    ? { modeEffective: result.snapshotModeEffective ?? snapshotMode ?? "full" }
                    : {}),
                  delivery: "inline",
                }
              : undefined,
            screenshotRequested || hasScreenshotResult
              ? {
                  attached: result.screenshot !== undefined && !stripScreenshot,
                  ...(result.screenshot !== undefined && !stripScreenshot
                    ? { bytes: result.screenshot.bytes }
                    : {}),
                  ...(stripScreenshot
                    ? { omitted: "screenshot_failed" }
                    : result.screenshotOmitted !== undefined
                      ? { omitted: result.screenshotOmitted }
                      : {}),
                  ...(result.screenshotUnchanged === true ? { unchanged: true } : {}),
                  delivery: "inline",
                }
              : undefined,
          );
        }
        return outcome;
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
        const liveUrlResult = await service.navigator.getCurrentUrl(sessionId, ...signalOpts(ctx));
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

      // 0.10.0 PR 3: the shared cheap policy gate — per-exclave ACL (0.10.8
      // T22), browser mode flag, allowed_domains vs the live host, login
      // type, no TOTP, binding/source state — with ZERO external provider
      // I/O. A request that would fail anyway answers now, without burning
      // an operation or touching a provider. The same preflight re-runs
      // pre-consume at claim time.
      const preflight = preflightBrowserFill(
        db,
        secretKey,
        liveHost,
        ctx.conn.identity.exclaveId,
        field,
      );
      if (!preflight.ok) {
        return sendErr(ctx.conn, ctx.opId, preflight.error.code, {
          reason: preflight.error.message,
        });
      }
      const { row } = preflight;

      // The capability policy evaluator owns the allow / require_approval
      // seam for kind "secret.browser" (the browser mode and domain policy
      // themselves were enforced by the preflight above).
      const summary = `Fill login secret "${secretKey}" on ${liveHost}`.slice(
        0,
        OPERATION_LIMITS.maxSummaryLength,
      );
      const details: Record<string, unknown> = {
        secretId: row.id,
        secretKey,
        sessionId,
        expectedHost: liveHost,
        ...(ref !== undefined ? { ref } : {}),
        ...(field !== undefined ? { field } : {}),
      };
      // Fail closed: an approval-gated row without the approval plane wired
      // must never fall through to the sync fill.
      if (row.require_approval === 1 && approvals === undefined) {
        return sendErr(ctx.conn, ctx.opId, "server_error", { reason: "approvals_not_wired" });
      }
      const decision =
        approvals?.evaluator.evaluate({
          kind: "secret.browser",
          exclaveId: ctx.conn.identity.exclaveId,
          secretRequireApproval: row.require_approval === 1,
          summary,
          details,
        }) ?? ({ decision: "allow" } as const);

      if (decision.decision === "deny") {
        return sendErr(ctx.conn, ctx.opId, "policy_not_supported", {
          reason: "policy_denied",
          policyCode: decision.code,
        });
      }

      if (decision.decision === "require_approval") {
        // (a) Old-client check: without operations.v1 the client can neither
        // wait nor claim, so the request fails closed instead of creating an
        // operation nobody can finish.
        if (ctx.conn.helloCapabilities?.includes(OPERATIONS_CAPABILITY) !== true) {
          return sendErr(ctx.conn, ctx.opId, "approval_required_upgrade_client", {
            reason: "operations_capability_missing",
          });
        }
        // Unreachable given the guard above (a require_approval decision
        // needs the plane), but fail closed rather than assert.
        if (approvals === undefined) {
          return sendErr(ctx.conn, ctx.opId, "server_error", { reason: "approvals_not_wired" });
        }
        // (b) The idempotency key dedupe: a transport retry of this request
        // lands on the SAME operation instead of creating a second approval.
        let idempotencyKey: string | null;
        try {
          idempotencyKey = readOpIdempotencyKey(ctx.payload);
        } catch (error) {
          if (error instanceof OpsIdempotencyKeyError) {
            return sendErr(ctx.conn, ctx.opId, "bad_request", {
              reason: "idempotencyKey",
              maxLength: OPERATION_LIMITS.maxIdempotencyKeyLength,
            });
          }
          throw error;
        }
        // (c) Create (or idempotently replay) the operation. The details ride
        // metadata only — zero plaintext/ciphertext by construction; the
        // secret value is resolved ONLY at claim time, post-consume.
        let outcome: CreateOperationOutcome;
        try {
          outcome = createOperation(approvals.operations, {
            exclaveId: ctx.conn.identity.exclaveId,
            sessionId: ctx.conn.sessionId ?? null,
            kind: "secret.browser",
            requiresApproval: true,
            idempotencyKey,
            requestPayload: {
              sessionId,
              secretKey,
              ...(ref !== undefined ? { ref } : {}),
              ...(field !== undefined ? { field } : {}),
            },
            summary: decision.summary,
            details: decision.details,
            policyMeta: decision.policyMeta ?? null,
            initialStatus: "waiting_human",
          });
        } catch (error) {
          if (error instanceof OperationsError) {
            return sendErr(ctx.conn, ctx.opId, mapOperationErrorCode(error.code), {
              reason: error.message,
              ...(error.details ?? {}),
            });
          }
          throw error;
        }
        // The adapter emits operation.created itself, AFTER the creation
        // transaction committed; an idempotent replay of an active row does
        // not re-emit.
        if (outcome.created) emitOperationCreated(approvals.operations, outcome.operation);
        const operation = outcome.operation;
        if (operation.expires_at === null) {
          // Unreachable — createOperation stamps expires_at on every row —
          // but fail closed rather than answer waiting_human without an expiry.
          return sendErr(ctx.conn, ctx.opId, "server_error", {
            reason: "operation_expiry_missing",
          });
        }
        return sendOk(ctx.conn, ctx.opId, {
          status: "waiting_human",
          operationId: operation.id,
          expiresAt: operation.expires_at,
          summary: operation.summary,
        });
      }

      // allow → the existing sync fill path, unchanged.
      const resolution = await resolveBrowserFill(
        db,
        secretKey,
        liveHost,
        ctx.conn.identity.exclaveId,
        {
          registry: providers.registry,
          flight: providers.flight,
        },
        field,
        ctx.signal,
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
        const result = await service.navigator.fillSecret(
          sessionId,
          fillRequest,
          ...signalOpts(ctx),
        );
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
          const result = await service.navigator.screenshotArtifact(
            params.value.sessionId,
            ...signalOpts(ctx),
          );
          service.recordScreenshotArtifact(gate.session, result.artifact);
          const outcome = sendOk(ctx.conn, ctx.opId, { artifact: result.artifact });
          outcome.audit = new ArtifactObservation(result.artifact, "artifact");
          return outcome;
        }
        // Legacy inline path: the navigator compresses adaptively (bounded
        // JPEG quality ladder) to fit the ops frame budget. If even the
        // minimum quality cannot fit, it throws NavigatorError with code
        // "screenshot_too_large" — mapped by structured code, not substring.
        const result = await service.navigator.screenshot(
          params.value.sessionId,
          ...signalOpts(ctx),
        );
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

    "browser.downloads": async (_db, ctx) => {
      const params = SessionParamsDto.validate(ctx.params);
      if (!params.ok) return sendErr(ctx.conn, ctx.opId, "bad_request");
      const gate = requireSession(service, ctx.conn, ctx.opId, params.value.sessionId);
      if (!gate.ok) return gate.outcome;
      // Navigator file download support: the answer carries metadata-only
      // descriptors whose bytes the exclave fetches over the direct :9444
      // media path — a client without the direct-media capability cannot
      // fetch them, so the op fails explicitly (never silently empty).
      const directMedia =
        ctx.conn.helloCapabilities?.includes(BROWSER_DIRECT_MEDIA_CAPABILITY) === true;
      if (!directMedia) {
        return sendErr(ctx.conn, ctx.opId, "download_unsupported");
      }
      try {
        const result = await service.navigator.downloads(
          params.value.sessionId,
          ...signalOpts(ctx),
        );
        service.touch(gate.session);
        return sendOk(ctx.conn, ctx.opId, { downloads: result.downloads });
      } catch (error) {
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
        signal: ctx.signal,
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
        // 0.9.17: the calling Hub tunnel session id rides along so a
        // profile_in_use held by THIS caller's own session can name it
        // (recovery); a pre-HELLO connection has none ("") and can never
        // match a registered session's owner — the opaque text answers.
        service.deleteProfile(
          ctx.conn.identity.exclaveId,
          ctx.conn.sessionId ?? "",
          params.value.profile,
        );
        return sendOk(ctx.conn, ctx.opId, { ok: true });
      } catch (error) {
        return sendServiceError(ctx.conn, ctx.opId, error);
      }
    },
  };
}
