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
 * Audit: one shared policy object records one metadata-only row per
 * browser.act / browser.snapshot call (the FACT of the op — sessionId,
 * action name(s), safe option flags; never text/key/ref/coordinates or
 * snapshot content) and tears down the sessions bound to a Hub tunnel
 * session when that tunnel ends.
 */
import type { Database } from "bun:sqlite";
import {
  BROWSER_ACT_ACTIONS,
  BROWSER_REF_RE,
  BROWSER_SNAPSHOT_MODES,
  BrowserActInputDto,
  BrowserNavigateFieldsDto,
  BrowserOpenProfileFieldsDto,
  BrowserProfileNameFieldsDto,
  BrowserSnapshotFieldsDto,
  MAX_BATCH_ACTIONS,
  MAX_SNAPSHOT_DEPTH,
  normalizeSnapshotCompanion,
} from "@muzzle/protocol/browser-dto";
import {
  BROWSER_DIRECT_MEDIA_CAPABILITY,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import { OPS_METHOD_NAMES, type OpsMethodName } from "@muzzle/protocol/vocabulary";
import { ID_SEGMENT_RE } from "@muzzle/protocol/wire-shapes";
import {
  IsBoolean,
  IsIn,
  IsOptional,
  IsString,
  Matches,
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
  createOpsResponder,
  dispatchOpFrame,
  ordinaryAuditRow,
  sendOpsError,
} from "../../core/ops";
import type { ProviderRegistry } from "../../core/providers/port";
import type { SingleFlight } from "../../core/providers/singleflight";
import { isRecord } from "../../core/validation";
import { parseSecretKey } from "../secrets";
import { BROWSER_ERROR_MESSAGES } from "./error-catalog";
import { resolveBrowserFill } from "./fill-policy";
import { NavigatorError, type NavigatorFillSecret } from "./navigator-client";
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

// --- params DTOs (AGENTS.md: structured op input goes through Validator) -----

// Alnum-first (the shared @muzzle/protocol/wire-shapes ID_SEGMENT_RE — the
// navigator's SESSION_ID_RE and the exclave client import the same constant):
// a leading dot would make "."/".." valid ids. Minted session ids (bs_<uuid>)
// start alphanumeric.
const SESSION_ID_RE = ID_SEGMENT_RE;
// The https URL shape itself is NOT re-declared here: NavigateParamsDto
// extends the shared @muzzle/protocol/browser-dto BrowserNavigateFieldsDto,
// which owns the url constraint (the shared wire-shapes NAVIGATE_URL_RE) so
// the Hub, the exclave client tool and the navigator control DTO cannot drift.

class SessionParamsDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * `browser.snapshot` params (0.9.2): the SHARED browser_snapshot contract
 * (@muzzle/protocol/browser-dto BrowserSnapshotFieldsDto - optional `mode`
 * ("full" default / "compact" / "interactive") and optional `maxDepth`
 * 1..32) plus this surface's sessionId, so the Hub and the exclave client
 * tool cannot drift. `{}` (sessionId only) remains the backward-compatible
 * "full" capture.
 */
class SnapshotParamsDto extends BrowserSnapshotFieldsDto {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;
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

/**
 * `browser.navigate` params: the SHARED browser_navigate contract
 * (@muzzle/protocol/browser-dto BrowserNavigateFieldsDto — the https URL
 * shape plus the SpeedUp Phase 2 options: optional waitUntil ("load"
 * default / "domcontentloaded" opt-in) and opt-in includeSnapshot) plus this
 * surface's sessionId, so the Hub and the exclave client tool cannot drift.
 */
class NavigateParamsDto extends BrowserNavigateFieldsDto {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;
}

/**
 * `browser.act` params: the SHARED browser_act contract
 * (@muzzle/protocol/browser-dto BrowserActInputDto — action whitelist, ref
 * shape, coordinate caps, text/key caps, the companion rule, the
 * single-or-batch mode rule for actions[] and the opt-in includeSnapshot)
 * plus this surface's sessionId. The companion and mode rules run inside the
 * shared DTO, so a missing/conflicting companion or a mixed single+batch
 * body answers bad_request here instead of reaching the navigator (which
 * enforces the same contract on its control DTO).
 */
class ActParamsDto extends BrowserActInputDto {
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
  /**
   * F05: the Hub's op-deadline cancellation signal (hub-internal — it rides
   * the payload, never the wire). Threaded into the navigator calls so a
   * Hub-enforced deadline aborts the in-flight browser work; absent when
   * the op did not arrive through the deadline-enforcing ports.
   */
  signal?: AbortSignal;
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
  // Round-4 finding 6 + 0.9.8 session caps: a BrowserServiceError carries a
  // Hub-controlled, context-specific message (constructed in service.ts from
  // the single owned catalog) that can be more precise than the shared
  // CODE_MESSAGES text for its code — the profile delete's "Profile not
  // found." vs the generic not_found "Secret not found.", and the 0.9.8
  // session-cap rate_limited texts vs the generic ops-window "Operation rate
  // limit exceeded.". When the service error refines the generic text for one
  // of the contextual codes, the refined message is what the agent should
  // see; the CODE stays unchanged for client compatibility, and the service's
  // structured details (e.g. the cap kind/limit) ride the frame's details
  // alongside reason. Scoped to not_found and rate_limited deliberately:
  // other service codes either mirror CODE_MESSAGES or carry reason-style
  // text (browser_disabled) that must stay in details.reason, and the
  // ops-window rate_limited never comes through this path (the composer's
  // rate gate answers it directly with the generic text + retryAfterMs).
  // Navigator-mapped errors keep the whitelisted CODE_MESSAGES text.
  if (
    error instanceof BrowserServiceError &&
    (mapped.code === "not_found" || mapped.code === "rate_limited") &&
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
 * 0.9.3: sanitized observation a browser.navigate outcome attaches when an
 * inline screenshot was requested — METADATA ONLY (attached flag, byte
 * count, omission reason, dedup marker), never imageBase64, so the audit
 * row records what rode the op result without ever persisting pixels.
 */
class InlineScreenshotObservation {
  constructor(
    readonly attached: boolean,
    readonly bytes?: number,
    readonly omitted?: string,
    readonly unchanged?: boolean,
  ) {}

  /** The metadata-only shape merged into the audit row's params. */
  metadata(): Record<string, unknown> {
    return {
      screenshotAttached: this.attached,
      ...(this.bytes !== undefined ? { screenshotBytes: this.bytes } : {}),
      ...(this.omitted !== undefined ? { screenshotOmitted: this.omitted } : {}),
      ...(this.unchanged === true ? { screenshotUnchanged: true } : {}),
    };
  }
}

/**
 * 0.9.7: metadata-only audit params for browser.act / browser.snapshot —
 * the FACT of the op (sessionId, action name(s), safe option flags), never
 * content. Constructed explicitly from the RAW wire params, never copied
 * wholesale: a rejected request never reached the DTO, so its params may
 * carry arbitrary keys/content (text, key, ref, coordinates, typed values,
 * secrets). This is audit-output sanitization, not structured-input
 * validation (AGENTS.md documented exception): the op's own DTO already
 * validated accepted input; here only whitelisted, shape-gated fields
 * (session id wire shape, enum/range checks, the batch cap) are re-derived
 * from the raw params for the log row.
 */
function actSnapshotAuditParams(method: string, raw: unknown): Record<string, unknown> {
  const params: Record<string, unknown> = {};
  if (!isRecord(raw)) return params;
  // The session id is gated on the wire shape (SESSION_ID_RE): a rejected
  // call may carry an arbitrary string here (up to the frame limit), and it
  // must never be echoed into ops_log.
  if (typeof raw.sessionId === "string" && SESSION_ID_RE.test(raw.sessionId)) {
    params.sessionId = raw.sessionId;
  }
  if (method === "browser.snapshot") {
    if (
      typeof raw.mode === "string" &&
      (BROWSER_SNAPSHOT_MODES as readonly string[]).includes(raw.mode)
    ) {
      params.mode = raw.mode;
    }
    if (
      typeof raw.maxDepth === "number" &&
      Number.isInteger(raw.maxDepth) &&
      raw.maxDepth >= 1 &&
      raw.maxDepth <= MAX_SNAPSHOT_DEPTH
    ) {
      params.maxDepth = raw.maxDepth;
    }
    return params;
  }
  // browser.act: single-action mode carries the action name; batch mode
  // carries the action-name list plus the raw item count — never the
  // items' text/key/ref/x/y payloads.
  if (
    typeof raw.action === "string" &&
    (BROWSER_ACT_ACTIONS as readonly string[]).includes(raw.action)
  ) {
    params.action = raw.action;
  }
  if (Array.isArray(raw.actions)) {
    // Cap the collected names at the protocol batch limit: a rejected
    // oversized actions array must not bloat ops_log with thousands of
    // names (actionCount keeps the raw item count).
    const names: string[] = [];
    for (const item of raw.actions) {
      if (names.length >= MAX_BATCH_ACTIONS) break;
      if (
        isRecord(item) &&
        typeof item.action === "string" &&
        (BROWSER_ACT_ACTIONS as readonly string[]).includes(item.action)
      ) {
        names.push(item.action);
      }
    }
    params.actions = names;
    params.actionCount = raw.actions.length;
  }
  if (typeof raw.includeSnapshot === "boolean") params.includeSnapshot = raw.includeSnapshot;
  if (typeof raw.includeScreenshot === "boolean") params.includeScreenshot = raw.includeScreenshot;
  if (
    typeof raw.snapshotMode === "string" &&
    (BROWSER_SNAPSHOT_MODES as readonly string[]).includes(raw.snapshotMode)
  ) {
    params.snapshotMode = raw.snapshotMode;
  }
  return params;
}

/**
 * The one audit policy object shared by every browser.* method:
 * - browser.act / browser.snapshot record exactly one metadata-only row
 *   per settled op (success or error): the FACT of the call (sessionId,
 *   action name(s), safe option flags via actSnapshotAuditParams) — never
 *   text/key/ref/coordinates, typed values or snapshot content;
 * - the lifecycle ops (open, navigate, fill_secret, screenshot, close) record
 *   the ordinary row — their params carry sessionId/secretKey/url only,
 *   never secret or cookie values;
 * - onTeardown destroys the browser sessions bound to the ending Hub tunnel
 *   session and emits one synthetic browser.close row per destroyed session.
 */
class BrowserAuditPolicy implements OpAuditPolicy {
  constructor(private readonly service: BrowserService | null) {}

  onOp(ctx: OpAuditContext): OpAuditRow[] {
    // 0.9.7: browser.act / browser.snapshot record exactly one metadata-only
    // row per settled op (success or error) — the ordinary row shape with
    // explicitly sanitized params (never the raw params: a rejected request
    // may carry arbitrary keys/content).
    if (ctx.method === "browser.act" || ctx.method === "browser.snapshot") {
      const row = ordinaryAuditRow(ctx);
      return [{ ...row, params: actSnapshotAuditParams(ctx.method, ctx.params) }];
    }
    // Artifact-mode ops attach an ArtifactObservation: record the descriptor
    // metadata (never bytes) under the op's key — "artifact" for
    // browser.screenshot, "recording" for browser.close with a Phase 1
    // recording — alongside the sessionId params, before the exclave
    // fetches the artifact. The method must match the observation's key so a
    // stray observation can never leak into another op's row.
    const observation = ctx.outcome.audit;
    // 0.9.3: browser.navigate with a requested inline screenshot attaches an
    // InlineScreenshotObservation — merge its METADATA ONLY into the
    // ordinary row (never imageBase64).
    if (ctx.method === "browser.navigate" && observation instanceof InlineScreenshotObservation) {
      const row = ordinaryAuditRow(ctx);
      const baseParams = isRecord(row.params) ? row.params : {};
      return [
        {
          ...row,
          params: { ...baseParams, screenshot: observation.metadata() },
        },
      ];
    }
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
          handler(db, { conn, opId: admitted.opId, params: admitted.params, signal }),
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
        // 0.9.3: when a capture was requested, attach the metadata-only
        // observation so the audit row records what rode the result.
        if (
          result.screenshot !== undefined ||
          result.screenshotOmitted !== undefined ||
          result.screenshotUnchanged === true
        ) {
          outcome.audit = new InlineScreenshotObservation(
            result.screenshot !== undefined,
            result.screenshot?.bytes,
            result.screenshotOmitted,
            result.screenshotUnchanged,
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
        // actSnapshotAuditParams): coordinates, text, key and ref never
        // reach a log row.
        // SpeedUp Phase 2: a batched actions[] rides the same op (one
        // round-trip for many actions); includeSnapshot is opt-in; 0.9.3:
        // includeScreenshot requests the bounded inline JPEG.
        const result = await service.navigator.act(
          sessionId,
          {
            ...(action !== undefined ? { action } : {}),
            ...(ref !== undefined ? { ref } : {}),
            ...(text !== undefined ? { text } : {}),
            ...(key !== undefined ? { key } : {}),
            ...(x !== undefined ? { x } : {}),
            ...(y !== undefined ? { y } : {}),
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
        return sendOk(ctx.conn, ctx.opId, {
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
        service.deleteProfile(ctx.conn.identity.exclaveId, params.value.profile);
        return sendOk(ctx.conn, ctx.opId, { ok: true });
      } catch (error) {
        return sendServiceError(ctx.conn, ctx.opId, error);
      }
    },
  };
}
