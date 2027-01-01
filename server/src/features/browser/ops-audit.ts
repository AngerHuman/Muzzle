/**
 * Browser ops audit support: the sanitized outcome observations that
 * artifact-mode and snapshot/screenshot-capture ops attach to their
 * results, the metadata-only audit detail builder for browser.act /
 * browser.snapshot, and the one audit policy object shared by every
 * browser.* method.
 *
 * Extracted from ops.ts (ticket 8e4e5). This is audit-output sanitization,
 * not structured-input validation (AGENTS.md documented exception): the op's
 * own DTO (ops-validation.ts) already validated accepted input; these
 * builders re-derive whitelisted, shape-gated fields from the RAW params for
 * the log row. Never text/key/ref/coordinates, typed values, secret or cookie
 * values, or snapshot content — metadata only.
 */

import {
  BROWSER_ACT_ACTIONS,
  BROWSER_SNAPSHOT_MODES,
  BROWSER_TAKEOVER_REASON_MAX_LENGTH,
  BROWSER_TAKEOVER_REASON_RE,
  BROWSER_WAIT_UNTIL_VALUES,
  type BrowserSnapshotMode,
  MAX_BATCH_ACTIONS,
  MAX_SNAPSHOT_DEPTH,
} from "@muzzle/protocol/browser-dto";
import type { MediaArtifactDescriptor } from "@muzzle/protocol/egress-policy";
import {
  type OpAuditContext,
  type OpAuditPolicy,
  type OpAuditRow,
  ordinaryAuditRow,
} from "../../core/ops";
import { isRecord } from "../../core/validation";
import { SESSION_ID_RE } from "./ops-validation";
import type { BrowserService } from "./service";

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
export class ArtifactObservation {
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
 * 0.9.13: metadata-only snapshot telemetry carried by a
 * BrowserResultObservation — the attached flag, the UTF-8 byte length of
 * the snapshot text, the structured omission reason, the effective capture
 * mode and the delivery path. Never the snapshot text itself.
 */
export interface BrowserSnapshotObservation {
  attached: boolean;
  bytes?: number;
  omitted?: string;
  modeEffective?: BrowserSnapshotMode;
  delivery: "inline" | "standalone";
}

/**
 * 0.9.13: metadata-only inline-screenshot telemetry carried by a
 * BrowserResultObservation — the attached flag, the JPEG byte count, the
 * structured omission reason, the auto-mode dedup marker and the delivery
 * path. Never imageBase64 or pixels.
 */
export interface BrowserScreenshotObservation {
  attached: boolean;
  bytes?: number;
  omitted?: string;
  unchanged?: boolean;
  delivery: "inline";
}

/**
 * 0.9.13: unified sanitized observation a browser.navigate / browser.act /
 * browser.snapshot outcome attaches when a snapshot or inline-screenshot
 * capture was requested or rode the result — METADATA ONLY, so the audit
 * row records safe result telemetry (attached flags, byte counts, omission
 * reasons, effective modes, inline/standalone delivery) without ever
 * persisting snapshot text, imageBase64, URLs, refs, coordinates, keys or
 * secrets. metadata() merges into the audit row's params as a nested
 * `snapshot` object ({attached, bytes?, omitted?, modeEffective?,
 * delivery}) and a nested `screenshot` object that keeps the 0.9.3 key
 * names (screenshotAttached/screenshotBytes/screenshotOmitted/
 * screenshotUnchanged, so existing ops_log queries keep working) plus the
 * 0.9.13 `delivery` key. Replaces the 0.9.3 InlineScreenshotObservation.
 */
export class BrowserResultObservation {
  constructor(
    readonly snapshot?: BrowserSnapshotObservation,
    readonly screenshot?: BrowserScreenshotObservation,
  ) {}

  /** The metadata-only shape merged into the audit row's params. */
  metadata(): Record<string, unknown> {
    const params: Record<string, unknown> = {};
    if (this.snapshot !== undefined) {
      params.snapshot = {
        attached: this.snapshot.attached,
        ...(this.snapshot.bytes !== undefined ? { bytes: this.snapshot.bytes } : {}),
        ...(this.snapshot.omitted !== undefined ? { omitted: this.snapshot.omitted } : {}),
        ...(this.snapshot.modeEffective !== undefined
          ? { modeEffective: this.snapshot.modeEffective }
          : {}),
        delivery: this.snapshot.delivery,
      };
    }
    if (this.screenshot !== undefined) {
      params.screenshot = {
        screenshotAttached: this.screenshot.attached,
        ...(this.screenshot.bytes !== undefined ? { screenshotBytes: this.screenshot.bytes } : {}),
        ...(this.screenshot.omitted !== undefined
          ? { screenshotOmitted: this.screenshot.omitted }
          : {}),
        ...(this.screenshot.unchanged === true ? { screenshotUnchanged: true } : {}),
        delivery: this.screenshot.delivery,
      };
    }
    return params;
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
 * 0.9.19: metadata-only audit params for browser.reload — the FACT of the
 * op (sessionId + the safe option flags), never content. Constructed
 * explicitly from the RAW wire params, never copied wholesale (the ordinary
 * row would echo arbitrary keys a rejected request carried): only
 * whitelisted, shape-gated fields (session id wire shape, the waitUntil /
 * snapshotMode enums, the boolean flags) are re-derived for the log row.
 * Reload carries no URL and no coordinates by contract; nothing else is
 * whitelisted.
 */
function reloadAuditParams(raw: unknown): Record<string, unknown> {
  const params: Record<string, unknown> = {};
  if (!isRecord(raw)) return params;
  if (typeof raw.sessionId === "string" && SESSION_ID_RE.test(raw.sessionId)) {
    params.sessionId = raw.sessionId;
  }
  if (
    typeof raw.waitUntil === "string" &&
    (BROWSER_WAIT_UNTIL_VALUES as readonly string[]).includes(raw.waitUntil)
  ) {
    params.waitUntil = raw.waitUntil;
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
 * 0.9.13: the safe snapshot telemetry a browser.snapshot ERROR row carries
 * when no result observation was attached (the op settled before a capture
 * rode the result): `attached: false` plus the standalone delivery path,
 * and the effective mode derived from the RAW params — a whitelisted mode
 * string, else the "full" default ONLY when the mode key is entirely
 * absent. A present but malformed mode (a non-string value or a string
 * outside the whitelist) means the call was rejected before any capture,
 * so no modeEffective is derivable and the key stays absent. Never
 * snapshot text.
 */
function snapshotErrorAuditParams(raw: unknown): Record<string, unknown> {
  const snapshot: Record<string, unknown> = { attached: false, delivery: "standalone" };
  if (!isRecord(raw)) return snapshot;
  if (raw.mode === undefined) {
    // No mode key passed: the "full" default would have applied.
    snapshot.modeEffective = "full";
  } else if (
    typeof raw.mode === "string" &&
    (BROWSER_SNAPSHOT_MODES as readonly string[]).includes(raw.mode)
  ) {
    snapshot.modeEffective = raw.mode;
  }
  return snapshot;
}

/**
 * HITP Phase 1 PR 3: the metadata-only observation a successful
 * browser.request_takeover attaches to its outcome — the created (or
 * idempotently returned) operation id, so the audit row records it without
 * the raw payload ever riding the log.
 */
export class TakeoverRequestObservation {
  constructor(readonly operationId: string) {}

  /** The metadata-only shape merged into the audit row's params. */
  metadata(): Record<string, unknown> {
    return { operationId: this.operationId };
  }
}

/**
 * HITP Phase 1 PR 3: metadata-only audit params for
 * browser.request_takeover — the FACT of the op (sessionId, the bounded
 * reason, and the operation id via the outcome observation), never raw
 * payloads. Constructed explicitly from the RAW wire params, never copied
 * wholesale: a rejected request never reached the DTO, so its params may
 * carry arbitrary keys/content. Only whitelisted, shape-gated fields (the
 * session id wire shape, the reason's length/control-char shape) are
 * re-derived for the log row.
 */
function takeoverRequestAuditParams(raw: unknown): Record<string, unknown> {
  const params: Record<string, unknown> = {};
  if (!isRecord(raw)) return params;
  if (typeof raw.sessionId === "string" && SESSION_ID_RE.test(raw.sessionId)) {
    params.sessionId = raw.sessionId;
  }
  if (
    typeof raw.reason === "string" &&
    raw.reason.length <= BROWSER_TAKEOVER_REASON_MAX_LENGTH &&
    BROWSER_TAKEOVER_REASON_RE.test(raw.reason)
  ) {
    params.reason = raw.reason;
  }
  return params;
}

/**
 * The one audit policy object shared by every browser.* method:
 * - browser.act / browser.snapshot record exactly one metadata-only row
 *   per settled op (success or error): the FACT of the call (sessionId,
 *   action name(s), safe option flags via actSnapshotAuditParams) plus the
 *   0.9.13 result telemetry — act isBatched/batchLen on every row, and the
 *   BrowserResultObservation metadata (nested snapshot/screenshot objects)
 *   when the handler attached one — never text/key/ref/coordinates, typed
 *   values or snapshot content;
 * - browser.reload (0.9.19) records the ordinary row shape with explicitly
 *   sanitized params (sessionId + the safe waitUntil/includeSnapshot/
 *   includeScreenshot/snapshotMode flags via reloadAuditParams) plus the
 *   0.9.13 result telemetry when attached — never raw params, snapshot
 *   text or imageBase64;
 * - the lifecycle ops (open, navigate, fill_secret, screenshot, close) record
 *   the ordinary row — their params carry sessionId/secretKey/url only,
 *   never secret or cookie values;
 * - onTeardown destroys the browser sessions bound to the ending Hub tunnel
 *   session and emits one synthetic browser.close row per destroyed session.
 */
export class BrowserAuditPolicy implements OpAuditPolicy {
  constructor(private readonly service: BrowserService | null) {}

  onOp(ctx: OpAuditContext): OpAuditRow[] {
    const observation = ctx.outcome.audit;
    // 0.9.7: browser.act / browser.snapshot record exactly one metadata-only
    // row per settled op (success or error) — the ordinary row shape with
    // explicitly sanitized params (never the raw params: a rejected request
    // may carry arbitrary keys/content).
    if (ctx.method === "browser.act" || ctx.method === "browser.snapshot") {
      const row = ordinaryAuditRow(ctx);
      const params = actSnapshotAuditParams(ctx.method, ctx.params);
      // 0.9.13: act batch telemetry re-derived from the RAW params (a
      // boolean and a capped integer only — never item payloads):
      // isBatched/batchLen ride every browser.act row, success or error.
      if (ctx.method === "browser.act" && isRecord(ctx.params)) {
        const actions = ctx.params.actions;
        if (Array.isArray(actions)) {
          params.isBatched = true;
          params.batchLen = Math.min(actions.length, MAX_BATCH_ACTIONS);
        } else {
          params.isBatched = false;
          params.batchLen = 1;
        }
      }
      if (observation instanceof BrowserResultObservation) {
        // 0.9.13: merge the result telemetry (metadata only) into the row.
        Object.assign(params, observation.metadata());
      } else if (ctx.method === "browser.snapshot") {
        // Error path (no observation attached): error_code already carries
        // the reason; the row still records the safe modeEffective when the
        // raw params allow deriving it — never snapshot text.
        params.snapshot = snapshotErrorAuditParams(ctx.params);
      }
      return [{ ...row, params }];
    }
    // Artifact-mode ops attach an ArtifactObservation: record the descriptor
    // metadata (never bytes) under the op's key — "artifact" for
    // browser.screenshot, "recording" for browser.close with a Phase 1
    // recording — alongside the sessionId params, before the exclave
    // fetches the artifact. The method must match the observation's key so a
    // stray observation can never leak into another op's row.
    // 0.9.19: browser.reload records the ordinary row shape with explicitly
    // sanitized params (never the raw params: a rejected request may carry
    // arbitrary keys/content) plus the 0.9.13 result telemetry when the
    // handler attached a BrowserResultObservation — metadata only, never
    // snapshot text or imageBase64.
    if (ctx.method === "browser.reload") {
      const row = ordinaryAuditRow(ctx);
      const params = reloadAuditParams(ctx.params);
      if (observation instanceof BrowserResultObservation) {
        Object.assign(params, observation.metadata());
      }
      return [{ ...row, params }];
    }
    // HITP Phase 1 PR 3: browser.request_takeover records the ordinary row
    // shape with explicitly sanitized params (sessionId + the bounded reason
    // via takeoverRequestAuditParams — never the raw params) plus the
    // operation id through the TakeoverRequestObservation metadata.
    if (ctx.method === "browser.request_takeover") {
      const row = ordinaryAuditRow(ctx);
      const params = takeoverRequestAuditParams(ctx.params);
      if (observation instanceof TakeoverRequestObservation) {
        Object.assign(params, observation.metadata());
      }
      return [{ ...row, params }];
    }
    // 0.9.13: browser.navigate with a requested snapshot/inline screenshot
    // attaches a BrowserResultObservation — merge its METADATA ONLY into
    // the ordinary row (never snapshot text or imageBase64).
    if (ctx.method === "browser.navigate" && observation instanceof BrowserResultObservation) {
      const row = ordinaryAuditRow(ctx);
      const baseParams = isRecord(row.params) ? row.params : {};
      return [{ ...row, params: { ...baseParams, ...observation.metadata() } }];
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
