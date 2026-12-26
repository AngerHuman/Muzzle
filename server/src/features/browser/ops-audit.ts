/**
 * Browser ops audit support: the sanitized outcome observations that
 * artifact-mode and inline-screenshot ops attach to their results, the
 * metadata-only audit detail builder for browser.act / browser.snapshot, and
 * the one audit policy object shared by every browser.* method.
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
 * 0.9.3: sanitized observation a browser.navigate outcome attaches when an
 * inline screenshot was requested — METADATA ONLY (attached flag, byte
 * count, omission reason, dedup marker), never imageBase64, so the audit
 * row records what rode the op result without ever persisting pixels.
 */
export class InlineScreenshotObservation {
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
export class BrowserAuditPolicy implements OpAuditPolicy {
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
