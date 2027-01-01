import type {
  BrowserActAction,
  BrowserAutoScreenshotMode,
  BrowserChallengeKind,
  BrowserProfileStatus,
  BrowserSnapshotMode,
  BrowserFillStatus as SharedBrowserFillStatus,
} from "@muzzle/protocol/browser-dto";
import type {
  DownloadArtifactDescriptor,
  MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import type {
  OperationClaimResult,
  OperationsCancelResult,
  OperationsGetResult,
  OperationsWaitResult,
} from "@muzzle/protocol/operations";
import type { SecretSummaryList, SecretsGetResult } from "@muzzle/protocol/secrets";
import { isWaitingHumanResult } from "@muzzle/protocol/secrets";
import type {
  SudoReportParams,
  SudoRequestParams,
  SudoRequestResult,
  SudoRevokeEventPayload,
} from "@muzzle/protocol/sudo";
import type { UpdateChunk, UpdateManifest } from "@muzzle/protocol/update";
import { FIELD_MAX_LENGTH, FIELD_RE } from "@muzzle/protocol/vocabulary";
import { IsString, Matches, Validator } from "@muzzle/validator";
import type { Config } from "../config";

/**
 * The canonical `secrets.list` wire shapes live in `@muzzle/protocol/secrets`
 * (with the presence markers in `@muzzle/protocol/vocabulary`); re-exported
 * here so the API consumers keep one import site. `type`/`fields` are optional
 * there because a pre-typed server does not send them.
 */
export type { LoginUri, SecretSummary, SecretSummaryList } from "@muzzle/protocol/secrets";

/** The approval-gated branch of a secrets answer (0.10.0 PR 2). */
export type WaitingHumanResult = Extract<SecretsGetResult, { status: "waiting_human" }>;

/**
 * The tool-facing `waiting_human` answer: exactly the four metadata fields,
 * never a value or extra wire fields (`isWaitingHumanResult` does not strip).
 */
export function waitingHumanAnswer(source: Omit<WaitingHumanResult, "status">): WaitingHumanResult {
  return {
    status: "waiting_human",
    operationId: source.operationId,
    expiresAt: source.expiresAt,
    summary: source.summary,
  };
}

/** Re-exported so the tools branch on the waiting_human answer from one import site. */
export { FIELD_MAX_LENGTH, FIELD_RE, isWaitingHumanResult };

export const FIELD_MESSAGE = `muzzle: field must be 1–${FIELD_MAX_LENGTH} chars of letters, numbers, dots, dashes or underscores`;

/** The secret field name shape (AGENTS.md: backed by a @muzzle/validator DTO). */
class FieldNameDto extends Validator {
  @Matches(FIELD_RE, FIELD_MESSAGE)
  @IsString(FIELD_MESSAGE)
  field: string;
}

export function assertValidField(field: string): void {
  const result = FieldNameDto.validate({ field });
  if (!result.ok) throw new Error(result.issues[0]?.message ?? FIELD_MESSAGE);
}

/**
 * The `secrets.inject` answer: one value per requested secret field of ONE
 * secret, plus the Hub-computed list of which of them are sensitive (only those
 * are redacted from the child's output).
 */
export interface InjectResult {
  values: Record<string, string>;
  sensitiveFields: string[];
}

export interface SecretListPaging {
  /** Page size, 1..512 (server default 512). */
  limit?: number;
  /** Rows to skip (sorted by key); 0 by default. */
  offset?: number;
}

// --- browser (navigator) ops ---------------------------------------------------

/**
 * The action-only whitelist the Hub accepts on `browser.act` — an alias of
 * the shared protocol vocabulary (SSOT-09), never a redeclared union.
 */
export type BrowserAction = BrowserActAction;

/**
 * One drag endpoint (`from`/`to`, 0.9.19): exactly one of `ref` (aria
 * snapshot ref, frame-qualified `fNeN` allowed) or `x`+`y` (integer CSS
 * viewport pixels, wire-capped at MAX_CLICK_COORD; the navigator fail-closes
 * against the live viewport at runtime). Validated by the shared
 * BrowserDragEndpointDto at every surface.
 */
export type BrowserDragEndpoint = { ref: string } | { x: number; y: number };

/** One action of a batched `browser.act` call (SpeedUp Phase 2). */
export interface BrowserActActionItem {
  action: BrowserAction;
  ref?: string;
  text?: string;
  key?: string;
  /** Viewport pixel x coordinate (click_at only). */
  x?: number;
  /** Viewport pixel y coordinate (click_at only). */
  y?: number;
  /** Drag source endpoint (drag only, 0.9.19). */
  from?: BrowserDragEndpoint;
  /** Drag destination endpoint (drag only, 0.9.19). */
  to?: BrowserDragEndpoint;
  /** Optional drag trajectory hint, 1..64 (drag only, 0.9.19; runtime default 8). */
  steps?: number;
}

/**
 * `browser.act` params; companion fields are per-action (see the Hub DTO).
 * Either a single action (`action` + companions — the pre-SpeedUp shape) or
 * a batch (`actions[]`, mutually exclusive with the single-action fields),
 * plus the opt-in `includeSnapshot` (SpeedUp Phase 2).
 */
export interface BrowserActParams {
  action?: BrowserAction;
  ref?: string;
  text?: string;
  key?: string;
  /** Viewport pixel x coordinate (click_at only). */
  x?: number;
  /** Viewport pixel y coordinate (click_at only). */
  y?: number;
  /** Drag source endpoint (drag only, 0.9.19). */
  from?: BrowserDragEndpoint;
  /** Drag destination endpoint (drag only, 0.9.19). */
  to?: BrowserDragEndpoint;
  /** Optional drag trajectory hint, 1..64 (drag only, 0.9.19; runtime default 8). */
  steps?: number;
  /** SpeedUp Phase 2: batched actions, one round-trip, fail-fast. */
  actions?: BrowserActActionItem[];
  /** SpeedUp Phase 2: opt-in post-op snapshot in the result (default false). */
  includeSnapshot?: boolean;
  /**
   * 0.9.2: optional mode for the included snapshot ("full" default /
   * "compact" / "interactive"; companion-ruled at the DTO surfaces to
   * require includeSnapshot: true).
   */
  snapshotMode?: BrowserSnapshotMode;
  /** 0.9.3: opt-in inline screenshot in the result (default false). */
  includeScreenshot?: boolean;
}

/**
 * Challenge/interstitial state of the page, produced by the navigator's
 * in-page scan (Cloudflare "Just a moment..." / Turnstile, Anubis, generic
 * anti-bot walls). `detected: true, kind: null` means UNVERIFIABLE — the
 * scan could not run; fail-closed, never a false "clean". Optional for
 * version skew: an older Hub does not send it.
 */
export interface BrowserChallengeState {
  detected: boolean;
  kind: BrowserChallengeKind | null;
}

/**
 * `browser.open` params (Phase 1): `recordVideo` opts the session into a
 * Playwright `recordVideo` (.webm) capture. Absent keeps the existing
 * no-recording behavior unchanged. `profile` (persistent browser sessions,
 * Phase 1) attaches the session to a named profile: cookies/storage survive
 * `browser.close` and are restored on the next open with the same name.
 */
export interface BrowserOpenParams {
  recordVideo?: boolean;
  /** Persistent profile name (shape: BROWSER_PROFILE_NAME_RE, shared DTO). */
  profile?: string;
  /**
   * 0.9.3: per-session automatic inline-screenshot mode for navigate/act
   * ("off" default / "on_change"). Absent lets the Hub resolve its
   * configured default (MUZZLE_BROWSER_AUTO_SCREENSHOT).
   */
  autoScreenshot?: BrowserAutoScreenshotMode;
}

export interface BrowserOpenResult {
  sessionId: string;
  /**
   * Echo of the profile name the session was bound to; absent when the open
   * carried no profile (or on an older Hub — version skew).
   */
  profile?: string;
  /**
   * "created" — a new profile was minted for this name; "restored" — an
   * existing saved profile was loaded. Absent on older Hubs / unnamed opens.
   */
  profileStatus?: BrowserProfileStatus;
  /**
   * 0.9.18 egress identity fallback notice: present when the session opened
   * WITHOUT the exclave's resolved egress locale/timezone (probe failed,
   * timed out or is backing off), so Camoucat's geoip:false defaults
   * (locale en-US, timezone UTC) are in effect for THIS session. Suppressed
   * on profileStatus "restored" (a restored profile launches with its own
   * frozen identity, not the live fallback). Never carries the raw IP.
   */
  egressIdentityWarning?: BrowserEgressIdentityWarning;
}

/** The structured 0.9.18 egress-identity fallback notice on BrowserOpenResult. */
export interface BrowserEgressIdentityWarning {
  code: "egress_identity_unavailable";
  /** The Camoucat default locale in effect for the fallback session. */
  locale: "en-US";
  /** The Camoucat default timezone in effect for the fallback session. */
  timezone: "UTC";
  message: string;
}

/**
 * 0.9.3: one bounded inline JPEG attached to a navigate/act result.
 * `bytes` is the raw JPEG byte length (metadata only).
 */
export interface BrowserInlineScreenshot {
  imageBase64: string;
  mimeType: "image/jpeg";
  bytes: number;
}

/** 0.9.3: the structured reasons an inline screenshot can be omitted. */
export type BrowserScreenshotOmittedReason =
  | "too_large"
  | "sensitive_page"
  | "screenshot_blocked_sensitive"
  | "screenshot_unmaskable"
  | "screenshot_timeout"
  | "screenshot_failed";

/** 0.9.3: the inline-screenshot result fields shared by navigate/act. */
export interface BrowserInlineScreenshotFields {
  screenshot?: BrowserInlineScreenshot;
  screenshotOmitted?: BrowserScreenshotOmittedReason;
  screenshotUnchanged?: boolean;
}

export interface BrowserNavigateResult extends BrowserInlineScreenshotFields {
  url: string;
  title: string;
  /** Challenge state of the final page; absent on older Hubs. */
  challenge?: BrowserChallengeState;
  /** HTTP status of the main-frame response when available; absent on older Hubs. */
  httpStatus?: number;
  /**
   * SpeedUp Phase 2 (includeSnapshot opt-in): the bounded post-navigation
   * snapshot; absent when not requested, on older Hubs, or when omitted.
   */
  snapshot?: string;
  /**
   * SpeedUp Phase 2 (includeSnapshot opt-in): structured reason the requested
   * snapshot was omitted (a snapshot problem never fails the navigation).
   */
  snapshotOmitted?: string;
  /**
   * Navigator file download support: when the navigation triggered a file
   * download, its metadata-only descriptor (never the bytes). List a
   * session's downloads with `browser_downloads`; save the bytes to a local
   * path with `browser_download_save`. Absent when no download fired and on
   * older Hubs.
   */
  download?: DownloadArtifactDescriptor;
}

export interface BrowserSnapshotResult {
  /** Aria snapshot with `eN` refs; password values are masked by construction. */
  snapshot: string;
  /** Challenge state of the page; absent on older Hubs. */
  challenge?: BrowserChallengeState;
}

/**
 * 0.9.2 `browser.snapshot` options: optional compaction of the redacted aria
 * snapshot, performed navigator-side after every security gate (refs are
 * preserved verbatim). Absent keeps the backward-compatible "full" capture.
 */
export interface BrowserSnapshotOptions {
  /** "full" (default), "compact" or "interactive". */
  mode?: BrowserSnapshotMode;
  /** Optional depth cap (1..32); clipped children get a truncation marker. */
  maxDepth?: number;
}

/**
 * 0.9.19 `browser.reload` options: the SpeedUp Phase 2 navigation options
 * WITHOUT a target `url` — the reload re-fetches the CURRENT document
 * (page.reload, never goto(currentUrl)). Validated by the shared
 * BrowserReloadFieldsDto at every surface; `url` is deliberately NOT a
 * reload field (strict unknown-key rejection).
 */
export interface BrowserReloadParams {
  waitUntil?: "load" | "domcontentloaded";
  includeSnapshot?: boolean;
  snapshotMode?: BrowserSnapshotMode;
  includeScreenshot?: boolean;
}

/** One executed item of a batched `browser.act` call (SpeedUp Phase 2). */
export interface BrowserActActionStatus {
  action: BrowserAction;
  ok: boolean;
  code?: string;
  message?: string;
}

export interface BrowserActResult extends BrowserInlineScreenshotFields {
  ok: boolean;
  /** Post-action page state (Phase 0 feedback); absent on older Hubs. */
  url?: string;
  title?: string | null;
  urlChanged?: boolean;
  /**
   * SpeedUp Phase 2 batch mode: per-action statuses of the executed items;
   * absent in single-action mode and on older Hubs.
   */
  actions?: BrowserActActionStatus[];
  /** SpeedUp Phase 2 batch mode: why the batch stopped early, when it did. */
  stoppedReason?: "error" | "dialog" | "popup";
  /** SpeedUp Phase 2 (includeSnapshot opt-in): the bounded post-op snapshot. */
  snapshot?: string;
  /** SpeedUp Phase 2 (includeSnapshot opt-in): structured omission reason. */
  snapshotOmitted?: string;
  /**
   * Navigator file download support: when the action triggered a file
   * download, its metadata-only descriptor (never the bytes) — same contract
   * as `BrowserNavigateResult.download`. Absent when no download fired and
   * on older Hubs.
   */
  download?: DownloadArtifactDescriptor;
}

/**
 * The fill-status vocabulary of a browser fill answer — an alias of the
 * shared protocol vocabulary (SSOT-09).
 */
export type BrowserFillStatus = SharedBrowserFillStatus;

/**
 * The `browser.fill_secret` answer (0.10.0 PR 3). The sync fast-path keeps
 * its historical shape; when the secret row carries `require_approval = 1`
 * the Hub instead creates a `secret.browser` operation and answers the
 * waiting_human branch — the fill executes on the Hub at operations.claim
 * time and the claim result is value-free (field names and fill status
 * only, never values). The branch discriminant is `status`: "waiting_human"
 * never collides with the fill statuses below.
 */
export type BrowserFillSecretResult =
  | {
      /** Field names that were filled — never values. */
      filled: string[];
      /**
       * "filled" — a field was filled; "no_form" — no matching input on the
       * page; "challenge" — an interstitial is showing (or could not be ruled
       * out), so the fill was not attempted blindly. Absent on older Hubs.
       */
      status?: BrowserFillStatus;
      /** Present when status is "challenge". */
      challenge?: BrowserChallengeState;
    }
  | WaitingHumanResult;

export interface BrowserScreenshotResult {
  imageBase64: string;
  mimeType: string;
}

/**
 * The `browser.request_takeover` answer (HITP Phase 1 PR 3): the uniform
 * shape across all four takeover states — the linked browser.takeover
 * operation id (waiting_human), its current deadline and the session id.
 * The agent waits on the operation through wait_for_operation; the operator
 * release transitions it to ready and the claim returns value-free release
 * metadata.
 */
export interface BrowserRequestTakeoverResult {
  operationId: string;
  status: "waiting_human";
  /** ISO deadline of the current takeover state (request TTL or active max). */
  expiresAt: string;
  sessionId: string;
}

/**
 * `browser.download_save` params (navigator file download support). The shape
 * is validated by the tool's @muzzle/validator DTO before TcpApi sees it:
 * sessionId/artifactId wire shapes, and `destPath` absolute, `..`-free and
 * control-character-free.
 */
export interface BrowserDownloadSaveParams {
  sessionId: string;
  /** The download artifact to save (from `browser_downloads`/navigate/act). */
  artifactId: string;
  /** Absolute, `..`-free local destination path (validated by the tool DTO). */
  destPath: string;
  /** Replace an existing regular file at destPath; symlinks are always refused. */
  overwrite?: boolean;
}

/** `browser.download_save` result: the written file plus its verified digest. */
export interface BrowserDownloadSaveResult {
  path: string;
  byteLength: number;
  sha256: string;
}

export interface BrowserCloseResult {
  ok: boolean;
  /**
   * Phase 1: when the closed session had recordVideo enabled and a recording
   * materialized, its metadata-only descriptor (never bytes). The MCP agent
   * does NOT fetch the recording bytes — no MCP tool retrieves artifacts and
   * the egress tunnel stops at close; retrieval is operator/admin-only via
   * the Hub artifact relay during the bounded post-close retention window.
   * Absent otherwise.
   */
  recording?: MediaArtifactDescriptor;
  /**
   * Persistent profiles (Phase 1): true when the closed session was bound to
   * a named profile and its cookies/storage were saved into that profile.
   * Absent for unnamed sessions and on older Hubs.
   */
  profileSaved?: boolean;
}

/** One saved browser profile, as listed by `browser.profiles.list`. */
export interface BrowserProfileSummary {
  name: string;
  /** Epoch ms of the last session bound to this profile. */
  lastUsedAt: number;
  /** Epoch ms when the profile expires (30 days idle) and is deleted. */
  expiresAt: number;
  /** True while a live session is bound to the profile (delete refuses). */
  inUse: boolean;
}

/** The `browser.profiles.list` result, scoped to the calling exclave. */
export interface BrowserProfilesListResult {
  profiles: BrowserProfileSummary[];
}

/**
 * A transport-level failure (session down, op timeout, send failure, session
 * lost). Verdict errors (`sudo_disabled`, `grant_expired`) stay plain
 * `Error`s. The class is the contract — never match message text. Since
 * 0.10.0 PR 2 there is no recovery read for a lost sudo grant (the grant is
 * one-shot and minted only at claim time): a transport failure on the
 * request path fails closed instead of recovering.
 */
export class ApiTransportError extends Error {
  constructor(
    message: string,
    readonly recoverable = true,
  ) {
    super(message);
    this.name = "ApiTransportError";
  }
}

/**
 * The Hub's ops rate limit (`rate_limited`): transient by definition — the
 * caller waits `retryAfterMs` and retries the same op. The updater relies on
 * this class (never on message text) to pace chunk fetches and to treat a
 * rate-limited `update.check` as "try again on the next poll", not a failure.
 */
export class ApiRateLimitedError extends Error {
  constructor(
    message: string,
    readonly retryAfterMs: number,
  ) {
    super(message);
    this.name = "ApiRateLimitedError";
  }
}

/**
 * The Hub does not advertise the requested method in its capability list
 * (`muzzle: server does not support ${method}`). Not a transport failure and
 * not a rate limit: the Hub simply predates the op. The updater relies on
 * this class (never on message text) to treat an unsupported Hub as a quiet
 * "nothing to do" rather than a failed update. The human-readable message is
 * preserved verbatim so callers that print or match on it keep working.
 */
export class ApiUnsupportedMethodError extends Error {
  constructor(
    readonly method: string,
    message?: string,
  ) {
    super(message ?? `muzzle: server does not support ${method}`);
    this.name = "ApiUnsupportedMethodError";
  }
}

/**
 * A domain error the Hub answered with a structured error frame (0.10.0 PR 1:
 * the operations plane's `operation_*` codes). The class carries the machine
 * `code` and the frame `details` — callers branch on the class and the code,
 * never on message text. It extends Error with the same rendered message
 * (`muzzle: <code>: <text>`), so existing `.rejects.toThrow(...)` assertions
 * keep working.
 */
export class ApiOpError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly details?: unknown,
  ) {
    super(message);
    this.name = "ApiOpError";
  }
}

/**
 * The self-update half of the exclave→Hub API (`docs/design/self-update.md`).
 *
 * Deliberately not part of `Api`: the updater needs two ops calls, not the MCP
 * tool surface, and keeping them apart means a test double for the tools never
 * has to answer them. `TcpApi` implements both.
 */
export interface UpdateTransport {
  /** `update.check`: the manifest for THIS exclave, or `null` when none is offered. */
  checkUpdate(): Promise<UpdateManifest | null>;
  /** `update.fetch`: one chunk of this exclave's artifact, by byte offset. */
  fetchUpdateChunk(offset: number, length: number): Promise<UpdateChunk>;
}

export abstract class Api {
  /**
   * `secrets.get`: the sync fast-path answers the bare value; when the secret
   * row carries `require_approval = 1` the Hub instead creates a
   * `secret.plain` operation and answers the waiting_human branch — the value
   * is revealed only at `operations.claim` (0.10.0 PR 2). `signal` (T21)
   * cancels the op wait (OP_CANCEL on capable Hubs).
   */
  abstract get(
    key: string,
    field?: string,
    signal?: AbortSignal,
  ): Promise<string | WaitingHumanResult>;

  abstract list(paging?: SecretListPaging, signal?: AbortSignal): Promise<SecretSummaryList>;

  /**
   * The one inject call: `env` maps each environment variable name to the
   * secret field it carries (e.g. `{ USER: "username", PASS: "password" }`;
   * `text`/`note` secrets use `{ TOKEN: "value" }`). One atomic Hub op reveals
   * every mapped field of one secret, or nothing at all. Approval-gated
   * secrets answer the waiting_human branch instead (0.10.0 PR 2).
   */
  abstract getForInject(
    key: string,
    env: Record<string, string>,
    command: string,
    args?: string[],
    signal?: AbortSignal,
  ): Promise<InjectResult | WaitingHumanResult>;

  // --- browser (navigator) ops -------------------------------------------------
  //
  // Action-only surface over the same mTLS ops plane as the secrets ops. The
  // Hub owns the session lifecycle, the egress policy and the secret
  // resolution; no control op ever leaves this plane. (The egress DATA path is
  // separate: after browserOpen the EgressManager dials the navigator ingress
  // directly with the grant — per-stream TLS, READY pool.) Fail-closed:
  // a Hub that did not advertise the browser.* capabilities rejects the call
  // locally (`server does not support …`), and a disabled feature answers
  // `browser_disabled`.

  /**
   * `browser.open`: launch a session bound to this exclave + Hub tunnel.
   * `signal` (T21) covers the FULL open wait — the bounded egress-identity
   * wait, the op round-trip (OP_CANCEL on capable Hubs) and the egress
   * tunnel ready wait; the shared background probe is never cancelled by a
   * caller.
   */
  abstract browserOpen(
    params?: BrowserOpenParams,
    signal?: AbortSignal,
  ): Promise<BrowserOpenResult>;

  /** `browser.navigate`: HTTPS URL shape validated Hub-side; port 443 + SSRF enforced by the exclave dialer. */
  abstract browserNavigate(
    sessionId: string,
    url: string,
    options?: {
      waitUntil?: "load" | "domcontentloaded";
      includeSnapshot?: boolean;
      snapshotMode?: BrowserSnapshotMode;
      includeScreenshot?: boolean;
    },
    signal?: AbortSignal,
  ): Promise<BrowserNavigateResult>;

  /**
   * `browser.reload` (0.9.19): reload the CURRENT page (page.reload — never
   * goto(currentUrl), never a navigate flag). Cookies/storage survive; the
   * document and JS heap are fresh. The Hub rejects a non-HTTPS current
   * document (about:blank, about:srcdoc, data:, file:, http) with
   * not_allowed BEFORE reloading. Returns the same result shape as
   * `browser.navigate`. NOT retryable: a timeout may mean the reload applied.
   */
  abstract browserReload(
    sessionId: string,
    options?: BrowserReloadParams,
    signal?: AbortSignal,
  ): Promise<BrowserNavigateResult>;

  /** `browser.snapshot`: aria snapshot with `eN` refs, password values masked. */
  abstract browserSnapshot(
    sessionId: string,
    options?: BrowserSnapshotOptions,
    signal?: AbortSignal,
  ): Promise<BrowserSnapshotResult>;

  /** `browser.act`: one whitelisted action (click/fill/type/press by ref, click_at by coordinates, drag by from/to endpoints). */
  abstract browserAct(
    sessionId: string,
    params: BrowserActParams,
    signal?: AbortSignal,
  ): Promise<BrowserActResult>;

  /**
   * `browser.fill_secret`: the Hub resolves the secret (local vault or
   * external provider) and sends only the needed fields to the navigator.
   * Returns field names only — never values.
   */
  abstract browserFillSecret(
    sessionId: string,
    secretKey: string,
    ref?: string,
    field?: string,
    signal?: AbortSignal,
  ): Promise<BrowserFillSecretResult>;

  /** `browser.screenshot`: base64 image + MIME type, bounded by the ops frame. */
  abstract browserScreenshot(
    sessionId: string,
    signal?: AbortSignal,
  ): Promise<BrowserScreenshotResult>;

  /**
   * `browser.request_takeover` (HITP Phase 1 PR 3): ask a human operator to
   * take over the session. Returns the linked waiting_human operation the
   * agent waits on through wait_for_operation; duplicate calls while a
   * takeover is requested/active return the SAME operation. Requires the
   * operations.v1 capability — an older Hub fails with a clear
   * hub_upgrade_required.
   */
  abstract browserRequestTakeover(
    sessionId: string,
    reason?: string,
    signal?: AbortSignal,
  ): Promise<BrowserRequestTakeoverResult>;

  /**
   * `browser.downloads`: the session's recent file-download descriptors
   * (metadata only — artifactId, filename, mimeType, byteLength, sha256,
   * expiresAt), chronological oldest first, from the Hub's bounded
   * per-session ring buffer. The bytes are NEVER relayed over this op; they
   * are fetched separately over the direct :9444 media path
   * (`browserDownloadSave`). Fails with `download_unsupported` on a Hub that
   * answers it for a client without the direct-media capability.
   */
  abstract browserDownloads(
    sessionId: string,
    signal?: AbortSignal,
  ): Promise<DownloadArtifactDescriptor[]>;

  /**
   * `browser.download_save` (navigator file download support; CLIENT-LOCAL —
   * no Hub op): look up the cached download descriptor, fetch the bytes over
   * the direct :9444 media path via the session's egress manager
   * (sha256-verified, per-MIME 20 MiB cap) and write them atomically to the
   * validated absolute `destPath` (symlinks always refused; an existing
   * regular file only with `overwrite: true`).
   */
  abstract browserDownloadSave(
    params: BrowserDownloadSaveParams,
    signal?: AbortSignal,
  ): Promise<BrowserDownloadSaveResult>;

  /** `browser.close`: destroy the context; also accepts terminated sessions. */
  abstract browserClose(sessionId: string, signal?: AbortSignal): Promise<BrowserCloseResult>;

  /**
   * `browser.profiles.list`: the calling exclave's saved persistent browser
   * profiles (name, lastUsedAt/expiresAt epoch ms, inUse). Scoped to this
   * exclave by the Hub.
   */
  abstract browserProfilesList(signal?: AbortSignal): Promise<BrowserProfilesListResult>;

  /**
   * `browser.profile.delete`: delete one saved profile by name. Fails with
   * `profile_in_use` while a live session is bound to it, `not_found` when
   * the name is unknown, `browser_disabled` when the feature is off.
   */
  abstract browserProfileDelete(profile: string, signal?: AbortSignal): Promise<{ ok: boolean }>;

  /**
   * Stop every live browser egress tunnel (TcpApi only; other Api
   * implementations have none). Called on session terminal/closed, on exit
   * and before a self-update exec, so no tunnel outlives the process.
   */
  stopAllEgress?(reason?: string): void;

  // --- sudo gate (Phase 3) ---------------------------------------------------

  /**
   * The `sudo.request` op: `idempotencyKey` dedupes a retry of the same row.
   * The answer is the PR 2 union: the sync `approved` branch carries the
   * one-shot grant, the `waiting_human` branch carries the operation id the
   * caller waits on through the operations plane.
   */
  abstract sudoRequest(
    params: SudoRequestParams,
    idempotencyKey: string,
    signal?: AbortSignal,
  ): Promise<SudoRequestResult>;

  /** The `sudo.report` op: the audit half of the request lifecycle. */
  abstract sudoReport(params: SudoReportParams): Promise<void>;

  // --- unified operations (0.10.0 PR 1) -------------------------------------
  //
  // The Hub-owned async operation plane: an operation is created by a
  // capability adapter (PR 2/3) and lives on the Hub; these four ops read,
  // wait for, claim and cancel it. Every query is scoped to this exclave by
  // the Hub (unknown/foreign id → not_found). `operations.wait` is a bounded
  // long-poll that answers the current structured snapshot on timeout — never
  // an error. `operations.claim` is the one-shot atomic consume and is NOT
  // retryable.

  /** `operations.get`: the current structured snapshot of one operation. */
  abstract operationGet(operationId: string, signal?: AbortSignal): Promise<OperationsGetResult>;

  /**
   * `operations.wait`: bounded long-poll slice (`waitMs`, Hub-capped at 25 s).
   * Answers the current snapshot on timeout, notify or terminal state.
   */
  abstract operationWait(
    operationId: string,
    waitMs?: number,
    signal?: AbortSignal,
  ): Promise<OperationsWaitResult>;

  /**
   * `operations.claim`: the one-shot atomic consume of a ready operation plus
   * the registered materializer's result. NOT retryable — a repeat answers
   * `operation_already_consumed` and never re-mints or re-reveals.
   */
  abstract operationClaim(operationId: string, signal?: AbortSignal): Promise<OperationClaimResult>;

  /** `operations.cancel`: cancel this exclave's own active operation. */
  abstract operationCancel(
    operationId: string,
    signal?: AbortSignal,
  ): Promise<OperationsCancelResult>;

  /** Subscribes to the hub's `sudo.revoke` nudges; returns the unsubscribe. */
  abstract onSudoRevoke(listener: (event: SudoRevokeEventPayload) => void): () => void;

  /** The exclave's `Ready.sudoEnabled` flag; false before READY and after a drop. */
  abstract sudoEnabled(): boolean;

  /**
   * Resolves `true` once the session is `ready` again (the Phase 0 reconnect
   * hook), `false` on timeout, abort or a terminal/closed state. Safe to call
   * when the session is already ready — it then resolves `true` immediately.
   */
  abstract waitForReady(timeoutMs: number, signal?: AbortSignal): Promise<boolean>;

  constructor(protected readonly config: Config) {}
}
