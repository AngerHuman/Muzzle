/**
 * Constructor-injected navigator SessionService (ticket 6f274).
 *
 * Owns the mutable session registries (sessions, closedRecordings,
 * controlMediaStreams, inFlightOpens) and the runtime dependencies
 * (EgressIngress, ArtifactStore, ProfileStore) that previously lived as
 * module-level mutable state behind setter singletons in sessions.ts.
 * main.ts constructs one instance after the egress ingress starts and the
 * ProfileStore initializes; control-api.ts consumes the injected instance
 * instead of imported module-level functions.
 *
 * Implementation note: the operation functions are declared inside the
 * constructor so they close over the instance registries (revealing-module
 * pattern), and the public operations are assigned as bound instance
 * properties so consumers can destructure them off the instance. Wire
 * behavior, error codes and log events are identical to the previous
 * module-level implementation — this is a structural move, not a behavior
 * change. sessions.ts keeps the stateless surface: types, constants, pure
 * helpers and the ForTest timeout knobs.
 */

import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import { join } from "node:path";
import {
  type BrowserProfileStatus,
  type BrowserSnapshotMode,
  LIVE_FRAME_DEFAULT_QUALITY,
  type NavigatorErrorCode,
} from "@muzzle/protocol/browser-dto";
import {
  DOWNLOAD_ARTIFACT_MIME_TYPE,
  type DownloadArtifactDescriptor,
  MAX_ACTIVE_MEDIA_STREAMS_PER_SESSION,
  MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES,
  MEDIA_MAX_VIDEO_ARTIFACT_BYTES,
  type MediaArtifactDescriptor,
  sanitizeDownloadFilename,
} from "@muzzle/protocol/egress-policy";
import { MAX_TIMER_DELAY_MS } from "@muzzle/protocol/vocabulary";
import {
  type Browser,
  type BrowserContext,
  type Download,
  type Frame,
  type JSHandle,
  type Locator,
  type Page,
  type Response,
} from "playwright-core";
import { type ArtifactStore, ArtifactStoreError, type StoredArtifact } from "./artifact-store";
import { BROWSER_ENV_ALLOWLIST } from "./browser-env";
import { classifyNavigationError, isPlaywrightTimeoutError } from "./browser-error-adapter";
import {
  CHALLENGE_CLEAN,
  CHALLENGE_UNVERIFIABLE,
  type ChallengeKind,
  type ChallengeState,
  detectChallenge,
  KIND_PRIORITY,
} from "./challenge";
import { type ConnectProxyHandle, serveConnectProxy } from "./connect-proxy";
import {
  type ActAction,
  type LiveFrameDto,
  type OperatorInputDto,
  type TakeoverStateDto,
} from "./dto";
import {
  type EditableContentRequest,
  type EditableContentResult,
  editableContentOp,
  type SnapshotPrepRequest,
  snapshotPrepOp,
} from "./editable-content";
import { type EgressIngress, OPEN_TIMEOUT_MS } from "./egress-ingress";
import { createInputGateState, dispatchOperatorInput, releaseHeldInput } from "./input-gate";
import { installNativeIntrinsics } from "./native-intrinsics";
import {
  detectHostOs,
  type PreparedProfile,
  type ProfileStore,
  ProfileStoreError,
} from "./profile-store";
import { installClosedShadowRegistry, textContainsInjectedPassword } from "./reveal-scan";
import {
  ACT_DIALOG_MESSAGE,
  type ActActionStatus,
  type ActBlockage,
  type ActInput,
  type ActResult,
  type ActRunCodes,
  actBackstopMs,
  actOpCaptureBudgetMs,
  actTimeoutMessage,
  adoptPendingPopup,
  applyInlineScreenshot,
  armAttachmentResponseFlag,
  armDownloadWaiter,
  assertNoRevealedPassword,
  assertNoRevealedPasswordInSnapshot,
  BACKSTOP_MARGIN_MS,
  BROWSER_CLOSE_TIMEOUT_MS,
  type BrowserLaunchConfig,
  buildScreenshotMask,
  Camoucat,
  CLOSE_LOCK_WAIT_MS,
  type ClosedRecording,
  type CloseSessionResult,
  CONTEXT_CLOSE_TIMEOUT_MS,
  CONTEXT_CREATE_TIMEOUT_MS,
  clearInjectedPasswordState,
  closedMediaRetentionMs,
  createDownloadsDir,
  DOWNLOAD_ACT_GRACE_MS,
  DOWNLOAD_EVENT_WAIT_MS,
  DOWNLOAD_SETTLE_TIMEOUT_MS,
  type DownloadWaiter,
  delay,
  disarmDownloadWaiter,
  downloadStreamTimeoutMs,
  type EditableOpOptions,
  EXCLUDED_DEFAULT_ADDONS,
  executeActAction,
  executeFillSecret,
  FILL_TIMEOUT_MS,
  type FillSecretInput,
  type FillSecretResult,
  FRAME_OP_MAX_ATTEMPTS,
  FRAME_OP_RETRY_DELAYS_MS,
  ffmpegAvailable,
  frameUrl,
  HUMANIZE_SETTINGS,
  INCLUDED_SNAPSHOT_RESERVE_BYTES,
  INLINE_SCREENSHOT_MAX_BASE64_BYTES,
  INLINE_SCREENSHOT_OMISSION_CODES,
  INLINE_SCREENSHOT_QUALITIES,
  INLINE_SCREENSHOT_RESERVE_BYTES,
  INLINE_SNAPSHOT_MAX_BYTES,
  INLINE_VISUAL_QUALITIES,
  type InFlightOpen,
  type InlineScreenshotOmittedReason,
  type InlineScreenshotPayload,
  type InlineScreenshotResultFields,
  inlineScreenshotBackstopMarginMs,
  inlineScreenshotTimeoutMs,
  isFrameAttached,
  isPopupCapableAction,
  isVerifiablyBlankPage,
  LAUNCH_TIMEOUT_MS,
  type LiveFrameResult,
  LOCAL_DEV_MAX_RESULT_BYTES,
  logLine,
  MAX_CLOSED_RECORDINGS,
  MAX_CONCURRENT_DOWNLOADS_PER_SESSION,
  MAX_RAW_SNAPSHOT_BYTES,
  MAX_SNAPSHOT_BASELINE_BYTES,
  NAVIGATE_TIMEOUT_MS,
  type NavigateOptions,
  type NavigateResult,
  NavigatorError,
  navigateBackstopMs,
  notePageLoad,
  type OpenSessionInput,
  type OpenSessionResult,
  PAGE_META_TIMEOUT_MS,
  POPUP_SETTLE_GRACE_MS,
  PROFILE_FLUSH_PAGE_GOTO_TIMEOUT_MS,
  PROFILE_FLUSH_PAGES_TOTAL_TIMEOUT_MS,
  PROXY_STOP_TIMEOUT_MS,
  probeFrameCapturable,
  profileFlushGraceMs,
  profilePostUnloadSettleMs,
  pushDownloadDescriptor,
  RECORD_VIDEO_SIZE,
  reconcileInjectedPasswords,
  redactSnapshotValues,
  reloadOpCaptureBudgetMs,
  remainingFlushGraceMs,
  restoreEditableContentPhase,
  SCREENSHOT_ARTIFACT_QUALITY,
  SCREENSHOT_TIMEOUT_MS,
  SCREENSHOT_UNMASKABLE_MESSAGE,
  type ScreenshotArtifactResult,
  type ScreenshotResult,
  type Session,
  SNAPSHOT_BLOCKED_MESSAGE,
  SNAPSHOT_CYCLE_RETRY_DELAY_MS,
  SNAPSHOT_DIFF_FALLBACK_RATIO,
  SNAPSHOT_MAX_CYCLES,
  SNAPSHOT_TIMEOUT_MS,
  type SnapshotCycleResult,
  type SnapshotOptions,
  type SnapshotResult,
  screenshotBase64Limit,
  settleInlineScreenshot,
  snapshotByteLimit,
  snapshotOverallTimeoutMs,
  UnknownSessionError,
  UnredactableError,
  urlScopeOf,
  utf8ByteLength,
  videoDirBase,
  waitForDownload,
  waitForDownloadSignal,
  withSessionLock,
  withTimeout,
} from "./sessions";
import { type CompactBudgetReport, compactSnapshot } from "./snapshot-compact";
import { diffSnapshotLines } from "./snapshot-diff";

/**
 * HITP Phase 1 PR 2: the live-frame capture bound (5 s). A live preview
 * frame is disposable — a wedged capture answers screenshot_timeout WITHOUT
 * tainting the session (taintOnTimeout: false), unlike the standalone
 * screenshot paths.
 */
const LIVE_FRAME_TIMEOUT_MS = 5_000;

/**
 * Parse the CSS-pixel dimensions of a JPEG capture from its SOF segment.
 * withScreenshotProtection captures with scale:"css", so one JPEG pixel is
 * one CSS pixel at any devicePixelRatio — the dimensions parsed here are
 * exactly the coordinate space operator-input dispatches in, and they are
 * derived from the protected capture itself (never from a separate viewport
 * read that could disagree with the pixels actually returned). JPEG stores
 * dimensions as uint16, so the results are always integers 1..65535 — the
 * binary live-frame header range (PR 4).
 *
 * Handwritten parsing (AGENTS.md documented exception): JPEG segment
 * framing is a byte-exact external binary format, not DTO-shaped structured
 * input. Returns null on any malformed framing — the caller fails closed.
 */
function jpegDimensions(buf: Buffer): { width: number; height: number } | null {
  // SOI.
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) return null;
  let offset = 2;
  while (offset + 1 < buf.length) {
    if (buf[offset] !== 0xff) return null;
    // Marker code, skipping 0xFF fill bytes.
    let markerIndex = offset + 1;
    while (buf[markerIndex] === 0xff && markerIndex + 1 < buf.length) markerIndex += 1;
    const marker = buf[markerIndex] as number;
    offset = markerIndex + 1;
    // Standalone markers carry no length segment.
    if (
      marker === 0x01 ||
      marker === 0xd8 ||
      marker === 0xd9 ||
      (marker >= 0xd0 && marker <= 0xd7)
    ) {
      continue;
    }
    if (offset + 2 > buf.length) return null;
    const length = buf.readUInt16BE(offset);
    if (length < 2 || offset + length > buf.length) return null;
    // SOF0/1/2/3/5/6/7/9/10/11/13/14/15 (everything 0xC0-0xCF except DHT
    // 0xC4, JPG 0xC8 and DAC 0xCC) carries: precision(1), height(2), width(2).
    const isSof =
      (marker >= 0xc0 && marker <= 0xc3) ||
      (marker >= 0xc5 && marker <= 0xc7) ||
      (marker >= 0xc9 && marker <= 0xcb) ||
      (marker >= 0xcd && marker <= 0xcf);
    if (isSof) {
      if (length < 7) return null;
      const height = buf.readUInt16BE(offset + 3);
      const width = buf.readUInt16BE(offset + 5);
      if (width < 1 || height < 1) return null;
      return { width, height };
    }
    offset += length;
  }
  return null;
}

export interface SessionServiceDeps {
  /** The egress ingress (:9444) — null fails openSession closed. */
  egressIngress: EgressIngress | null;
  /** The session-scoped RAM artifact store — null fails screenshotArtifact closed. */
  artifactStore: ArtifactStore | null;
  /** The persistent profile store — null fails profile-bound opens closed. */
  profileStore: ProfileStore | null;
}

/**
 * 0.9.19: the outcome a navigation start records into the shared pipeline
 * (response status/URL, captured download).
 */
interface NavigationOutcome {
  httpStatus?: number;
  effectiveUrl?: string;
  download?: DownloadArtifactDescriptor;
}

/**
 * 0.9.19: hooks adapting one navigation op (navigate / reload) to the shared
 * runNavigationOp pipeline in session-service.ts.
 */
interface NavigationOpHooks {
  /**
   * The START CALLBACK: performs the actual navigation (page.goto for
   * navigate, page.reload for reload) under its own withTimeout backstop
   * (op-specific timeout code + taint on a wedged backstop) and records the
   * response status/URL and any captured download into `out`. NavigatorError
   * propagates unchanged; raw errors go to `classify`.
   */
  start: (page: Page, out: NavigationOutcome, waiter: DownloadWaiter) => Promise<void>;
  /**
   * Maps a raw (non-NavigatorError) start failure onto the op's structured
   * outcome: either throws the op's coded NavigatorError or records a
   * success-shaped outcome into `out` (navigate's captured error-page and
   * download branches). `captured` is the main-frame response the shared
   * listener recorded before the rejection.
   */
  classify: (
    err: unknown,
    out: NavigationOutcome,
    captured: { status: number; url: string; attachment: boolean } | undefined,
    waiter: DownloadWaiter,
  ) => Promise<void>;
  /** Structured code for the bounded title read (the op's timeout code). */
  timeoutCode: NavigatorErrorCode;
  /**
   * 0.9.19: absolute op-deadline timestamp (epoch ms) capping the opt-in
   * captures to the REMAINING op budget (reload). Absent keeps the standalone
   * capture bounds (navigate).
   */
  captureDeadlineMs?: number;
}

/**
 * One navigator session surface: the registries plus every stateful operation
 * control-api.ts and main.ts need. Constructed once per process (main.ts) or
 * per test (navigator test files) with injected dependencies.
 */
export class SessionService {
  readonly configureBrowserLaunch: (cfg: BrowserLaunchConfig) => void;
  readonly buildBrowserEnv: () => Record<string, string>;
  readonly deleteSavedProfile: (profileId: string) => boolean;
  readonly gcSavedProfiles: (keepProfileIds: readonly string[]) => { removedProfiles: string[] };
  readonly sessionCount: () => number;
  readonly openSession: (input: OpenSessionInput) => Promise<OpenSessionResult>;
  readonly navigate: (
    sessionId: string,
    url: string,
    options?: NavigateOptions,
  ) => Promise<NavigateResult>;
  /** 0.9.19: browser.reload — same result shape and options as navigate. */
  readonly reload: (sessionId: string, options?: NavigateOptions) => Promise<NavigateResult>;
  readonly getCurrentUrl: (sessionId: string) => string;
  readonly listDownloads: (sessionId: string) => DownloadArtifactDescriptor[];
  readonly snapshot: (sessionId: string, options?: SnapshotOptions) => Promise<SnapshotResult>;
  readonly act: (sessionId: string, input: ActInput) => Promise<ActResult>;
  readonly fillSecret: (sessionId: string, input: FillSecretInput) => Promise<FillSecretResult>;
  readonly screenshot: (sessionId: string) => Promise<ScreenshotResult>;
  readonly screenshotArtifact: (sessionId: string) => Promise<ScreenshotArtifactResult>;
  /** HITP Phase 1 PR 2: operator live-view frame capture (dedup + suppression). */
  readonly captureLiveFrame: (sessionId: string, input: LiveFrameDto) => Promise<LiveFrameResult>;
  /** HITP Phase 1 PR 2: raw operator input through the shared input gate. */
  readonly operatorInput: (sessionId: string, input: OperatorInputDto) => Promise<void>;
  /** HITP Phase 1 PR 2: takeover state (recording suppression / stuck-input release). */
  readonly setTakeoverState: (sessionId: string, input: TakeoverStateDto) => Promise<void>;
  readonly closeSession: (
    sessionId: string,
    opts?: { immediateRevoke?: boolean; saveProfile?: boolean },
  ) => Promise<CloseSessionResult>;
  readonly killAll: () => Promise<void>;
  readonly revokeStaleHubSessions: (hubBootId: string) => Promise<number>;
  readonly lookupControlArtifact: (sessionId: string, artifactId: string) => StoredArtifact | null;
  readonly openControlArtifactStream: (
    sessionId: string,
    body: Buffer,
  ) => { stream: ReadableStream<Uint8Array> } | null;
  readonly runEditableContentPhase1: (
    page: Page,
    sessionId: string,
    tier: "clear" | "hide",
    stashes: Map<Frame, JSHandle>,
  ) => Promise<void>;
  readonly assertNoEditableContentPhase: (
    page: Page,
    sessionId: string,
    tier: "clear" | "hide",
  ) => Promise<void>;

  constructor(deps: SessionServiceDeps) {
    // --- Instance-owned registries (moved from sessions.ts module scope) ---
    /** Live sessions by Hub-minted session id. */
    const sessions = new Map<string, Session>();
    /**
     * Closed-session recordings held for the bounded media-retention window
     * (control-API artifact relay + ingress media-only retention).
     */
    const closedRecordings = new Map<string, ClosedRecording>();
    /**
     * Active control-API artifact download streams, tracked per session with
     * the same cap as the ingress media streams so revoke/close destroy them
     * synchronously.
     */
    const controlMediaStreams = new Map<string, Set<ReadableStreamDefaultController<Uint8Array>>>();
    /**
     * In-flight openSession calls by session id, with a per-open cancellation
     * token so killAll/revokeStale cancel late-completing launches instead of
     * orphaning sessions.
     */
    const inFlightOpens = new Map<string, InFlightOpen>();
    // --- Injected runtime dependencies (constructor-injected, no setters) ---
    const egressIngress = deps.egressIngress;
    const artifactStore = deps.artifactStore;
    const profileStore = deps.profileStore;
    // Browser child launch configuration (was module-level in sessions.ts).
    let browserLaunch: BrowserLaunchConfig = {};

    function configureBrowserLaunch(cfg: BrowserLaunchConfig): void {
      browserLaunch = cfg;
    }

    /**
     * The browser child environment — an allowlist scrub of the supervisor
     * env (no control token, no TLS key paths, no supervisor secrets). The
     * allowlist itself is the shared ./browser-env owner (the wrapper guard and
     * the unit test reference the same list). Exported for the unit test; the
     * wrapper additionally refuses to launch if a supervisor secret reaches the
     * child env (fail-closed backstop).
     */
    function buildBrowserEnv(): Record<string, string> {
      const env: Record<string, string> = {};
      for (const key of BROWSER_ENV_ALLOWLIST) {
        const value = process.env[key];
        if (value !== undefined) env[key] = value;
      }
      if (browserLaunch.home !== undefined) env.HOME = browserLaunch.home;
      return env;
    }

    /**
     * Phase 1: revoke a saved profile (Hub-driven cascade / explicit delete).
     * Round-4 finding 3: the revocation is authoritative across a closing
     * commit race — the profile id is tombstoned in the store before the bytes
     * are deleted, and the commit/prepare paths refuse a revoked id. Best-effort
     * — answers false when the store is not configured or the profile is
     * absent. Never throws into the control API.
     */
    function deleteSavedProfile(profileId: string): boolean {
      try {
        const store = profileStore;
        if (store === null) return false;
        // Round-4 finding 3: revocation is authoritative — revokeProfile records
        // the tombstone BEFORE deleting the bytes, so an in-flight close commit
        // is refused in any interleaving (commit-then-delete lets the delete
        // remove the committed bytes; delete-then-commit is refused).
        return store.revokeProfile(profileId);
      } catch {
        return false;
      }
    }

    /**
     * Phase 1: Hub startup orphan GC — delete every saved profile NOT in
     * keepProfileIds and wipe .staging leftovers (crash remnants). Live and
     * in-flight sessions are always protected: their staging dir is the running
     * browser's user_data_dir and their profile must survive GC even when the
     * Hub's keep-list does not name it (Hub restart ordering). Answers an empty
     * removal list when the store is not configured.
     */
    function gcSavedProfiles(keepProfileIds: readonly string[]): { removedProfiles: string[] } {
      try {
        const store = profileStore;
        if (store === null) return { removedProfiles: [] };
        const activeSessionIds = [...sessions.keys(), ...inFlightOpens.keys()];
        const activeProfileIds = new Set<string>();
        for (const session of sessions.values()) {
          if (session.profileId !== null) activeProfileIds.add(session.profileId);
        }
        for (const open of inFlightOpens.values()) {
          if (open.profileId !== null) activeProfileIds.add(open.profileId);
        }
        return store.gc(keepProfileIds, activeSessionIds, [...activeProfileIds]);
      } catch {
        return { removedProfiles: [] };
      }
    }

    function sessionCount(): number {
      return sessions.size;
    }

    function getSession(sessionId: string): Session {
      const session = sessions.get(sessionId);
      if (session === undefined) throw new UnknownSessionError();
      return session;
    }

    /**
     * Capture the finalized recording of a closed session into the ArtifactStore
     * (Phase 1 video). Playwright finalizes the .webm only on context close, so
     * this runs after `context.close()` inside teardownSession. Bounded: the raw
     * file is size-checked against the video cap before reading into RAM, and the
     * raw tmpfs file is wiped in EVERY path (finally). Returns the descriptor,
     * or null when there is nothing to retain (no video, suppressed after a
     * secret fill, over cap, store refusal) — the caller then revokes fully.
     */
    function captureRecording(session: Session, sessionId: string): MediaArtifactDescriptor | null {
      const dir = session.videoDir;
      if (dir === null) return null;
      try {
        // Fail-closed suppression: a session that injected a password while
        // recording never yields a video — a live recording cannot be paused or
        // masked retroactively. The values themselves are never logged.
        if (session.recordingSuppressed || session.injectedPasswords.size > 0) {
          logLine({ event: "session.recording_suppressed", sessionId });
          return null;
        }
        const files = fs.readdirSync(dir).filter((name) => name.endsWith(".webm"));
        if (files.length !== 1) return null;
        const file = join(dir, files[0] as string);
        // Symlink-following / stat-then-read TOCTOU fix: open the file ONCE with
        // O_NOFOLLOW (a symlink fails the open with ELOOP -> discarded), then
        // fstat the OPEN descriptor — the size bounds and the read both apply to
        // the same inode, so the file cannot be swapped or grown between check
        // and read. The read is bounded to st.size + 1 bytes: anything larger
        // means the file grew past the cap mid-read and is discarded.
        const WEBM_MAGIC = Buffer.from([0x1a, 0x45, 0xdf, 0xa3]); // EBML header
        const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
        let data: Buffer = Buffer.alloc(0);
        try {
          const st = fs.fstatSync(fd);
          if (!st.isFile()) return null;
          if (st.size < 1 || st.size > MEDIA_MAX_VIDEO_ARTIFACT_BYTES) {
            logLine({ event: "session.recording_discarded", sessionId, reason: "size" });
            return null;
          }
          const buffer = Buffer.alloc(st.size + 1);
          let total = 0;
          while (total <= st.size) {
            const n = fs.readSync(fd, buffer, total, buffer.length - total, total);
            if (n === 0) break;
            total += n;
          }
          if (total !== st.size) return null; // shrank or grew mid-read — discard
          data = buffer.subarray(0, total);
          // A video/webm artifact must start with the EBML magic bytes.
          if (data.length < WEBM_MAGIC.length || !data.subarray(0, 4).equals(WEBM_MAGIC)) {
            logLine({ event: "session.recording_discarded", sessionId, reason: "not_webm" });
            return null;
          }
        } finally {
          try {
            fs.closeSync(fd);
          } catch {
            // already closed
          }
        }
        const store = artifactStore;
        if (store === null) return null;
        return store.put({
          sessionId,
          exclaveId: session.exclaveId,
          hubBootId: session.hubBootId,
          mimeType: "video/webm",
          data,
        });
      } catch {
        // Store refusal (quota/cap) or IO failure — discard, fail closed.
        return null;
      } finally {
        // The raw recording file never outlives the capture: wiped in every path.
        try {
          fs.rmSync(dir, { recursive: true, force: true });
        } catch {
          // best-effort; the tmpfs is wiped on container teardown regardless
        }
      }
    }

    /**
     * Register a closed-session recording for the bounded media-retention
     * window: the control-API artifact route can serve it (Hub-only relay) and the
     * ingress keeps the session media-only until the window ends (bounded by the
     * grant expiry), when the ingress fully revokes (wipe + tombstone) and the
     * registry entry is dropped.
     */
    function registerClosedRecording(
      session: Session,
      sessionId: string,
      artifact: MediaArtifactDescriptor,
      retentionMs: number,
    ): void {
      // The window is bounded by the retention TTL, the artifact TTL and the grant
      // expiry — all three wipe the recording.
      const expiresAt = Math.min(
        artifact.expiresAt,
        session.grantExpiresAt,
        Date.now() + retentionMs,
      );
      // Bounded registry: evict the oldest entries past the cap. Eviction is a
      // full wipe of the evicted recording — cancel its :9300 streams, delete the
      // stored artifact and revoke its (media-only) ingress session, so no
      // orphan artifact, stream or retention window survives eviction.
      while (closedRecordings.size >= MAX_CLOSED_RECORDINGS) {
        const oldest = closedRecordings.keys().next();
        if (oldest.done === true) break;
        const id = oldest.value;
        const entry = closedRecordings.get(id);
        if (entry !== undefined) {
          clearTimeout(entry.timer);
          closedRecordings.delete(id);
          cancelControlMediaStreams(id);
          artifactStore?.delete(id, entry.artifact.artifactId);
          egressIngress?.revokeSession(id, "media_retention_evicted");
        }
      }
      const timer = setTimeout(
        () => {
          closedRecordings.delete(sessionId);
          cancelControlMediaStreams(sessionId);
          artifactStore?.delete(sessionId, artifact.artifactId);
          egressIngress?.revokeSession(sessionId, "media_retention_expired");
        },
        Math.max(1, expiresAt - Date.now()),
      );
      timer.unref?.();
      closedRecordings.set(sessionId, {
        exclaveId: session.exclaveId,
        hubBootId: session.hubBootId,
        artifact,
        expiresAt,
        timer,
      });
      // Metadata only — never bytes.
      logLine({
        event: "session.recording_stored",
        sessionId,
        artifactId: artifact.artifactId,
        mimeType: artifact.mimeType,
        byteLength: artifact.byteLength,
        expiresAt,
      });
    }

    /** Look up one artifact for the :9300 control API (active session or closed recording). */
    function lookupControlArtifact(sessionId: string, artifactId: string): StoredArtifact | null {
      const store = artifactStore;
      if (store === null) return null;
      const session = sessions.get(sessionId);
      if (session !== undefined) {
        return store.get(sessionId, artifactId, session.exclaveId, session.hubBootId);
      }
      const closed = closedRecordings.get(sessionId);
      if (closed === undefined || closed.artifact.artifactId !== artifactId) return null;
      if (closed.expiresAt <= Date.now()) return null;
      return store.get(sessionId, artifactId, closed.exclaveId, closed.hubBootId);
    }

    /**
     * Open one bounded control-API artifact download stream over `body` (the
     * full artifact or a Range slice — computed by the caller). Returns null when
     * the session's active control-media streams are at the cap (same cap as the
     * ingress media streams). The stream releases its slot when it closes or the
     * client disconnects; teardown cancels outstanding streams explicitly.
     */
    function openControlArtifactStream(
      sessionId: string,
      body: Buffer,
    ): { stream: ReadableStream<Uint8Array> } | null {
      let set = controlMediaStreams.get(sessionId);
      if (set === undefined) {
        set = new Set();
        controlMediaStreams.set(sessionId, set);
      }
      if (set.size >= MAX_ACTIVE_MEDIA_STREAMS_PER_SESSION) return null;
      const CHUNK_BYTES = 64 * 1024;
      let offset = 0;
      let done = false;
      let controller: ReadableStreamDefaultController<Uint8Array> | null = null;
      const release = (): void => {
        if (done) return;
        done = true;
        const current = controlMediaStreams.get(sessionId);
        if (current !== undefined && controller !== null) {
          current.delete(controller);
          if (current.size === 0) controlMediaStreams.delete(sessionId);
        }
      };
      const stream = new ReadableStream<Uint8Array>({
        start(c) {
          controller = c;
          set.add(c);
        },
        pull(c) {
          if (offset >= body.length) {
            c.close();
            release();
            return;
          }
          const end = Math.min(offset + CHUNK_BYTES, body.length);
          c.enqueue(body.subarray(offset, end));
          offset = end;
        },
        cancel() {
          release();
        },
      });
      return { stream };
    }

    /** Cancel every outstanding control-API artifact stream of a session (teardown). */
    function cancelControlMediaStreams(sessionId: string): void {
      const set = controlMediaStreams.get(sessionId);
      if (set === undefined) return;
      for (const controller of set) {
        try {
          controller.error(new Error("session closed"));
        } catch {
          // already settled
        }
      }
      controlMediaStreams.delete(sessionId);
    }

    /**
     * 0.9.22 localStorage (LSNG) regression fix: flush the open pages to
     * about:blank before a persistent-profile save. Firefox keeps the
     * content process's localStorage datastore in memory and flushes it to
     * storage/default/<origin>/ls/data.sqlite on a ~5 s cadence measured
     * from the last WRITE (measured on the pinned camoucat build); a close
     * that kills the browser before that flush lands commits a profile
     * WITHOUT the localStorage data while cookies/IndexedDB (written by the
     * parent process at write time) survive. Navigating every open page to
     * about:blank triggers the document unload (pagehide) and bounds the
     * last possible page-JS write to the unload moment, so the single
     * bounded wait window that follows (measured from this flush's
     * completion) deterministically covers the cadence flush of the final
     * datastore state.
     *
     * Fail-safe by construction: every page navigation is individually
     * bounded and swallowed, the whole flush is bounded in total, and a
     * wedged page / beforeunload dialog can never wedge closeSession — the
     * save simply proceeds without that page's flush. page.close() is
     * deliberately NOT called (Playwright issue #24021): context.close()
     * tears the pages down natively. Runs on the clean normal-save path
     * ONLY (the caller gates it); forced/no-save/taint/revoked paths never
     * flush and keep their base close latency.
     *
     * Returns the flush completion timestamp (the effective unload time
     * the wait window is measured from), or null when there were no pages
     * to flush — in that case no page-JS write is possible and the wait
     * window stays measured from session.lastMutationAt (the round-4
     * idle-aware grace).
     */
    async function flushPagesBeforeProfileSave(
      context: BrowserContext,
      sessionId: string,
      profileId: string,
    ): Promise<number | null> {
      let pages: Page[];
      try {
        pages = context.pages();
      } catch {
        return null; // context already gone — nothing to flush
      }
      if (pages.length === 0) return null;
      logLine({
        event: "session.profile_flush_pages",
        sessionId,
        profileId,
        pageCount: pages.length,
      });
      await withTimeout(
        Promise.all(
          pages.map((page) =>
            Promise.resolve()
              .then(() =>
                page.goto("about:blank", {
                  waitUntil: "commit",
                  timeout: PROFILE_FLUSH_PAGE_GOTO_TIMEOUT_MS,
                }),
              )
              .catch(() => {}),
          ),
        ).then(() => undefined),
        PROFILE_FLUSH_PAGES_TOTAL_TIMEOUT_MS,
        "profile page flush timed out",
        "profile_flush_timeout",
      ).catch(() => {});
      return Date.now();
    }

    /**
     * Teardown shared by closeSession and taintSession. Order matters: the
     * ingress comes FIRST — it kills the READY pool and every active stream the
     * loopback proxy may be waiting on, so the proxy stop and the browser close
     * cannot deadlock on an active CONNECT tunnel. Every await is bounded so a
     * wedged component cannot hang shutdown.
     *
     * Phase 1 video: a recording session (immediateRevoke=false) does NOT wipe the
     * store up front; instead the ingress moves to a bounded media-only
     * retention window (suspendForMediaRetention) and the finalized .webm is
     * captured after context close (Playwright finalizes video only on close) and
     * stored as a `video/webm` artifact. If no recording materializes, the
     * session is revoked fully right away — no retention window. Returns the
     * recording descriptor (null when none) so the close answer can carry it.
     */
    async function teardownSession(
      session: Session,
      sessionId: string,
      reason: string,
      immediateRevoke: boolean,
      saveProfile: boolean,
    ): Promise<{ recording: MediaArtifactDescriptor | null; profileSaved: boolean }> {
      // 0.9.21: drop the RAM-only diff baseline reference for GC at teardown.
      session.lastSnapshotBaseline = null;
      if (session.grantExpiryTimer !== null) {
        clearTimeout(session.grantExpiryTimer);
        session.grantExpiryTimer = null;
      }
      cancelControlMediaStreams(sessionId);
      // Downloads die with the session: cancel every in-flight ingestion and
      // drop the completed-descriptor ring synchronously (the store wipe below
      // kills the bytes; each ingestion's finally deletes the Playwright temp
      // file, and the cancel here stops the stream read).
      for (const download of session.activeDownloads) {
        void download.cancel().catch(() => {});
      }
      session.activeDownloads.clear();
      session.downloads.length = 0;
      const retainMedia = session.recordVideo && !immediateRevoke;
      const retentionMs = closedMediaRetentionMs();
      if (retainMedia) {
        // Old artifacts (screenshots) die at close; the ingress keeps a bounded
        // media-only window so the finalized recording can be fetched afterwards.
        artifactStore?.wipeSession(sessionId);
        egressIngress?.suspendForMediaRetention(sessionId, retentionMs);
      } else {
        // Wipe the session's media artifacts (close / teardown / grant revoke) —
        // no artifact bytes outlive the session.
        artifactStore?.wipeSession(sessionId);
        egressIngress?.revokeSession(sessionId, reason);
      }
      // The clean normal-save path: the ONLY path that commits the staging
      // dir back to the saved profile. The 0.9.22 page flush and the single
      // wait window below run on this path ONLY — forced/no-save/
      // taint/expiry/crash paths and revoked profiles skip both (they never
      // save, and a revoked profile's staging dir is discarded either way),
      // so their base close latency is unchanged.
      const graceStore = profileStore;
      const cleanSavePath =
        saveProfile &&
        session.profileId !== null &&
        session.profileStagingDir !== null &&
        graceStore !== null &&
        !graceStore.isProfileRevoked(session.profileId);
      // 0.9.22: flush the open pages to about:blank BEFORE the proxy stop
      // and the context close (see flushPagesBeforeProfileSave). about:blank
      // needs no network, so running it before the proxy stop cannot
      // deadlock on a tunnel. flushCompletedAt is the effective unload
      // time the single wait window below is measured from (null when no
      // pages were open — no page-JS write is possible then).
      let flushCompletedAt: number | null = null;
      if (cleanSavePath && session.profileId !== null) {
        flushCompletedAt = await flushPagesBeforeProfileSave(
          session.context,
          sessionId,
          session.profileId,
        );
      }
      await withTimeout(
        session.proxy.stop(),
        PROXY_STOP_TIMEOUT_MS,
        "proxy stop timed out",
        "proxy_stop_timeout",
      ).catch(() => {});
      // Round-4 finding 1 (live) + 0.9.22 LSNG fix, MERGED INTO ONE bounded
      // wait window (review must-fix: never two sequential sleeps). Firefox
      // flushes buffered profile storage to the user-data dir on a ~5 s
      // cadence measured from the last WRITE, so on the clean normal-save
      // path ONLY we wait BEFORE closing the context — otherwise the close
      // kills the browser before the pending writes reach the staging dir
      // and the commit would persist a stale tree while answering
      // profileSaved:true. Forced/no-save/taint/expiry/crash paths never
      // wait (they never save), and a revoked profile skips the wait
      // (finding 3: its staging dir is discarded either way).
      //
      // The math — two write sources, one cadence, one window:
      //  - Navigator-op writes are tracked by session.lastMutationAt
      //    (round-4 grace; SpeedUp Phase 2 made the wait idle-aware from
      //    it: only the REMAINING window is slept).
      //  - Page-JS writes (localStorage etc.) are INVISIBLE to
      //    lastMutationAt and can happen until the about:blank unload, so
      //    once pages were flushed the window must be measured from
      //    flushCompletedAt (which is always >= lastMutationAt — the flush
      //    runs at teardown, after every op). With no pages open, no
      //    page-JS write is possible and the origin stays lastMutationAt,
      //    preserving the round-4 idle-aware behavior.
      // A write at time W lands on disk at ~W + 5 s, so waiting until
      // origin + window covers every write at or before the origin. The
      // window is max(profileFlushGraceMs, profilePostUnloadSettleMs) —
      // both 6 s in production (>= the measured ~5 s cadence) — so ONE
      // sleep of at most ~6 s covers both the round-4 grace and the 0.9.22
      // post-unload settle; time already spent in the flush/proxy stop
      // counts toward it (remainingFlushGraceMs).
      // Note (Playwright issue #24021): page.close() is deliberately NOT
      // called before context.close() on persistent contexts — it can
      // disrupt the final profile write sequence; context.close() tears
      // the pages down natively.
      const flushWaitWindowMs = Math.max(profileFlushGraceMs, profilePostUnloadSettleMs);
      if (
        cleanSavePath &&
        session.profileId !== null &&
        graceStore !== null &&
        flushWaitWindowMs > 0
      ) {
        // 0.9.22 review must-fix: re-check revocation IMMEDIATELY BEFORE
        // the wait. cleanSavePath snapshotted the check before the flush
        // (<= 3 s) and the proxy stop; a profile revoked mid-teardown must
        // skip the wait — its staging dir is discarded either way, so
        // sleeping would only add close latency.
        if (!graceStore.isProfileRevoked(session.profileId)) {
          const waitOriginMs =
            flushCompletedAt !== null
              ? Math.max(session.lastMutationAt, flushCompletedAt)
              : session.lastMutationAt;
          const waitMs = remainingFlushGraceMs(waitOriginMs, Date.now(), flushWaitWindowMs);
          if (waitMs > 0) {
            logLine({
              event: "session.profile_flush_grace",
              sessionId,
              profileId: session.profileId,
              graceMs: waitMs,
              windowMs: flushWaitWindowMs,
              waitOrigin: flushCompletedAt !== null ? "page_unload" : "last_mutation",
            });
            await delay(waitMs);
          }
        }
      }
      // Phase 1 persistent profile: the profile is committed ONLY when the
      // context closed cleanly. A close that threw or timed out means the
      // browser may still be alive holding open FDs on the staging dir —
      // committing then would race a live writer (database corruption and a
      // symlink-planting TOCTOU against assertNoSymlinks/rename), so the staging
      // dir is discarded instead (fail closed).
      let contextClosedCleanly = false;
      try {
        await withTimeout(
          session.context.close(),
          CONTEXT_CLOSE_TIMEOUT_MS,
          "context close timed out",
          "context_close_timeout",
        );
        contextClosedCleanly = true;
      } catch (err) {
        logLine({
          event: "session.context_close_failed",
          sessionId,
          reason: err instanceof Error ? err.message : String(err),
        });
      }
      // Phase 1 persistent profile: a clean context close flushed the profile
      // data to the staging dir. A NORMAL close (saveProfile) commits it back to
      // the saved profile (symlink-checked, cache-stripped, atomic same-FS
      // rename inside the store); every forced path (crash/taint/timeout/grant
      // expiry/policy cascade/immediate revoke) discards the staging dir
      // unconditionally — no half-lived browser state outlives the session.
      let profileSaved = false;
      if (session.profileId !== null && session.profileStagingDir !== null) {
        const store = profileStore;
        if (saveProfile && store !== null && contextClosedCleanly) {
          if (store.isProfileRevoked(session.profileId)) {
            // Round-4 finding 3: the Hub revoked this profile while the close
            // was in flight (secret/source/exclave cascade or explicit delete).
            // Refuse the commit — the staging dir is discarded and the close
            // answers profileSaved:false, so deleted bytes are never resurrected
            // in any interleaving (the store's own commit check is the second
            // line of defense behind this one).
            logLine({
              event: "session.profile_save_refused",
              sessionId,
              profileId: session.profileId,
              reason: "profile_revoked",
            });
            store.discardStaging(sessionId);
          } else {
            try {
              // 0.10.9 (T31): commit is async — it accounts the staged tree
              // and the rest of the store with a bounded, event-loop-yielding
              // walk and fails closed (profile_storage_quota_exceeded) before
              // any rename when a byte/inode quota would be exceeded.
              await store.commit(session.profileId, sessionId, {
                browserVersion: store.browserVersion,
                fingerprint: session.profileFingerprint ?? {},
                // 0.9.18: freeze the session's EFFECTIVE egress identity
                // (resolved values only — a fallback open carried none, so
                // nothing is written and the profile adopts live values on
                // its next restore). On a restore these equal the stored
                // values, so every subsequent commit preserves them.
                ...(session.effectiveLocale !== null ? { locale: session.effectiveLocale } : {}),
                ...(session.effectiveTimezone !== null
                  ? { timezone: session.effectiveTimezone }
                  : {}),
              });
              profileSaved = true;
              logLine({ event: "session.profile_saved", sessionId, profileId: session.profileId });
            } catch (err) {
              // Fail closed: a profile that cannot be committed cleanly (symlink
              // planted, IO failure) is never saved — wipe the staging dir so no
              // session state lingers outside the saved-profile layout.
              logLine({
                event: "session.profile_save_failed",
                sessionId,
                profileId: session.profileId,
                reason: err instanceof Error ? err.message : String(err),
              });
              store.discardStaging(sessionId);
            }
          }
        } else {
          if (saveProfile && !contextClosedCleanly) {
            // A normal close whose context close failed: the staging tree may
            // still be written by a live browser — never commit it.
            logLine({
              event: "session.profile_save_skipped",
              sessionId,
              profileId: session.profileId,
              reason: "context_close_failed",
            });
          }
          profileStore?.discardStaging(sessionId);
        }
        session.profileStagingDir = null;
      }
      let recording: MediaArtifactDescriptor | null = null;
      if (retainMedia) {
        recording = captureRecording(session, sessionId);
        if (recording === null) {
          // Nothing to retain — revoke fully now (wipe + tombstone).
          egressIngress?.revokeSession(sessionId, reason);
        } else {
          registerClosedRecording(session, sessionId, recording, retentionMs);
        }
      }
      // Wipe the injected-password set on teardown — the values must not outlive
      // the session in memory any longer than necessary.
      clearInjectedPasswordState(session);
      // Ephemeral sessions have a separate Browser handle to close. A persistent
      // session's browser is null: its context close above already tore down the
      // browser process and camoucore's attached virtual display.
      if (session.browser !== null) {
        await withTimeout(
          session.browser.close(),
          BROWSER_CLOSE_TIMEOUT_MS,
          "browser close timed out",
          "browser_close_timeout",
        ).catch(() => {});
      }
      // Raw recording files must never outlive the session on ANY teardown path:
      // when the recording is not retained (immediate revoke / taint / no video),
      // wipe the per-session video dir unconditionally — captureRecording's own
      // wipe only runs on the retainMedia path.
      if (!retainMedia && session.videoDir !== null) {
        try {
          fs.rmSync(session.videoDir, { recursive: true, force: true });
        } catch {
          // best-effort; the tmpfs is wiped on container teardown regardless
        }
        session.videoDir = null;
      }
      // The per-session downloadsPath dir must not outlive the session either:
      // downloaded files are removed with it on every teardown path (the browser
      // is already closed above, so nothing can still be writing into it).
      // fs.rmSync does not follow a symlink at the final path component, so even
      // a browser-planted symlink there cannot make this delete outside the dir.
      if (session.downloadsDir !== null) {
        try {
          fs.rmSync(session.downloadsDir, { recursive: true, force: true });
        } catch {
          // best-effort; the tmpfs is wiped on container teardown regardless
        }
        session.downloadsDir = null;
      }
      return { recording, profileSaved };
    }

    /**
     * Fail-closed response to an operation that wedged past its backstop
     * timeout. The session is removed from the registry immediately (no new op
     * can start) and torn down asynchronously — a late-completing Playwright
     * call then fails against a dead browser instead of mutating a session the
     * caller already saw fail.
     */
    function taintSession(sessionId: string, reason: string): void {
      const session = sessions.get(sessionId);
      if (session === undefined || session.closed) return;
      session.closed = true;
      sessions.delete(sessionId);
      logLine({ event: "session.tainted", sessionId, reason });
      // A tainted session is destroyed outright — no media-retention window, no
      // profile save (a wedged session's staging dir is wiped, never committed).
      void teardownSession(session, sessionId, reason, true, false).catch(() => {});
    }

    /**
     * Arm the grant-expiry close timer. Re-arms safely past the 2^31-1 ms
     * setTimeout overflow limit: a very long TTL schedules at most
     * MAX_TIMER_DELAY_MS ahead and re-checks the remaining time each time the
     * timer fires. Every
     * re-arm stores the new handle on the session so teardown can clear it. At
     * expiry the session closes itself — ingress revoke first, then
     * proxy/context/browser.
     */
    function scheduleGrantExpiry(session: Session, sessionId: string): void {
      const arm = (): void => {
        const remaining = session.grantExpiresAt - Date.now();
        if (remaining <= 0) {
          session.grantExpiryTimer = null;
          logLine({ event: "session.grant_expired", sessionId });
          // Grant expiry is the hard lifetime bound — revoke fully, no retention.
          void closeSession(sessionId, { immediateRevoke: true }).catch(() => {});
          return;
        }
        session.grantExpiryTimer = setTimeout(
          () => {
            session.grantExpiryTimer = null;
            arm();
          },
          Math.min(remaining, MAX_TIMER_DELAY_MS),
        );
        session.grantExpiryTimer.unref?.();
      };
      arm();
    }

    async function openSession(input: OpenSessionInput): Promise<OpenSessionResult> {
      // Guard the check-then-act race: two concurrent openSession calls for the
      // same sessionId must not both pass the `sessions.has` check and leak the
      // first browser. The in-flight map closes the window between the check and
      // the `sessions.set` at the end of the launch.
      if (sessions.has(input.sessionId) || inFlightOpens.has(input.sessionId)) {
        throw new NavigatorError("duplicate session");
      }

      // Fail-closed on an already-expired grant: refuse before registering
      // anything with the ingress or launching a browser.
      if (input.grantExpiresAt <= Date.now()) {
        throw new NavigatorError("session grant expired", "grant_expired");
      }

      // Phase 1 recordVideo: fail FAST on a missing pinned ffmpeg binary, before
      // registering with the ingress or spending up to 120s launching a browser.
      // (Playwright would otherwise throw an uncaught exception in a page-attach
      // handler and kill the whole supervisor.)
      if (input.recordVideo === true && !ffmpegAvailable()) {
        throw new NavigatorError(
          "video recording unavailable: the pinned ffmpeg binary is missing",
          "record_video_unavailable",
        );
      }

      // Phase 1 persistent profile: fail FAST when a profile was requested but
      // no profile volume is configured (NAVIGATOR_PROFILES_DIR unset) — before
      // registering with the ingress or spending up to 120s launching a browser.
      if (input.profileId !== undefined && profileStore === null) {
        throw new NavigatorError(
          "profile storage is not configured on this navigator",
          "profile_storage_disabled",
        );
      }

      const ingress = egressIngress;
      if (ingress === null) {
        throw new NavigatorError("egress ingress not configured", "ingress_not_configured");
      }

      // Per-open cancellation token. killAll and revokeStaleHubSessions set
      // cancelled=true on every in-flight open; the open checks its own token
      // after each await and tears down instead of registering an orphan session.
      const inFlight: InFlightOpen = {
        cancelled: false,
        hubBootId: input.hubBootId,
        promise: Promise.resolve({}),
        profileId: null,
      };
      inFlightOpens.set(input.sessionId, inFlight);

      // Egress state created before the launch; every failure path below tears
      // it down so a failed open never leaks a proxy listener or an ingress
      // session registration.
      let proxy: ConnectProxyHandle | null = null;
      let ingressRegistered = false;
      const tearDownEgress = (): void => {
        if (proxy !== null) {
          void proxy.stop().catch(() => {});
          proxy = null;
        }
        if (ingressRegistered) {
          ingress.revokeSession(input.sessionId, "session open failed");
          ingressRegistered = false;
        }
      };

      const doOpen = async (): Promise<OpenSessionResult> => {
        // Phase 1 opt-in recording: a per-session video dir on the tmpfs
        // (compose /tmp overlay — bounded, never the read-only rootfs), passed
        // to Playwright's recordVideo with a bounded resolution so the .webm
        // bitrate stays bounded for the whole session. Default OFF: without
        // recordVideo no dir is created and newContext is called exactly as
        // before. Created BEFORE the launch (a persistent context takes
        // recordVideo as a LAUNCH option); every failure path drops it.
        const recordVideo = input.recordVideo === true;
        let videoDir: string | null = null;
        const dropVideoDir = (): void => {
          if (videoDir === null) return;
          try {
            fs.rmSync(videoDir, { recursive: true, force: true });
          } catch {
            // best-effort; tmpfs is wiped on teardown regardless
          }
          videoDir = null;
        };
        if (recordVideo) {
          // (The ffmpeg pre-check already ran at the top of openSession; this
          // is the second line of defense in case the binary vanished between
          // the check and here — fail the open, never crash the supervisor.)
          if (!ffmpegAvailable()) {
            throw new NavigatorError(
              "video recording unavailable: the pinned ffmpeg binary is missing",
              "record_video_unavailable",
            );
          }
          videoDir = fs.mkdtempSync(join(videoDirBase(), "muzzle-video-"));
        }
        // File downloads: a per-session downloadsPath dir (see
        // createDownloadsDir for why Playwright's default artifacts dir does not
        // work under the uid split). Created BEFORE the launch (it is a launch
        // option for both ephemeral and persistent contexts); every failure path
        // drops it, and teardownSession removes it once the session owns it.
        let downloadsDir: string | null = null;
        const dropDownloadsDir = (): void => {
          if (downloadsDir === null) return;
          try {
            fs.rmSync(downloadsDir, { recursive: true, force: true });
          } catch {
            // best-effort; tmpfs is wiped on teardown regardless
          }
          downloadsDir = null;
        };
        const downloadsPath = createDownloadsDir();
        downloadsDir = downloadsPath;
        // Phase 1 persistent profile staging state. Prepared below before the
        // launch (the staging dir is the persistent context's user_data_dir);
        // every failure path discards it, and ownership moves into the session
        // record once the session registers.
        let preparedProfile: PreparedProfile | null = null;
        /** The prepare() status, captured before ownership moves to the session. */
        let profileStatus: BrowserProfileStatus | null = null;
        /**
         * 0.9.18 egress identity: the EFFECTIVE locale/timezone, resolved
         * after prepare() (a restored profile's frozen values win over the
         * incoming per-open ones) and carried into the session record so
         * every later commit re-writes them. Declared here (doOpen scope)
         * because the launch options and the session record live in
         * different try blocks.
         */
        let effectiveLocale: string | undefined;
        let effectiveTimezone: string | undefined;
        const dropStaging = (): void => {
          if (preparedProfile === null) return;
          profileStore?.discardStaging(input.sessionId);
          preparedProfile = null;
          inFlight.profileId = null;
        };
        /**
         * The raw launch handle. camoucore returns a Browser for an ephemeral
         * launch but the persistent BrowserContext DIRECTLY for
         * persistent_context: true — both expose close() (the persistent
         * context's close also tears down the browser process and the attached
         * virtual display), so every failure path closes whatever was launched.
         */
        let launched: Browser | BrowserContext | null = null;
        /** The Browser handle — set only for ephemeral launches (see Session). */
        let browser: Browser | null = null;
        /** The session's context — the launch handle itself when persistent. */
        let context: BrowserContext | null = null;
        /**
         * Close whatever the launch produced, exactly once per object. A
         * persistent session's context IS the launch handle (its close tears
         * down the browser process and the attached Xvfb), so it must not be
         * closed twice via two different references.
         */
        const closeBrowserObjects = async (): Promise<void> => {
          if (context !== null) {
            // Persistent: the context IS the launch handle — one close tears
            // down browser + Xvfb. Ephemeral: context and browser are distinct
            // objects and both are closed (as before).
            await context.close().catch(() => {});
          } else if (launched !== null && launched !== browser) {
            // No context yet: close the raw handle (for an ephemeral launch
            // launched === browser, closed in the next branch instead).
            await launched.close().catch(() => {});
          }
          if (browser !== null) {
            await browser.close().catch(() => {});
          }
        };
        try {
          // Register the session with the egress ingress first: the exclave can
          // only authenticate phase-1 READY requests for sessions the Hub
          // registered here.
          ingress.registerSession({
            sessionId: input.sessionId,
            exclaveId: input.exclaveId,
            token: input.token,
            grantExpiresAt: input.grantExpiresAt,
            hubBootId: input.hubBootId,
          });
          ingressRegistered = true;

          // Per-session loopback CONNECT proxy with random Basic credentials.
          // The credentials never leave this process: they go straight into the
          // Camoucat launch options, and the proxy port is loopback-only.
          const proxyUsername = `u_${randomBytes(16).toString("hex")}`;
          const proxyPassword = randomBytes(32).toString("hex");
          proxy = await serveConnectProxy({
            username: proxyUsername,
            password: proxyPassword,
            openStream: (host, port, signal) =>
              ingress.openStream(input.sessionId, host, port, signal),
            openTimeoutMs: OPEN_TIMEOUT_MS,
            // Tag every proxy log line with the session id (never credentials).
            log: (fields) => logLine({ ...fields, sessionId: input.sessionId }),
          });

          // Cancellation check BEFORE the (up to 120s) launch — a close that
          // arrived while the proxy was starting (the Hub best-effort closes on
          // any open failure/timeout) tears down here instead of launching a
          // browser that could only be torn down afterwards.
          if (inFlight.cancelled) {
            tearDownEgress();
            throw new NavigatorError("session cancelled during open");
          }

          // geoip is explicitly false: auto-geoip would CONNECT to external
          // ip-echo services through the session proxy — egress the browser
          // session never needs (and the exclave dialer would have to police).
          // Bounded launch timeout — a wedged Camoucat launch must not hang the
          // control API forever. The child environment is scrubbed to an
          // allowlist (no control token, no TLS paths, no supervisor secrets)
          // and, when configured, the executable is the uid-split wrapper
          // instead of the raw binary.
          //
          // headless: "virtual" (camoucore Headless type): the launcher starts a
          // per-session Xvfb IN THIS process (the supervisor, uid 1000 — not via
          // the uid-split wrapper) via virtdisplay.js (`which Xvfb`, spawned
          // under `setpriv --pdeathsig TERM`, display number picked atomically
          // with -displayfd), then launches the browser HEADED on that display.
          // The launcher itself sets DISPLAY/GDK_BACKEND/MOZ_ENABLE_WAYLAND in
          // the scrubbed child env, so the allowlist above needs no DISPLAY
          // entry; the browser uid (1001) reaches the display over the
          // world-writable X socket (Xvfb runs -ac -nolisten tcp). Teardown is
          // the launcher's own: browser.close() is wrapped to kill Xvfb (plus a
          // "disconnected" listener and kill on launch-failure paths), and
          // pdeathsig kills Xvfb if this process dies — every close/taint/
          // expiry/cancel path below goes through browser.close().
          //
          // humanize (camoucore HumanizeSetting): myuri human-like mouse
          // paths/clicks/typing/scroll on every input channel, applied
          // driver-side by the launcher, with the tuned SpeedUp Phase 1 settings
          // (HUMANIZE_SETTINGS above). Challenge pages (Cloudflare Turnstile
          // etc.) score synthetic instant input; humanized input is what lets
          // the agent click "Verify you are human" itself in the same session.
          // The headed virtual display above is what makes the humanized mouse
          // path real. Verified against the pinned camoucore 0.8.3: aria-ref
          // click/fill/type/press all work with humanize enabled.
          //
          // disable_coop: true (ticket
          // bafyreihrlhmorda3xygnzgdpsgmtzyuv2xewobvrp62z6mhjoheqfjkt74, Camoucat
          // issue #150): with the default Cross-Origin-Opener-Policy, the
          // Cloudflare Turnstile widget runs in a cross-origin/OOPIF iframe and
          // synthetic mouse clicks dispatched into it never activate the
          // checkbox (humanized mouse movement alone is not enough). Camoucat's
          // disable_coop sets browser.tabs.remote.useCrossOriginOpenerPolicy=false
          // so the widget iframe stays in the same process group and the real
          // click_at at the checkbox center passes — verified end-to-end on
          // rutracker.org: after click + navigate to login.php the challenge
          // cleared and the real login form appeared. Trade-off: camoucore warns
          // that disabling COOP can potentially be detected by sophisticated WAFs
          // (a fingerprinting signal); it is a deliberate, required trade-off for
          // interactive Turnstile checkbox clicks. i_know_what_im_doing: true
          // (already set below) is what suppresses that leak warning.
          // Phase 1 persistent profile: stage the saved profile (or a fresh
          // dir) into .staging/<sessionId> BEFORE the launch — the staging dir
          // becomes the persistent context's user_data_dir. A corrupt or
          // version-mismatched saved profile fails the open closed with
          // profile_unrestorable (the Hub surfaces it to the agent).
          if (input.profileId !== undefined) {
            const store = profileStore;
            if (store === null) {
              // Re-checked here (the top-of-openSession check ran before any
              // await): fail closed, never launch an ephemeral browser for a
              // profile-bound open.
              throw new NavigatorError(
                "profile storage is not configured on this navigator",
                "profile_storage_disabled",
              );
            }
            try {
              preparedProfile = store.prepare(input.profileId, input.sessionId);
              profileStatus = preparedProfile.status;
              // Protect the profile from a Hub-driven GC while this open is
              // in flight (gcSavedProfiles reads inFlightOpens).
              inFlight.profileId = input.profileId;
            } catch (err) {
              if (err instanceof ProfileStoreError) {
                throw new NavigatorError(err.message, err.code);
              }
              throw new NavigatorError("profile staging failed", "profile_io");
            }
          }
          // 0.9.18 egress identity: resolve the EFFECTIVE locale/timezone
          // for this session. Restore precedence: a restored persistent
          // profile's frozen meta.json values win over the incoming per-open
          // values (the profile keeps one coherent identity — frozen UA /
          // screen must not flap with a changed egress region); a created
          // profile or an ephemeral session uses the incoming live values;
          // absent incoming values (exclave fallback) mean the Camoucat
          // geoip:false defaults apply and NOTHING is frozen into the
          // profile (a profile created during an outage adopts the resolved
          // values on its next restore and freezes them at that commit).
          effectiveLocale = preparedProfile?.locale ?? input.locale;
          effectiveTimezone = preparedProfile?.timezone ?? input.timezone;
          const launch = browserLaunch.launcher ?? Camoucat;
          const launchPromise = launch({
            headless: "virtual",
            humanize: HUMANIZE_SETTINGS,
            proxy: {
              server: `http://127.0.0.1:${proxy.port}`,
              username: proxyUsername,
              password: proxyPassword,
            },
            geoip: false,
            // Host-consistent identity OS: camoucore's default os draw on a
            // Linux host includes Windows identities, and a controlled A/B
            // (minik, Camoucat 0.5.12, bundled UBO excluded) showed 5/5
            // Windows fingerprints failed the Cloudflare Turnstile login
            // challenge (403, no login form) while 4/4 Linux fingerprints
            // passed (403 -> 200, login form) — the OS/platform identity is
            // the discriminator, not GPU or locale. Pinning os to the host
            // OS keeps ephemeral sessions (no custom fingerprint) generating
            // a host-consistent identity; camoucore ignores os when a custom
            // fingerprint is supplied, and persistent profiles are created/
            // migrated host-consistent by ProfileStore.prepare() instead.
            os: detectHostOs(),
            block_webrtc: true,
            disable_coop: true,
            // Camoucat bundles uBlock Origin as a default addon unless
            // excluded, and the bundled UBO breaks the Cloudflare Turnstile
            // login challenge (rutracker.org/forum/login.php looped on the
            // 403 challenge page in production; the login form never
            // appeared). Verified by a controlled A/B on that host
            // (Camoucat 0.5.12, identical fingerprint/viewport): the
            // baseline options stayed at 403 in 2/2 runs, the same options
            // plus exclude_addons: ["UBO"] went 403 -> 200 and rendered the
            // login form within ~6 s in 2/2 runs. This rides the single
            // launch call below, so it applies to ephemeral and
            // persistent-profile launches alike — keep it explicit.
            exclude_addons: EXCLUDED_DEFAULT_ADDONS,
            i_know_what_im_doing: true,
            env: buildBrowserEnv(),
            // File downloads: the per-session downloadsPath dir (see
            // createDownloadsDir). Camoucat forwards it through to
            // playwright-core's launch options, which honor downloadsPath.
            downloadsPath,
            // 0.9.18 egress identity: explicit per-session locale/timezone
            // win cleanly over anything the persisted fingerprint carries
            // (camoucore applies the explicit locale AFTER the fingerprint
            // merge). Absent both -> the geoip:false en-US/UTC defaults.
            ...(effectiveLocale !== undefined ? { locale: effectiveLocale } : {}),
            ...(effectiveTimezone !== undefined ? { config: { timezone: effectiveTimezone } } : {}),
            ...(browserLaunch.executablePath !== undefined
              ? { executable_path: browserLaunch.executablePath }
              : {}),
            // Phase 1 persistent profile: launch a PERSISTENT context rooted at
            // the staging dir with the profile's persisted fingerprint. The
            // recordVideo and ignoreHTTPSErrors options ride the launch options
            // here (Playwright takes them as launch options for persistent
            // contexts — newContext is never called on this path).
            ...(preparedProfile !== null
              ? {
                  persistent_context: true,
                  user_data_dir: preparedProfile.stagingDir,
                  fingerprint: preparedProfile.fingerprint,
                  ignoreHTTPSErrors: input.ignoreHTTPSErrors === true,
                  ...(videoDir !== null
                    ? { recordVideo: { dir: videoDir, size: RECORD_VIDEO_SIZE } }
                    : {}),
                }
              : {}),
          });
          // A launch that completes AFTER the timeout fired must not leak a
          // live browser — close it the moment it resolves. Both handle shapes
          // (Browser / persistent BrowserContext) expose close().
          let launchTimedOut = false;
          void launchPromise.then(
            (lateHandle) => {
              if (launchTimedOut) void lateHandle.close().catch(() => {});
            },
            () => {},
          );
          launched = await withTimeout(
            launchPromise,
            LAUNCH_TIMEOUT_MS,
            "browser launch timed out",
            "launch_timeout",
            () => {
              launchTimedOut = true;
            },
          );
        } catch (err) {
          tearDownEgress();
          dropVideoDir();
          dropDownloadsDir();
          dropStaging();
          // Launch errors can echo proxy and host details; never surface them raw.
          if (err instanceof NavigatorError) throw err;
          // Round-5 finding 3: a RESTORED-profile launch failure (e.g. a corrupt
          // Firefox SQLite DB inside the saved profile) is a profile_unrestorable
          // — the agent must be able to distinguish a corrupt saved profile from
          // a transient/systemic navigator failure. A brand-new created profile
          // failure is systemic and gets launch_failed (the Hub rolls the empty
          // row back, so telling the agent to delete a saved profile would be
          // wrong). profileStatus is captured from prepare() and is NOT cleared by
          // dropStaging() above.
          if (profileStatus === "restored") {
            throw new NavigatorError("browser launch failed", "profile_unrestorable");
          }
          throw new NavigatorError("browser launch failed", "launch_failed");
        }

        // Check cancellation after the launch completes. If killAll (or a
        // Hub-driven close) fired during the (up to 120s) launch, tear down
        // instead of registering.
        if (inFlight.cancelled) {
          tearDownEgress();
          await launched.close().catch(() => {});
          dropVideoDir();
          dropDownloadsDir();
          dropStaging();
          throw new NavigatorError("session cancelled during open");
        }
        // Grant expiry is fail-closed at every checkpoint: an expired grant must
        // never register a live browser session, even if the launch outlived it.
        if (input.grantExpiresAt <= Date.now()) {
          tearDownEgress();
          await launched.close().catch(() => {});
          dropVideoDir();
          dropDownloadsDir();
          dropStaging();
          throw new NavigatorError("session grant expired", "grant_expired");
        }

        try {
          // Context/page creation is bounded: a wedged newContext/newPage must
          // not hang openSession (and with it the control API request) forever.
          // A persistent-profile session SKIPS newContext entirely: camoucore
          // returns the persistent BrowserContext DIRECTLY from the launch (it
          // owns the browser process; its close() tears down browser + Xvfb).
          // Fail closed when the handle has the wrong shape — never silently
          // fall back to an ephemeral context for a profile-bound open.
          if (preparedProfile !== null) {
            // A Browser exposes newContext; a BrowserContext does not. The
            // persistent launch must have returned the context itself.
            if (typeof (launched as Browser).newContext === "function") {
              throw new NavigatorError("persistent context unavailable", "profile_unrestorable");
            }
            context = launched as BrowserContext;
          } else {
            if (typeof (launched as Browser).newContext !== "function") {
              // An ephemeral open must have received a Browser, not a context.
              throw new NavigatorError("browser launch returned an unexpected handle");
            }
            browser = launched as Browser;
            context = await withTimeout(
              browser.newContext({
                ignoreHTTPSErrors: input.ignoreHTTPSErrors === true,
                ...(videoDir !== null
                  ? { recordVideo: { dir: videoDir, size: RECORD_VIDEO_SIZE } }
                  : {}),
              }),
              CONTEXT_CREATE_TIMEOUT_MS,
              "browser context creation timed out",
              "context_create_timeout",
            );
          }
          // A persistent context opens with its initial page already present;
          // ephemeral sessions create one exactly as before.
          const existingPage = preparedProfile !== null ? context.pages()[0] : undefined;
          const page = await withTimeout(
            existingPage !== undefined ? Promise.resolve(existingPage) : context.newPage(),
            CONTEXT_CREATE_TIMEOUT_MS,
            "page creation timed out",
            "page_create_timeout",
          );
          // Second cancellation check after context/page creation.
          if (inFlight.cancelled) {
            tearDownEgress();
            await closeBrowserObjects();
            dropVideoDir();
            dropDownloadsDir();
            dropStaging();
            throw new NavigatorError("session cancelled during open");
          }
          if (input.grantExpiresAt <= Date.now()) {
            tearDownEgress();
            await closeBrowserObjects();
            dropVideoDir();
            dropDownloadsDir();
            dropStaging();
            throw new NavigatorError("session grant expired", "grant_expired");
          }
          // grantExpiresAt bounds the session lifetime (no renewal). At expiry
          // the navigator session closes itself — ingress revoke first (READY
          // pool + active streams die), then proxy/context/browser.
          const session: Session = {
            sessionId: input.sessionId,
            browser,
            context,
            page,
            proxy: proxy as ConnectProxyHandle,
            exclaveId: input.exclaveId,
            hubBootId: input.hubBootId,
            grantExpiresAt: input.grantExpiresAt,
            // Absent maxResultBytes means local development with no Hub in
            // the path (no wire cap to protect); the Hub always passes its
            // browserMaxResultBytes() derivation (~256 KiB).
            maxResultBytes: input.maxResultBytes ?? LOCAL_DEV_MAX_RESULT_BYTES,
            autoScreenshot: input.autoScreenshot ?? "off",
            lastScreenshotSha256: null,
            lastSnapshotBaseline: null,
            grantExpiryTimer: null,
            lock: Promise.resolve(),
            closed: false,
            injectedPasswords: new Set<string>(),
            passwordLoadCount: 0,
            passwordPage: null,
            injectedUrlScope: null,
            popupQueue: [],
            actInProgress: false,
            popupGraceUntil: 0,
            lastMutationAt: Date.now(),
            dialogCount: 0,
            downloads: [],
            activeDownloads: new Set<Download>(),
            downloadWaiters: new Set<DownloadWaiter>(),
            recordVideo,
            videoDir,
            downloadsDir,
            recordingSuppressed: false,
            profileId: preparedProfile !== null ? (input.profileId as string) : null,
            profileStagingDir: preparedProfile !== null ? preparedProfile.stagingDir : null,
            profileFingerprint: preparedProfile !== null ? preparedProfile.fingerprint : null,
            // 0.9.18: the effective egress identity, carried so every later
            // profile commit re-writes it (repeat closes never erase it).
            effectiveLocale: effectiveLocale ?? null,
            effectiveTimezone: effectiveTimezone ?? null,
            // HITP Phase 1: the shared low-level input gate state (held
            // modifiers/mouse buttons) starts empty and dies with the session.
            inputGate: createInputGateState(),
          };
          sessions.set(input.sessionId, session);
          // Ownership of the staging dir moves into the session record HERE:
          // any later failure must not wipe the live session's user_data_dir.
          preparedProfile = null;
          // Document-start init scripts (0.10.9 T19b + ticket T1): installed
          // during session open, before the session's first navigation, so
          // every document the session commits runs them BEFORE any page
          // script in every frame (Playwright's addInitScript guarantee).
          // - installNativeIntrinsics captures the native intrinsic
          //   references (DOM accessors, String/Object/Reflect functions,
          //   getComputedStyle, …) into a frozen, non-configurable vault that
          //   the in-page assertion ops (reveal scan, editable content,
          //   challenge detection, fill-target probe) read through — page JS
          //   that tampers with globals/prototypes AFTER load cannot blind
          //   them. Juggler exposes no isolated world, so this is
          //   intrinsic-capture hardening, not realm isolation; the honest
          //   residual threat model lives in native-intrinsics.ts.
          // - installClosedShadowRegistry records closed shadow roots for
          //   the reveal scan.
          // Both are best-effort — a failure leaves the vault/registry absent
          // and the ops fall back to their direct-read baseline (documented)
          // rather than bricking every session open. Boundary: a
          // persistent-profile initial page whose document committed BEFORE
          // this installation has no vault until its next navigation. The
          // typeof guard exists for the fake-launcher test seam (a real
          // BrowserContext always has it).
          if (typeof context.addInitScript === "function") {
            try {
              await context.addInitScript(installNativeIntrinsics);
            } catch {
              logLine({
                event: "session.native_intrinsics_failed",
                sessionId: input.sessionId,
              });
            }
            try {
              await context.addInitScript(installClosedShadowRegistry);
            } catch {
              logLine({
                event: "session.closed_shadow_registry_failed",
                sessionId: input.sessionId,
              });
            }
          }
          // Popup classification (ticket T12): a popup opened while an act
          // action runs — or within the non-blocking post-action grace window
          // (SpeedUp Phase 1, session.popupGraceUntil) — is queued for adoption
          // (the session follows it on the next op); a popup opened spontaneously
          // outside both windows is closed immediately so tabs cannot accumulate
          // unreachable in the context. The typeof guard exists for the
          // fake-launcher test seam.
          if (typeof context.on === "function") {
            context.on("page", (newPage: Page) => {
              if (session.actInProgress || Date.now() < session.popupGraceUntil) {
                session.popupQueue.push(newPage);
                attachPageGuards(session, newPage);
              } else {
                void newPage.close().catch(() => {});
              }
            });
          }
          attachPageGuards(session, page);
          scheduleGrantExpiry(session, input.sessionId);
          proxy = null; // ownership moved into the session record
          ingressRegistered = false; // ownership moved into the session record
        } catch (err) {
          tearDownEgress();
          // Every failure path closes what the launch produced — including
          // NavigatorError rethrows (a bounded await that timed out must not
          // leak a live browser). close() is idempotent; the explicit closes at
          // the cancellation/expiry checkpoints above are absorbed here.
          await closeBrowserObjects();
          dropVideoDir();
          dropDownloadsDir();
          dropStaging();
          if (err instanceof NavigatorError) throw err;
          // Round-5 finding 3: same classification as the launch catch — a
          // RESTORED profile's setup failure is profile_unrestorable, while a
          // created/non-profile setup failure gets the stable setup_failed code.
          // profileStatus survives dropStaging() above.
          if (profileStatus === "restored") {
            throw new NavigatorError("session setup failed", "profile_unrestorable");
          }
          throw new NavigatorError("session setup failed", "setup_failed");
        }
        logLine({
          event: "session.open",
          sessionId: input.sessionId,
          ...(input.profileId !== undefined ? { profileId: input.profileId } : {}),
        });
        return profileStatus !== null ? { profileStatus } : {};
      };

      inFlight.promise = doOpen();
      try {
        return await inFlight.promise;
      } catch (err) {
        // R09 diagnostics: log every session open failure with its stable
        // NavigatorError code so profile_unrestorable (and any other open
        // failure) is diagnosable from logs. Metadata only — the message is
        // sanitized by construction (NavigatorError), never raw engine strings.
        logLine({
          event: "session.open_failed",
          sessionId: input.sessionId,
          ...(input.profileId !== undefined ? { profileId: input.profileId } : {}),
          code: err instanceof NavigatorError ? (err.code ?? "unknown") : "internal",
        });
        throw err;
      } finally {
        inFlightOpens.delete(input.sessionId);
      }
    }

    /**
     * The shared navigate/reload pipeline (0.9.19): everything around the
     * START CALLBACK — popup adoption, the main-frame response listener, the
     * per-op download waiter, the bounded title read, challenge detection,
     * the injected-password reconcile, the mutation timestamp and the opt-in
     * snapshot/screenshot captures. The caller owns the session lock.
     * navigate keeps its exact current behavior and error codes through its
     * hooks; reload (0.9.19) supplies its own start callback and error
     * classification.
     */
    async function runNavigationOp(
      session: Session,
      sessionId: string,
      options: NavigateOptions,
      hooks: NavigationOpHooks,
    ): Promise<NavigateResult> {
      if (session.closed) throw new UnknownSessionError();
      // Follow a popup a previous action opened (ticket T12).
      await adoptPendingPopup(session);
      // 0.9.21: clear the diff baseline BEFORE the navigation/reload runs —
      // even a failed or timed-out navigation must not leave a stale
      // baseline that a later diff could compare against.
      session.lastSnapshotBaseline = null;
      const { page } = session;
      const out: NavigationOutcome = {};
      // Round-5 finding 9 follow-up: Firefox can reject the navigation with
      // NS_ERROR_NET_EMPTY_RESPONSE (and Chromium with
      // net::ERR_HTTP_RESPONSE_CODE_FAILURE) for a 4xx/5xx response whose body
      // is empty, even though the response WAS received and the browser renders
      // its error page. The response event fired before the rejection carries
      // the real HTTP status and URL, so listen for the main-frame navigation
      // response and treat that exact shape as a successful error-page
      // navigation instead of flattening it to generic navigator_error. The
      // listener also records (best-effort) whether the captured response is
      // an attachment, for the 4xx/5xx attachment case handled by the
      // caller's classify hook.
      let capturedNavigation: { status: number; url: string; attachment: boolean } | undefined;
      const onResponse = (response: Response): void => {
        try {
          if (!response.request().isNavigationRequest()) return;
          if (response.frame() !== page.mainFrame()) return;
          // Own try/catch around the header read: a headers() failure must not
          // lose the status/URL capture or fail the navigation.
          let attachment = false;
          try {
            const cd = response.headers()["content-disposition"];
            // Anchored disposition-type match: a filename merely CONTAINING
            // "attachment" (e.g. inline; filename="myattachment.txt") must not
            // flag the response as an attachment.
            attachment = typeof cd === "string" && /^\s*attachment\b/i.test(cd);
          } catch {
            // Best-effort header read - never let it fail navigation.
          }
          capturedNavigation = { status: response.status(), url: response.url(), attachment };
        } catch {
          // Best-effort listener — never let a status read fail navigation.
        }
      };
      // Arm the per-op download waiter BEFORE the start: a navigation whose
      // response is a file download rejects the start call ("Download is
      // starting") and is treated as a SUCCESSFUL navigation carrying the
      // descriptor.
      const downloadWaiter = armDownloadWaiter(session);
      page.on?.("response", onResponse);
      try {
        await hooks.start(page, out, downloadWaiter);
      } catch (err) {
        // Structured failures are NEVER swallowed by the captured-response
        // handling below: a NavigatorError (timeout, taint, download failure)
        // keeps its own code and the proxy-forbidden egress refusal keeps its
        // structured not_allowed mapping, even when a main-frame response was
        // captured before the rejection.
        if (err instanceof NavigatorError) throw err;
        await hooks.classify(err, out, capturedNavigation, downloadWaiter);
      } finally {
        page.off?.("response", onResponse);
        disarmDownloadWaiter(session, downloadWaiter);
      }
      // The title read is bounded too — a wedged title() must not hang the
      // session lock (and with it every queued op and closeSession).
      const title = await withTimeout(
        page.title(),
        PAGE_META_TIMEOUT_MS,
        "page title read timed out",
        hooks.timeoutCode,
        () => taintSession(sessionId, "title read timeout"),
      );
      // Challenge state of the final page, so an interstitial is surfaced as
      // an explicit state instead of looking like a failed navigation.
      const challenge = await detectChallenge(page, PAGE_META_TIMEOUT_MS);
      // A completed navigation may have loaded a new document — drop any
      // injected passwords from the previous document (hash-only navigations
      // keep the same document and fire no 'load' event, so they do not
      // clear — 0.10.4 T1 host-side detection).
      await reconcileInjectedPasswords(session);
      // SpeedUp Phase 2: a completed navigation is profile-mutating activity
      // (cookies/storage may have been written) — it starts the flush-grace
      // idle clock for the close path.
      session.lastMutationAt = Date.now();
      const result: NavigateResult = {
        url: out.effectiveUrl ?? page.url(),
        title,
        challenge,
        ...(out.httpStatus !== undefined ? { httpStatus: out.httpStatus } : {}),
        ...(out.download !== undefined ? { download: out.download } : {}),
      };
      // Post-op captures: included snapshot first, then the inline
      // screenshot — the ordering contract lives in attachPostOpCaptures.
      await attachPostOpCaptures(session, sessionId, result, {
        includeSnapshot: options.includeSnapshot,
        snapshotMode: options.snapshotMode,
        includeScreenshot: options.includeScreenshot,
        deadlineMs: hooks.captureDeadlineMs,
      });
      return result;
    }

    async function navigate(
      sessionId: string,
      url: string,
      options: NavigateOptions = {},
    ): Promise<NavigateResult> {
      const session = getSession(sessionId);
      return withSessionLock(session, () =>
        runNavigationOp(session, sessionId, options, {
          timeoutCode: "navigate_timeout",
          start: async (page, out, waiter) => {
            // The backstop races the goto above its native timeout — a
            // navigation wedged past both taints the session so a late
            // completion cannot mutate a session the caller already saw fail.
            // Round-5 finding 9: capture the response — page.goto resolves with
            // the Response for ANY HTTP status (including 4xx/5xx error pages);
            // only network errors/timeouts throw. A rendered error page is a
            // successful navigation, not a navigator failure.
            const response = await withTimeout(
              page.goto(url, {
                timeout: NAVIGATE_TIMEOUT_MS,
                // SpeedUp Phase 2: configurable waitUntil — default "load" keeps
                // the backward-compatible behavior; "domcontentloaded" is opt-in.
                waitUntil: options.waitUntil ?? "load",
              }),
              navigateBackstopMs,
              "navigation timed out",
              "navigate_timeout",
              () => taintSession(sessionId, "navigate timeout"),
            );
            if (response !== null) {
              try {
                out.httpStatus = response.status();
                out.effectiveUrl = response.url();
              } catch {
                // Best-effort: a status read failure must not fail the navigation.
              }
            }
            // A download can fire while goto still RESOLVES (e.g. a meta refresh
            // or JS-triggered download during the load wait): attach its descriptor
            // instead of silently omitting it. Downloads firing after this point
            // are the async case — the session ring buffer records them.
            if (waiter.captured) {
              out.download = await withTimeout(
                waitForDownload(waiter),
                DOWNLOAD_SETTLE_TIMEOUT_MS + BACKSTOP_MARGIN_MS,
                "download timed out",
                "download_timeout",
              );
            }
          },
          classify: async (err, out, captured, waiter) => {
            // F23: the raw engine-string matching lives in the compatibility
            // adapter (browser-error-adapter.ts) — this switch only applies the
            // fixed, sanitized outcome per classified kind. Precedence and branch
            // conditions are behavior-identical to the pre-adapter inline checks.
            const kind = classifyNavigationError(err, {
              captured,
              downloadCaptured: waiter.captured,
            });
            switch (kind) {
              case "proxy_forbidden": {
                // Structured code: the Hub maps "not_allowed" onto its own
                // not_allowed error instead of the generic navigator_error.
                throw new NavigatorError("navigation blocked by egress policy", "not_allowed");
              }
              case "empty_http_error":
              case "attachment_aborted": {
                // A captured 4xx/5xx error page (empty-body rejection, or a 4xx/5xx
                // attachment aborting with no download event — 0.9.6) is a
                // SUCCESSFUL error-page navigation with the real status/URL; the
                // attachment shape carries NO download descriptor (nothing was
                // ingested, the ring buffer stays unchanged). Timeouts,
                // target-closed and arbitrary errors after a captured 404
                // attachment are NOT converted into fake successes (they classify
                // as unknown below).
                out.httpStatus = captured?.status;
                out.effectiveUrl = captured?.url;
                break;
              }
              case "download_starting": {
                // A navigation that triggers a file download rejects goto with
                // "Download is starting" (the response is an attachment, not a
                // document) — or the download event already fired during the goto.
                // Treat it as a SUCCESSFUL navigation carrying the download
                // descriptor (structured download support replaces the generic
                // navigator_error for attachment navigation); a failed ingestion
                // surfaces its own structured download error instead.
                out.download = await withTimeout(
                  waitForDownload(waiter),
                  DOWNLOAD_SETTLE_TIMEOUT_MS + BACKSTOP_MARGIN_MS,
                  "download timed out",
                  "download_timeout",
                );
                // Surface the URL that was actually requested (post-redirect): the
                // page stays on its previous URL, but the result must describe the
                // attachment URL — the Hub re-validates it as HTTPS before passing
                // the descriptor through, and a fresh session would otherwise
                // report the previous about:blank page and fail final_url_not_https.
                // Prefer the captured response URL, then the Download's own URL
                // (set at event time), then the requested URL as last resort.
                if (captured !== undefined) {
                  out.httpStatus = captured.status;
                  out.effectiveUrl = captured.url;
                } else if (waiter.downloadUrl !== null) {
                  out.effectiveUrl = waiter.downloadUrl;
                } else {
                  out.effectiveUrl = url;
                }
                break;
              }
              case "unknown": {
                // Sanitized generic failure — the raw engine string (which can
                // echo page content or input values) is never propagated.
                throw new NavigatorError("navigation failed");
              }
            }
          },
        }),
      );
    }

    /**
     * 0.9.19: whether the live document URL is reloadable — HTTPS documents
     * only. about:blank / about:srcdoc / data: / file: / http: (and any other
     * non-HTTPS scheme) are refused with not_allowed BEFORE the reload. This
     * is runtime domain state (the live page URL), not DTO-shaped wire input
     * — the same category as isVerifiablyBlankPage.
     */
    function isReloadableDocumentUrl(url: string): boolean {
      return url.startsWith("https:");
    }

    /**
     * 0.9.19: browser.reload — reload the current HTTPS document in place
     * (page.reload, NOT a goto of the current URL, NOT a navigate flag).
     * The current document is checked BEFORE reloading: a non-HTTPS document
     * (about:blank, about:srcdoc, data:, file:, http:) is refused with the
     * structured not_allowed code. Returns the same NavigateResult shape as
     * navigate. Error contract: a wedged backstop taints the session and maps
     * to reload_timeout (mirroring navigate); a Playwright-native timeout maps
     * to reload_timeout WITHOUT tainting (the native timeout aborted inside
     * Playwright); any other failure maps to a sanitized reload_failed without
     * tainting. Reload is NOT retryable — a timeout may mean the reload
     * applied. The opt-in captures get only the REMAINING op budget (see
     * captureIncludedSnapshot).
     */
    async function reload(
      sessionId: string,
      options: NavigateOptions = {},
    ): Promise<NavigateResult> {
      // 0.9.19: the op entry timestamp bounds the post-reload captures to the
      // REMAINING op budget (NAVIGATE_TIMEOUT_MS from reload entry).
      const opEnteredAt = Date.now();
      const session = getSession(sessionId);
      return withSessionLock(session, () =>
        runNavigationOp(session, sessionId, options, {
          timeoutCode: "reload_timeout",
          captureDeadlineMs: opEnteredAt + reloadOpCaptureBudgetMs,
          start: async (page, out, waiter) => {
            // Refuse a non-HTTPS current document BEFORE reloading.
            let currentUrl: string;
            try {
              currentUrl = page.url();
            } catch {
              throw new NavigatorError(
                "reload requires an HTTPS page; the current document URL could not be read",
                "not_allowed",
              );
            }
            if (!isReloadableDocumentUrl(currentUrl)) {
              throw new NavigatorError(
                "reload requires an HTTPS page; the current document is not reloadable",
                "not_allowed",
              );
            }
            // The backstop races the reload above its native timeout — a reload
            // wedged past both taints the session so a late completion cannot
            // mutate a session the caller already saw fail.
            const response = await withTimeout(
              page.reload({
                timeout: NAVIGATE_TIMEOUT_MS,
                waitUntil: options.waitUntil ?? "load",
              }),
              navigateBackstopMs,
              "reload timed out",
              "reload_timeout",
              () => taintSession(sessionId, "reload timeout"),
            );
            if (response !== null) {
              try {
                out.httpStatus = response.status();
                out.effectiveUrl = response.url();
              } catch {
                // Best-effort: a status read failure must not fail the reload.
              }
            }
            if (waiter.captured) {
              out.download = await withTimeout(
                waitForDownload(waiter),
                DOWNLOAD_SETTLE_TIMEOUT_MS + BACKSTOP_MARGIN_MS,
                "download timed out",
                "download_timeout",
              );
            }
          },
          classify: async (err, _out, captured, waiter) => {
            // An egress-proxy refusal keeps its structured not_allowed mapping;
            // a Playwright-native timeout maps to reload_timeout WITHOUT
            // tainting (the native timeout aborted inside Playwright, so no
            // late mutation is possible — the backstop wedge in start is the
            // only tainting path); every other failure is a sanitized
            // reload_failed. The raw engine string is never propagated.
            const kind = classifyNavigationError(err, {
              captured,
              downloadCaptured: waiter.captured,
            });
            if (kind === "proxy_forbidden") {
              throw new NavigatorError("reload blocked by egress policy", "not_allowed");
            }
            if (isPlaywrightTimeoutError(err)) {
              throw new NavigatorError("reload timed out", "reload_timeout");
            }
            throw new NavigatorError("reload failed", "reload_failed");
          },
        }),
      );
    }

    /**
     * The live page URL of a session. Used by the Hub to re-validate the host
     * policy at fill time (TOCTOU protection): the cached currentHost from the
     * last navigate is NOT trusted for fill_secret — the live URL is fetched
     * fresh and re-checked.
     */
    function getCurrentUrl(sessionId: string): string {
      const { page } = getSession(sessionId);
      return page.url();
    }

    /**
     * The session's completed download descriptors — a COPY of the bounded ring
     * buffer, chronological oldest-first (browser.downloads). Metadata only;
     * the bytes are fetched over the direct :9444 media path. Throws
     * UnknownSessionError for unknown sessions (mirrors getCurrentUrl).
     */
    function listDownloads(sessionId: string): DownloadArtifactDescriptor[] {
      const session = getSession(sessionId);
      return [...session.downloads];
    }

    async function snapshot(
      sessionId: string,
      options: SnapshotOptions = {},
    ): Promise<SnapshotResult> {
      const session = getSession(sessionId);
      return withSessionLock(session, () =>
        withTimeout(
          runSnapshot(session, sessionId, options),
          snapshotOverallTimeoutMs,
          "snapshot timed out",
          "snapshot_timeout",
          () => taintSession(sessionId, "snapshot timeout"),
        ),
      );
    }

    /**
     * SpeedUp Phase 2: capture the post-op snapshot for the includeSnapshot
     * opt-in on navigate/act, bounded by the session's per-result budget.
     *
     * A snapshot failure or an oversized capture NEVER fails the host operation
     * (the navigation/action already succeeded) — the caller gets a structured
     * omission reason instead. Budget rule: the WHOLE result object (as the
     * control API serializes it, snapshot field included, minus this reserve)
     * must stay within session.maxResultBytes, the budget the Hub derived from
     * the ops frame cap minus the wire envelope headroom — so a valid result
     * can never blow the Hub->exclave frame cap. All redaction/reveal/editables
     * gates run exactly as in a standalone browser_snapshot (runSnapshot).
     *
     * UnknownSessionError propagates (a dead session MUST fail the op); every
     * other failure maps to its structured code.
     *
     * 0.9.1: the capture is wrapped in the SAME overall bound as a standalone
     * snapshot (snapshotOverallTimeoutMs). Without it, multi-cycle retries plus
     * the hidden fallback tier could stack past the bound and hang the host
     * navigate/act op until the Hub or exclave client deadline destroyed the
     * whole result. On breach the capture degrades to the structured omission
     * snapshotOmitted:"snapshot_timeout" and the already-succeeded host op
     * result is still returned.
     *
     * Taint decision (deliberate): unlike standalone snapshot(), breaching the
     * bound here does NOT taint the session. The included snapshot is opt-in
     * best-effort decoration on a host op that already succeeded; its
     * documented contract is that a snapshot problem never fails the host op,
     * and destroying a healthy session would fail every SUBSEQUENT op over an
     * optional capture. The standalone taint exists so a late completion cannot
     * mutate a session the caller already saw FAIL; here the caller saw
     * success. The late runSnapshot completion remains bounded by the inner
     * per-phase timeouts (which keep their own wedge-taint semantics); the
     * agent can retry the capture via a standalone browser_snapshot.
     *
     * 0.9.2: an optional snapshotMode ("full" default / "compact" /
     * "interactive", companion-ruled to require includeSnapshot: true at every
     * DTO surface) compacts the included capture navigator-side; the whole-result
     * budget check below then measures the COMPACTED text automatically.
     *
     * 0.9.19: an optional absolute `deadlineMs` (epoch ms) caps the capture to
     * the REMAINING budget of the host op's deadline (drag act / reload): the
     * overall bound becomes min(snapshotOverallTimeoutMs, remaining), and an
     * already-exhausted budget degrades immediately to the structured omission
     * snapshotOmitted:"snapshot_timeout" instead of letting the 60 s capture
     * bound outlive the 30 s op deadline. Absent keeps the exact previous
     * behavior (navigate and non-drag act ops).
     */
    async function captureIncludedSnapshot(
      session: Session,
      sessionId: string,
      resultWithoutSnapshot: unknown,
      options: { mode?: BrowserSnapshotMode; deadlineMs?: number } = {},
    ): Promise<{ snapshot?: string; omitted?: string; modeEffective?: BrowserSnapshotMode }> {
      // 0.9.15: the inline budget is computed BEFORE the capture and handed
      // to the compaction, so a compact capture FITS (pass ladder, explicit
      // truncation marker) instead of being omitted wholesale. The inline
      // snapshot is capped at min(session.maxResultBytes,
      // INLINE_SNAPSHOT_MAX_BYTES) — the full session budget (~256 KiB via
      // the Hub) stays available to a standalone browser_snapshot.
      const restBytes = utf8ByteLength(JSON.stringify(resultWithoutSnapshot));
      const inlineCap = Math.min(session.maxResultBytes, INLINE_SNAPSHOT_MAX_BYTES);
      const budget = Math.max(0, inlineCap - restBytes - INCLUDED_SNAPSHOT_RESERVE_BYTES);
      // 0.9.19: cap the overall bound to the REMAINING host-op budget when an
      // op deadline was threaded through (drag act / reload).
      let overallBoundMs = snapshotOverallTimeoutMs;
      if (options.deadlineMs !== undefined) {
        const remainingMs = options.deadlineMs - Date.now();
        if (remainingMs <= 0) {
          logLine({ event: "snapshot.included_omitted", sessionId, reason: "snapshot_timeout" });
          return { omitted: "snapshot_timeout" };
        }
        overallBoundMs = Math.min(overallBoundMs, remainingMs);
      }
      let text: string;
      let modeEffective: BrowserSnapshotMode | undefined;
      try {
        // Deliberately NO onTimeout taint; see the taint decision above.
        const captured = await withTimeout(
          runSnapshot(session, sessionId, {
            mode: options.mode,
            maxBytes: budget,
            delivery: "inline",
          }),
          overallBoundMs,
          "snapshot timed out",
          "snapshot_timeout",
        );
        text = captured.snapshot;
        modeEffective = captured.modeEffective;
      } catch (err) {
        if (err instanceof UnknownSessionError) throw err;
        const reason =
          err instanceof NavigatorError && err.code !== undefined ? err.code : "snapshot_failed";
        logLine({ event: "snapshot.included_omitted", sessionId, reason });
        return { omitted: reason };
      }
      // Defense in depth: the compaction already fitted compact/interactive
      // output to the budget; this final guard catches full-mode captures
      // (strict) and any residual overflow.
      const snapshotBytes = utf8ByteLength(JSON.stringify(text));
      if (snapshotBytes > budget) {
        logLine({ event: "snapshot.included_omitted", sessionId, reason: "snapshot_too_large" });
        return { omitted: "snapshot_too_large" };
      }
      return { snapshot: text, ...(modeEffective !== undefined ? { modeEffective } : {}) };
    }

    /**
     * 0.9.3: capture the post-op inline screenshot for navigate/act, bounded by
     * the session's per-result budget and the inline base64 ceiling.
     *
     * Trigger: an explicit `includeScreenshot: true` (always returns the image
     * when the capture succeeds) or the session's `autoScreenshot: "on_change"`
     * mode (deduplicated by frame hash, suppressed on sensitive pages). When
     * neither applies the function returns immediately with 0 ms overhead.
     *
     * Sensitive-page gate (auto mode only): while `session.injectedPasswords`
     * is non-empty after the reconcile that navigate/act already ran, the
     * automatic capture is suppressed with "sensitive_page" WITHOUT touching
     * pixels — the set inherits the host-side document-load detection (0.10.4
     * T1: driver 'load' events, unfakeable by page JS) and the fail-closed SPA
     * prove-it-is-gone scan. An EXPLICIT includeScreenshot on
     * such a page still runs the full withScreenshotProtection disclosure
     * gate (reveal scan + cross-frame masking + fail-closed wrap).
     *
     * Budget rule: the result WITHOUT the screenshot (the included snapshot,
     * if any, is already inside it and budgeted FIRST) must leave enough of
     * session.maxResultBytes for the base64 payload plus the JSON wrapper
     * reserve — so a valid result can never blow the Hub->exclave frame cap.
     * The budget is computed BEFORE any settle/scan/capture: when nothing can
     * fit, the capture is omitted with "too_large" immediately, without
     * touching pixels. The quality ladder [40, 20] steps down until the
     * base64 fits; when neither quality fits, the capture is omitted with
     * "too_large".
     *
     * Dedup (auto mode only): the sha256 of the JPEG buffer is compared against
     * session.lastScreenshotSha256; an unchanged frame answers
     * { unchanged: true } and sends 0 image bytes. An explicit capture always
     * returns the image and refreshes the hash.
     *
     * Never fails the host operation: UnknownSessionError propagates (a dead
     * session MUST fail the op); every other failure maps to a structured
     * omission reason. A screenshot timeout does NOT taint the session (the
     * host op already succeeded — see the captureIncludedSnapshot taint
     * decision). Metadata only is logged — never imageBase64.
     *
     * 0.9.19: an optional absolute `deadlineMs` (epoch ms) caps the whole
     * capture phase to the REMAINING budget of the host op's deadline (drag
     * act / reload): an already-exhausted budget degrades immediately to
     * screenshotOmitted:"screenshot_timeout", and the phase is raced against
     * the remaining budget so a wedged capture cannot outlive the op
     * deadline. Absent keeps the exact previous behavior.
     */
    async function captureInlineScreenshot(
      session: Session,
      sessionId: string,
      resultWithoutScreenshot: unknown,
      explicit: boolean,
      deadlineMs?: number,
    ): Promise<{
      screenshot?: InlineScreenshotPayload;
      omitted?: InlineScreenshotOmittedReason;
      unchanged?: boolean;
    }> {
      const auto = !explicit && session.autoScreenshot === "on_change";
      if (!explicit && !auto) return {};
      // Sensitive-page fast gate (auto mode): no capture, no extra RPC.
      if (auto && session.injectedPasswords.size > 0) {
        logLine({ event: "screenshot.inline_omitted", sessionId, reason: "sensitive_page" });
        return { omitted: "sensitive_page" };
      }
      // Budget FIRST (review fix): the snapshot (if any) is already inside
      // resultWithoutScreenshot and was budgeted first; the screenshot fits
      // into the REMAINING wire budget, capped at the inline base64 ceiling.
      // When nothing can fit, omit immediately — no settle, no disclosure
      // scan, no capture (an includeSnapshot that already exhausted
      // session.maxResultBytes must not spend a capture to learn "too_large").
      const restBytes = utf8ByteLength(JSON.stringify(resultWithoutScreenshot));
      const wireRemaining = Math.max(
        0,
        session.maxResultBytes - restBytes - INLINE_SCREENSHOT_RESERVE_BYTES,
      );
      const base64Limit = Math.min(INLINE_SCREENSHOT_MAX_BASE64_BYTES, wireRemaining);
      if (base64Limit <= 0) {
        logLine({ event: "screenshot.inline_omitted", sessionId, reason: "too_large" });
        return { omitted: "too_large" };
      }
      // 0.9.19: remaining host-op budget (drag act / reload) — exhaustion
      // degrades to a structured omission without touching pixels.
      let remainingMs: number | null = null;
      if (deadlineMs !== undefined) {
        const remaining = deadlineMs - Date.now();
        if (remaining <= 0) {
          logLine({ event: "screenshot.inline_omitted", sessionId, reason: "screenshot_timeout" });
          return { omitted: "screenshot_timeout" };
        }
        remainingMs = remaining;
      }
      try {
        // Bounded visual settle (advisory; never fails or taints the host op).
        const capturePhase = async () => {
          await settleInlineScreenshot(session.page);
          return await withScreenshotProtection(
            session,
            sessionId,
            async (capture) => {
              // Quality ladder: step down until the base64 result fits. Each step
              // is a real capture (Playwright re-encodes), bounded by the short
              // inline timeout (no session taint on breach).
              for (const quality of INLINE_VISUAL_QUALITIES) {
                const buf = await capture(quality);
                const base64 = buf.toString("base64");
                if (base64.length <= base64Limit) {
                  return { buf, base64 };
                }
              }
              return null;
            },
            {
              timeoutMs: inlineScreenshotTimeoutMs,
              backstopMarginMs: inlineScreenshotBackstopMarginMs,
              taintOnTimeout: false,
            },
          );
        };
        // 0.9.19: race the whole phase against the remaining op budget when
        // one was threaded through (no taint — the host op already succeeded).
        const captured =
          remainingMs === null
            ? await capturePhase()
            : await withTimeout(
                capturePhase(),
                remainingMs,
                "inline screenshot timed out",
                "screenshot_timeout",
              );
        if (captured === null) {
          logLine({ event: "screenshot.inline_omitted", sessionId, reason: "too_large" });
          return { omitted: "too_large" };
        }
        const hash = createHash("sha256").update(captured.buf).digest("hex");
        if (auto && session.lastScreenshotSha256 === hash) {
          // Unchanged frame: drop the bytes, send 0 image bytes.
          return { unchanged: true };
        }
        session.lastScreenshotSha256 = hash;
        return {
          screenshot: {
            imageBase64: captured.base64,
            mimeType: "image/jpeg",
            bytes: captured.buf.length,
          },
        };
      } catch (err) {
        if (err instanceof UnknownSessionError) throw err;
        const reason: InlineScreenshotOmittedReason =
          err instanceof NavigatorError &&
          err.code !== undefined &&
          INLINE_SCREENSHOT_OMISSION_CODES.has(err.code)
            ? (err.code as InlineScreenshotOmittedReason)
            : "screenshot_failed";
        logLine({ event: "screenshot.inline_omitted", sessionId, reason });
        return { omitted: reason };
      }
    }

    /**
     * The post-op capture block shared by navigate and act (single + batch):
     * the opt-in included snapshot is captured and attached FIRST (it is
     * budgeted first), then the opt-in inline screenshot fits into the
     * remaining wire budget. A capture problem never fails the host op —
     * both degrade to structured omission fields on `result`.
     */
    async function attachPostOpCaptures(
      session: Session,
      sessionId: string,
      result: InlineScreenshotResultFields & {
        snapshot?: string;
        snapshotOmitted?: string;
        snapshotModeEffective?: BrowserSnapshotMode;
      },
      options: {
        includeSnapshot: boolean | undefined;
        snapshotMode: BrowserSnapshotMode | undefined;
        includeScreenshot: boolean | undefined;
        deadlineMs: number | undefined;
      },
    ): Promise<void> {
      if (options.includeSnapshot === true) {
        const included = await captureIncludedSnapshot(session, sessionId, result, {
          mode: options.snapshotMode,
          deadlineMs: options.deadlineMs,
        });
        if (included.snapshot !== undefined) {
          result.snapshot = included.snapshot;
          // 0.9.21: the effective mode (a requested "diff" may have fallen
          // back to "compact") rides along for the Hub's ops_log telemetry.
          if (included.modeEffective !== undefined) {
            result.snapshotModeEffective = included.modeEffective;
          }
        } else {
          result.snapshotOmitted = included.omitted;
        }
      }
      // 0.9.3: opt-in inline screenshot AFTER the included snapshot, so the
      // snapshot is budgeted first (autoScreenshot "on_change" lives in
      // captureInlineScreenshot itself).
      applyInlineScreenshot(
        result,
        await captureInlineScreenshot(
          session,
          sessionId,
          result,
          options.includeScreenshot === true,
          options.deadlineMs,
        ),
      );
    }

    /**
     * The snapshot driver (round-2 findings C18/C26/C27, D06/D12, C02/C17/C24/
     * D19): runs the clear->capture->scan cycle up to SNAPSHOT_MAX_CYCLES times
     * so transient frame churn (detaching/reloading third-party iframes) and
     * transient empty captures (mid-render documents) ride through instead of
     * surfacing as a permanent refusal or a misleading empty success. Every
     * cycle is independently fail-closed verified — a retry never weakens the
     * redaction guarantee. When the cycles exhaust on reactive-editor
     * re-dirtying (editable content re-appeared during the capture window), the
     * hidden fallback tier runs once: it never mutates editable content, it
     * removes the regions from the capture via display:none (see
     * editable-content.ts). A page that keeps capturing an empty snapshot and is
     * not verifiably blank fails with a structured snapshot_not_settled error
     * instead of a misleading {snapshot:""} success.
     */
    async function runSnapshot(
      session: Session,
      sessionId: string,
      options: SnapshotOptions = {},
    ): Promise<SnapshotResult> {
      try {
        return await runSnapshotCycles(session, sessionId, options);
      } catch (err) {
        // 0.9.21: defense in depth — ANY snapshot_blocked_sensitive refusal
        // (pre-capture reveal scan, post-capture scan, or the string backstop)
        // clears the diff baseline, so a refusal never leaves a baseline
        // primed from a capture the security gates later invalidated.
        if (err instanceof NavigatorError && err.code === "snapshot_blocked_sensitive") {
          session.lastSnapshotBaseline = null;
        }
        throw err;
      }
    }

    async function runSnapshotCycles(
      session: Session,
      sessionId: string,
      options: SnapshotOptions = {},
    ): Promise<SnapshotResult> {
      if (session.closed) throw new UnknownSessionError();
      // Follow a popup a previous action opened (ticket T12) before touching
      // the page, so every op works on the active page.
      await adoptPendingPopup(session);
      // Reconcile the injected-password set with the live document first (real
      // navigation, or a pushState route transition whose scan proves the secret
      // is gone — ticket T8), exactly like the screenshot path: a stale set from
      // a previous document must not false-block this one, and a set that
      // survived must be enforced on THIS document.
      await reconcileInjectedPasswords(session);
      const { page } = session;
      // Pre-capture reveal scan (round-3 E38): while injected passwords are
      // armed, refuse the snapshot closed when any same-origin frame already
      // reveals one in plain text — before anything is captured.
      const armedPasswords = [...session.injectedPasswords];
      if (armedPasswords.length > 0) {
        await assertNoRevealedPasswordInSnapshot(page, armedPasswords);
      }
      let lastRefusal: UnredactableError | null = null;
      let sawEmptyCapture = false;
      for (let attempt = 1; attempt <= SNAPSHOT_MAX_CYCLES; attempt++) {
        if (attempt > 1) await delay(SNAPSHOT_CYCLE_RETRY_DELAY_MS * (attempt - 1));
        let cycle: SnapshotCycleResult;
        try {
          cycle = await snapshotCycle(session, sessionId, "clear", options);
        } catch (err) {
          if (err instanceof UnredactableError) {
            lastRefusal = err;
            sawEmptyCapture = false;
            logLine({ event: "snapshot.cycle_refused", sessionId, reason: err.reason, attempt });
            continue;
          }
          throw err;
        }
        if (cycle.rawEmpty) {
          // Transient empty capture (mid-render document, frame replacement) —
          // retry; a settled page captures content on a later attempt.
          sawEmptyCapture = true;
          lastRefusal = null;
          logLine({ event: "snapshot.empty_capture", sessionId, attempt });
          continue;
        }
        // 0.9.21: the challenge state comes from the succeeding cycle's fused
        // prep op (detected FIRST inside the prep evaluate, on the real
        // innerText) — no separate post-capture detectChallenge IPC round.
        return {
          snapshot: cycle.text,
          challenge: cycle.challenge,
          modeEffective: cycle.modeEffective,
        };
      }
      if (lastRefusal !== null && lastRefusal.reason === "content_redirtied") {
        // Reactive-editor fallback tier (CKEditor and similar): the clear tier
        // cannot win against an editor that re-renders its content within a
        // microtask, so hide the regions from the capture instead. Still
        // fail-closed: verifyHidden refuses when the page un-hides content.
        logLine({ event: "snapshot.hidden_fallback", sessionId });
        const cycle = await snapshotCycle(session, sessionId, "hide", options);
        if (!cycle.rawEmpty) {
          return {
            snapshot: cycle.text,
            challenge: cycle.challenge,
            modeEffective: cycle.modeEffective,
          };
        }
        // The fallback also captured empty — fall through to the empty handling.
        lastRefusal = null;
        sawEmptyCapture = true;
      }
      if (lastRefusal !== null) throw lastRefusal;
      // Every capture came back empty. A verifiably blank page (about:blank and
      // friends) legitimately snapshots to "" — anything else is a page that
      // never settled into renderable content, which must not look like a
      // successful blank snapshot.
      if (sawEmptyCapture && isVerifiablyBlankPage(page)) {
        const challenge = await detectChallenge(page, PAGE_META_TIMEOUT_MS);
        return { snapshot: "", challenge, modeEffective: options.mode ?? "full" };
      }
      throw new NavigatorError(
        "snapshot empty: the page did not settle into renderable content; retry shortly",
        "snapshot_not_settled",
      );
    }

    /**
     * One capture cycle: the FUSED phase-1 prep (0.9.21 — one evaluate per
     * frame merging the clear/hide op, the main-frame root selector and the
     * challenge detection), the bounded aria capture, the phase-3 verification
     * op (scan or verifyHidden — skippable on provably clean pages, see the
     * fast-path gate below), the OOM guard, the string redaction, the reveal
     * backstop and (0.9.2) the optional compaction + wire budget on the
     * compacted output — with the matching restore in a finally, skipped
     * entirely when no frame stashed anything.
     */
    async function snapshotCycle(
      session: Session,
      sessionId: string,
      tier: "clear" | "hide",
      options: SnapshotOptions = {},
    ): Promise<SnapshotCycleResult> {
      const { page } = session;
      // 0.10.4 T19a: the clear/hide stashes are held by THIS process as
      // driver JSHandles (one per prepped frame) — never on the page's
      // globalThis, where page JS could enumerate or tamper with them during
      // the capture window. Frames whose prep SUCCEEDED and returned a stash
      // are the only frames the restore may touch. Filled INCREMENTALLY by
      // runSnapshotPrepPhase so a later frame's refusal still restores the
      // frames prepped so far (the pre-0.9.21 invariant: a refused cycle
      // never leaves cleared content unrestored — an orphaned stash would
      // keep the region empty into the next cycle).
      const stashes = new Map<Frame, JSHandle>();
      try {
        // 0.9.21: the fused prep phase (one IPC round per frame instead of
        // three). Error mapping matches the old runEditableContentPhase1 wrap:
        // a NavigatorError keeps its structured code, anything else maps to
        // frame_unverifiable (fail-closed). The finally below still restores
        // every frame that prepped successfully before the refusal.
        let prep: Awaited<ReturnType<typeof runSnapshotPrepPhase>>;
        try {
          prep = await runSnapshotPrepPhase(page, sessionId, tier, stashes);
        } catch (err) {
          if (err instanceof NavigatorError) throw err;
          throw new UnredactableError(
            "frame_unverifiable",
            "snapshot withheld: cannot verify page content",
          );
        }
        // Phase 2 — capture. mode "ai" emits [ref=eN] markers for interactable
        // elements (frame-qualified fNeN inside iframes). Bounded snapshot
        // timeout — a wedged page must not hang the control API forever.
        // The capture root is "body" for HTML documents and ":root" for
        // non-HTML/bodiless documents (raw SVG/XML), where a "body" locator
        // matches nothing and the capture would fail opaquely (ticket T19) —
        // computed inside the fused prep evaluate on the main frame.
        const rootSelector = prep.rootSelector;
        let raw: string;
        try {
          raw = await withTimeout(
            page.locator(rootSelector).ariaSnapshot({ mode: "ai" }),
            SNAPSHOT_TIMEOUT_MS,
            "snapshot timed out",
            "snapshot_timeout",
            () => taintSession(sessionId, "snapshot timeout"),
          );
        } catch (err) {
          if (err instanceof NavigatorError) throw err;
          // Raw Playwright errors can echo page content — sanitize (ticket T19:
          // non-HTML documents must fail with a coded error, not an opaque one).
          throw new NavigatorError("snapshot capture failed", "snapshot_capture_failed");
        }
        // Phase 3 — verify: editable content that appeared during the capture
        // window (page JS refilling a region, a new iframe) must not slip
        // through. Frames are re-listed, so an iframe added mid-capture is
        // scanned too.
        //
        // 0.9.21 fast-path gate: the scan is SKIPPED only when every condition
        // proves it cannot find anything the prep did not already handle:
        // - tier "clear" (the hide tier must always re-verify the hiding);
        // - no injected passwords armed (the reveal backstop stays independent);
        // - nothing was cleared (no region was emptied for the capture);
        // - NO isContentEditable element existed in any frame, not even an
        //   empty one (an empty editor hydrated mid-capture would otherwise
        //   evade a cleared===0-only gate);
        // - the frame set did not grow during the capture (an iframe inserted
        //   mid-capture was never prepped).
        // Any doubt runs the full fail-closed scan exactly as before.
        const framesGrew = page.frames().some((frame) => !prep.phase1Frames.has(frame));
        const skipPhase3 =
          tier === "clear" &&
          session.injectedPasswords.size === 0 &&
          prep.totalCleared === 0 &&
          prep.totalEditableElementsFound === 0 &&
          !framesGrew;
        if (!skipPhase3) {
          await assertNoEditableContentPhase(page, sessionId, tier);
        }
        // Post-capture reveal scan (round-3 E38): a password revealed in plain
        // text during the capture window refuses the snapshot closed, exactly
        // like the screenshot TOCTOU scan. The set is stable here — every
        // mutator (fill_secret, navigate, act, close) runs under the same
        // session lock, and runSnapshot reconciled it before the cycles.
        const cyclePasswords = [...session.injectedPasswords];
        if (cyclePasswords.length > 0) {
          await assertNoRevealedPasswordInSnapshot(page, cyclePasswords);
        }
        // Internal OOM guard on the RAW capture (0.9.2): a pathological page must
        // not exhaust memory. The raw snapshot may exceed the wire budget when it
        // compacts under it - the wire budget itself is enforced on the
        // compacted OUTPUT below. Compared against UTF-8 BYTES (the wire codec
        // measures bytes, not UTF-16 code units - ticket T2).
        const rawBytes = utf8ByteLength(raw);
        if (rawBytes > MAX_RAW_SNAPSHOT_BYTES) {
          logLine({
            event: "snapshot.too_large",
            sessionId,
            stage: "raw",
            rawBytes,
            limitBytes: MAX_RAW_SNAPSHOT_BYTES,
          });
          throw new NavigatorError("snapshot too large", "snapshot_too_large");
        }
        // Redact form-control values from the snapshot string. The parser
        // handles all adversarial value shapes (brackets, colons, quotes,
        // bracket-pairs).
        const redacted = redactSnapshotValues(raw);
        // String-level backstop (round-3 E38): the DOM reveal scan walks
        // rendered text and control values, but the aria capture can also carry
        // a password in places the DOM walk does not see (e.g. an aria-label /
        // accessible name). Refuse closed if any line of the RETURNED text
        // still contains an injected password — the artifact itself is the
        // final guarantee. 0.9.2: this runs on the FULL redacted tree BEFORE
        // compaction, so a password revealed in a static text node that
        // interactive mode would prune still refuses the snapshot closed.
        if (cyclePasswords.length > 0) {
          for (const line of redacted.split("\n")) {
            if (textContainsInjectedPassword(line, cyclePasswords)) {
              throw new NavigatorError(SNAPSHOT_BLOCKED_MESSAGE, "snapshot_blocked_sensitive");
            }
          }
        }
        // 0.9.2: rawEmpty comes from the RAW capture, not the compacted output -
        // a settled page with zero interactive elements compacts to "" in
        // interactive mode and must NOT falsely retry snapshot_not_settled.
        const rawEmpty = raw.trim() === "";
        // 0.9.15: the effective budget is the TIGHTER of the caller's inline
        // budget (options.maxBytes, set by captureIncludedSnapshot) and the
        // session's per-result budget. Compact/interactive output is fitted to
        // it by the compaction pass ladder (tighter pass, then top-down
        // truncation with an explicit marker); "full" ignores maxBytes and
        // stays verbatim. The hard guard below remains as defense in depth -
        // it catches full-mode overflow and protected subtrees (ref-carrying
        // iframes, [modal]) that alone exceed the budget.
        const budget = Math.max(
          1,
          Math.min(
            options.maxBytes ?? Number.POSITIVE_INFINITY,
            snapshotByteLimit(session.maxResultBytes),
          ),
        );
        // 0.9.2: optional navigator-side compaction of the REDACTED tree (after
        // every security gate above). "full" without maxDepth is a byte-identical
        // passthrough; refs are preserved verbatim by construction.
        const report: CompactBudgetReport = {
          compactBytes: 0,
          finalBytes: 0,
          omittedLines: 0,
          fitted: false,
        };
        const requestedMode: BrowserSnapshotMode = options.mode ?? "full";
        let modeEffective: BrowserSnapshotMode = requestedMode;
        let output: string;
        // 0.9.21: the URL scope the diff baseline is valid under (origin +
        // pathname + search, fragment stripped). Read once, guarded — a URL
        // read failure must not fail an already-captured snapshot.
        let urlScope = "";
        try {
          urlScope = urlScopeOf(page.url());
        } catch {
          urlScope = "";
        }
        // The pass-1 compact text (unfitted, no maxDepth) doubles as the diff
        // input, the compact fallback output when it fits the budget, and the
        // next baseline candidate. Computed only for compact/diff captures.
        const diffRequested = requestedMode === "diff" && options.maxDepth === undefined;
        const pass1Compact =
          requestedMode === "compact" || diffRequested
            ? compactSnapshot(redacted, { mode: "compact" })
            : null;
        if (diffRequested && pass1Compact !== null) {
          // 0.9.21 diff mode (opt-in): resolved HERE, strictly after every
          // security gate above, over the already-redacted compact lines
          // (refs compared verbatim — a ref shift is a changed line, so a
          // stale ref can never be emitted as unchanged). The baseline holds
          // only redacted, backstop-verified text, RAM-only, scoped to this
          // session and URL scope.
          const compactBytes = utf8ByteLength(JSON.stringify(pass1Compact));
          const baseline = session.lastSnapshotBaseline;
          let diffText: string | null = null;
          let diffBytes = 0;
          let fallbackReason: "no_baseline" | "url_changed" | "ratio_exceeded" | "budget_exceeded" =
            "no_baseline";
          if (baseline === null) {
            fallbackReason = "no_baseline";
          } else if (baseline.urlScope !== urlScope) {
            // URL scope mismatch (navigation, SPA route change): treat as no
            // baseline — compact fallback, and the slot is overwritten below.
            fallbackReason = "url_changed";
          } else {
            const diff = diffSnapshotLines(baseline.text, pass1Compact);
            if (diff.kind === "too_different") {
              fallbackReason = "ratio_exceeded";
            } else if (diff.text !== undefined) {
              diffBytes = utf8ByteLength(JSON.stringify(diff.text));
              if (
                diff.kind === "changed" &&
                diffBytes > Math.floor(compactBytes * SNAPSHOT_DIFF_FALLBACK_RATIO)
              ) {
                fallbackReason = "ratio_exceeded";
              } else if (diffBytes > budget) {
                fallbackReason = "budget_exceeded";
              } else {
                diffText = diff.text;
              }
            }
          }
          if (diffText !== null) {
            output = diffText;
            modeEffective = "diff";
          } else {
            // Compact fallback: the pass-1 text when it fits the budget,
            // otherwise the budget-fitted compact output (pass ladder).
            output =
              compactBytes <= budget
                ? pass1Compact
                : compactSnapshot(redacted, { mode: "compact", maxBytes: budget, report });
            modeEffective = "compact";
            // Metadata only, never snapshot text.
            logLine({
              event: "snapshot.diff_fallback",
              sessionId,
              reason: fallbackReason,
              compactBytes,
              ...(diffBytes > 0 ? { diffBytes } : {}),
            });
          }
        } else if (
          requestedMode === "compact" &&
          options.maxDepth === undefined &&
          pass1Compact !== null
        ) {
          // Compact mode: the pass-1 text when it fits the budget (byte-identical
          // to the single-call path), otherwise the budget-fitted output.
          const compactBytes = utf8ByteLength(JSON.stringify(pass1Compact));
          if (compactBytes <= budget) {
            output = pass1Compact;
            report.compactBytes = compactBytes;
            report.finalBytes = compactBytes;
          } else {
            output = compactSnapshot(redacted, { mode: "compact", maxBytes: budget, report });
          }
        } else {
          if (requestedMode === "diff") {
            // diff combined with maxDepth: the baseline is depth-uncapped, so
            // a depth-capped diff would be meaningless — fail safe to compact.
            modeEffective = "compact";
            logLine({ event: "snapshot.diff_fallback", sessionId, reason: "maxdepth" });
          }
          output =
            (options.mode !== undefined && options.mode !== "full") ||
            options.maxDepth !== undefined
              ? compactSnapshot(redacted, {
                  mode: requestedMode === "diff" ? "compact" : requestedMode,
                  maxDepth: options.maxDepth,
                  maxBytes: budget,
                  report,
                })
              : redacted;
        }
        // Enforce the per-result wire budget on the COMPACTED output - a
        // pathological page must not blow past the ops frame cap on the
        // Hub->exclave wire, while a large raw snapshot that compacts under the
        // budget succeeds. Compared against the UTF-8 BYTE length of the
        // JSON-encoded payload (ticket T2).
        const outputBytes = utf8ByteLength(JSON.stringify(output));
        if (outputBytes > budget) {
          logLine({
            event: "snapshot.too_large",
            sessionId,
            stage: "compact",
            mode: options.mode ?? "full",
            outputBytes,
            limitBytes: budget,
          });
          throw new NavigatorError("snapshot too large", "snapshot_too_large");
        }
        // 0.9.21: baseline lifecycle. Updated only after a SUCCESSFUL capture
        // (every gate plus the budget guard above passed), from the pass-1
        // compact text when it fits the RAM cap (a compact navigate primes the
        // baseline so a later diff gets a diff on step 1); cleared for
        // full/interactive/maxDepth captures so an agent that switched modes
        // never diffs against a stale-shape baseline. Refusals never reach
        // this point (runSnapshot clears the slot on any
        // snapshot_blocked_sensitive refusal).
        if ((requestedMode === "compact" || requestedMode === "diff") && pass1Compact !== null) {
          const bytes = utf8ByteLength(pass1Compact);
          session.lastSnapshotBaseline =
            bytes <= MAX_SNAPSHOT_BASELINE_BYTES ? { text: pass1Compact, urlScope, bytes } : null;
        } else {
          session.lastSnapshotBaseline = null;
        }
        // 0.9.15 telemetry: the compaction had to fit the output to the budget
        // (pass 2 and/or pass 3 ran) - log the raw/compact/final bytes and the
        // omitted line count. 0.9.16: the effective mode and the delivery path
        // (inline navigate/act capture vs standalone snapshot) are logged too,
        // so organic telemetry can distinguish inline compact / standalone
        // compact / interactive fittings. Metadata only, never page content.
        if (report.fitted) {
          logLine({
            event: "snapshot.compacted_to_budget",
            sessionId,
            mode: options.mode ?? "full",
            delivery: options.delivery ?? "standalone",
            rawBytes,
            compactBytes: report.compactBytes,
            finalBytes: report.finalBytes,
            omittedLines: report.omittedLines,
            limitBytes: budget,
          });
        }
        return { text: output, rawEmpty, challenge: prep.challenge, modeEffective };
      } finally {
        // Phase 4 — restore, best-effort per frame, ONLY in the frames whose
        // phase-1 op succeeded AND wrote a stash. 0.9.21: when no frame
        // stashed anything (a clean page — nothing was cleared or hidden) the
        // restore is skipped entirely (0 IPC). A restore failure cannot leak
        // (the capture already ran on cleared/hidden regions); it can only
        // leave a region empty or hidden, which is logged without page details.
        if (stashes.size > 0) {
          await restoreEditableContentPhase(page, sessionId, tier, stashes);
        }
      }
    }

    /**
     * Run the in-page editable-content op in every frame of the page.
     *
     * Per-frame evaluation failures are CLASSIFIED instead of failing the whole
     * snapshot. Root cause (ticket
     * bafyreiftxtlm7en3psbbpumibienw2qmerytrhcya4izaid7pm4s3pid64): the
     * Cloudflare Turnstile widget iframe on the rutracker.org interstitial sits
     * in page.frames() with NO committed document (frame.url() === "") while
     * every frame.evaluate fails with "Execution context was destroyed, most
     * likely because of a navigation" — persistently, not transiently. The old
     * fail-fast loop refused the entire snapshot for that one frame
     * (snapshot_unredactable), locking the agent out of the challenge page even
     * though the aria capture itself succeeds and omits the wedged frame
     * (Playwright's server-side ariaSnapshotForFrame wraps each child-frame
     * capture in `catch { return []; }` — a frame whose capture fails
     * contributes no content to the page snapshot).
     *
     * Classification of a persistently failing frame (after bounded retries),
     * in order:
     * - no longer attached (absent from a fresh page.frames()): Phase 1 skips
     *   (the capture has not run yet, a detached frame renders nothing);
     *   Phase 3 REFUSES (failClosedOnDetach) — the frame was listed at scan
     *   start and may have rendered editable content into the already-captured
     *   text;
     * - frame.url() !== "" (a document HAS committed): refused immediately,
     *   without probing — a committed frame may hold real content and no probe
     *   can prove its omission from the capture;
     * - otherwise (never committed a document) the capturability probe runs:
     *   probe success → refused (the initial document can appear in a capture);
     *   probe inconclusive → the URL is re-checked (the frame may have
     *   committed during the probe window) and refused if it did; only a frame
     *   that still has no committed document AND an inconclusive probe is
     *   skipped — it holds at most the initial empty document.
     *
     * Timeouts keep their own semantics: a wedged evaluate taints the session
     * exactly like every other bounded snapshot phase and is NOT retried (no
     * timeout taint loops).
     *
     * Residual timing (predates this classification): the post-capture scan
     * verifies the frames' CURRENT state, not the captured past — editable
     * content that appears and disappears (or whose frame navigates) entirely
     * within the capture→scan window evades it.
     *
     * Returns the results of the frames the op actually ran on; skipped frames
     * contribute no result.
     */
    async function runEditableContentOp(
      page: Page,
      sessionId: string,
      request: EditableContentRequest,
      options: EditableOpOptions = {},
    ): Promise<EditableContentResult[]> {
      const frames = page.frames();
      // SpeedUp Phase 1: the per-frame ops are INDEPENDENT (each evaluate runs
      // in its own frame's execution context), so they run CONCURRENTLY instead
      // of sequentially — on multi-iframe pages (ads, widgets, embeds) this
      // removes the per-frame round-trip multiplication.
      //
      // allSettled (not fail-fast Promise.all) preserves the fail-closed
      // invariant: every frame op SETTLES before any error propagates, so a
      // refusing frame can never leave a still-running clear/hide unrestored —
      // by the time the error reaches the caller's finally, every succeeded
      // frame is already recorded in options.succeeded and gets restored.
      // Error semantics stay deterministic: the first failure in FRAME ORDER
      // wins (the same frame the sequential loop would have failed on).
      const settled = await Promise.allSettled(
        frames.map((frame) => runFrameEditableContentOp(page, sessionId, frame, request, options)),
      );
      const results: EditableContentResult[] = [];
      let firstRejection: unknown;
      let hasRejection = false;
      for (let i = 0; i < settled.length; i++) {
        const entry = settled[i];
        if (entry === undefined) continue;
        if (entry.status === "fulfilled") {
          const result = entry.value;
          if (result !== null) {
            results.push(result);
            options.succeeded?.add(frames[i] as Frame);
          }
        } else if (!hasRejection) {
          hasRejection = true;
          firstRejection = entry.reason;
        }
      }
      if (hasRejection) throw firstRejection;
      return results;
    }

    /**
     * Run ONE in-page evaluate on ONE frame with bounded retries, then
     * classify a persistent non-timeout failure (see runEditableContentOp).
     * Returns null when the frame is skipped as provably unable to
     * contribute content to the capture. Shared by the editable-content ops
     * and the 0.9.21 fused snapshot prep op — both need the exact same
     * retry/classification semantics.
     */
    async function runFrameOpWithRetry<T>(
      page: Page,
      sessionId: string,
      frame: Frame,
      evaluate: () => Promise<T>,
      options: EditableOpOptions,
    ): Promise<T | null> {
      for (let attempt = 1; attempt <= FRAME_OP_MAX_ATTEMPTS; attempt++) {
        try {
          return await withTimeout(
            evaluate(),
            SNAPSHOT_TIMEOUT_MS,
            "snapshot timed out",
            "snapshot_timeout",
            () => taintSession(sessionId, "snapshot timeout"),
          );
        } catch (err) {
          // A bounded timeout taints the session and keeps its structured code —
          // never retried, never reclassified.
          if (err instanceof NavigatorError) throw err;
          if (attempt < FRAME_OP_MAX_ATTEMPTS) {
            const retryDelayMs = FRAME_OP_RETRY_DELAYS_MS[attempt - 1] ?? 600;
            await delay(retryDelayMs);
          }
        }
      }
      // Persistent non-timeout evaluation failure — classify. The thrown errors
      // carry fixed messages only (raw Playwright errors can echo page content
      // and must never propagate); the callers map them to snapshot_unredactable.
      if (!isFrameAttached(page, frame)) {
        if (options.failClosedOnDetach === true) {
          throw new Error("editable content op: frame detached during scan");
        }
        return null; // clear phase: detached frames render nothing; capture has not run
      }
      if (frameUrl(frame) !== "") {
        // A document has committed and the frame is unevaluable — fail closed
        // WITHOUT probing: the frame may hold real content and no probe can
        // prove its omission from the capture.
        throw new Error("editable content op: frame not inspectable");
      }
      const capturable = await probeFrameCapturable(frame);
      // Re-check: the frame may have committed a document during the probe window.
      if (frameUrl(frame) !== "") {
        throw new Error("editable content op: frame committed during probe");
      }
      if (capturable) {
        throw new Error("editable content op: frame capturable but not inspectable");
      }
      return null; // never committed + inconclusive probe → at most the initial empty document
    }

    /**
     * Run the op on ONE frame with bounded retries, then classify a persistent
     * non-timeout failure (see runFrameOpWithRetry). Returns null when the
     * frame is skipped as provably unable to contribute content to the capture.
     */
    async function runFrameEditableContentOp(
      page: Page,
      sessionId: string,
      frame: Frame,
      request: EditableContentRequest,
      options: EditableOpOptions,
    ): Promise<EditableContentResult | null> {
      return runFrameOpWithRetry(
        page,
        sessionId,
        frame,
        () => frame.evaluate(editableContentOp, request),
        options,
      );
    }

    /**
     * Phase 1 of a snapshot cycle (DRY #5 — one parameterized helper for the
     * clear and hide tiers, formerly two near-identical wrappers): run the
     * phase-1 op across every frame — `tier` "clear" empties every non-empty
     * editable region (light DOM and shadow roots), `tier` "hide" removes them
     * from the capture via display:none instead (the hidden fallback tier for
     * reactive editors: the editor's content is never mutated, so its
     * re-render-on-mutation cannot fight the capture).
     *
     * Fail-closed per frame (see runFrameEditableContentOp for the
     * classification): any attached frame whose content can appear in the capture
     * but could not be cleared/hidden refuses the snapshot; detached frames and
     * frames that never committed a document are skipped as provably unable to
     * contribute content. A timeout keeps its own structured code. Every frame
     * whose op SUCCEEDED is recorded in `succeededFrames` — filled incrementally
     * so the finally's restore still refills the frames cleared so far when a
     * later frame refuses the snapshot. Exported for the phase unit tests.
     */
    async function runEditableContentPhase1(
      page: Page,
      sessionId: string,
      tier: "clear" | "hide",
      stashes: Map<Frame, JSHandle>,
    ): Promise<void> {
      // 0.10.4 T19a: the clear/hide op returns its stash on the result
      // object, so the per-frame call runs through evaluateHandle and the
      // handle is kept in `stashes` for the phase-4 restore (the stash never
      // touches the page's globalThis). Frames whose op succeeded but
      // returned no stash are disposed immediately.
      const frames = page.frames();
      const settled = await Promise.allSettled(
        frames.map((frame) =>
          runFrameOpWithRetry(
            page,
            sessionId,
            frame,
            async () => {
              const handle = await frame.evaluateHandle(editableContentOp, { op: tier });
              try {
                // Read the primitive fields back through a small evaluate on
                // the handle (the stash holds live DOM nodes and is
                // non-enumerable, so it never crosses here).
                const hasStash = await handle.evaluate((r) => r.stash !== undefined);
                return { handle, hasStash };
              } catch (err) {
                await handle.dispose().catch(() => {});
                throw err;
              }
            },
            {},
          ),
        ),
      );
      let firstRejection: unknown;
      let hasRejection = false;
      for (let i = 0; i < settled.length; i++) {
        const entry = settled[i];
        if (entry === undefined) continue;
        if (entry.status === "fulfilled") {
          const value = entry.value;
          if (value === null) continue; // skipped frame
          if (value.hasStash) {
            stashes.set(frames[i] as Frame, value.handle);
          } else {
            await value.handle.dispose().catch(() => {});
          }
        } else if (!hasRejection) {
          hasRejection = true;
          firstRejection = entry.reason;
        }
      }
      if (hasRejection) {
        if (firstRejection instanceof NavigatorError) throw firstRejection;
        throw new UnredactableError(
          "frame_unverifiable",
          "snapshot withheld: cannot verify page content",
        );
      }
    }

    /**
     * 0.9.21: the FUSED phase 1 of a snapshot cycle — one self-contained
     * frame.evaluate per frame (snapshotPrepOp in editable-content.ts) that
     * merges the phase-1 clear/hide op, the main-frame aria-capture root
     * selector and the per-frame challenge detection into a single IPC round
     * (previously three separate rounds: runEditableContentPhase1,
     * snapshotRootSelector, detectChallenge).
     *
     * Per-frame retry + failure classification is EXACTLY the editable-content
     * op's (runFrameOpWithRetry): any attached frame whose content can appear
     * in the capture but could not be prepped refuses the snapshot; detached
     * frames and frames that never committed a document are skipped. Every
     * frame whose prep SUCCEEDED and actually created a stash (stashed ===
     * true) is recorded in the caller's `stashes` handle map — filled
     * incrementally during aggregation, BEFORE a rejection is thrown, so the
     * caller's finally still restores the frames prepped so far when a later
     * frame refuses (a refused cycle never leaves cleared content
     * unrestored). When no frame stashed anything the restore is skipped
     * entirely (0 IPC).
     *
     * Challenge aggregation mirrors detectChallenge: the matched kinds of the
     * successfully scanned frames resolve by KIND_PRIORITY; when NO frame could
     * be scanned the state is CHALLENGE_UNVERIFIABLE (fail-closed) rather than
     * a false "clean". Only the kind crosses the IPC boundary, never page text.
     *
     * Error mapping matches runEditableContentPhase1: a NavigatorError (bounded
     * timeout) keeps its structured code; any other failure maps to
     * UnredactableError("frame_unverifiable").
     */
    async function runSnapshotPrepPhase(
      page: Page,
      sessionId: string,
      tier: "clear" | "hide",
      stashes: Map<Frame, JSHandle>,
    ): Promise<{
      phase1Frames: Set<Frame>;
      totalCleared: number;
      totalHidden: number;
      totalEditableElementsFound: number;
      challenge: ChallengeState;
      rootSelector: string;
    }> {
      const frames = page.frames();
      const phase1Frames = new Set<Frame>(frames);
      const mainFrame = page.mainFrame();
      // SpeedUp Phase 1 (carried over): the per-frame preps are INDEPENDENT
      // (each evaluate runs in its own frame's execution context), so they run
      // CONCURRENTLY. allSettled preserves the fail-closed invariant: every
      // frame op SETTLES before any error propagates, and the first failure in
      // FRAME ORDER wins (the same frame the sequential loop would have failed
      // on).
      const settled = await Promise.allSettled(
        frames.map((frame) => {
          const request: SnapshotPrepRequest = {
            op: "prep",
            tier,
            isMainFrame: frame === mainFrame,
          };
          // 0.10.4 T19a: evaluateHandle — the prep result (carrying the
          // stash when one was created) is held as a driver JSHandle and
          // passed back to the restore op as the request's `result`.
          return runFrameOpWithRetry(
            page,
            sessionId,
            frame,
            async () => {
              const handle = await frame.evaluateHandle(snapshotPrepOp, request);
              try {
                // Read the primitive summary fields back through a small
                // evaluate on the handle — the stash holds live DOM nodes
                // and is non-enumerable, so it never crosses here. The
                // handle itself is kept for the phase-4 restore, which
                // passes it back as the request's `result`.
                const summary = await handle.evaluate((r) => ({
                  cleared: r.cleared,
                  hidden: r.hidden,
                  editableElementsFound: r.editableElementsFound,
                  stashed: r.stashed,
                  challengeKind: r.challengeKind,
                  rootSelector: r.rootSelector,
                }));
                return { handle, summary };
              } catch (err) {
                await handle.dispose().catch(() => {});
                throw err;
              }
            },
            {},
          );
        }),
      );
      let totalCleared = 0;
      let totalHidden = 0;
      let totalEditableElementsFound = 0;
      let anyScanned = false;
      const matched = new Set<ChallengeKind>();
      let rootSelector = "body";
      let firstRejection: unknown;
      let hasRejection = false;
      for (let i = 0; i < settled.length; i++) {
        const entry = settled[i];
        if (entry === undefined) continue;
        if (entry.status === "fulfilled") {
          const value = entry.value as {
            handle: JSHandle;
            summary: {
              cleared: number;
              hidden: number;
              editableElementsFound: number;
              stashed: boolean;
              challengeKind: string | null;
              rootSelector?: "body" | ":root";
            };
          } | null;
          if (value === null) continue; // skipped frame — contributes nothing
          anyScanned = true;
          const result = value.summary;
          totalCleared += result.cleared;
          totalHidden += result.hidden;
          totalEditableElementsFound += result.editableElementsFound;
          if (result.stashed === true) {
            stashes.set(frames[i] as Frame, value.handle);
          } else {
            await value.handle.dispose().catch(() => {});
          }
          const kind = result.challengeKind;
          if (kind === "cloudflare" || kind === "anubis" || kind === "generic") {
            matched.add(kind);
          }
          if (frames[i] === mainFrame && result.rootSelector === ":root") {
            rootSelector = ":root";
          }
        } else if (!hasRejection) {
          hasRejection = true;
          firstRejection = entry.reason;
        }
      }
      if (hasRejection) {
        if (firstRejection instanceof NavigatorError) throw firstRejection;
        throw new UnredactableError(
          "frame_unverifiable",
          "snapshot withheld: cannot verify page content",
        );
      }
      let challenge: ChallengeState;
      if (!anyScanned) {
        challenge = CHALLENGE_UNVERIFIABLE;
      } else {
        challenge = CHALLENGE_CLEAN;
        for (const kind of KIND_PRIORITY) {
          if (matched.has(kind)) {
            challenge = { detected: true, kind };
            break;
          }
        }
      }
      return {
        phase1Frames,
        totalCleared,
        totalHidden,
        totalEditableElementsFound,
        challenge,
        rootSelector,
      };
    }

    /**
     * Phase 3 of a snapshot cycle (DRY #5 — one parameterized helper for the scan
     * and verifyHidden tiers): refuse the snapshot if any frame carries non-empty
     * editable content AFTER the capture — content that appeared during the
     * capture window would otherwise be in the returned snapshot unverified.
     * `tier` "clear" re-scans for content (`scan`); `tier` "hide" verifies every
     * region is STILL hidden (computed display:none on the region or an ancestor)
     * — a page that reverted the hiding or added visible editable content during
     * the window fails closed exactly like the clear tier's post-capture scan.
     * Frames are re-listed, so an iframe added mid-capture is scanned too.
     * Fail-closed on evaluation errors per the same classification as phase 1,
     * with one difference: a frame that was listed at scan start but DETACHED
     * when its op persistently fails refuses the snapshot (failClosedOnDetach) —
     * it may have rendered editable content into the already-captured text.
     * Exported for the phase unit tests.
     */
    async function assertNoEditableContentPhase(
      page: Page,
      sessionId: string,
      tier: "clear" | "hide",
    ): Promise<void> {
      const op = tier === "clear" ? "scan" : "verifyHidden";
      const redirtiedMessage =
        tier === "clear"
          ? "snapshot withheld: editable content appeared during capture"
          : "snapshot withheld: editable content was visible during capture";
      let results: EditableContentResult[];
      try {
        results = await runEditableContentOp(page, sessionId, { op }, { failClosedOnDetach: true });
      } catch (err) {
        if (err instanceof NavigatorError) throw err;
        throw new UnredactableError(
          "frame_unverifiable",
          "snapshot withheld: cannot verify page content",
        );
      }
      for (const result of results) {
        if (result.found === true) {
          throw new UnredactableError("content_redirtied", redirtiedMessage);
        }
      }
    }

    /**
     * Whitelisted actions only — no evaluate, no arbitrary selectors, no file://,
     * no navigation. Ref actions (click/fill/type/press) target aria-ref locators
     * from a previous snapshot, so the agent never touches raw CDP/Playwright
     * selectors. Refs inside (cross-origin) iframes are frame-qualified (fNeN)
     * and resolve through the same aria-ref locator — that is how the agent
     * clicks a Turnstile checkbox. click_at is the coordinate fallback for
     * elements that are rendered but ABSENT from the aria snapshot (e.g. a
     * challenge widget inside a closed shadow root or an unevaluable iframe):
     * it clicks at viewport pixel coordinates (top-left origin) and fails closed
     * when the coordinates fall outside the live viewport (page.viewportSize(),
     * or the window inner size under camoucat's noViewport launch).
     *
     * 0.7.14 fix tickets layered on top:
     * - T9: fill verifies the target is actually fillable (input with a fillable
     *   type, textarea, contenteditable) BEFORE filling — the production fill
     *   path silently no-ops on buttons/headings/file inputs and reported
     *   success; file inputs are always refused.
     * - T21: type is chunked under a soft deadline (TYPE_SOFT_DEADLINE_MS) so
     *   humanized long typing fails with a structured non-tainting error instead
     *   of riding past the backstop and destroying the session. Regression R1:
     *   there is no per-chunk wedge taint — production humanize needs ~8 s per
     *   64-char chunk, and the old 8 s chunk bound tainted the session on normal
     *   typing; only a genuinely wedged chunk is caught by the outer backstop.
     * - T12: a popup opened during the action is followed (the session adopts
     *   it and the result reports its URL/title); a JS dialog during the action
     *   is auto-dismissed and turns the action into an explicit error instead of
     *   silent success. Regression R2: popup-capable actions keep the
     *   classification window open across the settlement boundary — SpeedUp
     *   Phase 1 made this NON-BLOCKING (session.popupGraceUntil timestamp
     *   instead of a 500 ms poll): a late target=_blank popup arriving within
     *   the window is queued by the context "page" listener and adopted by the
     *   NEXT op instead of closed as spontaneous.
     *
     * Round-2 findings layered on top:
     * - D03: fill also refuses disabled/readonly targets (act_fill_disabled)
     *   after a bounded enabled-wait, instead of reporting false success.
     * - C20/D03/D09-D11/D19: a Playwright-native action timeout maps to the
     *   structured act_timeout code with an uncertain-outcome message (the
     *   click may already have been dispatched) plus a best-effort blockage
     *   classification (disabled target / intercepting overlay), instead of the
     *   generic codeless "action X failed".
     *
     * 0.9.1 fail-fast layered on top:
     * - A stale/missing/unresolvable ref (single action and each batch item)
     *   fails FAST with the structured act_target_unresolvable code: target
     *   resolution is bounded to a few seconds (ACT_TARGET_RESOLUTION_TIMEOUT_MS)
     *   instead of being absorbed by the action's full ACT_TIMEOUT_MS wait,
     *   which wedged the whole op past the exclave client's 35 s browser-op
     *   deadline and destroyed the structured response. Actionability waits for
     *   a RESOLVED target (overlay/disabled/not-visible) are unchanged; only
     *   resolution is bounded. The refusal never taints the session.
     *
     * SpeedUp Phase 2 layered on top:
     * - Batched actions[]: multiple whitelisted actions in ONE round-trip,
     *   executed in order under one session lock, fail-fast on the first
     *   error/dialog/popup, with per-action statuses plus the final page state
     *   in the result. Every item keeps all per-action safety checks (they run
     *   through the same executeActAction path). Single-action behavior is
     *   unchanged and strictly backward-compatible (failures still throw).
     * - includeSnapshot opt-in: the bounded post-op snapshot rides in the
     *   result; a snapshot failure never fails the action (structured omission
     *   reason instead).
     *
     * Serialized under the per-session lock; each action carries a native
     * Playwright timeout plus a backstop that taints the session when wedged.
     * Returns the post-action page state so the agent gets feedback instead of
     * a bare {ok:true}.
     */
    async function act(sessionId: string, input: ActInput): Promise<ActResult> {
      // 0.9.19: the op entry timestamp bounds the post-op captures of a drag
      // op to the REMAINING op budget (ACT_TIMEOUT_MS from act entry) — see
      // captureIncludedSnapshot/captureInlineScreenshot.
      const opEnteredAt = Date.now();
      const session = getSession(sessionId);
      return withSessionLock(session, async () => {
        if (session.closed) throw new UnknownSessionError();
        // Runtime fail-closed guards for the single-or-batch mode contract. The
        // shared DTO (BrowserActInputDto) enforces the same rule on every wire
        // surface; this is defense in depth for direct callers of act().
        if (input.actions !== undefined) {
          if (
            input.action !== undefined ||
            input.ref !== undefined ||
            input.text !== undefined ||
            input.key !== undefined ||
            input.x !== undefined ||
            input.y !== undefined ||
            input.from !== undefined ||
            input.to !== undefined ||
            input.steps !== undefined
          ) {
            throw new NavigatorError("actions is mutually exclusive with the single-action fields");
          }
          if (input.actions.length === 0) {
            throw new NavigatorError("actions must be a non-empty array");
          }
        } else if (input.action === undefined) {
          throw new NavigatorError("act requires action or actions");
        }
        // 0.9.19: a drag op's post-op captures get only the REMAINING op
        // budget (ACT_TIMEOUT_MS from act entry) and degrade to structured
        // omission markers on exhaustion instead of outliving the op
        // deadline; non-drag ops keep the standalone capture bounds.
        const dragInvolved =
          input.action === "drag" || input.actions?.some((item) => item.action === "drag") === true;
        const captureDeadlineMs = dragInvolved ? opEnteredAt + actOpCaptureBudgetMs : undefined;
        const urlBefore = session.page.url();
        const target = (ref: string): Locator => session.page.locator(`aria-ref=${ref}`);
        /**
         * Round-2 finding (C20, D03/D09/D10/D11/D19): a Playwright-native action
         * timeout (actionability wait, or a post-dispatch navigation wait) used
         * to surface as the generic codeless "action X failed", so a click that
         * HAD been dispatched (OSM directions) looked identical to one blocked by
         * an overlay. A native timeout now maps to the structured act_timeout
         * code with an explicit uncertain-outcome message, plus a best-effort
         * blockage classification (disabled target / intercepting overlay) when
         * one is provided. The raw Playwright error is never propagated — it can
         * echo input values or page content.
         */
        const run = (
          action: string,
          fn: () => Promise<void>,
          classify?: () => Promise<ActBlockage | null>,
          codes?: ActRunCodes,
        ): Promise<void> =>
          withTimeout(
            fn(),
            actBackstopMs,
            `action ${action} timed out`,
            codes?.timeoutCode ?? "act_timeout",
            () => taintSession(sessionId, "act timeout"),
          ).catch(async (err) => {
            if (err instanceof NavigatorError) throw err;
            if (isPlaywrightTimeoutError(err)) {
              const blockage = classify ? await classify().catch(() => null) : null;
              throw new NavigatorError(
                actTimeoutMessage(action, blockage),
                codes?.timeoutCode ?? "act_timeout",
              );
            }
            // Playwright action errors can echo input values or page content.
            throw new NavigatorError(`action ${action} failed`, codes?.failureCode);
          });
        /**
         * Read the post-action page state (Phase 0 feedback). The URL read is
         * synchronous; the title read is bounded and best-effort — a meta-read
         * failure must not mask a successful action (the agent must not retry a
         * click that already landed). Both reads are fail-safe: a session torn
         * down mid-batch by a backstop taint falls back to the pre-action URL
         * instead of surfacing a raw page error.
         */
        const postActionState = async (): Promise<{ url: string; title: string | null }> => {
          let urlAfter = urlBefore;
          try {
            urlAfter = session.page.url();
          } catch {
            // Session torn down mid-op (backstop taint) — keep the pre-action URL.
          }
          let title: string | null = null;
          try {
            title = await withTimeout(
              session.page.title(),
              PAGE_META_TIMEOUT_MS,
              "page title read timed out",
              "act_timeout",
            );
          } catch {
            title = null;
          }
          return { url: urlAfter, title };
        };
        const batch = input.actions;
        if (batch === undefined) {
          // ---- single-action mode: semantics unchanged (failures throw) ----
          const action = input.action as ActAction;
          const dialogsBefore = session.dialogCount;
          // Popups opened while the action runs are queued for adoption (ticket
          // T12); popups opened outside an action are closed at once (see the
          // context "page" listener in openSession).
          session.actInProgress = true;
          // Arm the per-op download waiter BEFORE the action: a click that
          // triggers a file download attaches the descriptor to the result; a
          // failed ingestion surfaces its structured download error. The
          // attachment-response flag plus the post-action grace (armed ONLY for
          // clicks on explicit download links) let act() wait event-driven for a
          // download that is starting — every other click pays nothing.
          const downloadWaiter = armDownloadWaiter(session);
          const attachment = armAttachmentResponseFlag(session.page, downloadWaiter);
          let download: DownloadArtifactDescriptor | undefined;
          try {
            const downloadLinkClick = await executeActAction(session, input, target, run);
            // Event-driven grace, armed only when the click target declared
            // download intent (<a download>): such a click can resolve before
            // Playwright delivers the attachment response / "download" event
            // under load, so watch briefly for either signal. Either signal ends
            // the wait early; all other clicks skip the wait entirely.
            if (!downloadWaiter.captured && downloadLinkClick) {
              await waitForDownloadSignal(
                downloadWaiter,
                () => downloadWaiter.captured || attachment.saw(),
                DOWNLOAD_ACT_GRACE_MS,
              );
            }
            // An attachment response without a capture yet means the download
            // event is still in flight — wait for it (bounded).
            if (!downloadWaiter.captured && attachment.saw()) {
              await waitForDownloadSignal(
                downloadWaiter,
                () => downloadWaiter.captured,
                DOWNLOAD_EVENT_WAIT_MS,
              );
            }
            if (downloadWaiter.captured) {
              download = await withTimeout(
                waitForDownload(downloadWaiter),
                DOWNLOAD_SETTLE_TIMEOUT_MS + BACKSTOP_MARGIN_MS,
                "download timed out",
                "download_timeout",
              );
            }
          } finally {
            // SpeedUp Phase 1 (round-2 regression R2, non-blocking): keep the
            // popup classification window open across the action-settlement
            // boundary via a TIMESTAMP instead of a blocking 500 ms poll. The
            // context "page" listener queues a late target=_blank popup that
            // arrives within the grace window; the NEXT op adopts it
            // (adoptPendingPopup runs at its start). Non-popup clicks pay 0 ms.
            if (isPopupCapableAction(action)) {
              session.popupGraceUntil = Date.now() + POPUP_SETTLE_GRACE_MS;
            }
            session.actInProgress = false;
            attachment.disarm();
            disarmDownloadWaiter(session, downloadWaiter);
          }
          // A JS dialog appeared during the action (auto-dismissed by the page
          // guard) — report it explicitly instead of silently returning success
          // while discarding the user-visible action (ticket T12).
          if (session.dialogCount !== dialogsBefore) {
            throw new NavigatorError(ACT_DIALOG_MESSAGE, "act_dialog_auto_dismissed");
          }
          // Follow a popup the action opened (ticket T12): the session adopts the
          // new page so the agent can snapshot and interact with it, and the
          // result below reports the popup's URL/title.
          await adoptPendingPopup(session);
          // SpeedUp Phase 2: a completed action is profile-mutating activity —
          // it starts the flush-grace idle clock for the close path.
          session.lastMutationAt = Date.now();
          const { url: urlAfter, title } = await postActionState();
          // A click/press may have triggered a page-initiated navigation —
          // reconcile the injected-password set with the live document.
          await reconcileInjectedPasswords(session);
          const result: ActResult = {
            ok: true,
            url: urlAfter,
            title,
            urlChanged: urlAfter !== urlBefore,
            ...(download !== undefined ? { download } : {}),
          };
          await attachPostOpCaptures(session, sessionId, result, {
            includeSnapshot: input.includeSnapshot,
            snapshotMode: input.snapshotMode,
            includeScreenshot: input.includeScreenshot,
            deadlineMs: captureDeadlineMs,
          });
          return result;
        }
        // ---- batch mode (SpeedUp Phase 2): fail-fast, per-action statuses ----
        const statuses: ActActionStatus[] = [];
        let stoppedReason: "error" | "dialog" | "popup" | undefined;
        // One per-op download waiter across the whole batch: the LAST download
        // captured during the batch is attached to the result.
        const downloadWaiter = armDownloadWaiter(session);
        const attachment = armAttachmentResponseFlag(session.page, downloadWaiter);
        let download: DownloadArtifactDescriptor | undefined;
        // Any batch item that clicked an explicit download link arms the same
        // bounded post-batch grace as single-action mode.
        let anyDownloadLinkClick = false;
        try {
          for (const item of batch) {
            const itemAction = item.action as ActAction;
            const dialogsBefore = session.dialogCount;
            session.actInProgress = true;
            let failure: NavigatorError | null = null;
            try {
              if (await executeActAction(session, item, target, run)) anyDownloadLinkClick = true;
            } catch (err) {
              // A dead session MUST fail the whole op; every other failure is
              // recorded as this item's structured status and stops the batch.
              if (err instanceof UnknownSessionError) throw err;
              failure =
                err instanceof NavigatorError
                  ? err
                  : new NavigatorError(`action ${itemAction} failed`);
            } finally {
              if (isPopupCapableAction(itemAction)) {
                session.popupGraceUntil = Date.now() + POPUP_SETTLE_GRACE_MS;
              }
              session.actInProgress = false;
            }
            if (failure !== null) {
              statuses.push({
                action: itemAction,
                ok: false,
                ...(failure.code !== undefined ? { code: failure.code } : {}),
                message: failure.message,
              });
              stoppedReason = "error";
              break;
            }
            if (session.dialogCount !== dialogsBefore) {
              statuses.push({
                action: itemAction,
                ok: false,
                code: "act_dialog_auto_dismissed",
                message: ACT_DIALOG_MESSAGE,
              });
              stoppedReason = "dialog";
              break;
            }
            statuses.push({ action: itemAction, ok: true });
            session.lastMutationAt = Date.now();
            // Fail-fast on popup: an item that opened a popup changed the page
            // context — continuing the batch blind would act on the wrong page.
            // Adopt the popup (the result reports its URL/title) and stop; the
            // remaining items are not executed.
            if (session.popupQueue.length > 0) {
              await adoptPendingPopup(session);
              stoppedReason = "popup";
              break;
            }
          }
          // Same event-driven grace + extended wait as single-action mode, armed
          // only when a batch item clicked an explicit download link.
          if (!downloadWaiter.captured && anyDownloadLinkClick) {
            await waitForDownloadSignal(
              downloadWaiter,
              () => downloadWaiter.captured || attachment.saw(),
              DOWNLOAD_ACT_GRACE_MS,
            );
          }
          if (!downloadWaiter.captured && attachment.saw()) {
            await waitForDownloadSignal(
              downloadWaiter,
              () => downloadWaiter.captured,
              DOWNLOAD_EVENT_WAIT_MS,
            );
          }
          if (downloadWaiter.captured) {
            download = await withTimeout(
              waitForDownload(downloadWaiter),
              DOWNLOAD_SETTLE_TIMEOUT_MS + BACKSTOP_MARGIN_MS,
              "download timed out",
              "download_timeout",
            );
          }
        } finally {
          attachment.disarm();
          disarmDownloadWaiter(session, downloadWaiter);
        }
        // Follow any popup the batch opened (ticket T12).
        await adoptPendingPopup(session);
        const { url: urlAfter, title } = await postActionState();
        await reconcileInjectedPasswords(session);
        const result: ActResult = {
          ok: stoppedReason === undefined,
          url: urlAfter,
          title,
          urlChanged: urlAfter !== urlBefore,
          actions: statuses,
          ...(stoppedReason !== undefined ? { stoppedReason } : {}),
          ...(download !== undefined ? { download } : {}),
        };
        await attachPostOpCaptures(session, sessionId, result, {
          includeSnapshot: input.includeSnapshot,
          snapshotMode: input.snapshotMode,
          includeScreenshot: input.includeScreenshot,
          deadlineMs: captureDeadlineMs,
        });
        return result;
      });
    }

    /**
     * Ingest one Playwright download into the session's ArtifactStore and return
     * its metadata-only descriptor (carrying the sanitized filename).
     *
     * Fail-closed bounds: at most MAX_CONCURRENT_DOWNLOADS_PER_SESSION ingestions
     * per session (excess is cancelled and refused); the stream read is bounded
     * (DOWNLOAD_STREAM_TIMEOUT_MS) and refused mid-stream past
     * MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES (destroy + cancel, never truncate); a
     * non-null download.failure() after the stream end is a download_failed; the
     * Playwright temp file is ALWAYS deleted in the finally. Store refusals map
     * onto the download error contract (artifact_too_large -> download_too_large,
     * artifact_quota_exceeded -> artifact_quota_exceeded). Logs carry metadata
     * only — never bytes, never the raw Playwright error.
     */
    async function ingestDownload(
      session: Session,
      sessionId: string,
      download: Download,
    ): Promise<DownloadArtifactDescriptor> {
      session.activeDownloads.add(download);
      try {
        // Concurrency cap (checked after the add, atomically — no await between):
        // excess downloads are cancelled and refused, and still get the finally
        // delete below so the Playwright temp file never leaks.
        if (session.activeDownloads.size > MAX_CONCURRENT_DOWNLOADS_PER_SESSION) {
          await download.cancel().catch(() => {});
          throw new NavigatorError("too many concurrent downloads", "download_failed");
        }
        const store = artifactStore;
        if (store === null) {
          throw new NavigatorError("artifact store not configured", "artifact_store_unconfigured");
        }
        // The stream acquisition itself is bounded too: a download that never
        // completes must not hang the ingestion (and its waiter) past the
        // deadline — the cancel in onTimeout kills the Playwright side and the
        // finally below still deletes the temp file.
        const stream = await withTimeout(
          download.createReadStream(),
          downloadStreamTimeoutMs,
          "download timed out",
          "download_timeout",
          () => {
            void download.cancel().catch(() => {});
          },
        );
        if (stream === null) {
          throw new NavigatorError("download failed", "download_failed");
        }
        const chunks: Buffer[] = [];
        let total = 0;
        let exceeded = false;
        try {
          await withTimeout(
            new Promise<void>((resolve, reject) => {
              stream.on("data", (chunk: Buffer) => {
                if (exceeded) return;
                total += chunk.length;
                if (total > MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES) {
                  // Over the per-download cap: refuse mid-stream, never truncate.
                  exceeded = true;
                  stream.destroy();
                  reject(new NavigatorError("download exceeds size limit", "download_too_large"));
                  return;
                }
                chunks.push(chunk);
              });
              stream.on("end", () => resolve());
              // Raw stream errors can embed local paths — never propagate them.
              stream.on("error", () => {
                reject(new NavigatorError("download failed", "download_failed"));
              });
            }),
            downloadStreamTimeoutMs,
            "download timed out",
            "download_timeout",
            () => {
              // A stalled/slow remote response must not keep downloading to
              // tmpfs in the background: destroy the stream AND cancel the
              // Playwright download (the finally below still deletes the temp
              // file).
              stream.destroy();
              void download.cancel().catch(() => {});
            },
          );
        } catch (err) {
          // Any stream failure (over-cap, read timeout, read error) cancels the
          // Playwright download — cancel is idempotent, so the over-cap path is
          // covered here as well.
          await download.cancel().catch(() => {});
          throw err;
        }
        const failure = await download.failure();
        if (failure !== null) {
          throw new NavigatorError("download failed", "download_failed");
        }
        // Teardown race guard: teardownSession may have wiped the session's
        // ArtifactStore while this ingestion was reading the stream. Never
        // re-populate a dead session (that would leak up to 20 MiB until the
        // artifact TTL); fail closed instead — the finally below still deletes
        // the Playwright temp file.
        if (sessions.get(sessionId) !== session) {
          throw new NavigatorError("session closed", "download_failed");
        }
        const filename = sanitizeDownloadFilename(download.suggestedFilename());
        let stored: MediaArtifactDescriptor;
        try {
          stored = store.put({
            sessionId,
            exclaveId: session.exclaveId,
            hubBootId: session.hubBootId,
            mimeType: DOWNLOAD_ARTIFACT_MIME_TYPE,
            filename,
            data: Buffer.concat(chunks, total),
          });
        } catch (err) {
          if (err instanceof ArtifactStoreError) {
            // Map the store's refusal codes onto the download error contract.
            if (err.code === "artifact_too_large") {
              throw new NavigatorError(err.message, "download_too_large");
            }
            throw new NavigatorError(err.message, "artifact_quota_exceeded");
          }
          throw new NavigatorError("download failed", "download_failed");
        }
        const descriptor: DownloadArtifactDescriptor = { ...stored, filename };
        // Metadata only — never bytes, never the suggested (unsanitized) name.
        logLine({
          event: "download.stored",
          sessionId,
          artifactId: descriptor.artifactId,
          byteLength: descriptor.byteLength,
        });
        return descriptor;
      } finally {
        session.activeDownloads.delete(download);
        // The Playwright temp download file never outlives the ingestion.
        await download.delete().catch(() => {});
      }
    }

    function attachPageGuards(session: Session, page: Page): void {
      if (typeof page.on !== "function") return;
      // 0.10.4 T1: host-side document-load tracking for the injected-password
      // lifecycle (reconcileInjectedPasswords in sessions.ts). Playwright
      // emits 'load' from the driver for the MAIN frame on cross-document
      // loads only — page JS can neither forge nor suppress it (the removed
      // main-world marker could be neutralized by overriding
      // Object.getOwnPropertyDescriptor).
      page.on("load", () => notePageLoad(page));
      page.on("dialog", (dialog: { dismiss: () => Promise<void> }) => {
        session.dialogCount += 1;
        void dialog.dismiss().catch(() => {});
      });
      page.on("close", () => {
        if (session.page !== page) return;
        // The active page closed — fall back to the most recent remaining page.
        let fallback: Page | null = null;
        try {
          const pages = session.context.pages();
          for (let i = pages.length - 1; i >= 0; i--) {
            const candidate = pages[i] as Page;
            if (candidate !== page && !candidate.isClosed()) {
              fallback = candidate;
              break;
            }
          }
        } catch {
          fallback = null;
        }
        if (fallback !== null) session.page = fallback;
      });
      // File downloads: every download event is ingested into the session's
      // ArtifactStore (bounded, fail-closed — see ingestDownload). Completed
      // descriptors land in the bounded ring buffer and resolve any per-op
      // waiter armed by navigate/act; ingestion failures reach armed waiters as
      // structured NavigatorErrors and are otherwise logged (metadata only).
      // The waiters present at EVENT time are the ones updated at settle time,
      // so a waiter armed mid-ingestion is never decremented below zero.
      page.on("download", (download: Download) => {
        const armed = [...session.downloadWaiters];
        let downloadUrl: string | null = null;
        try {
          const u = download.url();
          // Empty/missing URLs degrade to null so navigate() falls through to
          // the requested-URL fallback instead of surfacing an empty result URL.
          if (typeof u === "string" && u !== "") downloadUrl = u;
        } catch {
          // Best-effort — the URL fallback in navigate() degrades gracefully.
        }
        for (const waiter of armed) {
          waiter.captured = true;
          waiter.pending += 1;
          waiter.downloadUrl = downloadUrl;
          // Wake at capture time too: event-driven settle waits (act's
          // attachment-response wait) subscribe via waiter.wake and must observe
          // the capture immediately, not only at ingestion settle.
          for (const wake of [...waiter.wake]) wake();
        }
        void ingestDownload(session, session.sessionId, download).then(
          (descriptor) => {
            // Teardown race guard: teardownSession may have wiped the session
            // (store + ring buffer) while this ingestion was in flight. A dead
            // session must not be re-populated — skip the ring buffer and settle
            // armed waiters with a structured failure instead (their ops are
            // aborting anyway; this just unblocks them promptly).
            if (sessions.get(session.sessionId) !== session) {
              const failure = new NavigatorError("session closed", "download_failed");
              for (const waiter of armed) {
                waiter.pending -= 1;
                waiter.latest = null;
                waiter.failure = failure;
                for (const wake of [...waiter.wake]) wake();
              }
              return;
            }
            pushDownloadDescriptor(session, descriptor);
            for (const waiter of armed) {
              waiter.pending -= 1;
              waiter.latest = descriptor;
              waiter.failure = null;
              for (const wake of [...waiter.wake]) wake();
            }
          },
          (err: unknown) => {
            const failure =
              err instanceof NavigatorError
                ? err
                : new NavigatorError("download failed", "download_failed");
            // Metadata only — the raw error can embed paths or page values.
            logLine({
              event: "download.ingest_failed",
              sessionId: session.sessionId,
              code: failure.code ?? "download_failed",
            });
            for (const waiter of armed) {
              waiter.pending -= 1;
              waiter.latest = null;
              waiter.failure = failure;
              for (const wake of [...waiter.wake]) wake();
            }
          },
        );
      });
    }

    /**
     * Fills login-form credentials. Values must never appear in logs, errors or
     * responses: every fill goes through fillHandle, which rethrows a sanitized
     * error because Playwright fill errors can echo the value.
     *
     * Security model (tickets T4/T5/T6, 0.7.14 findings):
     * - Every fill target is resolved to an ElementHandle bound to ONE document
     *   (ticket T5): a lazy selector locator re-resolves after any await and
     *   could land the secret in a navigated document/host. A handle detaches on
     *   navigation instead, failing the fill closed. The live-host check runs
     *   synchronously immediately before each injection, with no await between
     *   the check and the fill call.
     * - The target's own frame origin is verified against the main frame's
     *   origin (ticket T4): a frame-qualified ref into a CROSS-ORIGIN iframe
     *   never receives a secret — the Hub's allowed_domains check covers the
     *   main frame only, so the navigator refuses cross-origin targets itself.
     * - The generic fill searches every match of every selector (a hidden
     *   honeypot no longer shadows the real field), across SAME-ORIGIN frames
     *   only (ticket T6), and prefers a username/password pair that shares a
     *   form/container so multi-form pages are not cross-filled.
     * - The injected password is tracked for screenshot disclosure protection
     *   only AFTER the fill succeeded (ticket T5/T8): tracking before the
     *   fill opened an awaited window between the host check and the
     *   injection, and a failed fill must not arm the reveal scan. The
     *   navigation baseline is host-side driver state (0.10.4 T1) — no
     *   page-world marker is stamped.
     *
     * The whole operation runs under the per-session lock with a backstop
     * timeout that taints the session.
     */
    async function fillSecret(
      sessionId: string,
      input: FillSecretInput,
    ): Promise<FillSecretResult> {
      const session = getSession(sessionId);
      return withSessionLock(session, () =>
        withTimeout(
          executeFillSecret(session, input),
          FILL_TIMEOUT_MS + BACKSTOP_MARGIN_MS,
          "fill timed out",
          "fill_timeout",
          () => taintSession(sessionId, "fill timeout"),
        ),
      );
    }

    /**
     * Run one screenshot body under the full disclosure protection, shared by
     * both result modes: pre-capture reveal scan, the cross-frame password mask,
     * the bounded capture with its taint backstop, and the post-capture TOCTOU
     * scan. The password values never leave this process except as the in-page
     * scan argument. A reveal — or a scan that cannot run — fails closed with
     * screenshot_blocked_sensitive (ticket
     * bafyreiatux7irhvxoqaww643lbqd33pxqcjspxkwtej6cuxea5j6bo6gba).
     *
     * Wrap (ticket
     * bafyreia45kletk72gpwbyjxoycalfkh5p7tcdjq47rntjkta5otf3cfxkm): any non-
     * NavigatorError that escapes the mask build or the capture (e.g. a frame's
     * execution context destroyed between the probe and the mask resolution) is
     * mapped to a sanitized structured NavigatorError — raw Playwright errors can
     * echo page content, URLs or input values and must never reach logs, the
     * control API or an unhandled internal error. The capture ran without a
     * verifiable mask, so it fails closed with screenshot_unmaskable.
     *
     * `options` (0.9.3): the inline navigate/act pipeline passes a shorter
     * `timeoutMs` and `taintOnTimeout: false` — an inline capture breach
     * degrades to a structured omission instead of tainting a healthy session
     * whose host op already succeeded. The standalone screenshot paths keep
     * the defaults (SCREENSHOT_TIMEOUT_MS, taint on wedged capture).
     */
    async function withScreenshotProtection<T>(
      session: Session,
      sessionId: string,
      body: (capture: (quality: number) => Promise<Buffer>) => Promise<T>,
      options: { timeoutMs?: number; backstopMarginMs?: number; taintOnTimeout?: boolean } = {},
    ): Promise<T> {
      if (session.closed) throw new UnknownSessionError();

      try {
        // Reconcile the injected-password set with the live document (real
        // navigation, or a pushState route transition whose scan proves the
        // secret is gone — ticket T8).
        await reconcileInjectedPasswords(session);
        // Follow a popup a previous action opened (ticket T12) before capturing.
        await adoptPendingPopup(session);
        const { page } = session;

        // Snapshot the password set for this capture. While non-empty, the
        // pre/post reveal scans run; the values never leave this process except
        // as the in-page scan argument.
        const passwords = [...session.injectedPasswords];
        const scanNeeded = passwords.length > 0;

        // Pre-capture reveal scan — fail closed on any reveal or scan failure.
        if (scanNeeded) {
          await assertNoRevealedPassword(page, passwords);
        }

        // Native Playwright timeout plus a backstop that taints the session
        // when a capture is wedged past both. Every capture masks password
        // inputs with a solid black box — across every frame that can render
        // them (see buildScreenshotMask). The 0.9.3 inline pipeline passes a
        // shorter timeoutMs and taintOnTimeout:false — an inline capture breach
        // degrades to a structured omission on an already-succeeded host op and
        // must never destroy a healthy session.
        const mask = await buildScreenshotMask(page);
        const timeoutMs = options.timeoutMs ?? SCREENSHOT_TIMEOUT_MS;
        const backstopMarginMs = options.backstopMarginMs ?? BACKSTOP_MARGIN_MS;
        const taintOnTimeout = options.taintOnTimeout ?? true;
        const capture = (quality: number): Promise<Buffer> =>
          withTimeout(
            page.screenshot({
              type: "jpeg",
              quality,
              timeout: timeoutMs,
              mask,
              maskColor: "#000000",
              // 0.9.19: one screenshot pixel per CSS pixel at any
              // devicePixelRatio, so captures share the CSS-pixel coordinate
              // space page.mouse and the drag endpoints use. Visual change on
              // high-DPI displays: captures now carry DPR-times FEWER pixels
              // than the previous "device"-scale default (Playwright's
              // default), i.e. smaller images at the same CSS framing.
              scale: "css",
            }),
            timeoutMs + backstopMarginMs,
            "screenshot timed out",
            "screenshot_timeout",
            taintOnTimeout ? () => taintSession(sessionId, "screenshot timeout") : undefined,
          );

        const result = await body(capture);

        // Post-capture TOCTOU scan: a reveal that appeared during the capture
        // window discards the result and fails closed.
        if (scanNeeded) {
          await assertNoRevealedPassword(page, passwords);
        }

        return result;
      } catch (err) {
        if (err instanceof NavigatorError || err instanceof UnknownSessionError) throw err;
        // Sanitized fail-closed wrap — never propagate a raw error (see doc).
        throw new NavigatorError(SCREENSHOT_UNMASKABLE_MESSAGE, "screenshot_unmaskable");
      }
    }

    /**
     * Legacy inline screenshot (clients that did NOT advertise
     * `browser_direct_media_v1` in HELLO): base64 JPEG inside the op result,
     * bounded to the 96 KiB ops-frame budget via the bounded quality ladder
     * (no viewport downscale anymore). Screenshots are always image/jpeg.
     * Throws screenshot_too_large when even the lowest bounded quality cannot
     * fit — an oversized inline result would blow the Hub->exclave ops frame
     * cap and hard-close the tunnel, so the refusal stays fail-closed.
     */
    async function screenshot(sessionId: string): Promise<ScreenshotResult> {
      const session = getSession(sessionId);
      return withSessionLock(session, () =>
        withScreenshotProtection(session, sessionId, async (capture) => {
          // Quality ladder: step down until the base64 result fits. Each step is
          // a real capture (Playwright re-encodes), bounded by SCREENSHOT_TIMEOUT_MS.
          const base64Limit = screenshotBase64Limit(session.maxResultBytes);
          for (const quality of INLINE_SCREENSHOT_QUALITIES) {
            const buf = await capture(quality);
            const base64 = buf.toString("base64");
            if (base64.length <= base64Limit) {
              return { imageBase64: base64, mimeType: "image/jpeg" };
            }
          }
          throw new NavigatorError("screenshot too large", "screenshot_too_large");
        }),
      );
    }

    /**
     * Artifact-mode screenshot (Phase 0 binary streaming, ticket
     * bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq): ONE capture
     * at a fixed bounded quality (no resize ladder, no viewport downscale — the
     * 2 MiB artifact budget is an order above the old ops-frame budget), stored
     * in the session-scoped ArtifactStore AFTER the disclosure protections, and
     * returned as a metadata-only descriptor. The exclave downloads the raw
     * bytes itself over the direct :9444 media path. A post-capture reveal
     * (TOCTOU) deletes the stored artifact and fails closed — a blocked capture
     * must never be served.
     */
    async function screenshotArtifact(sessionId: string): Promise<ScreenshotArtifactResult> {
      const session = getSession(sessionId);
      return withSessionLock(session, async () => {
        const store = artifactStore;
        if (store === null) {
          throw new NavigatorError("artifact store not configured", "artifact_store_unconfigured");
        }
        // Redaction ordering (review fix): withScreenshotProtection runs the
        // post-capture TOCTOU reveal scan BEFORE returning the buffer, so
        // store.put() below only ever sees fully verified bytes — unverified
        // captures never transiently enter the ArtifactStore or its logs, and a
        // quota overflow can never mask screenshot_blocked_sensitive (the scan
        // has already decided before any quota is spent).
        const buf = await withScreenshotProtection(session, sessionId, (capture) =>
          capture(SCREENSHOT_ARTIFACT_QUALITY),
        );
        // Strictly AFTER the protection (incl. the post-capture scan) succeeds:
        // only now do the bytes enter the store.
        let descriptor: MediaArtifactDescriptor;
        try {
          descriptor = store.put({
            sessionId,
            exclaveId: session.exclaveId,
            hubBootId: session.hubBootId,
            mimeType: "image/jpeg",
            data: buf,
          });
        } catch (err) {
          if (err instanceof ArtifactStoreError) {
            throw new NavigatorError(err.message, err.code);
          }
          // Defensive: never let a raw internal error escape the screenshot op
          // (it could embed memory internals); the control API must only ever
          // see sanitized NavigatorErrors from here.
          throw new NavigatorError("artifact store failure");
        }
        return { artifact: descriptor };
      });
    }

    /**
     * HITP Phase 1 PR 2: capture one operator live-view frame under the FULL
     * disclosure protection (withScreenshotProtection — pre/post reveal
     * scans, the cross-frame password mask, scale:"css"; never a raw
     * page.screenshot). The capture is bounded to 5 s and a wedged capture
     * does NOT taint the session (a live preview frame is disposable).
     *
     * Answers three shapes (LiveFrameResult): a new frame (raw JPEG + sha256
     * + CSS-pixel dimensions parsed from the capture), "unchanged" when the
     * requester's lastSha256 matches the new capture (metadata only, zero
     * pixel bytes), or "suppressed" when the disclosure protection refused
     * the capture (screenshot_blocked_sensitive / screenshot_unmaskable) —
     * the refusal is NOT propagated as an error and NO pixels leave the
     * process, only the reason. Every other error (timeout, unknown/closed
     * session) behaves like the existing screenshot errors. No input,
     * coordinate or pixel bytes are ever logged.
     */
    async function captureLiveFrame(
      sessionId: string,
      input: LiveFrameDto,
    ): Promise<LiveFrameResult> {
      const session = getSession(sessionId);
      return withSessionLock(session, async () => {
        const quality = input.quality ?? LIVE_FRAME_DEFAULT_QUALITY;
        try {
          return await withScreenshotProtection(
            session,
            sessionId,
            async (capture) => {
              const jpeg = await capture(quality);
              const dims = jpegDimensions(jpeg);
              if (dims === null) {
                // Fail closed: a capture that is not a decodable JPEG never
                // reaches the operator — no pixels, no dimensions.
                throw new NavigatorError("live frame capture is not a decodable JPEG");
              }
              const sha256 = createHash("sha256").update(jpeg).digest("hex");
              if (input.lastSha256 !== undefined && input.lastSha256 === sha256) {
                // Dedup: the requester already holds these exact pixels —
                // answer metadata only, zero pixel bytes.
                return {
                  kind: "unchanged",
                  sha256,
                  width: dims.width,
                  height: dims.height,
                };
              }
              return { kind: "frame", jpeg, sha256, width: dims.width, height: dims.height };
            },
            { timeoutMs: LIVE_FRAME_TIMEOUT_MS, taintOnTimeout: false },
          );
        } catch (err) {
          // The disclosure protection's refusal answers a suppressed
          // metadata shape instead of an error (the operator console shows
          // a redaction overlay); every other error propagates unchanged.
          if (err instanceof NavigatorError) {
            if (err.code === "screenshot_blocked_sensitive") {
              return { kind: "suppressed", reason: "sensitive" };
            }
            if (err.code === "screenshot_unmaskable") {
              return { kind: "suppressed", reason: "unmaskable" };
            }
          }
          throw err;
        }
      });
    }

    /**
     * HITP Phase 1 PR 2: dispatch ONE validated operator input through the
     * shared low-level input gate (input-gate.ts) — raw page.mouse.* /
     * page.keyboard.*, no humanization, no logging of keys/coords/text. A
     * refused browser-chrome combo throws InputGateError, which the control
     * API maps to 422 shortcut_blocked. Unknown/closed sessions follow the
     * existing patterns (UnknownSessionError -> 404).
     */
    async function operatorInput(sessionId: string, input: OperatorInputDto): Promise<void> {
      const session = getSession(sessionId);
      return withSessionLock(session, async () => {
        if (session.closed) throw new UnknownSessionError();
        await dispatchOperatorInput(session, input);
      });
    }

    /**
     * HITP Phase 1 PR 2: apply the operator takeover state.
     * - active:true sets recordingSuppressed IRREVERSIBLY (even when
     *   recordVideo is off — fail-closed): Playwright cannot pause or mask a
     *   live recording retroactively, so captureRecording discards the video
     *   at close and teardown wipes videoDir on every path.
     * - active:false releases every held key/button best-effort
     *   (releaseHeldInput — the stuck-input release on takeover end).
     * Unknown/closed sessions follow the existing patterns. Metadata-only
     * logging; no input payload is ever logged.
     */
    async function setTakeoverState(sessionId: string, input: TakeoverStateDto): Promise<void> {
      const session = getSession(sessionId);
      return withSessionLock(session, async () => {
        if (session.closed) throw new UnknownSessionError();
        if (input.active) {
          session.recordingSuppressed = true;
          logLine({ event: "session.takeover_recording_suppressed", sessionId });
          return;
        }
        await releaseHeldInput(session);
      });
    }

    async function closeSession(
      sessionId: string,
      opts: { immediateRevoke?: boolean; saveProfile?: boolean } = {},
    ): Promise<CloseSessionResult> {
      const session = sessions.get(sessionId);
      if (session === undefined) {
        // A close that arrives while the open is still in flight (the Hub
        // best-effort closes on any open failure/timeout) CANCELS the in-flight
        // open instead of failing — the open checks its cancellation token
        // after every await and tears down instead of registering an orphan
        // session, proxy or ingress registration.
        const inFlight = inFlightOpens.get(sessionId);
        if (inFlight !== undefined) {
          inFlight.cancelled = true;
          logLine({ event: "session.open_cancelled", sessionId });
          return { recording: null, profileSaved: false };
        }
        throw new UnknownSessionError();
      }
      // Mark closed and remove from the registry FIRST — ops queued on the
      // session lock see closed=true and abort instead of mutating a dead
      // session, and no new op can start.
      session.closed = true;
      sessions.delete(sessionId);
      // Wait briefly for in-flight ops to settle so close wins cleanly; a wedged
      // op must not deadlock shutdown — the wait is bounded and teardown proceeds
      // regardless (the browser close kills whatever is still in flight).
      await withTimeout(
        withSessionLock(session, () => Promise.resolve()),
        CLOSE_LOCK_WAIT_MS,
        "close lock wait timed out",
        "close_lock_timeout",
      ).catch(() => {});
      // Teardown order: ingress first (kills the READY pool and active
      // streams the proxy may be waiting on), then bounded proxy/context/browser
      // closes — an active CONNECT tunnel cannot deadlock shutdown. A recording
      // session keeps a bounded media-retention window (immediateRevoke=false);
      // every other path revokes fully. Profile save is FAIL-CLOSED: only an
      // explicit saveProfile:true on a non-immediate close commits a
      // profile-bound session back to its saved profile; an absent flag (any
      // caller that did not ask for a save) discards the staging dir.
      const immediateRevoke = opts.immediateRevoke === true;
      const saveProfile = !immediateRevoke && opts.saveProfile === true;
      const { recording, profileSaved } = await teardownSession(
        session,
        sessionId,
        "session closed",
        immediateRevoke,
        saveProfile,
      );
      logLine({
        event: "session.close",
        sessionId,
        ...(recording !== null ? { recording: recording.artifactId } : {}),
        ...(profileSaved ? { profileSaved: true } : {}),
      });
      return { recording, profileSaved };
    }

    async function killAll(): Promise<void> {
      // Mark every in-flight open as cancelled. Each open checks its own
      // token after every await — a launch that completes after killAll returns
      // will tear down its browser instead of registering an orphan session.
      for (const inFlight of inFlightOpens.values()) {
        inFlight.cancelled = true;
      }
      // Close all registered sessions with an immediate full revoke (navigator
      // teardown keeps no media-retention window).
      for (const sessionId of [...sessions.keys()]) {
        await closeSession(sessionId, { immediateRevoke: true }).catch(() => {});
      }
      // Drop the closed-recording registry and fully revoke its ingress sessions
      // (wipe + tombstone) — no retention survives killAll.
      for (const [sessionId, entry] of [...closedRecordings]) {
        clearTimeout(entry.timer);
        artifactStore?.delete(sessionId, entry.artifact.artifactId);
        egressIngress?.revokeSession(sessionId, "kill_all");
      }
      closedRecordings.clear();
      for (const sessionId of [...controlMediaStreams.keys()]) {
        cancelControlMediaStreams(sessionId);
      }
      // Belt-and-braces: wipe any artifact that outlived its session (navigator
      // teardown wipes the whole store).
      artifactStore?.wipeAll();
      // Wait for in-flight opens to settle. Cancelled opens reject with
      // NavigatorError("session cancelled during open") after tearing down;
      // allSettled absorbs those rejections.
      await Promise.allSettled([...inFlightOpens.values()].map((f) => f.promise));
    }

    /**
     * Close every registered session whose grant hubBootId differs from the
     * given one (Hub startup after a restart mints a new boot id; old grants are
     * invalid). Returns the number of sessions closed. The ingress side is
     * handled by EgressIngress.revokeStaleSessions (wired in the control API).
     */
    async function revokeStaleHubSessions(hubBootId: string): Promise<number> {
      // In-flight opens registered under an older boot id are cancelled too:
      // their grant is invalid now, and the open checks its cancellation token
      // after every await and tears down instead of registering.
      for (const inFlight of inFlightOpens.values()) {
        if (inFlight.hubBootId !== hubBootId) inFlight.cancelled = true;
      }
      let closed = 0;
      for (const [sessionId, session] of [...sessions]) {
        if (session.hubBootId !== hubBootId) {
          // Stale-boot grants are invalid — revoke fully, no retention window.
          await closeSession(sessionId, { immediateRevoke: true }).catch(() => {});
          closed += 1;
        }
      }
      // Stale-boot CLOSED RECORDINGS must not survive either: clear their TTL
      // timers, cancel their :9300 artifact streams, delete the stored artifact
      // and revoke the media-only ingress session. The ingress-side revoke of
      // stale-boot sessions is EgressIngress.revokeStaleSessions (control API);
      // here we additionally destroy the retention entries the ingress does not
      // know about.
      for (const [sessionId, entry] of [...closedRecordings]) {
        if (entry.hubBootId !== hubBootId) {
          clearTimeout(entry.timer);
          closedRecordings.delete(sessionId);
          cancelControlMediaStreams(sessionId);
          artifactStore?.delete(sessionId, entry.artifact.artifactId);
          egressIngress?.revokeSession(sessionId, "stale_hub_boot");
        }
      }
      return closed;
    }

    // --- Bind the public operation surface (bound instance properties) ---
    this.configureBrowserLaunch = configureBrowserLaunch;
    this.buildBrowserEnv = buildBrowserEnv;
    this.deleteSavedProfile = deleteSavedProfile;
    this.gcSavedProfiles = gcSavedProfiles;
    this.sessionCount = sessionCount;
    this.openSession = openSession;
    this.navigate = navigate;
    this.reload = reload;
    this.getCurrentUrl = getCurrentUrl;
    this.listDownloads = listDownloads;
    this.snapshot = snapshot;
    this.act = act;
    this.fillSecret = fillSecret;
    this.screenshot = screenshot;
    this.screenshotArtifact = screenshotArtifact;
    this.captureLiveFrame = captureLiveFrame;
    this.operatorInput = operatorInput;
    this.setTakeoverState = setTakeoverState;
    this.closeSession = closeSession;
    this.killAll = killAll;
    this.revokeStaleHubSessions = revokeStaleHubSessions;
    this.lookupControlArtifact = lookupControlArtifact;
    this.openControlArtifactStream = openControlArtifactStream;
    this.runEditableContentPhase1 = runEditableContentPhase1;
    this.assertNoEditableContentPhase = assertNoEditableContentPhase;
  }
}
