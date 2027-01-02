import fs from "node:fs";
import { homedir, tmpdir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import {
  type BrowserAutoScreenshotMode,
  type BrowserFillStatus,
  type BrowserProfileStatus,
  type BrowserSnapshotMode,
  MAX_DRAG_STEPS,
  type NavigatorErrorCode,
} from "@muzzle/protocol/browser-dto";
import {
  type DownloadArtifactDescriptor,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import {
  CoerceNumber,
  IsBlankAsAbsent,
  IsInt,
  IsOptional,
  IsString,
  isAbsolutePath,
  Max,
  Min,
  Trim,
  Validator,
} from "@muzzle/validator";
import type {
  Browser,
  BrowserContext,
  Download,
  ElementHandle,
  Frame,
  JSHandle,
  Locator,
  Page,
  Response,
} from "playwright-core";
import { isPlaywrightTimeoutError } from "./browser-error-adapter";
import { type ChallengeState, detectChallenge } from "./challenge";
import { type ConnectProxyHandle } from "./connect-proxy";
import type { ActAction, SecretField } from "./dto";
import {
  type EditableContentRequest,
  type EditableStash,
  editableContentOp,
} from "./editable-content";
import {
  gateMouseClick,
  gateMouseDown,
  gateMouseMove,
  gateMouseUp,
  heldModifierSpellings,
  type InputGateState,
  isShortcutDenied,
} from "./input-gate";
import { isNativePickerInputType } from "./native-ui";
import {
  type RevealScanRequest,
  type RevealScanResult,
  revealScanOp,
  textContainsInjectedPassword,
} from "./reveal-scan";
import { withSerializedParts } from "./serialized-ops";

/**
 * Shared stateless surface for the navigator session layer: types, constants,
 * error classes, pure parsing/redaction helpers and the ForTest timeout knobs
 * used by the characterization suites.
 *
 * The stateful operations (openSession/closeSession/navigate/snapshot/act/
 * fillSecret/screenshot and friends) and the mutable registries they own
 * (sessions, closedRecordings, controlMediaStreams, inFlightOpens) plus the
 * injected runtime dependencies (EgressIngress, ArtifactStore, ProfileStore)
 * live in ./session-service.ts as a constructor-injected SessionService;
 * nothing stateful remains at module level here except the explicit ForTest
 * knobs below.
 *
 * Security invariants (unchanged):
 * - never log page content or input values — log lines carry event names and
 *   session ids only;
 * - every error thrown here is either UnknownSessionError (fixed message) or a
 *   NavigatorError whose message is sanitized by construction. Raw
 *   Playwright/Camoucat errors can echo input values or page content and must
 *   never reach logs or HTTP responses.
 */

export const CAMOUCAT_ENTRY = process.env.CAMOUCAT_ENTRY ?? "camoucat";

// ---------------------------------------------------------------------------
// Phase 1 video recording env (ticket
// bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq). AGENTS.md:
// env values are parsed through @muzzle/validator DTOs, never handwritten
// Number()/regex checks.
// ---------------------------------------------------------------------------

/** Bounded media-retention window after a closed recording (env ms, clamped). */
class MediaRetentionMsEnvDto extends Validator {
  @Max(3_600_000)
  @Min(1_000)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

/** Optional base dir for per-session recordVideo dirs (must be absolute, ..-free). */
class VideoDirEnvDto extends Validator {
  @IsString()
  @IsOptional()
  value?: string;
}

/**
 * How long a closed session's recording stays fetchable over the media paths
 * after close (default 5 min; the env DTO accepts 1 s..1 h and an out-of-range
 * or junk value falls back to the default — nothing is clamped). The window is
 * also bounded
 * by the grant expiry; at its end the ingress session is fully revoked
 * (artifacts wiped + tombstone) — see EgressIngress.suspendForMediaRetention.
 */
export function closedMediaRetentionMs(): number {
  const parsed = MediaRetentionMsEnvDto.validate({
    value: process.env.NAVIGATOR_MEDIA_RETENTION_MS,
  });
  return parsed.ok && parsed.value.value !== undefined ? parsed.value.value : 5 * 60_000;
}

/**
 * Base directory for the per-session Playwright recordVideo dirs. Default:
 * the OS temp dir — in the navigator container that is the compose /tmp
 * tmpfs overlay (bounded, lost on restart, never the read-only rootfs).
 * NAVIGATOR_VIDEO_DIR overrides it (absolute, ..-free paths only).
 */
export function videoDirBase(): string {
  const parsed = VideoDirEnvDto.validate({ value: process.env.NAVIGATOR_VIDEO_DIR });
  if (parsed.ok && parsed.value.value !== undefined && isAbsolutePath(parsed.value.value)) {
    return parsed.value.value;
  }
  return tmpdir();
}

/**
 * Create the per-session download directory passed to Playwright as
 * `downloadsPath` (Camoucat forwards the option through to
 * playwright-core's launch, which honors it — verified against the pinned
 * camoucore 0.8.3 / playwright-core 1.62: buildLaunchOptions spreads unknown
 * options via `...passthrough` into the launch options, and browserType.launch
 * uses `options.downloadsPath || artifactsDir`).
 *
 * Why a supervisor-created dir instead of Playwright's default
 * `tmpdir()/playwright-artifacts-*`: Playwright mkdtemp's that default dir as
 * the DRIVER process (mode 0700), then has the BROWSER process write downloaded
 * files into it. Under the container's uid split the driver is the supervisor
 * (uid 1000) and the browser child is uid 1001, so the browser cannot write
 * into the 0700 driver-owned dir — the download never starts, no "download"
 * event fires and page.goto hangs until its timeout. A per-session dir we
 * create and widen ourselves avoids that, and avoids scanning /tmp (which
 * would follow symlinks planted by the browser uid and chmod arbitrary
 * supervisor-owned directories — a uid-split privilege escalation).
 *
 * The dir is created with mkdtemp (unique, fails if the name exists — no
 * pre-planting) and chmod'ed BEFORE the browser is launched, so no other
 * process can race the permission change. Mode 01777 mirrors the /tmp tmpfs
 * semantics the entrypoint already establishes: the browser uid can create
 * its download files, the sticky bit stops it from deleting or renaming
 * files owned by others, and the dir owner (this supervisor) retains full
 * control for teardown. The dir lives on the container's single-tenant /tmp
 * tmpfs (bounded, lost on restart, never the read-only rootfs) and is removed
 * at session teardown like the recordVideo dir.
 */
export function createDownloadsDir(): string {
  const dir = fs.mkdtempSync(join(tmpdir(), "muzzle-downloads-"));
  fs.chmodSync(dir, 0o1777);
  return dir;
}

/**
 * Bounded resolution of a recorded video (Playwright recordVideo `size`):
 * caps the encoded bitrate, so the tmpfs file cannot grow unbounded during a
 * session. The hard byte cap is enforced again at close (the file only
 * finalizes on context close).
 */
export const RECORD_VIDEO_SIZE = { width: 640, height: 360 } as const;

/**
 * Whether Playwright's pinned ffmpeg build is present in the browser
 * registry dir (PLAYWRIGHT_BROWSERS_PATH, else <home>/.cache/ms-playwright;
 * the executable lives in an ffmpeg-<rev>/ subdir). recordVideo renders the
 * .webm through this binary, and a missing binary throws INSIDE a page-attach
 * handler — an uncaught exception that would kill the whole supervisor and
 * every live session. The navigator image bakes ffmpeg in (see Dockerfile);
 * this pre-check turns a missing binary into a clean, coded open failure.
 */
export function ffmpegAvailable(): boolean {
  const envPath = process.env.PLAYWRIGHT_BROWSERS_PATH;
  const base =
    envPath === undefined || envPath === "" || envPath === "0"
      ? join(homedir(), ".cache", "ms-playwright")
      : isAbsolute(envPath)
        ? envPath
        : resolve(process.env.INIT_CWD ?? process.cwd(), envPath);
  let entries: string[];
  try {
    entries = fs.readdirSync(base);
  } catch {
    return false;
  }
  for (const entry of entries) {
    if (!entry.startsWith("ffmpeg-")) continue;
    let binaries: string[];
    try {
      binaries = fs.readdirSync(join(base, entry));
    } catch {
      continue;
    }
    for (const binary of binaries) {
      if (!binary.startsWith("ffmpeg")) continue;
      try {
        fs.accessSync(join(base, entry, binary), fs.constants.X_OK);
        return true;
      } catch {
        // not executable — try the next candidate
      }
    }
  }
  return false;
}

/** Max closed-recording registry entries (bounded retention memory). */
export const MAX_CLOSED_RECORDINGS = 8;

// ---------------------------------------------------------------------------
// Bounded timeouts and size limits for every browser operation.
// A wedged Camoucat launch, aria snapshot or screenshot must not hang the
// control API forever — each operation races against a deadline and fails
// with a sanitized NavigatorError.
//
// F05: these bounds are the INNERMOST layer of the per-method op deadline
// matrix owned by `@muzzle/protocol/op-deadlines` (client/wire deadline >
// Hub-enforced deadline > navigator bound). The matrix mirrors the values
// below as each method group's `navigatorMs`; the contract test
// (sessions-deadlines.test.ts) pins the two owners together so a bound
// change here cannot drift silently from the Hub/client deadlines above it.
// ---------------------------------------------------------------------------

/** Max time for a Camoucat browser launch (cold start pulls the pinned build). */
export const LAUNCH_TIMEOUT_MS = 120_000;
/** Max time for a single aria snapshot capture. */
export const SNAPSHOT_TIMEOUT_MS = 30_000;
/** Max time for a single screenshot capture attempt. */
export const SCREENSHOT_TIMEOUT_MS = 60_000;
/** Max navigation timeout (matches the Playwright goto timeout). */
export const NAVIGATE_TIMEOUT_MS = 30_000;
/** Max time for one act action (click/fill/type/press). */
export const ACT_TIMEOUT_MS = 30_000;
/** Max time for one fill_secret operation (all fields). */
export const FILL_TIMEOUT_MS = 30_000;
/** Max time to create a browser context or page during openSession. */
export const CONTEXT_CREATE_TIMEOUT_MS = 30_000;
/** Max time for a page title read or a viewport resize. */
export const PAGE_META_TIMEOUT_MS = 10_000;
/** Max time to read one browser download stream (bounded with withTimeout). */
export const DOWNLOAD_STREAM_TIMEOUT_MS = 30_000;
export let downloadStreamTimeoutMs = DOWNLOAD_STREAM_TIMEOUT_MS;
/**
 * Test seam (pattern: setFillEnabledWaitMsForTests): shrink the download
 * stream bound so timeout behavior is unit-testable. Null restores the
 * production value.
 */
export function setDownloadStreamTimeoutMsForTest(ms: number | null): void {
  downloadStreamTimeoutMs = ms ?? DOWNLOAD_STREAM_TIMEOUT_MS;
}
/** Max time navigate/act wait for a captured download's ingestion to settle. */
export const DOWNLOAD_SETTLE_TIMEOUT_MS = 30_000;
/** Max concurrent download ingestions per session (excess is cancelled). */
export const MAX_CONCURRENT_DOWNLOADS_PER_SESSION = 2;
/** Bounded per-session ring buffer of completed download descriptors. */
export const DOWNLOAD_RING_BUFFER_MAX = 16;
/**
 * Local-development fallback per-result budget (1 MiB), used ONLY when the
 * Hub did not pass maxResultBytes on openSession (direct control-API access
 * with no Hub in the path — there is no wire cap to protect then). It is
 * deliberately NOT a clamp on Hub-derived budgets: the Hub hands
 * browserMaxResultBytes() (the OpResult wire cap minus envelope headroom,
 * ~256 KiB), which is always smaller, so this value is unreachable in
 * production and must not masquerade as a snapshot size limit.
 */
export const LOCAL_DEV_MAX_RESULT_BYTES = 1024 * 1024; // 1 MiB
/**
 * Internal OOM guard on the RAW capture (0.9.2): the raw aria snapshot is
 * bounded at 2 MiB before redaction/compaction, so a pathological page
 * cannot exhaust memory - while a large raw snapshot that compacts under
 * the wire budget still succeeds in compact/interactive mode (the wire
 * budget itself is enforced on the compacted OUTPUT, see snapshotCycle).
 */
export const MAX_RAW_SNAPSHOT_BYTES = 2 * 1024 * 1024; // 2 MiB
/** Absolute cap for a screenshot base64 payload (96 KiB ≈ 72 KiB binary). */
const MAX_SCREENSHOT_BASE64 = 96 * 1024;

// ---------------------------------------------------------------------------
// 0.9.3 inline visual feedback: bounded inline JPEG captures that ride in
// navigate/act results (opt-in includeScreenshot, or the session's
// autoScreenshot "on_change" mode). One fast preset only — agents needing
// high-res captures use the standalone browser_screenshot artifact path.
// ---------------------------------------------------------------------------

/** Inline base64 ceiling: 96 KiB base64 ≈ 72 KiB raw JPEG (0.9.15, raised
 *  from 48 KiB to match MAX_SCREENSHOT_BASE64 so dense pages stop getting
 *  screenshotOmitted "too_large"). */
export const INLINE_SCREENSHOT_MAX_BASE64_BYTES = 96 * 1024;
/** Inline quality ladder: start at 40, fall back to 20 (at most 2 captures). */
export const INLINE_VISUAL_QUALITIES = [40, 20];
/**
 * Bounded visual settle before an inline capture: resolves on two painted
 * frames (requestAnimationFrame x 2, typically ~32 ms) and never waits
 * longer than this cap. Advisory only — a timeout never fails or taints
 * the host operation.
 */
export const INLINE_SCREENSHOT_SETTLE_MAX_MS = 350;
/**
 * Per-capture bound for the inline ladder — deliberately shorter than the
 * standalone SCREENSHOT_TIMEOUT_MS so inline feedback never stalls an
 * action. A breach degrades to screenshotOmitted "screenshot_timeout"
 * WITHOUT tainting the session (the host op already succeeded).
 */
export const INLINE_SCREENSHOT_TIMEOUT_MS = 3_000;
/**
 * Reserve (bytes) below the per-result budget when measuring an inline
 * screenshot, covering the JSON wrapper delta between the result object
 * measured here and the frame the Hub finally encodes (the "screenshot"
 * key with its nested payload keys). Deliberately generous — an omitted
 * screenshot costs one extra browser_screenshot call, an overflowing
 * frame hard-closes the tunnel.
 */
export const INLINE_SCREENSHOT_RESERVE_BYTES = 128;

/**
 * Effective snapshot budget: the session's per-result budget, floored at 1
 * byte. Compared against the UTF-8 byte length of the JSON-encoded payload —
 * the wire codec measures UTF-8 BYTES against the OpResult cap, not UTF-16
 * code units (0.7.14 finding: a CJK-heavy snapshot passes a `.length` check
 * while blowing the wire cap and hard-closing the tunnel). The absolute wire
 * ceiling lives in @muzzle/wire (OP_RESULT_MAX_BYTES) and in the Hub's
 * browserMaxResultBytes derivation — not here.
 */
export function snapshotByteLimit(maxResultBytes: number): number {
  return Math.max(1, maxResultBytes);
}

/** UTF-8 byte length of a string — the measure the wire codec enforces. */
export function utf8ByteLength(s: string): number {
  return Buffer.byteLength(s, "utf8");
}

/** Effective screenshot base64 budget: clamped to the absolute cap. */
export function screenshotBase64Limit(maxResultBytes: number): number {
  return Math.min(MAX_SCREENSHOT_BASE64, Math.max(1, maxResultBytes));
}
/** Bounded waits inside closeSession/killAll teardown. */
export const PROXY_STOP_TIMEOUT_MS = 10_000;
export const CONTEXT_CLOSE_TIMEOUT_MS = 10_000;
export const BROWSER_CLOSE_TIMEOUT_MS = 15_000;
/** How long closeSession waits for in-flight ops before tearing down anyway. */
export const CLOSE_LOCK_WAIT_MS = 5_000;
/**
 * Round-4 finding 1 (observed live on 0.8.0): Firefox buffers persistent-
 * profile storage writes (localStorage, IndexedDB, cookies) and flushes them
 * to the user-data dir on a ~5 s cadence. teardownSession used to close the
 * context immediately and then commit, so a browser_close within ~5 s of the
 * last write killed the browser before the pending writes reached disk — the
 * close answered profileSaved:true while the most recent data was lost.
 * On the clean normal-save path ONLY, teardownSession waits this bounded
 * grace window BEFORE closing the context so the pending writes flush into
 * the staging dir. Forced/no-save/taint/expiry/crash paths never wait (they
 * never save), and a revoked profile skips the wait (its staging dir is
 * discarded either way). Bounded by the close budget: the Hub's navigator-
 * client call timeout is 60 s and the context close is capped at
 * CONTEXT_CLOSE_TIMEOUT_MS (10 s), so the grace cannot push a close past the
 * Hub deadline.
 */
export const PROFILE_FLUSH_GRACE_MS = 6_000;
/** Effective flush grace window (test-seam override, see below). */
export let profileFlushGraceMs = PROFILE_FLUSH_GRACE_MS;

/**
 * Test seam: override the profile flush grace window (null restores the
 * production default). Unit tests use a short override instead of sleeping
 * out the real 6 s; production behavior is unchanged.
 */
export function setProfileFlushGraceMsForTest(ms: number | null): void {
  profileFlushGraceMs = ms ?? PROFILE_FLUSH_GRACE_MS;
}

/**
 * 0.9.22 localStorage (LSNG) regression fix bounds. Firefox flushes the
 * content process's localStorage datastore to
 * storage/default/<origin>/ls/data.sqlite on a ~5 s cadence measured from
 * the last WRITE (measured on the pinned camoucat build: the db file
 * appeared ~5.0 s after the write, whether the page stayed open or was
 * navigated away). Navigating the open pages to about:blank before the
 * close triggers the document unload (pagehide) and BOUNDS the last
 * possible page-JS write to the unload moment, but the cadence flush
 * itself still needs up to ~5 s to reach disk.
 *
 * teardownSession merges this settle with the round-4 flush grace into ONE
 * bounded wait window on the clean save path (never two sequential
 * sleeps): the window is max(profileFlushGraceMs,
 * profilePostUnloadSettleMs) — both 6 s in production — measured from
 * max(lastMutationAt, flushCompletedAt) when pages were unloaded (the
 * unload bounds every page-JS write; flushCompletedAt is always >=
 * lastMutationAt), and from lastMutationAt alone when no pages were open
 * (no page-JS write is possible then — the round-4 idle-aware behavior is
 * preserved). Every bound is fail-safe: a wedged page or a beforeunload
 * dialog must never wedge closeSession.
 */
export const PROFILE_FLUSH_PAGE_GOTO_TIMEOUT_MS = 2_000;
export const PROFILE_FLUSH_PAGES_TOTAL_TIMEOUT_MS = 3_000;
export const PROFILE_POST_UNLOAD_SETTLE_MS = 6_000;
/** Effective post-unload settle (test-seam override, see below). */
export let profilePostUnloadSettleMs = PROFILE_POST_UNLOAD_SETTLE_MS;

/**
 * Test seam: override the post-unload settle window (null restores the
 * production default). Unit tests use a short override instead of sleeping
 * out the real 6 s; production behavior is unchanged.
 */
export function setProfilePostUnloadSettleMsForTest(ms: number | null): void {
  profilePostUnloadSettleMs = ms ?? PROFILE_POST_UNLOAD_SETTLE_MS;
}

/**
 * SpeedUp Phase 2: the REMAINING flush grace for a clean persistent-profile
 * close. Firefox flushes profile storage on a ~5 s cadence measured from the
 * last WRITE, so the time since the session's last profile-mutating activity
 * (lastMutationAt — successful navigate/act/fill_secret) already counts
 * toward the window: an agent that thought for 6 s (or took a snapshot)
 * before closing needs 0 ms of additional sleep, while an immediate close
 * after a write still gets the full grace. Exported for the unit tests that
 * pin the math. Never negative; never above graceMs.
 */
export function remainingFlushGraceMs(
  lastMutationAt: number,
  now: number,
  graceMs: number,
): number {
  return Math.max(0, Math.min(graceMs, graceMs - (now - lastMutationAt)));
}
/**
 * Backstop margin above a Playwright-native timeout. The native timeout
 * aborts the operation inside Playwright; the backstop only fires when the
 * operation is wedged beyond it, and then taints the session (fail-closed).
 */
export const BACKSTOP_MARGIN_MS = 5_000;

/** Effective inline capture bounds (test-seam override, see below). */
export let inlineScreenshotTimeoutMs = INLINE_SCREENSHOT_TIMEOUT_MS;
export let inlineScreenshotBackstopMarginMs = BACKSTOP_MARGIN_MS;

/**
 * Test seam: override the inline capture bounds (null restores the
 * production defaults). Unit tests shrink BOTH the native timeout and the
 * backstop margin instead of sleeping out the real 3 s + 5 s; production
 * behavior is unchanged.
 */
export function setInlineScreenshotTimeoutMsForTests(ms: number | null): void {
  inlineScreenshotTimeoutMs = ms ?? INLINE_SCREENSHOT_TIMEOUT_MS;
  inlineScreenshotBackstopMarginMs = ms ?? BACKSTOP_MARGIN_MS;
}

/**
 * Race a promise against a deadline. On timeout, rejects with a sanitized
 * NavigatorError — the underlying operation may still be running, but the
 * caller is unblocked and the error never leaks internals. onTimeout
 * runs when the deadline fires (used to taint the session so a late
 * completion cannot mutate a session the caller already saw fail).
 */
export function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  timeoutMessage: string,
  timeoutCode?: NavigatorErrorCode,
  onTimeout?: () => void,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      onTimeout?.();
      reject(new NavigatorError(timeoutMessage, timeoutCode));
    }, timeoutMs);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err instanceof Error ? err : new Error(String(err)));
      },
    );
  });
}

export interface CamoucatLaunchOptions {
  /** Mirrors camoucore's Headless type (boolean | "virtual" | "virtual-gpu"). */
  headless?: boolean | "virtual" | "virtual-gpu";
  proxy?: { server: string; username?: string; password?: string };
  geoip?: string | boolean;
  /**
   * Mirrors camoucore's LaunchOptions.os: the OS identity a GENERATED
   * fingerprint may claim (camoucore ignores it when a custom fingerprint
   * is supplied). Muzzle pins it to the host OS (detectHostOs in
   * ./profile-store) — see the launch comment in session-service.ts for
   * the Turnstile A/B evidence; persistent profiles carry their own
   * fingerprint, migrated host-consistent by ProfileStore.prepare().
   */
  os?: string | string[];
  block_webrtc?: boolean;
  i_know_what_im_doing?: boolean;
  /**
   * Mirrors camoucore's LaunchOptions.disable_coop: sets the Firefox pref
   * browser.tabs.remote.useCrossOriginOpenerPolicy=false, so cross-origin
   * iframes (OOPIFs) are NOT put in a separate cross-origin isolated process
   * group and mouse events dispatched into them (e.g. the Cloudflare
   * Turnstile checkbox) actually register. Trade-off (camoucore warning):
   * disabling COOP can potentially be detected by sophisticated WAFs —
   * accepted deliberately, see the launch comment below.
   */
  disable_coop?: boolean;
  /**
   * Mirrors camoucore's LaunchOptions.exclude_addons (DefaultAddon[]):
   * default addons bundled with Camoucat that must NOT be installed.
   * Muzzle passes EXCLUDED_DEFAULT_ADDONS (["UBO"]) on every launch —
   * see that constant for why the bundled uBlock Origin is excluded.
   */
  exclude_addons?: readonly string[];
  /**
   * Mirrors camoucore's HumanizeSetting (boolean | Record<string, unknown> |
   * null): `true` runs myuri human-like mouse paths/clicks/typing/scroll on
   * every input channel, driver-side. The browser never humanizes input
   * itself; each Playwright input call still reaches the page as the one
   * native-looking event it asks for.
   */
  humanize?: boolean | Record<string, unknown> | null;
  /** Scrubbed child environment (allowlist — no supervisor secrets). */
  env?: Record<string, string>;
  /** Custom browser executable (the uid-split wrapper in compose). */
  executable_path?: string;
  /**
   * Phase 1 persistent profile (mirrors camoucore's persistent-context
   * launch options): launch with a PERSISTENT context rooted at
   * user_data_dir instead of a fresh ephemeral profile. The dir is the
   * session's .staging/<sessionId> on the persistent profile volume; a
   * normal close saves it back to the saved profile. Only set together.
   */
  persistent_context?: boolean;
  user_data_dir?: string;
  /**
   * The fingerprint object persisted in the profile's meta.json and reused
   * on every restore (fingerprint continuity across sessions). Opaque to
   * the navigator — generated once at profile creation, passed through to
   * the launcher.
   */
  fingerprint?: Record<string, unknown>;
  /**
   * recordVideo for a PERSISTENT context (Playwright takes it as a launch
   * option there, not a newContext option). Only set when
   * persistent_context is set; ephemeral sessions keep passing recordVideo
   * to newContext exactly as before.
   */
  recordVideo?: { dir: string; size: { width: number; height: number } };
  /**
   * Passed through to the launcher (camoucore forwards unknown options to
   * Playwright). For a PERSISTENT context this is the only way to set it —
   * the context is created by the launch itself, so newContext options do
   * not apply. Ephemeral sessions keep passing it to newContext.
   */
  ignoreHTTPSErrors?: boolean;
  /**
   * Playwright launch option (camoucore forwards it via ...passthrough):
   * the directory the browser writes downloaded files into. Set to the
   * per-session dir from createDownloadsDir() — see there for why
   * Playwright's default artifacts dir does not work under the uid split.
   */
  downloadsPath?: string;
  /**
   * 0.9.18 egress identity: the session's effective BCP-47 locale, passed
   * through to camoucore's `locale` launch option (applied AFTER the
   * fingerprint merge, so it wins over anything the persisted fingerprint
   * carries). Absent keeps the geoip:false en-US default.
   */
  locale?: string;
  /**
   * 0.9.18 egress identity: the session's effective IANA timezone, passed
   * through to camoucore's `config.timezone`. Absent keeps the container
   * default (UTC).
   */
  config?: { timezone?: string };
}

/**
 * camoucore's Camoucat returns a Browser for a normal launch but the
 * BrowserContext DIRECTLY for persistent_context: true (it calls
 * playwright.launchPersistentContext and wraps THAT context's close to tear
 * down the virtual display — sync_api.d.ts: `Camoucat(options & {
 * persistent_context: true }): Promise<BrowserContext>`). Callers must handle
 * both shapes; a persistent handle has no .contexts()/.newContext().
 */
export type CamoucatLauncher = (
  options: CamoucatLaunchOptions,
) => Promise<Browser | BrowserContext>;

// ESM-only package: a bare specifier resolves when the navigator cwd contains
// node_modules; an absolute path works too (ESM ignores NODE_PATH).
export const { Camoucat } = (await import(CAMOUCAT_ENTRY)) as { Camoucat: CamoucatLauncher };

// ---------------------------------------------------------------------------
// Browser child launch configuration (browser/supervisor isolation).
// main.ts validates the env and pushes it here. When executablePath is set
// (compose: the uid-split wrapper prepared by docker-entrypoint.sh), the
// launcher execs the wrapper instead of the raw browser binary, and the
// child environment is scrubbed to an allowlist — no control token, no TLS
// key paths, no supervisor secrets reach the browser process.
// ---------------------------------------------------------------------------

export interface BrowserLaunchConfig {
  executablePath?: string;
  home?: string;
  /** Test seam: replace the Camoucat launcher with a fake browser. */
  launcher?: CamoucatLauncher;
}

/**
 * SpeedUp Phase 1: tuned myuri humanization settings (replaces the bare
 * `humanize: true`, which ran myuri's defaults: mouse speedFactor 1 with
 * 20-60 ms overshoot dwell, scroll speedFactor 1, typing at 80 wpm WITH
 * intentional typos/backspaces and full-rate pauses — roughly 125 ms/char).
 *
 * The tuned values keep REAL myuri Bezier mouse paths, overshoot-and-correct
 * and human-like keystroke cadence on every input channel (the anti-bot /
 * Turnstile stealth contract: synthetic instant input scores as a bot), but
 * roughly 2-2.5x faster and with NO intentional typos by default:
 * - mouse speedFactor 2.2, overshoot only on moves longer than 900 px with a
 *   10-25 ms dwell (was: every move over 500 px, 20-60 ms);
 * - scroll speedFactor 2.0;
 * - typing at 180 wpm, mistakeMultiplier 0 (no deliberate typos/backspaces),
 *   pauses at 0.2 rate / 0.3 length (rare, short hesitations — a nonzero
 *   cadence is what keeps the input human-looking).
 *
 * The object shape is camoucore's HumanizeSetting (`{ settings: ... }` —
 * myuri's own settings keys; camoucore forwards them to myuri's
 * resolveSettings, which throws on unknown keys, so the keys above are
 * verified against the pinned myuri 5.1.1 MyuriSettings interface). Exported
 * for the unit tests that pin the stealth-relevant presence of humanized
 * input and the tuned values.
 */
export const HUMANIZE_SETTINGS: Record<string, unknown> = {
  settings: {
    mouse: { speedFactor: 2.2 },
    overshoot: { threshold: 900, dwell: { minMs: 10, maxMs: 25 } },
    scroll: { speedFactor: 2.0 },
    typing: { wpm: 180, mistakeMultiplier: 0, pauses: { rate: 0.2, length: 0.3 } },
  },
};

/**
 * Default Camoucat addons excluded on EVERY launch (ephemeral and
 * persistent-profile alike — both go through the same launch call).
 * Camoucat bundles uBlock Origin as a default addon unless excluded, and
 * the bundled UBO breaks the Cloudflare Turnstile login challenge:
 * rutracker.org/forum/login.php looped on the 403 challenge page in
 * production and the login form never appeared. Verified by a controlled
 * A/B on that host (Camoucat 0.5.12, identical fingerprint/viewport):
 * the baseline launch options stayed at 403 in 2/2 runs, while the same
 * options plus exclude_addons: ["UBO"] transitioned 403 -> 200 and
 * rendered the login form within ~6 s in 2/2 runs. Kept as an explicit,
 * named part of the launch contract so it cannot drift silently.
 */
export const EXCLUDED_DEFAULT_ADDONS: readonly string[] = ["UBO"];

/** Unknown sessionId — the control API maps this to 404. Message is safe to return. */
export class UnknownSessionError extends Error {
  constructor() {
    super("unknown session");
    this.name = "UnknownSessionError";
  }
}

/** A navigator failure whose message is sanitized by construction — safe to return. */
export class NavigatorError extends Error {
  constructor(
    message: string,
    readonly code?: NavigatorErrorCode,
  ) {
    super(message);
    this.name = "NavigatorError";
  }
}

/** One structured JSON log line. Fields must never carry page content or secrets. */
export function logLine(fields: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify({ ts: new Date().toISOString(), ...fields })}\n`);
}

export interface Session {
  /** The Hub-minted session id — threaded into download ingestion and logs. */
  sessionId: string;
  /**
   * The launched Browser — NULL for persistent-profile sessions: camoucore
   * returns the persistent BrowserContext directly (it owns the browser
   * process; context.close() closes browser + virtual display), so there is
   * no separate Browser handle to close.
   */
  browser: Browser | null;
  context: BrowserContext;
  page: Page;
  /** The per-session loopback CONNECT proxy (stopped at closeSession). */
  proxy: ConnectProxyHandle;
  /**
   * Exclave id of the grant — artifacts stored for this session are bound to
   * it (the media path re-checks it on every download).
   */
  exclaveId: string;
  /**
   * Hub boot id of the grant — stale-boot sessions are revoked en masse.
   */
  hubBootId: string;
  /** Grant expiry (epoch ms): the session lifetime bound, no renewal. */
  grantExpiresAt: number;
  /** Effective per-result size budget (see OpenSessionInput.maxResultBytes). */
  maxResultBytes: number;
  /**
   * 0.9.3: per-session automatic inline-screenshot mode for navigate/act
   * ("off" default / "on_change"). Set once at open from the Hub-resolved
   * browser_open value; never changes for the session's lifetime.
   */
  autoScreenshot: BrowserAutoScreenshotMode;
  /**
   * 0.9.3: sha256 of the last inline JPEG frame captured for this session —
   * the autoScreenshot "on_change" dedup baseline (an unchanged frame
   * answers screenshotUnchanged instead of re-sending ~48 KiB). Null until
   * the first inline capture.
   */
  lastScreenshotSha256: string | null;
  /**
   * 0.9.21: RAM-only previous compacted snapshot for mode="diff" (<= 256 KiB
   * UTF-8). Never persisted, never logged, never shared across sessions or
   * origins. Cleared on navigate/reload (before the navigation runs), popup
   * adoption, teardown and snapshot_blocked_sensitive; a URL-scope mismatch
   * at diff time is treated as no baseline (compact fallback) and the slot is
   * overwritten with the new page's baseline.
   */
  lastSnapshotBaseline: SnapshotBaseline | null;
  /**
   * Grant-expiry close timer. At expiry the navigator session is closed
   * (ingress revoke + browser teardown).
   */
  grantExpiryTimer: ReturnType<typeof setTimeout> | null;
  /**
   * Serialized operation chain. Every page operation (navigate,
   * snapshot, act, fill_secret, screenshot) runs under this lock so ops
   * cannot interleave on one page; closeSession marks the session closed
   * before teardown so queued ops abort instead of mutating a dead session.
   */
  lock: Promise<void>;
  /** Set the moment close/taint starts; ops check it under the lock. */
  closed: boolean;
  /**
   * RAM-only set of every password value injected into the CURRENT document
   * via fillSecret (ticket bafyreiatux7irhvxoqaww643lbqd33pxqcjspxkwtej6cuxea5j6bo6gba).
   * Never logged, never in errors or responses. While non-empty, screenshot()
   * AND snapshot() run a reveal scan (reveal-scan.ts) and block on any
   * plain-text reveal (round-3 E38 extended the scan to the snapshot
   * channel).
   * Cleared on real document navigation (host-side 'load' event, 0.10.4
   * T1), on teardown/close, and on SPA route transitions whose
   * prove-it-is-gone scan finds the secret nowhere (ticket T8 — see
   * reconcileInjectedPasswords).
   */
  injectedPasswords: Set<string>;
  /**
   * Host-side count of completed cross-document document loads ('load'
   * events) on passwordPage at the moment the current passwords were
   * injected (0.10.4 T1). reconcileInjectedPasswords compares it against
   * the live count: a delta means a REAL navigation replaced the document
   * that received the password. The count comes from a Playwright driver
   * event (main frame, cross-document loads only) — page JS can neither
   * forge nor suppress it, unlike the removed main-world document marker
   * (whose read path page JS could neutralize by overriding
   * Object.getOwnPropertyDescriptor).
   */
  passwordLoadCount: number;
  /**
   * The page whose document received the current injected passwords (tickets
   * T8/T12): reconciliation reads THAT page's host-side navigation state and
   * URL even after a followed popup became the active page. Null when no
   * password is injected.
   */
  passwordPage: Page | null;
  /**
   * URL (without fragment) of the document that received the current
   * injected passwords — the scope for SPA route-transition reconciliation
   * (ticket T8). Null when no password is injected.
   */
  injectedUrlScope: string | null;
  /**
   * Popups opened while an act action ran, awaiting adoption (ticket T12).
   * Spontaneous popups (outside an action) are closed immediately instead.
   */
  popupQueue: Page[];
  /** True while an act action is in flight (popup classification, T12). */
  actInProgress: boolean;
  /**
   * SpeedUp Phase 1: non-blocking popup grace — epoch ms until which a
   * context "page" event is still classified as action-opened (queued for
   * adoption) rather than spontaneous (closed immediately). act() sets this
   * for popup-capable actions (click/click_at/press) INSTEAD of blocking
   * 500 ms in a poll loop: a late target=_blank popup that arrives within
   * the window is queued by the context "page" listener and adopted by the
   * NEXT op (adoptPendingPopup runs at the start of navigate/snapshot/act/
   * fill_secret/screenshot). 0 means no grace window is open.
   */
  popupGraceUntil: number;
  /**
   * SpeedUp Phase 2: epoch ms of the last profile-mutating activity
   * (successful navigate/act/fill_secret). teardownSession sleeps only the
   * REMAINING profile flush grace — max(0, PROFILE_FLUSH_GRACE_MS minus the
   * idle time since this timestamp) — because Firefox's ~5 s storage flush
   * cadence runs from the last WRITE, and time the agent spent thinking or
   * snapshotting already counts toward it. Initialized at open.
   */
  lastMutationAt: number;
  /** Monotonic count of JS dialogs seen (auto-dismissed) — ticket T12. */
  dialogCount: number;
  /**
   * Completed download descriptors, chronological oldest-first — a bounded
   * ring buffer (DOWNLOAD_RING_BUFFER_MAX entries, overwrite oldest).
   * Metadata only; the bytes live in the ArtifactStore and die with it.
   */
  downloads: DownloadArtifactDescriptor[];
  /**
   * In-flight Playwright Download objects (ingestion concurrency cap and
   * cancellation at teardown).
   */
  activeDownloads: Set<Download>;
  /** Per-op download waiters armed by navigate/act (see DownloadWaiter). */
  downloadWaiters: Set<DownloadWaiter>;
  /**
   * Opt-in Playwright recordVideo capture (Phase 1, default OFF —
   * browser_open without recordVideo behaves exactly as before).
   */
  recordVideo: boolean;
  /**
   * Per-session tmpfs dir Playwright writes the .webm into (null when not
   * recording). Wiped in every close/teardown path once the bytes are read.
   */
  videoDir: string | null;
  /**
   * Fail-closed recording suppression: set when a password was injected while
   * recording. Playwright cannot pause or mask a live recording retroactively,
   * so the whole recording is DISCARDED at close instead of risking a filled
   * secret on video (ticket secret-leak risk note). Never logged with values.
   */
  recordingSuppressed: boolean;
  /**
   * Phase 1 persistent profile: the Hub-minted profile id this session is
   * bound to (null for ephemeral sessions). The staging dir holds the live
   * user_data_dir; a normal close commits it back to the saved profile,
   * every forced path discards it.
   */
  profileId: string | null;
  profileStagingDir: string | null;
  /** The fingerprint object passed at launch (persisted on commit). */
  profileFingerprint: Record<string, unknown> | null;
  /**
   * 0.9.18 egress identity: the EFFECTIVE locale/timezone this session
   * launched with (on a restored profile: the frozen meta.json values; on a
   * created/ephemeral session: the incoming per-open values; null when the
   * open carried none — the Camoucat defaults applied and nothing is
   * frozen). Carried on the session so every subsequent profile commit
   * re-writes them (a repeat close never erases them).
   */
  effectiveLocale: string | null;
  effectiveTimezone: string | null;
  /**
   * Per-session downloadsPath dir the browser writes downloaded files into
   * (createDownloadsDir). Removed at teardown like the video dir.
   */
  downloadsDir: string | null;
  /**
   * HITP Phase 1: the shared low-level input gate state — every currently-held
   * key and mouse button, tracked so a stateful combo (key_down("Control")
   * then key_down("w")) is refused like the atomic press combo and stuck
   * inputs can be lifted (releaseHeldInput). Initialized at session open;
   * dies with the session. The browser_act raw mouse paths (click_at/drag)
   * dispatch through the same gate helpers.
   */
  inputGate: InputGateState;
}

/**
 * Per-op download waiter (navigate/act): armed before the op runs, updated by
 * the page "download" listener while armed, disarmed when the op ends.
 * `captured` marks that a download event fired during the op; `pending`
 * counts ingestions started but not yet settled; `latest`/`failure` hold the
 * most recent ingestion outcome (last outcome wins); `wake` callbacks let a
 * bounded settle-wait sleep until the captured ingestion(s) finish.
 */
export interface DownloadWaiter {
  captured: boolean;
  pending: number;
  latest: DownloadArtifactDescriptor | null;
  failure: NavigatorError | null;
  /**
   * The URL of the captured download (Playwright Download.url()), set at
   * event time — navigate() falls back to it when the response listener did
   * not capture the attachment URL (fresh about:blank sessions).
   */
  downloadUrl: string | null;
  wake: Set<() => void>;
}

/**
 * Closed-session recordings (Phase 1): after a recording session closes, the
 * finalized .webm is held in the ArtifactStore under a short bounded
 * media-retention window so the agent / Hub relay can fetch it; the entry
 * also lets the :9300 control API serve the artifact (Hub-only relay). Wiped
 * at the window end, on revoke, and on navigator teardown (killAll).
 */
export interface ClosedRecording {
  exclaveId: string;
  hubBootId: string;
  artifact: MediaArtifactDescriptor;
  expiresAt: number;
  timer: ReturnType<typeof setTimeout>;
}

/**
 * In-flight openSession calls tracked by sessionId with a per-open
 * cancellation token, the grant's Hub boot id and the open promise. killAll
 * and revokeStaleHubSessions mark each in-flight open as cancelled and
 * await their promises — a late-completing launch checks its own token and
 * tears down instead of registering an orphan session.
 */
export interface InFlightOpen {
  cancelled: boolean;
  hubBootId: string;
  promise: Promise<OpenSessionResult>;
  /**
   * The profile this open is bound to once prepare() succeeded (null before
   * that / for ephemeral opens). gcSavedProfiles uses it so a Hub-driven GC
   * cannot delete the saved profile out from under an in-flight open.
   */
  profileId: string | null;
}

/**
 * Run fn under the session's operation lock. Ops serialize on one page;
 * the stored chain never rejects, so one failed op does not poison the queue.
 */
export function withSessionLock<T>(session: Session, fn: () => Promise<T>): Promise<T> {
  const run = session.lock.then(fn, fn);
  session.lock = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

// ---------------------------------------------------------------------------
// Injected-password tracking (screenshot disclosure protection, ticket
// bafyreiatux7irhvxoqaww643lbqd33pxqcjspxkwtej6cuxea5j6bo6gba).
//
// 0.10.4 T1: the document-change signal is HOST-SIDE. The previous
// main-world marker (a non-configurable property stamped on the page's
// globalThis and read back via Object.getOwnPropertyDescriptor) could be
// neutralized by page JS overriding Object.getOwnPropertyDescriptor — the
// read then "proved" a navigation that never happened and dropped the
// protection while the password was still on screen. The lifecycle now
// runs on Playwright driver events and driver-side state, which page JS
// cannot influence:
// - a completed cross-document navigation is detected via the page's
//   'load' event (emitted by the driver for the MAIN frame on real document
//   loads only — same-document pushState/hash navigations never fire it);
// - same-document route transitions (SPA pushState/replaceState) are
//   detected via the driver-side page URL (page.url() is driver state, not
//   page JS) against the injection-time scope.
// ---------------------------------------------------------------------------

/**
 * Per-page count of completed main-frame document loads ('load' events).
 * Module-level WeakMap: the count is driver-event bookkeeping, not session
 * shape, and pages are created both at open and for adopted popups.
 */
const pageLoadCounts = new WeakMap<Page, number>();

/**
 * Record one completed cross-document load on a page (0.10.4 T1). Called
 * from the page 'load' listener wired in attachPageGuards (session-service)
 * for every page — the main page and every popup.
 */
export function notePageLoad(page: Page): void {
  pageLoadCounts.set(page, (pageLoadCounts.get(page) ?? 0) + 1);
}

/** The live host-side load count of a page (0 when never tracked). */
function pageLoadCount(page: Page): number {
  return pageLoadCounts.get(page) ?? 0;
}

/** URL without the fragment — hash-only changes are the same route. */
function stripHash(url: string): string {
  const index = url.indexOf("#");
  return index === -1 ? url : url.slice(0, index);
}

/** Drop all injected-password tracking state (values, scope, load baseline). */
export function clearInjectedPasswordState(session: Session): void {
  session.injectedPasswords.clear();
  session.passwordLoadCount = 0;
  session.passwordPage = null;
  session.injectedUrlScope = null;
}

/**
 * Reconcile the injected-password set with the live document (tickets T8 /
 * T1). Runs under the session lock from navigate, act and the screenshot
 * path.
 *
 * Fail-closed semantics:
 * - A completed cross-document load on the receiving page since the fill
 *   (host-side 'load' count delta) means a REAL navigation replaced the
 *   document that received the password → clear unconditionally. The old
 *   document — and any reveal in it — is gone; page JS can neither forge
 *   nor suppress the driver event (0.10.4 T1).
 * - No completed load: a same-document route transition (pushState /
 *   replaceState — these never fire 'load') is detected by the driver-side
 *   URL. A changed path triggers the prove-it-is-gone scan below; a
 *   hash-only change keeps the set. A cross-document navigation whose load
 *   event has not fired yet also lands here — the scan decides, and any
 *   scan error KEEPS the set (fail-closed).
 * - The scan proves the secret is gone from every same-origin frame
 *   (control values via includePasswordInputs plus rendered text) before
 *   the set is dropped — blindly clearing on a route change would open a
 *   reveal window (fail-open), so the scan decides (ticket T8).
 * - Any unreadable state (page gone, URL unreadable, scan error) KEEPS the
 *   passwords — an unverifiable document must not silently drop protection.
 *
 * The state is read on session.passwordPage (the page that received the
 * password), not necessarily the active page — a followed popup must not
 * clear the original page's protection.
 */
export async function reconcileInjectedPasswords(session: Session): Promise<void> {
  if (session.injectedPasswords.size === 0) return; // fast path
  const page = session.passwordPage ?? session.page;
  // 0.10.4 T1: host-side cross-document detection — a completed 'load'
  // event on the receiving page since the fill.
  if (pageLoadCount(page) > session.passwordLoadCount) {
    clearInjectedPasswordState(session);
    return;
  }
  // Same document (no completed load). Hash-only changes keep the scope; a
  // pushState route transition (path change) triggers the scan below.
  const scope = session.injectedUrlScope;
  if (scope === null) return;
  let currentUrl: string;
  try {
    currentUrl = page.url();
  } catch {
    return; // cannot verify — keep (fail-closed)
  }
  if (stripHash(currentUrl) === scope) return; // same route
  const passwords = [...session.injectedPasswords];
  let found = false;
  try {
    // Advisory bound (PAGE_META_TIMEOUT_MS per frame, no taint): a wedged
    // scan keeps the passwords rather than blocking the operation. The gate
    // config is the screenshot one — any error here is caught below and
    // keeps the set (fail-closed), so the specific code never surfaces.
    const results = await runRevealScan(page, passwords, {
      ...SCREENSHOT_REVEAL_GATE,
      includePasswordInputs: true,
      timeoutMs: PAGE_META_TIMEOUT_MS,
    });
    for (const result of results) {
      if (result?.found !== false) {
        found = true;
        break;
      }
    }
  } catch {
    return; // scan could not run — keep the passwords (fail-closed)
  }
  if (!found) {
    // The secret is provably gone from every same-origin frame (no control
    // value, no rendered text) — it cannot appear in a screenshot, so the
    // set can be dropped (ticket T8: avoid false blocking on unrelated SPA
    // routes and shorter RAM retention).
    clearInjectedPasswordState(session);
  }
}

export interface OpenSessionInput {
  sessionId: string;
  exclaveId: string;
  /** Per-session egress token from the Hub grant (never logged). */
  token: string;
  grantExpiresAt: number;
  hubBootId: string;
  ignoreHTTPSErrors?: boolean;
  /**
   * Per-result size budget in bytes (Hub-derived from the ops frame cap
   * minus envelope headroom). Snapshot and screenshot results are refused
   * with snapshot_too_large/screenshot_too_large when they would exceed it,
   * so a valid navigator response can never blow the Hub->exclave frame cap.
   * Absent (local development, no Hub in the path):
   * LOCAL_DEV_MAX_RESULT_BYTES applies as the fallback.
   */
  maxResultBytes?: number;
  /**
   * 0.9.3: per-session automatic inline-screenshot mode for navigate/act
   * ("off" default / "on_change"). The Hub resolves its configured default
   * when the agent's browser_open omits the field; absent here means "off".
   */
  autoScreenshot?: BrowserAutoScreenshotMode;
  /**
   * Per-session opt-in Playwright `recordVideo` (.webm) capture (Phase 1).
   * Absent/false keeps the existing behavior unchanged: no recording, no
   * video dir, close wipes everything immediately as before.
   */
  recordVideo?: boolean;
  /**
   * Phase 1 persistent profile: the Hub-minted opaque profile id. When
   * present, the saved profile is staged into .staging/<sessionId> and the
   * browser launches with a PERSISTENT context there; a normal close saves
   * it back. Absent keeps the existing ephemeral behavior. Fails closed
   * with profile_storage_disabled when no profile volume is configured.
   */
  profileId?: string;
  /**
   * 0.9.18 egress identity: the calling exclave's resolved BCP-47 locale for
   * this session (validated by OpenSessionDto). Passed to Camoucat at
   * geoip: false as `locale`. On a restored persistent profile the profile's
   * frozen meta.json value wins over this incoming one; absent keeps the
   * Camoucat en-US default and freezes nothing into the profile.
   */
  locale?: string;
  /**
   * 0.9.18 egress identity: the calling exclave's resolved IANA timezone for
   * this session, passed to Camoucat at geoip: false as
   * `config: { timezone }`. Same restore-precedence / absent semantics as
   * `locale`.
   */
  timezone?: string;
}

export interface OpenSessionResult {
  /** Phase 1: present when the session is bound to a persistent profile. */
  profileStatus?: BrowserProfileStatus;
}

/**
 * 0.9.3: one bounded inline JPEG attached to a navigate/act result.
 * `bytes` is the raw JPEG byte length (audit/telemetry metadata only — the
 * base64 itself never reaches logs or audit rows).
 */
export interface InlineScreenshotPayload {
  imageBase64: string;
  mimeType: "image/jpeg";
  bytes: number;
}

/** 0.9.3: the structured reasons an inline screenshot can be omitted. */
export type InlineScreenshotOmittedReason =
  | "too_large"
  | "sensitive_page"
  | "screenshot_blocked_sensitive"
  | "screenshot_unmaskable"
  | "screenshot_timeout"
  | "screenshot_failed";

/**
 * 0.9.3: the inline-screenshot result fields shared by NavigateResult and
 * ActResult. `screenshot`, `screenshotOmitted` and `screenshotUnchanged`
 * are mutually exclusive, and ALL are absent when no capture was requested
 * (autoScreenshot "off" and no explicit includeScreenshot) — byte-for-byte
 * backward compatible.
 */
export interface InlineScreenshotResultFields {
  /** The captured inline JPEG, present only when the capture succeeded. */
  screenshot?: InlineScreenshotPayload;
  /** Structured reason when a requested capture was omitted (never a host-op failure). */
  screenshotOmitted?: InlineScreenshotOmittedReason;
  /** autoScreenshot "on_change" only: the frame hash matched the previous capture. */
  screenshotUnchanged?: boolean;
}

export interface NavigateResult extends InlineScreenshotResultFields {
  url: string;
  title: string;
  /** Challenge/interstitial state of the final page (see challenge.ts). */
  challenge: ChallengeState;
  /**
   * Round-5 finding 9: the HTTP status of the main-frame response, when
   * available. A 4xx/5xx error page is a SUCCESSFUL navigation (the page
   * rendered) — the status is surfaced so the agent can distinguish an
   * error page from a normal page, instead of the navigation flattening to
   * a generic navigator_error.
   */
  httpStatus?: number;
  /**
   * SpeedUp Phase 2 (includeSnapshot opt-in): the post-navigation aria
   * snapshot, present only when the caller passed includeSnapshot:true AND
   * the capture succeeded within the per-result budget.
   */
  snapshot?: string;
  /**
   * SpeedUp Phase 2 (includeSnapshot opt-in): present when includeSnapshot
   * was true but the capture was omitted — a structured reason code (the
   * snapshot pipeline's own NavigatorError code, "snapshot_too_large" when
   * the capture would blow the per-result budget, or "snapshot_failed").
   * A snapshot problem NEVER fails the navigation itself.
   */
  snapshotOmitted?: string;
  /**
   * 0.9.21: the effective mode of the included snapshot — "diff" when a diff
   * was emitted, "compact" when a requested "diff" fell back (no baseline,
   * URL change, size ratio, budget), otherwise the requested mode. Present
   * only when a snapshot rode the result.
   */
  snapshotModeEffective?: BrowserSnapshotMode;
  /**
   * Present when the navigation triggered a browser file download (the
   * response was an attachment, so goto rejected with "Download is starting"
   * — treated as a SUCCESSFUL navigation; the page stays on its previous
   * URL). Metadata only — the bytes are fetched separately over the direct
   * :9444 media path.
   */
  download?: DownloadArtifactDescriptor;
}

/** SpeedUp Phase 2: optional browser_navigate options. */
export interface NavigateOptions {
  /**
   * Playwright goto waitUntil. Default "load" (backward-compatible — every
   * reliability/error-page/Turnstile contract was verified against it);
   * "domcontentloaded" is the opt-in faster mode for heavy pages.
   * "networkidle" is deliberately not offered (flaky on polling apps).
   */
  waitUntil?: "load" | "domcontentloaded";
  /**
   * Opt-in post-navigation snapshot in the result (default false — large
   * snapshots bloat agent context, so this stays opt-in and bounded).
   */
  includeSnapshot?: boolean;
  /**
   * 0.9.2: optional mode for the included snapshot ("full" default /
   * "compact" / "interactive"; companion-ruled at the DTO surfaces to
   * require includeSnapshot: true). maxDepth is deliberately not offered
   * on navigate - agents needing depth limits call browser_snapshot.
   */
  snapshotMode?: BrowserSnapshotMode;
  /**
   * 0.9.3: opt-in inline screenshot in the result (default false). When
   * true, one bounded inline JPEG capture runs after the (optional)
   * included snapshot; a capture problem never fails the navigation — the
   * result carries a structured screenshotOmitted reason instead.
   */
  includeScreenshot?: boolean;
}

/**
 * Roles whose aria-snapshot lines can carry a form-control value as a
 * `: value` suffix. Used by the text-based redaction.
 */
const VALUE_CARRYING_ROLES = new Set([
  "textbox",
  "searchbox",
  "spinbutton",
  "combobox",
  "listbox",
  "slider",
]);

/**
 * Roles whose BARE-TRAILING-COLON child lines can carry the control's value
 * (multiline textbox rendering) — only these redact their indented subtree.
 * combobox/listbox children are <option> LABELS: static page content the
 * agent must be able to read to choose a value (0.7.14 finding: every
 * <select>'s options were redacted, blinding the agent). The selected value
 * itself still renders as an inline `: value` suffix and stays redacted via
 * VALUE_CARRYING_ROLES.
 */
const MULTILINE_VALUE_ROLES = new Set(["textbox", "searchbox"]);

function skipWhitespace(s: string, pos: number): number {
  while (pos < s.length && (s[pos] === " " || s[pos] === "\t")) pos++;
  return pos;
}

/**
 * Parse a double-quoted string starting at `pos` (which must point at the
 * opening `"`). Handles `\"` and `\\` escapes. Returns the position just
 * past the closing quote, or -1 if unterminated.
 */
function parseQuotedString(s: string, pos: number): number {
  pos++;
  while (pos < s.length) {
    const ch = s[pos];
    if (ch === "\\") {
      pos += 2;
      continue;
    }
    if (ch === '"') {
      return pos + 1;
    }
    pos++;
  }
  return -1;
}

/**
 * Redact form-control values from one aria-snapshot line.
 *
 * Parses the line structure strictly left-to-right:
 *   `- <role> ["accessible-name"] {[meta]=..}* [": " value | ":"]`
 *
 * The accessible name is a double-quoted string (with \" escapes). Metadata
 * markers are `[...]` bracketed tokens. The value delimiter is `: ` appearing
 * AFTER all metadata markers. Everything after the first `: ` that follows
 * the metadata portion is the value and is redacted.
 *
 * This is a real parser, not a regex scan: brackets, colons, and quotes
 * inside the accessible name or the value cannot confuse it, because the
 * parser knows exactly where the metadata portion ends and the value begins.
 * A value like `SECRET[abc]PASSWORD` is redacted because `[abc]` appears
 * AFTER the `: ` delimiter, not before it.
 *
 * Fail-closed semantics: a line that cannot be
 * confidently classified never returns its original value —
 * - malformed value-carrying lines (unterminated quote/bracket) are redacted
 *   wholesale instead of being returned unchanged;
 * - a YAML block-scalar header (`: |`, `: >`) as the entire value redacts
 *   the header AND the indented scalar content that follows (any role —
 *   block-scalar content is never returned raw);
 * - a bare trailing `:` on a multiline-value role (textbox/searchbox) means
 *   child lines follow that may carry the value (multiline rendering) — the
 *   indented subtree is redacted as well. On combobox/listbox the children
 *   are option labels (static page content) and stay visible.
 * Static text on non-value-carrying roles is preserved; contenteditable text
 * (byte-identical in shape to static text) is guarded by the DOM check in
 * snapshot(), which refuses the snapshot outright.
 */
interface RedactedLine {
  line: string;
  /** Indent of a line whose following more-indented lines must be redacted. */
  redactBelow: number | null;
}

/** YAML block-scalar header (|, >, optional indent/chomp modifiers) as the entire inline value. */
const BLOCK_SCALAR_HEADER_RE = /^[|>][0-9+-]{0,2}$/;

/** Number of leading spaces of a snapshot line (the renderer indents by 2). */
function leadingSpaces(line: string): number {
  let n = 0;
  while (n < line.length && line[n] === " ") n++;
  return n;
}

function redactSnapshotLine(line: string): RedactedLine {
  const indent = leadingSpaces(line);
  const unchanged: RedactedLine = { line, redactBelow: null };
  // Match: optional leading whitespace, "- ", role name (lowercase letters)
  const roleMatch = /^(\s*-\s+)([a-z]+)/.exec(line);
  if (!roleMatch) return unchanged;
  const role = roleMatch[2];
  if (role === undefined) return unchanged;
  const valueCarrying = VALUE_CARRYING_ROLES.has(role);

  let pos = roleMatch[0].length;
  pos = skipWhitespace(line, pos);

  // Optional quoted accessible name (may contain escaped quotes, brackets,
  // colons — the parser handles all of these correctly).
  if (line[pos] === '"') {
    const afterQuote = parseQuotedString(line, pos);
    if (afterQuote === -1) {
      // Fail-closed: an unparseable value-carrying line is redacted
      // wholesale instead of being returned unchanged.
      return valueCarrying ? { line: `${roleMatch[0]} [REDACTED]`, redactBelow: null } : unchanged;
    }
    pos = skipWhitespace(line, afterQuote);
  }

  // Zero or more [...] metadata markers (e.g. [ref=e1], [active], [disabled]).
  // These appear BEFORE the value delimiter. Once we see `: `, we stop
  // looking for markers — everything after is the value.
  while (pos < line.length && line[pos] === "[") {
    const markerEnd = line.indexOf("]", pos);
    if (markerEnd === -1) {
      return valueCarrying ? { line: `${roleMatch[0]} [REDACTED]`, redactBelow: null } : unchanged;
    }
    pos = skipWhitespace(line, markerEnd + 1);
  }

  // Bare trailing colon: child lines follow. Only roles whose children can
  // carry the control's VALUE (multiline textbox rendering) redact the
  // subtree — combobox/listbox children are option labels and stay visible.
  if (line[pos] === ":" && pos + 1 >= line.length) {
    return MULTILINE_VALUE_ROLES.has(role) ? { line, redactBelow: indent } : unchanged;
  }

  // Value delimiter: `: ` (colon + space) after the metadata portion.
  if (line[pos] === ":" && line[pos + 1] === " ") {
    const value = line.slice(pos + 2);
    // A block-scalar header as the entire value — the indented scalar
    // content follows on the next lines and is never returned raw (any role).
    if (BLOCK_SCALAR_HEADER_RE.test(value)) {
      return { line: `${line.slice(0, pos)}: [REDACTED]`, redactBelow: indent };
    }
    if (!valueCarrying) return unchanged;
    return { line: `${line.slice(0, pos)}: [REDACTED]`, redactBelow: null };
  }

  // No value suffix — line unchanged.
  return unchanged;
}

/**
 * Text-based redaction of form-control values from an aria snapshot.
 *
 * This is the PRIMARY defense. The snapshot() function does NOT
 * mutate the DOM — it captures the aria snapshot as-is and redacts values
 * from the snapshot string. The parser above handles adversarial values
 * containing `]`, `[`, `:`, quotes, and bracket-pairs correctly because it
 * parses the line structure rather than scanning for patterns.
 *
 * Fail-closed: lines under a redacted block-scalar header or a bare-colon
 * value-carrying parent are replaced with `[REDACTED]` markers — the original
 * value lines are never returned.
 */
export function redactSnapshotValues(snapshot: string): string {
  const out: string[] = [];
  let redactBelowIndent: number | null = null;
  for (const line of snapshot.split("\n")) {
    const indent = leadingSpaces(line);
    if (redactBelowIndent !== null) {
      if (line.trim() === "" || indent > redactBelowIndent) {
        // Still inside the redacted subtree/scalar (blank lines included).
        out.push(line.trim() === "" ? line : `${" ".repeat(indent)}- [REDACTED]`);
        continue;
      }
      redactBelowIndent = null; // dedent: the redacted region is over
    }
    const redacted = redactSnapshotLine(line);
    out.push(redacted.line);
    if (redacted.redactBelow !== null) redactBelowIndent = redacted.redactBelow;
  }
  return out.join("\n");
}

/**
 * Snapshot with form-control values redacted and editable regions cleared.
 *
 * Two defenses compose here:
 * - FORM CONTROLS (input/textarea/select): pure snapshot-string redaction
 *   (redactSnapshotValues) — NO DOM mutation. A DOM save/clear/restore via
 *   querySelectorAll would be unsafe for controls: input[type=file] throws
 *   InvalidStateError on value restore, select[multiple] loses all but one
 *   selection, page JS can observe the cleared values, and shadow DOM
 *   controls are not reached by querySelectorAll.
 * - CONTENTEDITABLE regions: text typed into them renders byte-identically
 *   to static text in the aria snapshot (verified on the pinned Camoucat
 *   build: contenteditable keeps its per-tag implicit role, it does NOT
 *   become a `textbox`), so no string rule can redact it. Instead the
 *   editable regions are briefly EMPTIED IN THE PAGE around the capture —
 *   see editable-content.ts for the full threat model (atomic per-frame
 *   clear, original-node stash, guarded restore, post-capture scan). The
 *   snapshot then shows the editable element with its accessible name and
 *   ref but no content, so challenge pages stay snapshottable and
 *   clickable without leaking editable values.
 *
 * Fail-closed is preserved for both: a clear/scan that cannot run on an
 * attached frame whose content can appear in the capture refuses the
 * snapshot with snapshot_unredactable, and editable content that appears
 * during the capture window refuses it too. Frames that are provably unable
 * to contribute content to the capture (detached, or never committed a
 * document — the wedged Turnstile widget iframe case) are skipped instead
 * of refusing the whole snapshot; see runEditableContentOp. Every operation
 * runs under the per-session lock with a backstop timeout that taints the
 * session.
 *
 * Third defense (round-3 finding E38) — INJECTED-PASSWORD REVEAL SCAN: while
 * the session's injected-password set is armed (a fill_secret password on
 * the current document), the snapshot runs the same read-only reveal scan
 * the screenshot channel uses (reveal-scan.ts) across all same-origin
 * frames — before the capture cycles and again after each capture (TOCTOU) —
 * plus a string-level backstop on the returned text. Any plain-text reveal
 * (rendered text, a clear-typed control holding the password, a CSS attr()
 * reveal, or a password that reached the aria capture through an accessible
 * name) refuses the snapshot closed with snapshot_blocked_sensitive. The
 * set is reconciled with the live document first, so a stale set from a
 * previous document never false-blocks a fresh page.
 *
 * Round-2 driver (see runSnapshot): the cycle above runs up to
 * SNAPSHOT_MAX_CYCLES times so transient frame churn and transient empty
 * captures ride through; on persistent reactive-editor re-dirtying the
 * hidden fallback tier (hide/verifyHidden/restoreHidden in
 * editable-content.ts) runs once; a persistently empty capture on a
 * non-blank page fails with snapshot_not_settled instead of a silent
 * {snapshot:""} success.
 */
/**
 * 0.9.21: the per-session diff baseline — the previous COMPACTED,
 * already-redacted snapshot text plus the URL scope it was captured under.
 * RAM-only (Session.lastSnapshotBaseline), never persisted, never logged.
 */
export interface SnapshotBaseline {
  /** Compacted, already-redacted snapshot text (<= MAX_SNAPSHOT_BASELINE_BYTES UTF-8). */
  text: string;
  /** Origin + pathname + search (no fragment) of page.url() at capture time. */
  urlScope: string;
  /** UTF-8 byte length of `text`. */
  bytes: number;
}

/** 0.9.21: hard cap for the RAM-only diff baseline (256 KiB UTF-8). */
export const MAX_SNAPSHOT_BASELINE_BYTES = 256 * 1024;
/**
 * 0.9.21: auto-fallback ratio — a requested "diff" falls back to "compact"
 * when the diff output would exceed this fraction of the compact output.
 */
export const SNAPSHOT_DIFF_FALLBACK_RATIO = 0.6;

/**
 * 0.9.21: the URL scope a diff baseline is valid under — origin + pathname +
 * search, fragment stripped (a hash-only change keeps the same document, so
 * the baseline stays valid; a path/query/origin change invalidates it).
 * Unparseable URLs fall back to the fragment-stripped raw string.
 */
export function urlScopeOf(url: string): string {
  try {
    const parsed = new URL(url);
    // Opaque origins (about:, data:) serialize as "null" — fall back to the
    // fragment-stripped raw URL so the scope stays readable and distinct.
    if (parsed.origin === "null") return url.split("#")[0] ?? url;
    return `${parsed.origin}${parsed.pathname}${parsed.search}`;
  } catch {
    return url.split("#")[0] ?? url;
  }
}

export interface SnapshotResult {
  snapshot: string;
  /** Challenge/interstitial state of the page (see challenge.ts). */
  challenge: ChallengeState;
  /**
   * 0.9.21: the effective snapshot mode — "diff" when a diff was emitted,
   * "compact" when a requested "diff" fell back, otherwise the requested
   * mode (the wire default "full" when omitted).
   */
  modeEffective?: BrowserSnapshotMode;
}

/**
 * Internal refusal with a machine-readable reason, so the snapshot driver can
 * distinguish transient frame churn (retry the cycle) from reactive-editor
 * re-dirtying (retry, then the hidden fallback tier). Serializes exactly like
 * the plain snapshot_unredactable NavigatorError it extends.
 */
export class UnredactableError extends NavigatorError {
  constructor(
    readonly reason: "frame_unverifiable" | "content_redirtied",
    message: string,
  ) {
    super(message, "snapshot_unredactable");
    this.name = "UnredactableError";
  }
}

/** Max clear->capture->scan cycles one snapshot() call attempts. */
export const SNAPSHOT_MAX_CYCLES = 3;
/** Base delay between snapshot cycles; grows linearly per attempt. */
export const SNAPSHOT_CYCLE_RETRY_DELAY_MS = 250;
/**
 * Overall bound for one snapshot() call including all cycle retries — the
 * per-phase bounds alone could stack past the control API's idle timeout.
 * Breaching it taints the session exactly like a wedged single phase.
 * The same bound caps the opt-in included snapshot on navigate/act (see
 * captureIncludedSnapshot), where breaching it degrades to a structured
 * omission instead of tainting.
 */
const SNAPSHOT_OVERALL_TIMEOUT_MS = 60_000;
/** Effective overall snapshot bound (test-seam override, see below). */
export let snapshotOverallTimeoutMs = SNAPSHOT_OVERALL_TIMEOUT_MS;

/**
 * Test seam: override the overall snapshot bound (null restores the
 * production default). Unit tests shrink it instead of sleeping out the
 * real 60 s; production behavior is unchanged.
 */
export function setSnapshotOverallTimeoutMsForTests(ms: number | null): void {
  snapshotOverallTimeoutMs = ms ?? SNAPSHOT_OVERALL_TIMEOUT_MS;
}

/** The result of one capture cycle. */
export interface SnapshotCycleResult {
  text: string;
  /** The raw capture was empty — a transient document/render state. */
  rawEmpty: boolean;
  /**
   * 0.9.21: the challenge state aggregated from the fused pre-capture prep
   * op of THIS cycle (challenge detection runs first inside the prep
   * evaluate, on the real innerText) — runSnapshot uses it directly instead
   * of a separate post-capture detectChallenge IPC round.
   */
  challenge: ChallengeState;
  /**
   * 0.9.21: the effective output mode of this cycle — "diff" when a diff was
   * emitted, "compact" when a requested "diff" fell back, otherwise the
   * requested mode ("full" when omitted).
   */
  modeEffective: BrowserSnapshotMode;
}

/** 0.9.2: optional snapshot compaction options (default "full" - unchanged). */
export interface SnapshotOptions {
  /**
   * Snapshot mode: "full" (default, byte-identical to pre-0.9.2),
   * "compact", "interactive" or "diff" (0.9.21 opt-in: only the lines
   * changed since the session's previous compact snapshot, with automatic
   * fallback to "compact" — see snapshot-diff.ts and snapshotCycle).
   * Compaction runs navigator-side on the already-redacted snapshot, AFTER
   * every security gate, and preserves eN/fNeN refs verbatim.
   */
  mode?: BrowserSnapshotMode;
  /** Optional depth cap (1..32, validated at the DTO); top-level = depth 1. */
  maxDepth?: number;
  /**
   * Internal (0.9.15): an optional tighter byte budget for the JSON-encoded
   * output, set by captureIncludedSnapshot for inline navigate/act captures
   * (never accepted from the control-API DTO, which is strict). "compact"/
   * "interactive" fit the output to min(this, the session budget) with the
   * pass ladder in snapshot-compact.ts; "full" ignores it and the hard guard
   * still refuses over-budget output with snapshot_too_large.
   */
  maxBytes?: number;
  /**
   * Internal (0.9.16): the delivery path of the capture — "inline" when the
   * snapshot rides in a navigate/act result (set by captureIncludedSnapshot),
   * "standalone" for a direct browser.snapshot call. Never accepted from the
   * control-API DTO, which is strict; read only by the
   * snapshot.compacted_to_budget telemetry log so organic telemetry can
   * distinguish inline compact / standalone compact / interactive fittings.
   */
  delivery?: "inline" | "standalone";
}

/**
 * Reserve (bytes) below the per-result budget when measuring an included
 * snapshot, covering the wrapper delta between the result object measured
 * here and the frame the Hub finally encodes: the control-API "ok" flag,
 * the `,"snapshot":` key with its quotes, and the Hub's own re-wrap of the
 * result. Deliberately generous — an omitted snapshot costs one extra
 * browser_snapshot call, an overflowing frame hard-closes the tunnel.
 */
export const INCLUDED_SNAPSHOT_RESERVE_BYTES = 64;

/**
 * Cap (bytes) on an INLINE snapshot riding in a navigate/act result (0.9.15):
 * the inline budget is min(session.maxResultBytes, INLINE_SNAPSHOT_MAX_BYTES)
 * minus the result wrapper and INCLUDED_SNAPSHOT_RESERVE_BYTES. The inline
 * capture keeps the LLM context bounded (~128 KiB) even though the session's
 * per-result budget is ~256 KiB; the full budget stays available to a
 * standalone browser_snapshot.
 */
export const INLINE_SNAPSHOT_MAX_BYTES = 128 * 1024;

// ---------------------------------------------------------------------------
// 0.9.3 inline visual feedback: the navigate/act inline screenshot pipeline.
// ---------------------------------------------------------------------------

/**
 * Bounded visual settle before an inline capture: waits for two painted
 * frames (requestAnimationFrame x 2, typically ~32 ms) raced against
 * INLINE_SCREENSHOT_SETTLE_MAX_MS. ADVISORY ONLY — a timeout or an
 * evaluation failure never fails, taints or delays the host operation
 * beyond the cap; the capture proceeds on whatever frame is current.
 */
export async function settleInlineScreenshot(page: Page): Promise<void> {
  try {
    await withTimeout(
      page.evaluate(
        () =>
          new Promise<void>((resolve) => {
            // In-page function: read requestAnimationFrame off globalThis
            // (the navigator compiles without the DOM lib).
            const g = globalThis as unknown as {
              requestAnimationFrame?: (cb: () => void) => number;
            };
            const raf = g.requestAnimationFrame;
            if (typeof raf !== "function") {
              resolve();
              return;
            }
            raf(() => raf(() => resolve()));
          }),
      ),
      INLINE_SCREENSHOT_SETTLE_MAX_MS,
      "inline screenshot settle timed out",
      "screenshot_timeout",
      // no onTimeout: the settle is advisory and must never taint
    );
  } catch {
    // Advisory: proceed to the capture on the current frame.
  }
}

/**
 * The NavigatorError codes an inline capture can surface as a structured
 * screenshotOmitted reason; anything else maps to "screenshot_failed".
 */
export const INLINE_SCREENSHOT_OMISSION_CODES: ReadonlySet<string> = new Set([
  "screenshot_blocked_sensitive",
  "screenshot_unmaskable",
  "screenshot_timeout",
]);

/**
 * Apply a captureInlineScreenshot outcome to a navigate/act result. The
 * three fields are mutually exclusive by construction; when the outcome is
 * empty (no capture requested) the result is untouched.
 */
export function applyInlineScreenshot(
  result: InlineScreenshotResultFields,
  inline: {
    screenshot?: InlineScreenshotPayload;
    omitted?: InlineScreenshotOmittedReason;
    unchanged?: boolean;
  },
): void {
  if (inline.screenshot !== undefined) {
    result.screenshot = inline.screenshot;
  } else if (inline.omitted !== undefined) {
    result.screenshotOmitted = inline.omitted;
  } else if (inline.unchanged === true) {
    result.screenshotUnchanged = true;
  }
}

/** about:blank / about:srcdoc are the known genuinely-blank documents. */
export function isVerifiablyBlankPage(page: Page): boolean {
  try {
    const url = page.url();
    return url === "about:blank" || url === "about:srcdoc";
  } catch {
    return false;
  }
}

/**
 * Per-frame options for runEditableContentOp.
 */
export interface EditableOpOptions {
  /**
   * Phase 1 (clear) only: filled with every frame whose op SUCCEEDED, so the
   * restore phase refills exactly those frames. Skipped/untouched frames
   * never received a stash under the op key, so restoring them only
   * produced false-alarm logs and could block the finally on a wedged
   * evaluate. Safe because the in-page op's only post-mutation throw is the
   * replaceChildren guard, which cannot fire on any real browser's
   * Element/ShadowRoot — and a context that dies mid-op takes its document
   * (and the stash on its globalThis) with it.
   */
  succeeded?: Set<Frame>;
  /**
   * Phase 3 (scan) only: a frame that was listed at scan start but is
   * DETACHED when its op persistently fails must fail closed — it may have
   * rendered editable content during the capture window that is already in
   * the captured text, and detaching cannot unverified it away. Phase 1
   * (clear) leaves this false: the capture has not run yet, so a detached
   * frame contributes nothing to it.
   */
  failClosedOnDetach?: boolean;
}

/**
 * Bounded retries for one frame's op — rides through transient navigation
 * gaps. Round-2 finding (D06/D12): third-party iframes (One Tap, rotating
 * banners, ads) detach/reload while the op runs, so the delays GROW — a
 * churning frame gets a longer window to settle before its failure is
 * classified. Fast-failing frames pay only milliseconds per attempt.
 */
export const FRAME_OP_RETRY_DELAYS_MS = [150, 300, 600] as const;
/** Bounded retries for one frame's op — rides through transient navigation gaps. */
export const FRAME_OP_MAX_ATTEMPTS = FRAME_OP_RETRY_DELAYS_MS.length + 1;
/**
 * Native bound for the capturability probe. Healthy frames answer in
 * milliseconds; a wedged frame hangs until the bound fires. Deliberately
 * shorter than the capture's own SNAPSHOT_TIMEOUT_MS — see
 * probeFrameCapturable for what that means.
 */
const FRAME_CAPTURABLE_PROBE_TIMEOUT_MS = 2_000;
/** Backstop margin above the probe's native timeout (fires only if the native timeout misbehaves). */
const FRAME_PROBE_BACKSTOP_MS = 500;

export function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Whether the frame is still attached to the page (present in a fresh
 * page.frames() list). A page that is already gone counts as detached — the
 * capture fails regardless in that case.
 */
export function isFrameAttached(page: Page, frame: Frame): boolean {
  try {
    return page.frames().includes(frame);
  } catch {
    return false;
  }
}

/**
 * The frame's URL, or a non-empty placeholder when it cannot be read
 * (unreadable ⇒ treated as "has a committed document" ⇒ fail-closed).
 */
export function frameUrl(frame: Frame): string {
  try {
    return frame.url();
  } catch {
    return "?";
  }
}

/**
 * Best-effort capturability probe for a frame whose editable-content op
 * persistently failed AND that has no committed document. Runs the same
 * per-frame aria snapshot call the page capture walks child frames through,
 * over the document root (":root" — verified against the pinned build to
 * match HTML, SVG and empty initial documents, where "body,frameset"
 * misses non-HTML documents).
 *
 * Returns true ONLY on success: the frame's content can appear in a
 * capture. Any error or either timeout bound returns false (INCONCLUSIVE) —
 * the caller then decides with frame.url().
 *
 * Honest bounds of this heuristic — it is NOT a formal proof that the
 * capture omitted the frame:
 * - the probe is deliberately MORE inclusive than the capture's own child
 *   traversal (which uses "body,frameset" and omits e.g. SVG documents), so
 *   a probe success never understates capturability — it only ever causes
 *   conservative fail-closed refusals;
 * - the probe bound (2s) is shorter than the capture's own bound
 *   (SNAPSHOT_TIMEOUT_MS): a frame that would become capturable only after
 *   the probe bound is inconclusive, and inconclusive results skip ONLY
 *   when frame.url() === "" still holds after the probe — Playwright sets a
 *   frame's URL solely on navigation commit and never resets it, so such a
 *   frame holds at most the initial empty document;
 * - a destroyed context disables both this probe and the capture's child
 *   call (both evaluate in the frame), which the capture omits
 *   server-side (ariaSnapshotForFrame wraps child captures in
 *   `catch { return []; }`).
 *
 * The probe never taints the session: a slow probe is not a wedged op. The
 * withTimeout backstop guarantees the session lock is released even if the
 * native Playwright timeout misbehaves; either bound firing maps to
 * inconclusive, never to a session taint.
 */
export async function probeFrameCapturable(frame: Frame): Promise<boolean> {
  try {
    await withTimeout(
      frame
        .locator(":root")
        .ariaSnapshot({ mode: "ai", timeout: FRAME_CAPTURABLE_PROBE_TIMEOUT_MS }),
      FRAME_CAPTURABLE_PROBE_TIMEOUT_MS + FRAME_PROBE_BACKSTOP_MS,
      "frame capturability probe timed out",
      "frame_probe_timeout",
      // no onTimeout: probing must never taint the session
    );
    return true;
  } catch {
    return false;
  }
}

/**
 * Phase 4 of a snapshot cycle (DRY #5 — one parameterized helper for the
 * restore and restoreHidden tiers): put the stashed child nodes (clear tier)
 * or the previous inline display (hide tier) back — ONLY in the frames whose
 * phase-1 op succeeded and returned a stash (the map keys). Skipped/untouched
 * frames never received a stash, so restoring them only produced false-alarm
 * logs and could block the finally on a wedged evaluate. Best-effort per
 * frame — a restore failure cannot leak (the capture already ran on
 * cleared/hidden regions); it can only leave a region empty or hidden, which
 * is logged without page details. Frames that detached since the phase-1 op
 * are skipped: their stash died with the frame. The guard inside the in-page
 * op never clobbers content added during the capture window.
 *
 * 0.10.4 T19a: each phase-1 result (carrying its stash) is a driver
 * JSHandle held by this process — passed back into the page as the request's
 * `result` (Playwright resolves nested handles in evaluate arguments). The
 * stash never lived on the page's globalThis, so page JS could not enumerate
 * or tamper with it during the capture window. Every handle is disposed
 * here.
 * Exported for the phase unit tests.
 */
export async function restoreEditableContentPhase(
  page: Page,
  sessionId: string,
  tier: "clear" | "hide",
  stashes: ReadonlyMap<Frame, JSHandle>,
): Promise<void> {
  const op = tier === "clear" ? "restore" : "restoreHidden";
  // SpeedUp Phase 1: the per-frame restores are independent and best-effort
  // each (a failure is logged, never thrown), so they run CONCURRENTLY.
  const attached = [...stashes.keys()].filter((frame) => isFrameAttached(page, frame));
  // Detached frames keep no restorable stash (it died with the frame), but
  // their driver handles are still disposed — every handle is released here.
  for (const frame of stashes.keys()) {
    if (!attached.includes(frame)) {
      await stashes
        .get(frame)
        ?.dispose()
        .catch(() => {});
    }
  }
  await Promise.allSettled(
    attached.map((frame) =>
      (async () => {
        const handle = stashes.get(frame);
        if (handle === undefined) return;
        try {
          // The nested JSHandle is resolved by Playwright's argument
          // serializer into the live phase-1 result object inside the page;
          // the restore op reads the stash off it.
          const request: EditableContentRequest = {
            op,
            result: handle as unknown as { stash?: EditableStash },
          };
          await withTimeout(
            frame.evaluate(editableContentOp, request),
            SNAPSHOT_TIMEOUT_MS,
            "snapshot timed out",
            "snapshot_timeout",
          );
        } catch {
          logLine({ event: "snapshot.editable_restore_failed", sessionId });
        } finally {
          await handle.dispose().catch(() => {});
        }
      })(),
    ),
  );
}

/**
 * 0.9.19: one drag endpoint (`from` / `to`). Exactly one of `ref` (aria
 * snapshot ref, frame-qualified allowed) or `x`+`y` (integer CSS viewport
 * pixels) — the shared DTO enforces the shape on every wire surface and the
 * drag runtime re-checks it fail-closed for direct callers.
 */
export interface ActDragEndpoint {
  ref?: string;
  x?: number;
  y?: number;
}

/** 0.9.19: default drag movement steps when the wire hint is absent. */
export const DEFAULT_DRAG_STEPS = 8;

export interface ActInput {
  /**
   * The single action to perform. Optional at the type level because a
   * batched call carries `actions` instead — the shared DTO
   * (BrowserActInputDto) enforces exactly-one-of on every surface, and act()
   * re-checks it at runtime (fail-closed) for direct callers.
   */
  action?: ActAction;
  ref?: string;
  text?: string;
  key?: string;
  /** Viewport pixel x coordinate (click_at only). */
  x?: number;
  /** Viewport pixel y coordinate (click_at only). */
  y?: number;
  /**
   * 0.9.19: drag source endpoint (drag only) — exactly one of `ref` or
   * `x`+`y`. Resolved and validated BEFORE any mouse event is dispatched.
   */
  from?: ActDragEndpoint;
  /**
   * 0.9.19: drag destination endpoint (drag only) — exactly one of `ref` or
   * `x`+`y`. A ref destination is resolved AFTER mouse.down (drop zones may
   * appear during the drag); a coordinates destination is validated before
   * any input dispatch.
   */
  to?: ActDragEndpoint;
  /**
   * 0.9.19: optional drag movement-steps hint (1..MAX_DRAG_STEPS, default
   * DEFAULT_DRAG_STEPS). Drag only; forbidden for every other action.
   */
  steps?: number;
  /**
   * SpeedUp Phase 2: batched actions — multiple whitelisted actions executed
   * in ONE MCP -> Hub -> Navigator round-trip, in order, fail-fast on the
   * first error/dialog/popup. Mutually exclusive with the single-action
   * fields (action/ref/text/key/x/y/from/to/steps). Each item is a full
   * single-action shape and keeps every per-action safety check.
   */
  actions?: ActInput[];
  /**
   * SpeedUp Phase 2: opt-in post-op snapshot in the result (default false —
   * large snapshots bloat agent context, so this stays opt-in and bounded by
   * the per-result budget; a snapshot failure never fails the action).
   */
  includeSnapshot?: boolean;
  /**
   * 0.9.2: optional mode for the included snapshot ("full" default /
   * "compact" / "interactive"; companion-ruled at the DTO surfaces to
   * require includeSnapshot: true). Applies to single-action and batched
   * mode alike. maxDepth is deliberately not offered on act.
   */
  snapshotMode?: BrowserSnapshotMode;
  /**
   * 0.9.3: opt-in inline screenshot in the result (default false). When
   * true, one bounded inline JPEG capture runs after the final action (or
   * early-stop) in both single-action and batched mode — same placement as
   * includeSnapshot. A capture problem never fails the action.
   */
  includeScreenshot?: boolean;
}

/**
 * The live viewport bounds in CSS pixels for click_at: page.viewportSize()
 * when the context has a fixed viewport, else the window's inner size —
 * camoucat launches with noViewport (the spoofed window IS the page
 * viewport), so viewportSize() is null there and window.innerWidth/Height
 * is the coordinate space page.mouse uses. Null when neither can be read
 * (the caller fail-closes). The read is bounded; this is runtime domain
 * state, not DTO-shaped wire input.
 */
async function viewportBounds(page: Page): Promise<{ width: number; height: number } | null> {
  const fixed = page.viewportSize();
  if (fixed !== null) return fixed;
  try {
    const inner = await withTimeout(
      page.evaluate(() => {
        // In-page function: read `window` off globalThis (the navigator
        // compiles without the DOM lib — same pattern as challenge.ts).
        const g = globalThis as unknown as {
          window?: { innerWidth?: number; innerHeight?: number };
        };
        return { width: g.window?.innerWidth ?? 0, height: g.window?.innerHeight ?? 0 };
      }),
      PAGE_META_TIMEOUT_MS,
      "viewport read timed out",
      "act_timeout",
    );
    if (
      inner !== null &&
      Number.isInteger(inner.width) &&
      Number.isInteger(inner.height) &&
      inner.width > 0 &&
      inner.height > 0
    ) {
      return { width: inner.width, height: inner.height };
    }
    return null;
  } catch {
    return null;
  }
}

/** Per-action status of one executed item of a batched browser_act call. */
export interface ActActionStatus {
  action: ActAction;
  ok: boolean;
  /** Present when ok is false — the structured error code (e.g. act_native_control). */
  code?: string;
  /** Present when ok is false — the sanitized error message. */
  message?: string;
}

export interface ActResult extends InlineScreenshotResultFields {
  /** The live page URL after the action. */
  url: string;
  /**
   * The page title after the action, or null when the (bounded) title read
   * failed. Best-effort by design: a meta-read failure must not mask a
   * successful action — the agent must not retry a click that already
   * landed.
   */
  title: string | null;
  /** Whether the action changed the page URL (a click-initiated navigation
   * may still be in flight when this is read — take a snapshot to observe
   * it). */
  urlChanged: boolean;
  /**
   * Overall success. Always true in single-action mode (failures throw a
   * NavigatorError, exactly as before); in batch mode false when the batch
   * stopped before completing every item.
   */
  ok: boolean;
  /**
   * Batch mode only: per-action statuses of the EXECUTED items, in order.
   * Items after a fail-fast stop are omitted (not executed).
   */
  actions?: ActActionStatus[];
  /**
   * Batch mode only: why the batch stopped before completing every item —
   * "error" (an item failed), "dialog" (a JS dialog appeared) or "popup" (an
   * item opened a popup, so the page context changed).
   */
  stoppedReason?: "error" | "dialog" | "popup";
  /**
   * includeSnapshot opt-in: the bounded post-op snapshot, present only when
   * the capture succeeded within the per-result budget.
   */
  snapshot?: string;
  /**
   * includeSnapshot opt-in: structured omission reason when the capture was
   * skipped (a snapshot problem never fails the action itself).
   */
  snapshotOmitted?: string;
  /**
   * 0.9.21: the effective mode of the included snapshot — "diff" when a diff
   * was emitted, "compact" when a requested "diff" fell back, otherwise the
   * requested mode. Present only when a snapshot rode the result.
   */
  snapshotModeEffective?: BrowserSnapshotMode;
  /**
   * Present when the action triggered a browser file download (single-action
   * mode: the download captured during the action; batch mode: the last one
   * captured during the batch). Downloads firing asynchronously AFTER the op
   * returns are captured into the session ring buffer instead
   * (browser.downloads). Metadata only — the bytes are fetched separately
   * over the direct :9444 media path.
   */
  download?: DownloadArtifactDescriptor;
}

/**
 * What a best-effort post-timeout probe found blocking an action — fixed
 * enum only, never page content.
 */
export type ActBlockage = "disabled" | "overlay";

/**
 * The structured message for a native action timeout (code act_timeout).
 * Fixed text only. For click the outcome is genuinely uncertain — the click
 * may already have been dispatched and only a post-dispatch wait timed out
 * (round-2 C20: the OSM route rendered while the click "failed") — so the
 * message tells the agent to observe before retrying.
 */
export function actTimeoutMessage(action: string, blockage: ActBlockage | null): string {
  if (blockage === "disabled") {
    return `action ${action} timed out: the target is disabled`;
  }
  if (blockage === "overlay") {
    return `action ${action} timed out: another element may be intercepting the click (for example a consent overlay); take a snapshot to check for dialogs`;
  }
  if (action === "click") {
    return "action click timed out; the click may already have been dispatched — take a snapshot before retrying";
  }
  if (action === "drag") {
    return "action drag timed out; the drag may already have been partially applied — take a snapshot before retrying";
  }
  return `action ${action} timed out`;
}

/**
 * Bound for resolving an act ref to an element handle (0.9.1 fail-fast). A
 * valid current ref resolves in milliseconds; a stale/missing ref never
 * resolves, and letting the action's own wait absorb that wedged the whole
 * op for ACT_TIMEOUT_MS plus the backstop margin, past the exclave client's
 * 35 s browser-op deadline, which destroyed the structured response
 * ("muzzle: op browser.act timed out after 35000ms") instead of answering
 * it. Target RESOLUTION is now bounded to a few seconds and an
 * unresolvable ref fails fast with the structured act_target_unresolvable
 * code. ACTIONABILITY waits for a RESOLVED target (overlay, disabled,
 * not-visible, ...) keep the full ACT_TIMEOUT_MS; only resolution is
 * bounded, never the actionability wait.
 */
const ACT_TARGET_RESOLUTION_TIMEOUT_MS = 5_000;
/** Effective resolution bound (test-seam override, see below). */
let actTargetResolutionTimeoutMs = ACT_TARGET_RESOLUTION_TIMEOUT_MS;

/**
 * Test seam: override the act target resolution bound (null restores the
 * production default). Unit tests shrink it instead of sleeping out the
 * real 5 s; production behavior is unchanged.
 */
export function setActTargetResolutionTimeoutMsForTests(ms: number | null): void {
  actTargetResolutionTimeoutMs = ms ?? ACT_TARGET_RESOLUTION_TIMEOUT_MS;
}

/**
 * Effective act backstop bound (the withTimeout race above the native action
 * timeout). Production value: ACT_TIMEOUT_MS + BACKSTOP_MARGIN_MS.
 */
export let actBackstopMs = ACT_TIMEOUT_MS + BACKSTOP_MARGIN_MS;

/**
 * Test seam: override the act backstop bound (null restores the production
 * value). Unit tests shrink it instead of sleeping out the real 35 s;
 * production behavior is unchanged.
 */
export function setActBackstopMsForTests(ms: number | null): void {
  actBackstopMs = ms ?? ACT_TIMEOUT_MS + BACKSTOP_MARGIN_MS;
}

/**
 * Effective navigate/reload backstop bound (the withTimeout race above the
 * native navigation timeout). Production value: NAVIGATE_TIMEOUT_MS +
 * BACKSTOP_MARGIN_MS.
 */
export let navigateBackstopMs = NAVIGATE_TIMEOUT_MS + BACKSTOP_MARGIN_MS;

/**
 * Test seam: override the navigate/reload backstop bound (null restores the
 * production value). Unit tests shrink it instead of sleeping out the real
 * 35 s; production behavior is unchanged.
 */
export function setNavigateBackstopMsForTests(ms: number | null): void {
  navigateBackstopMs = ms ?? NAVIGATE_TIMEOUT_MS + BACKSTOP_MARGIN_MS;
}

/**
 * 0.9.19: the op-deadline budget threaded into the post-op captures of a
 * drag act op (from act entry) and of a reload op (from reload entry). The
 * included-snapshot capture owns a 60 s overall bound that could otherwise
 * outlive the 30 s navigator op bound; with this budget the capture phase
 * gets only the REMAINING op budget and degrades to a structured omission
 * on exhaustion. Production values mirror the op bounds.
 */
export let actOpCaptureBudgetMs = ACT_TIMEOUT_MS;
export let reloadOpCaptureBudgetMs = NAVIGATE_TIMEOUT_MS;

/**
 * Test seam: override the 0.9.19 op capture budgets (null restores the
 * production values). Unit tests shrink them instead of sleeping out the
 * real 30 s; production behavior is unchanged.
 */
export function setOpCaptureBudgetMsForTests(ms: number | null): void {
  actOpCaptureBudgetMs = ms ?? ACT_TIMEOUT_MS;
  reloadOpCaptureBudgetMs = ms ?? NAVIGATE_TIMEOUT_MS;
}

/**
 * Resolve an act target locator to an element handle under the resolution
 * bound (0.9.1 fail-fast, see ACT_TARGET_RESOLUTION_TIMEOUT_MS). Returns
 * null on EVERY failure mode: stale/missing ref, detached frame, native
 * timeout, wedged driver (backstop), so the caller maps all of them to the
 * single structured act_target_unresolvable error. Best-effort read: no
 * page content crosses into the navigator, and a resolution failure never
 * taints the session (a stale ref is a fast structured refusal, exactly
 * like the act_native_control refusal, not a wedged action).
 */
async function resolveBoundedHandle(locator: Locator): Promise<ElementHandle | null> {
  return await withTimeout(
    locator.elementHandle({ timeout: actTargetResolutionTimeoutMs }),
    actTargetResolutionTimeoutMs + 1_000,
    "act target resolution timed out",
    "act_target_unresolvable",
  ).catch(() => null);
}

/**
 * The sanitized message for an unresolvable act ref (code
 * act_target_unresolvable). Fixed text plus the whitelisted action name;
 * never the ref or page content.
 */
function actTargetUnresolvableMessage(action: string): string {
  return `action ${action} target could not be resolved on the page; the ref is stale or missing; take a fresh snapshot and retry`;
}

/**
 * 0.9.19: per-call structured code overrides for the shared act `run`
 * wrapper. The drag action maps its wedged backstop / native timeout to
 * drag_timeout and any other failure to drag_failed instead of the default
 * act_timeout / codeless failure.
 */
export interface ActRunCodes {
  timeoutCode?: NavigatorErrorCode;
  failureCode?: NavigatorErrorCode;
}

/**
 * 0.9.19: bounded boundingBox read for a drag ref endpoint. Playwright
 * returns the box in MAIN-FRAME CSS viewport pixels (no manual DPR, scroll
 * or iframe offsets needed — the same coordinate space page.mouse uses).
 * Returns null on EVERY failure mode (stale/missing ref, invisible element,
 * detached frame, native timeout, wedged driver backstop), exactly like
 * resolveBoundedHandle — the caller maps all of them to the single
 * structured act_target_unresolvable error. Best-effort read: no page
 * content crosses into the navigator, and a resolution failure never taints
 * the session.
 */
async function resolveBoundedBox(
  locator: Locator,
): Promise<{ x: number; y: number; width: number; height: number } | null> {
  return await withTimeout(
    locator.boundingBox({ timeout: actTargetResolutionTimeoutMs }),
    actTargetResolutionTimeoutMs + 1_000,
    "drag endpoint resolution timed out",
    "act_target_unresolvable",
  ).catch(() => null);
}

/**
 * 0.9.19: fail-closed live-viewport check for one drag point (the same
 * domain rule as click_at: the viewport is runtime state, not DTO shape).
 * Throws the structured drag_out_of_viewport NavigatorError when the bounds
 * cannot be read or the point falls outside them — a drag must never start
 * or end on an unintended target. `message` is the fixed sanitized text.
 */
async function assertDragPointInViewport(
  page: Page,
  x: number,
  y: number,
  message: string,
): Promise<void> {
  const bounds = await viewportBounds(page);
  if (
    bounds === null ||
    !Number.isFinite(x) ||
    !Number.isFinite(y) ||
    x < 0 ||
    y < 0 ||
    x >= bounds.width ||
    y >= bounds.height
  ) {
    throw new NavigatorError(message, "drag_out_of_viewport");
  }
}

/**
 * 0.9.19: the uncertain-outcome message when a drag REF destination cannot
 * be resolved AFTER mouse.down — the source was already pressed and the
 * button is released best-effort at the current cursor position, so the
 * agent must observe the page before retrying. Fixed text only; never the
 * ref or page content.
 */
function dragDestinationUnresolvableMessage(): string {
  return "action drag destination could not be resolved after the drag source was pressed; the button was released — take a fresh snapshot before retrying";
}

/**
 * The outcome of the merged click-target inspection (SpeedUp Phase 1).
 * "unresolvable" (0.9.1): the bounded resolution found no element for the
 * ref (a stale/missing ref or a detached frame), and the click fails fast
 * with act_target_unresolvable instead of falling through to the full
 * actionability wait.
 * `downloadLink` (normal path only) reports explicit download intent — an
 * anchor carrying the `download` attribute — which arms act()'s bounded
 * post-click download wait (see DOWNLOAD_ACT_GRACE_MS).
 */
type ClickTargetInspection =
  | { kind: "native_control" }
  | { kind: "synthetic_checkbox" }
  | { kind: "unresolvable" }
  | { kind: "normal"; downloadLink: boolean };

/**
 * The merged click pre-check (SpeedUp Phase 1): ONE elementHandle resolution
 * + ONE in-page evaluation decide both checks that used to cost two full
 * Playwright round-trips each before every click:
 *
 * - Native-picker click gate (round-3 finding E23): refuse FAST with
 *   act_native_control when the target is an <input> whose type opens a
 *   browser-native dialog (date/time/datetime-local/month/week/color/file) —
 *   such a click wedges the input dispatch for the full action timeout and
 *   then flattens to navigator_error. (The type check itself runs
 *   navigator-side via isNativePickerInputType; the evaluate returns the raw
 *   tag/type.)
 * - Synthetic-checkbox fallback (round-5 finding 8, review-hardened): decide
 *   whether a checkbox/radio click needs the synthetic-event fallback.
 *   TodoMVC-style apps render the checkbox visually hidden (opacity:0 or
 *   zero-size) under a styled label, so Playwright's actionability hit-target
 *   check fails — the click wedges for the full action timeout and surfaces
 *   as a misleading act_timeout. The fallback is deliberately narrow:
 *   ONLY an enabled checkbox/radio input qualifies (disabled / aria-disabled
 *   targets keep the normal click path and its established blockage/disabled
 *   error, round-2 D03); ONLY a visually hidden target qualifies (normal
 *   visible checkboxes — including Turnstile/bot-protected widgets that need
 *   trusted humanized input — keep the trusted locator.click() path); an
 *   unrelated element over the checkbox's interactive surface (modal or
 *   consent overlay) blocks the fallback (the top element at the center of
 *   the associated label / input rect must be the input, its associated
 *   label, or a descendant of either).
 *
 * Best-effort by design for the EVALUATION half, exactly like the two
 * checks it replaces: an evaluation failure (detached frame mid-read,
 * timeout) returns { kind: "normal" }; the normal click path resolves the
 * target itself and reports its own error, so the gate never introduces a
 * new failure mode for ordinary clicks. The RESOLUTION half is deliberately
 * NOT best-effort since 0.9.1: an unresolvable ref returns
 * { kind: "unresolvable" } and the click fails fast with the structured
 * act_target_unresolvable code instead of wedging for the full action
 * timeout past the host op deadline. The read is a plain property access;
 * no page content crosses into the navigator.
 */
async function inspectClickTarget(page: Page, ref: string): Promise<ClickTargetInspection> {
  let handle: ElementHandle | null = null;
  try {
    handle = await resolveBoundedHandle(page.locator(`aria-ref=${ref}`));
    if (handle === null) return { kind: "unresolvable" };
    const info = await withTimeout(
      handle.evaluate((el) => {
        // In-page function: plain property access (the navigator compiles
        // without the DOM lib — same pattern as the fill target gate).
        const node = el as unknown as {
          tagName?: string;
          type?: string;
          id?: string;
          disabled?: boolean;
          style?: { display?: string; visibility?: string; opacity?: string };
          getAttribute?: (name: string) => string | null;
          closest?: (selector: string) => unknown;
          nextElementSibling?: {
            tagName?: string;
            contains?: (other: unknown) => boolean;
            getBoundingClientRect?: () => {
              left?: number;
              top?: number;
              x?: number;
              y?: number;
              width?: number;
              height?: number;
            };
          } | null;
          contains?: (other: unknown) => boolean;
          ownerDocument?: {
            defaultView?: {
              getComputedStyle?: (target: unknown) => {
                display?: string;
                visibility?: string;
                opacity?: string;
              };
            } | null;
            querySelector?: (selector: string) => unknown;
            elementFromPoint?: (x: number, y: number) => unknown;
          } | null;
          getBoundingClientRect?: () => {
            left?: number;
            top?: number;
            x?: number;
            y?: number;
            width?: number;
            height?: number;
          };
        };
        const tag = (node.tagName ?? "").toLowerCase();
        const type = tag === "input" ? (node.type ?? "").toLowerCase() : "";
        // Explicit download intent: an anchor carrying the `download`
        // attribute declares that activating it saves a file. act() arms its
        // bounded post-click download wait only for such clicks (see
        // DOWNLOAD_ACT_GRACE_MS) — every other click pays nothing. Defensive
        // property access: a missing getAttribute degrades to false.
        const downloadAttr = node.getAttribute?.("download");
        const downloadLink = tag === "a" && downloadAttr !== null && downloadAttr !== undefined;
        // The hidden-checkbox analysis runs only for checkbox/radio inputs;
        // every other element answers syntheticCheckbox: false.
        let syntheticCheckbox = false;
        if (tag === "input" && (type === "checkbox" || type === "radio")) {
          if (node.disabled !== true && node.getAttribute?.("aria-disabled") !== "true") {
            const doc = node.ownerDocument ?? null;
            const win = globalThis as unknown as {
              getComputedStyle?: (target: unknown) => {
                display?: string;
                visibility?: string;
                opacity?: string;
              };
            };
            const style =
              doc?.defaultView?.getComputedStyle?.(node) ??
              (typeof win.getComputedStyle === "function" ? win.getComputedStyle(node) : null);
            const rect = node.getBoundingClientRect?.() ?? { left: 0, top: 0, width: 0, height: 0 };
            const rectW = Number(rect.width ?? 0);
            const rectH = Number(rect.height ?? 0);
            const hidden =
              style?.opacity === "0" ||
              style?.visibility === "hidden" ||
              style?.display === "none" ||
              rectW === 0 ||
              rectH === 0;
            if (hidden) {
              let label: unknown = node.closest?.("label") ?? null;
              if (
                label === null &&
                typeof node.id === "string" &&
                node.id !== "" &&
                doc?.querySelector
              ) {
                const escaped = node.id.replace(/["\\]/g, "\\$&");
                label = doc.querySelector(`label[for="${escaped}"]`) ?? null;
              }
              if (label === null) {
                const sibling = node.nextElementSibling ?? null;
                if (sibling !== null && (sibling.tagName ?? "").toLowerCase() === "label") {
                  label = sibling;
                }
              }
              const labelNode = label as {
                contains?: (other: unknown) => boolean;
                getBoundingClientRect?: () => {
                  left?: number;
                  top?: number;
                  x?: number;
                  y?: number;
                  width?: number;
                  height?: number;
                };
              } | null;
              const surface = labelNode ?? node;
              const srect = surface.getBoundingClientRect?.() ?? {
                left: 0,
                top: 0,
                width: 0,
                height: 0,
              };
              const sw = Number(srect.width ?? 0);
              const sh = Number(srect.height ?? 0);
              if (sw > 0 && sh > 0) {
                const left = Number(srect.left ?? srect.x ?? 0);
                const top = Number(srect.top ?? srect.y ?? 0);
                const hitDoc = doc as {
                  elementFromPoint?: (x: number, y: number) => unknown;
                } | null;
                if (typeof hitDoc?.elementFromPoint === "function") {
                  const hit = hitDoc.elementFromPoint(left + sw / 2, top + sh / 2);
                  if (hit !== null && hit !== undefined) {
                    const hitsInput = hit === node || node.contains?.(hit) === true;
                    const hitsLabel =
                      labelNode !== null &&
                      (hit === labelNode || labelNode.contains?.(hit) === true);
                    syntheticCheckbox = hitsInput || hitsLabel;
                  }
                }
              }
            }
          }
        }
        return { tag, type, syntheticCheckbox, downloadLink };
      }),
      PAGE_META_TIMEOUT_MS,
      "click precheck timed out",
      "act_timeout",
    ).catch(() => null);
    if (info === null) return { kind: "normal", downloadLink: false };
    // Native-picker refusal first (the order the two separate checks ran in).
    if (info.tag === "input" && isNativePickerInputType(info.type)) {
      return { kind: "native_control" };
    }
    if (info.syntheticCheckbox === true) return { kind: "synthetic_checkbox" };
    return { kind: "normal", downloadLink: info.downloadLink === true };
  } finally {
    await handle?.dispose().catch(() => {});
  }
}

/**
 * Best-effort classification of why a click timed out (round-2 D03/D09/
 * D10/D11/D19): re-resolve the ref and check whether the target is disabled
 * or whether another element intercepts pointer events at its center (a
 * consent overlay). Bounded, never taints the session, and returns only the
 * fixed enum — no page content crosses into the navigator process. Any
 * failure returns null (the caller falls back to the generic uncertain
 * message).
 */
async function classifyClickBlockage(page: Page, ref: string): Promise<ActBlockage | null> {
  try {
    const handle = await withTimeout(
      page.locator(`aria-ref=${ref}`).elementHandle({ timeout: PAGE_META_TIMEOUT_MS }),
      PAGE_META_TIMEOUT_MS + 1_000,
      "blockage probe timed out",
      "act_timeout",
    ).catch(() => null);
    if (handle === null) return null;
    try {
      const result = await withTimeout(
        handle.evaluate((el) => {
          const node = el as unknown as {
            disabled?: boolean;
            getBoundingClientRect?: () => { x: number; y: number; width: number; height: number };
            contains?: (other: unknown) => boolean;
            ownerDocument?: { elementFromPoint?: (x: number, y: number) => unknown } | null;
          };
          if (node.disabled === true) return "disabled";
          const rect = node.getBoundingClientRect?.();
          const doc = node.ownerDocument;
          if (rect === undefined || doc == null || typeof doc.elementFromPoint !== "function") {
            return null;
          }
          if (rect.width <= 0 || rect.height <= 0) return null;
          const hit = doc.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2);
          if (hit == null || hit === el) return null;
          if (typeof node.contains === "function" && node.contains(hit)) return null;
          return "overlay";
        }),
        PAGE_META_TIMEOUT_MS,
        "blockage probe timed out",
        "act_timeout",
      ).catch(() => null);
      return result === "disabled" || result === "overlay" ? result : null;
    } finally {
      await handle.dispose().catch(() => {});
    }
  } catch {
    return null;
  }
}

/** The structured message for a JS dialog during an action (ticket T12). */
export const ACT_DIALOG_MESSAGE =
  "action triggered a JavaScript dialog, which was auto-dismissed; dialog flows are unsupported";

/** Actions that can open a popup page (fill/type target form fields and cannot). */
export function isPopupCapableAction(action: ActAction): boolean {
  return action === "click" || action === "click_at" || action === "press" || action === "drag";
}

/**
 * Execute ONE whitelisted action — the switch body shared by the
 * single-action path and every item of a batched actions[] call, so every
 * item keeps ALL per-action safety checks identically: the merged
 * click-target inspection (native-control fast refusal + hidden-checkbox
 * fallback), the fill gates (T9/D03), the browser-chrome shortcut refusal
 * (E02/E04), the click_at live-viewport bounds, humanized input and the run
 * wrapper's timeout mapping. Throws NavigatorError on refusal/failure;
 * returns normally on success. The caller owns actInProgress, the popup
 * grace and the dialog check. Resolves true only for a click on an explicit
 * download link (<a download>) — act() arms its bounded post-action download
 * wait exclusively for those clicks (see DOWNLOAD_ACT_GRACE_MS).
 */
export async function executeActAction(
  session: Session,
  input: ActInput,
  target: (ref: string) => Locator,
  run: (
    action: string,
    fn: () => Promise<void>,
    classify?: () => Promise<ActBlockage | null>,
    codes?: ActRunCodes,
  ) => Promise<void>,
): Promise<boolean> {
  switch (input.action) {
    case "click": {
      const ref = input.ref;
      if (ref === undefined) throw new NavigatorError("click requires ref");
      // SpeedUp Phase 1: the merged pre-check (ONE elementHandle + ONE
      // evaluation) decides both the native-control fast refusal (round-3
      // E23) and the hidden-checkbox synthetic fallback (round-5 finding 8).
      // 0.9.1: an unresolvable ref (stale/missing/detached frame) fails FAST
      // with the structured act_target_unresolvable code instead of falling
      // through to the full actionability wait past the host op deadline.
      const inspection = await inspectClickTarget(session.page, ref);
      if (inspection.kind === "unresolvable") {
        throw new NavigatorError(actTargetUnresolvableMessage("click"), "act_target_unresolvable");
      }
      if (inspection.kind === "native_control") {
        throw new NavigatorError(
          "click target is a native picker control (date/time/color/file input); native picker dialogs are unsupported",
          "act_native_control",
        );
      }
      if (inspection.kind === "synthetic_checkbox") {
        // Round-5 finding 8 (review-hardened): a visually-hidden checkbox/
        // radio under a styled label (TodoMVC pattern) fails Playwright's
        // hit-target actionability check. ONLY an enabled, visually-hidden
        // target whose interactive surface is not covered by another element
        // takes the synthetic click fallback; visible/disabled/overlay-
        // covered targets keep the normal trusted/humanized click path so
        // D03 disabled reporting, overlay refusal and bot-protected checkbox
        // compatibility are preserved.
        await run("click", () =>
          target(ref).evaluate((el) => {
            // Round-5 finding 8 follow-up: locator.dispatchEvent waits on
            // Playwright's actionability loop and timed out on hidden
            // checkboxes; locator.evaluate resolves the aria-ref and calls
            // the element's click() directly (bounded by the run wrapper).
            const node = el as unknown as { click?: () => void };
            node.click?.();
          }),
        );
        return false;
      }
      await run(
        "click",
        () => target(ref).click({ timeout: ACT_TIMEOUT_MS }),
        () => classifyClickBlockage(session.page, ref),
      );
      return inspection.downloadLink;
    }
    case "fill": {
      const ref = input.ref;
      const text = input.text;
      if (ref === undefined || text === undefined) {
        throw new NavigatorError("fill requires ref and text");
      }
      await run("fill", () => fillActTarget(target(ref), text));
      return false;
    }
    case "type": {
      const ref = input.ref;
      const text = input.text;
      if (ref === undefined || text === undefined) {
        throw new NavigatorError("type requires ref and text");
      }
      // 0.9.1 fail-fast: bound the target RESOLUTION (the actionability wait
      // inside typeTextBounded keeps its own budget for a resolved target).
      const handle = await resolveBoundedHandle(target(ref));
      if (handle === null) {
        throw new NavigatorError(actTargetUnresolvableMessage("type"), "act_target_unresolvable");
      }
      await handle.dispose().catch(() => {});
      await run("type", () => typeTextBounded(target(ref), text, activeTypeBudget));
      return false;
    }
    case "press": {
      const ref = input.ref;
      const key = input.key;
      if (ref === undefined || key === undefined) {
        throw new NavigatorError("press requires ref and key");
      }
      // Round-3 findings E02/E04: browser-chrome shortcuts (new/close
      // tab or window, tab switching, zoom, address-bar/chrome focus)
      // are intercepted by the browser before the page and wedge the
      // input dispatch for the full 30 s action timeout. Refuse them
      // FAST with a structured code instead — fail-closed for the
      // page-confinement invariant (a refused shortcut can never open
      // or close a tab/window or focus the address bar). The check runs
      // through the shared input gate (HITP Phase 1): the held-modifier
      // composition refuses a stateful combo exactly like the atomic
      // one (with no held modifiers the two are identical).
      if (isShortcutDenied(heldModifierSpellings(session.inputGate), key)) {
        throw new NavigatorError(
          "key targets native browser UI (tab/window management, tab switching, zoom or chrome focus); browser-chrome shortcuts are unsupported",
          "act_native_shortcut",
        );
      }
      // 0.9.1 fail-fast: bound the target RESOLUTION (the press actionability
      // wait keeps the full ACT_TIMEOUT_MS for a resolved target).
      const handle = await resolveBoundedHandle(target(ref));
      if (handle === null) {
        throw new NavigatorError(actTargetUnresolvableMessage("press"), "act_target_unresolvable");
      }
      await handle.dispose().catch(() => {});
      await run("press", () => target(ref).press(key, { timeout: ACT_TIMEOUT_MS }));
      return false;
    }
    case "click_at": {
      const { x, y } = input;
      if (x === undefined || y === undefined) {
        throw new NavigatorError("click_at requires x and y");
      }
      if (input.ref !== undefined || input.text !== undefined || input.key !== undefined) {
        throw new NavigatorError("click_at takes no ref/text/key — coordinates only");
      }
      // Domain bounds check (the viewport is runtime state, not DTO shape —
      // the DTO already caps x/y at MAX_CLICK_COORD): viewport pixel
      // coordinates, top-left origin, integers inside [0,width)x[0,height).
      // Fail closed when the bounds cannot be read or the point is outside
      // them — a click must never land on an unintended target.
      const bounds = await viewportBounds(session.page);
      if (
        bounds === null ||
        !Number.isInteger(x) ||
        !Number.isInteger(y) ||
        x < 0 ||
        y < 0 ||
        x >= bounds.width ||
        y >= bounds.height
      ) {
        throw new NavigatorError(
          "click_at coordinates are outside the viewport",
          "click_at_out_of_viewport",
        );
      }
      // page.mouse.click takes viewport coordinates and has no per-call
      // timeout option; the shared `run` wrapper bounds it with
      // ACT_TIMEOUT_MS + the backstop taint like every other action. The
      // dispatch runs through the shared input gate (HITP Phase 1) — with no
      // button argument it is byte-identical to the direct call.
      await run("click_at", () => gateMouseClick(session, x, y));
      return false;
    }
    case "drag": {
      const from = input.from;
      const to = input.to;
      if (from === undefined || to === undefined) {
        throw new NavigatorError("drag requires from and to endpoints");
      }
      if (
        input.ref !== undefined ||
        input.text !== undefined ||
        input.key !== undefined ||
        input.x !== undefined ||
        input.y !== undefined
      ) {
        throw new NavigatorError("drag takes no ref/text/key/x/y — from/to endpoints only");
      }
      const steps = input.steps ?? DEFAULT_DRAG_STEPS;
      // Runtime defense in depth (the shared DTO already enforces 1..64 on
      // every wire surface): domain logic on the runtime value, not wire
      // input parsing.
      if (!Number.isInteger(steps) || steps < 1 || steps > MAX_DRAG_STEPS) {
        throw new NavigatorError(`drag steps must be an integer between 1 and ${MAX_DRAG_STEPS}`);
      }
      const { page } = session;
      // --- SOURCE endpoint: resolved and validated BEFORE any mouse event,
      // so a bad source dispatches nothing at all. ---
      let fromPoint: { x: number; y: number };
      if (from.ref !== undefined) {
        if (from.x !== undefined || from.y !== undefined) {
          throw new NavigatorError("drag from endpoint takes exactly one of ref or x+y");
        }
        const box = await resolveBoundedBox(target(from.ref));
        if (box === null) {
          throw new NavigatorError(actTargetUnresolvableMessage("drag"), "act_target_unresolvable");
        }
        fromPoint = { x: box.x + box.width / 2, y: box.y + box.height / 2 };
      } else {
        if (from.x === undefined || from.y === undefined) {
          throw new NavigatorError("drag from endpoint takes exactly one of ref or x+y");
        }
        if (!Number.isInteger(from.x) || !Number.isInteger(from.y)) {
          throw new NavigatorError("drag coordinates must be integer viewport pixels");
        }
        fromPoint = { x: from.x, y: from.y };
      }
      await assertDragPointInViewport(
        page,
        fromPoint.x,
        fromPoint.y,
        "drag source is outside the viewport",
      );
      // --- COORDINATES destination: validated BEFORE any input dispatch. A
      // ref destination is deliberately resolved later, after mouse.down. ---
      let toCoords: { x: number; y: number } | null = null;
      if (to.ref === undefined) {
        if (to.x === undefined || to.y === undefined) {
          throw new NavigatorError("drag to endpoint takes exactly one of ref or x+y");
        }
        if (!Number.isInteger(to.x) || !Number.isInteger(to.y)) {
          throw new NavigatorError("drag coordinates must be integer viewport pixels");
        }
        toCoords = { x: to.x, y: to.y };
        await assertDragPointInViewport(
          page,
          toCoords.x,
          toCoords.y,
          "drag destination is outside the viewport",
        );
      } else if (to.x !== undefined || to.y !== undefined) {
        throw new NavigatorError("drag to endpoint takes exactly one of ref or x+y");
      }
      // --- The raw page.mouse sequence, dispatched through the shared input
      // gate (HITP Phase 1) so held buttons are tracked for stuck-input
      // release. Camoucat humanizes mouse.move driver-side; Locator.dragTo /
      // dispatchEvent are deliberately NOT used (they would bypass the
      // humanized input channel). The gate helpers dispatch byte-identically
      // to the direct calls they replace. ---
      await run(
        "drag",
        async () => {
          await gateMouseMove(session, fromPoint.x, fromPoint.y);
          await gateMouseDown(session);
          try {
            let toPoint = toCoords;
            if (toPoint === null) {
              // REF destination resolved AFTER mouse.down: drop zones may
              // appear during the drag. A resolution failure here leaves the
              // outcome UNCERTAIN (the source was pressed) — the finally
              // releases the button best-effort and the structured
              // act_target_unresolvable error tells the agent to observe
              // before retrying. It never taints a healthy session.
              const box = await resolveBoundedBox(target(to.ref as string));
              if (box === null) {
                throw new NavigatorError(
                  dragDestinationUnresolvableMessage(),
                  "act_target_unresolvable",
                );
              }
              toPoint = { x: box.x + box.width / 2, y: box.y + box.height / 2 };
              await assertDragPointInViewport(
                page,
                toPoint.x,
                toPoint.y,
                "drag destination is outside the viewport; the drag source was already pressed and released — take a fresh snapshot before retrying",
              );
            }
            await gateMouseMove(session, toPoint.x, toPoint.y, { steps });
          } finally {
            // Always release the button — best-effort, never masks the outcome.
            await gateMouseUp(session).catch(() => {});
          }
        },
        undefined,
        { timeoutCode: "drag_timeout", failureCode: "drag_failed" },
      );
      return false;
    }
    default:
      throw new NavigatorError("act requires a whitelisted action");
  }
}

/**
 * Input types a fill must NEVER target (ticket T9). The production Camoucat
 * fill path silently no-ops on non-fillable elements and reports success, so
 * the navigator verifies the target itself before filling. File inputs are
 * always refused — fill must never reach setInputFiles or a native file
 * dialog.
 */
const NON_FILLABLE_INPUT_TYPES = new Set([
  "button",
  "checkbox",
  "file",
  "hidden",
  "image",
  "radio",
  "reset",
  "submit",
]);

/** The shape fillActTarget reads from the target element. */
interface FillTargetInfo {
  tag: string;
  type: string;
  editable: boolean;
  disabled: boolean;
  readOnly: boolean;
}

/**
 * How long fill waits for a disabled/readonly target to become fillable
 * (round-2 D03: loading forms enable their fields asynchronously) before
 * refusing with a structured error. Exported for the unit tests.
 */
export const FILL_ENABLED_WAIT_MS = 5_000;
/** Poll interval while waiting for a target to become enabled. */
const FILL_ENABLED_POLL_MS = 100;
/**
 * Test seam: the enabled-wait is real time, so unit tests shrink it through
 * this override (reset by re-setting FILL_ENABLED_WAIT_MS).
 */
let fillEnabledWaitMs = FILL_ENABLED_WAIT_MS;
export function setFillEnabledWaitMsForTests(ms: number): void {
  fillEnabledWaitMs = ms;
}

/**
 * Fill gate for browser_act fill (ticket T9, extended by round-2 D03):
 * resolve the aria-ref to an ElementHandle and verify the element is actually
 * fillable (input with a fillable type, textarea, or contenteditable) BEFORE
 * filling. Non-fillable targets — buttons, headings, paragraphs, file
 * inputs — are refused with a sanitized error instead of silently reporting
 * success while nothing changed. The handle is bound to the current
 * document, so a navigation detaches it instead of re-resolving in a new
 * document.
 *
 * Round-2 extension (D03, reCAPTCHA demo): the production fill path silently
 * no-ops on DISABLED/READONLY inputs and reported {ok:true}. The gate now
 * reads disabled/readOnly up front, waits a bounded window for loading forms
 * that enable their fields asynchronously, and then refuses with the
 * structured act_fill_disabled error — a fill never reports success on a
 * field that cannot accept text.
 */
async function fillActTarget(locator: Locator, text: string): Promise<void> {
  // 0.9.1 fail-fast: the resolution is bounded (ACT_TARGET_RESOLUTION_TIMEOUT_MS)
  // and an unresolvable ref answers the structured act_target_unresolvable
  // code instead of wedging for the full action timeout past the host op
  // deadline. The handle stays bound to the CURRENT document (T5).
  const handle = await resolveBoundedHandle(locator);
  if (handle === null) {
    throw new NavigatorError(actTargetUnresolvableMessage("fill"), "act_target_unresolvable");
  }
  try {
    const readInfo = async (): Promise<FillTargetInfo> => {
      try {
        const info = (await handle.evaluate((el) => {
          const node = el as unknown as {
            tagName?: string;
            type?: string;
            isContentEditable?: boolean;
            disabled?: boolean;
            readOnly?: boolean;
          };
          const tag = (node.tagName ?? "").toLowerCase();
          return {
            tag,
            type: tag === "input" ? (node.type ?? "").toLowerCase() : "",
            editable: node.isContentEditable === true,
            disabled: node.disabled === true,
            readOnly: node.readOnly === true,
          };
        })) as FillTargetInfo | null;
        if (info === null || typeof info !== "object") {
          throw new NavigatorError("action fill failed");
        }
        return info;
      } catch (err) {
        if (err instanceof NavigatorError) throw err;
        throw new NavigatorError("action fill failed");
      }
    };
    let info = await readInfo();
    const fillable =
      info.tag === "textarea" ||
      info.editable ||
      (info.tag === "input" && !NON_FILLABLE_INPUT_TYPES.has(info.type));
    if (!fillable) {
      throw new NavigatorError("fill target is not a fillable element", "act_fill_not_fillable");
    }
    // Disabled/readonly gate: wait a bounded window for the target to become
    // fillable (loading forms), then refuse — never fill blind.
    const enabledDeadline = Date.now() + fillEnabledWaitMs;
    while (info.disabled || info.readOnly) {
      if (Date.now() >= enabledDeadline) {
        throw new NavigatorError("fill target is disabled or read-only", "act_fill_disabled");
      }
      await delay(FILL_ENABLED_POLL_MS);
      info = await readInfo();
    }
    try {
      await handle.fill(text, { timeout: ACT_TIMEOUT_MS });
    } catch (err) {
      // Playwright fill errors can echo the value — rethrow without it.
      if (isPlaywrightTimeoutError(err)) {
        throw new NavigatorError("action fill timed out", "act_timeout");
      }
      throw new NavigatorError("action fill failed");
    }
  } finally {
    await handle.dispose().catch(() => {});
  }
}

/** Characters typed per pressSequentially call — chunking bounds each call. */
const TYPE_CHUNK_CHARS = 64;

/**
 * Soft deadline for humanized typing (ticket T21, regression R1). Driver-side
 * humanize adds a per-keystroke delay OUTSIDE Playwright's native timeout
 * accounting — production Camoucat humanize runs at roughly 125 ms/char, so
 * ONE 64-char chunk takes ~8 s. Typing stops BETWEEN chunks at this deadline
 * with a structured, NON-TAINTING act_timeout error; the session and page
 * state survive with the partial text intact.
 *
 * R1 (0.7.15 regression): the previous per-chunk 8 s wedge bound misfired on
 * NORMAL slow humanized chunks (a first 64-char chunk takes ~8 s in
 * production) and tainted the session at ~8 s — even a 100-char type
 * destroyed the session. The chunk-level wedge taint is removed: a normal
 * slow chunk is awaited to completion, and only a genuinely wedged chunk
 * (never settles) is caught by the outer act backstop (35 s), exactly like
 * any other wedged action. Worst case for normal typing is
 * softDeadlineMs + one chunk (~25 s + ~8 s ≈ 33 s), under the backstop.
 */
export const TYPE_SOFT_DEADLINE_MS = 25_000;

/** Typing budget knobs (exported for the unit tests). */
export interface TypeBudget {
  chunkChars: number;
  softDeadlineMs: number;
}

/** The production typing budget. */
export const DEFAULT_TYPE_BUDGET: TypeBudget = {
  chunkChars: TYPE_CHUNK_CHARS,
  softDeadlineMs: TYPE_SOFT_DEADLINE_MS,
};

/**
 * Test seam: act() types under this budget; unit tests shrink the soft
 * deadline through it (reset by re-setting DEFAULT_TYPE_BUDGET).
 */
let activeTypeBudget: TypeBudget = DEFAULT_TYPE_BUDGET;
export function setTypeBudgetForTests(budget: TypeBudget): void {
  activeTypeBudget = budget;
}

/**
 * Type text in bounded chunks under a soft deadline (ticket T21, regression
 * R1 fix).
 *
 * - Reaching the soft deadline BETWEEN chunks throws a structured
 *   NavigatorError (code act_timeout) that does NOT taint the session — no
 *   typing is in flight at that point, so nothing can mutate the page late
 *   and the session survives with the partial text intact.
 * - Each chunk is awaited to completion with the remaining budget passed as
 *   the native `timeout` option. That option is best-effort only: humanized
 *   delays sit outside Playwright's timeout accounting, so it may be ignored
 *   entirely — a normal slow humanized chunk (~8 s for 64 chars in
 *   production) therefore always finishes instead of being cut, and the
 *   between-chunks deadline check produces the clean non-tainting error.
 *   If the native timeout IS honored, the resulting Playwright TimeoutError
 *   maps to the same structured non-tainting act_timeout in act().
 * - There is deliberately NO navigator-side per-chunk bound: a chunk that
 *   never settles at all is a genuinely wedged operation and is caught by
 *   the outer act backstop (ACT_TIMEOUT_MS + backstop margin), which taints
 *   the session exactly like a wedged click — fail-closed for true wedges,
 *   never for normal slow humanized typing.
 *
 * The locator is only asked to pressSequentially per chunk; successive calls
 * keep appending to the focused element, so the typed result is identical to
 * one long call.
 */
export async function typeTextBounded(
  locator: Pick<Locator, "pressSequentially">,
  text: string,
  budget: TypeBudget,
): Promise<void> {
  const started = Date.now();
  for (let offset = 0; offset < text.length; offset += budget.chunkChars) {
    const remaining = budget.softDeadlineMs - (Date.now() - started);
    if (remaining <= 0) {
      throw new NavigatorError(
        "typing exceeded the time budget; the text was only partially entered",
        "act_timeout",
      );
    }
    const chunk = text.slice(offset, offset + budget.chunkChars);
    await locator.pressSequentially(chunk, { timeout: Math.max(1, remaining) });
  }
}

/** Max pages kept in a session's context before the oldest are closed (T12). */
const MAX_SESSION_PAGES = 4;

/**
 * Per-page guards (ticket T12). JS dialogs are counted and auto-dismissed
 * (Playwright's default) so a confirm/prompt never wedges the page; act()
 * turns a dialog that appeared during the action into an explicit error
 * instead of silent success. The close listener reverts the active page when
 * it closes (a followed popup finishing its flow), so the session never
 * strands the agent on a dead page.
 *
 * The typeof guard exists for the fake-launcher test seam — a real
 * Playwright Page always implements on().
 */
// ---------------------------------------------------------------------------
// Browser file downloads (Navigator layer)
//
// Playwright defaults acceptDownloads to true (pinned by tests — no explicit
// flag anywhere). Every page "download" event is ingested here: the bytes are
// read bounded (30 s) into RAM, refused mid-stream past the shared 20 MiB
// per-download cap (never truncated), stored in the session's ArtifactStore
// as an application/octet-stream artifact under the sanitized suggested
// filename, and the metadata-only descriptor lands in the session's bounded
// ring buffer (oldest-first) and resolves any armed per-op waiter. The
// Playwright temp file is ALWAYS deleted in a finally. navigate/act arm a
// per-op waiter so a download triggered BY the op is attached to the op
// result; downloads firing asynchronously after the op returns are captured
// by the session-level listener into the ring buffer (browser.downloads).
// ---------------------------------------------------------------------------

/** Arm a per-op download waiter (navigate/act) on the session. */
export function armDownloadWaiter(session: Session): DownloadWaiter {
  const waiter: DownloadWaiter = {
    captured: false,
    pending: 0,
    latest: null,
    failure: null,
    downloadUrl: null,
    wake: new Set<() => void>(),
  };
  session.downloadWaiters.add(waiter);
  return waiter;
}

/** Disarm a per-op download waiter (no further events update it). */
export function disarmDownloadWaiter(session: Session, waiter: DownloadWaiter): void {
  session.downloadWaiters.delete(waiter);
  waiter.wake.clear();
}

/**
 * Settle-wait for a captured download: resolves with the most recent
 * ingested descriptor once at least one download event fired during the op
 * and every ingestion started during it has settled; rejects with the
 * ingestion's structured NavigatorError when the last outcome was a failure.
 * The caller bounds the wait with withTimeout.
 */
export function waitForDownload(waiter: DownloadWaiter): Promise<DownloadArtifactDescriptor> {
  return new Promise((resolve, reject) => {
    const check = (): boolean => {
      if (!waiter.captured || waiter.pending > 0) return false;
      if (waiter.failure !== null) reject(waiter.failure);
      else if (waiter.latest !== null) resolve(waiter.latest);
      else reject(new NavigatorError("download failed", "download_failed"));
      return true;
    };
    const wake = (): void => {
      if (check()) waiter.wake.delete(wake);
    };
    if (!check()) waiter.wake.add(wake);
  });
}

/**
 * Event-driven bounded wait on a download-related predicate: resolves true as
 * soon as the predicate holds (the page "download" listener and the armed
 * attachment-response listener invoke the waiter's wake callbacks at event
 * time), false when the window expires. Single timer, no polling.
 */
export function waitForDownloadSignal(
  waiter: DownloadWaiter,
  signalled: () => boolean,
  ms: number,
): Promise<boolean> {
  if (signalled()) return Promise.resolve(true);
  return new Promise((resolve) => {
    const wake = (): void => {
      if (!signalled()) return;
      clearTimeout(timer);
      waiter.wake.delete(wake);
      resolve(true);
    };
    const timer = setTimeout(() => {
      waiter.wake.delete(wake);
      resolve(signalled());
    }, ms);
    timer.unref?.();
    waiter.wake.add(wake);
  });
}

/**
 * Grace window after a click on an EXPLICIT download link (<a download>)
 * during which act() watches (event-driven) for a download capture or an
 * attachment response. Such a click can resolve BEFORE Playwright delivers
 * the attachment response and the "download" event under load (observed in
 * the browser e2e container), so act() cannot rely on signals observed during
 * the action alone. The wait is armed ONLY for clicks whose target declared
 * download intent (detected by the merged click pre-check, no extra round
 * trip) — every other action pays nothing, preserving the SpeedUp Phase 1
 * no-per-click-wait contract. Either signal ends the wait early. Downloads
 * still uncaptured after the grace plus the extended wait below are the
 * async case: the session ring buffer records them (browser.downloads).
 */
export const DOWNLOAD_ACT_GRACE_MS = 500;

/**
 * Bounded event-driven wait for the download event that follows an observed
 * attachment response. The response precedes the download event (verified
 * against the pinned camoucat), so once an attachment response is observed
 * act() waits for the capture instead of returning without the descriptor.
 * Downloads with no network response (blob: URLs) or firing after this
 * window are the async case: the session ring buffer records them
 * (browser.downloads).
 */
export const DOWNLOAD_EVENT_WAIT_MS = 10_000;

/**
 * Arm a response listener that flags attachment responses observed on the
 * page while an action runs and wakes the op's download waiter, so act() can
 * wait event-driven on "capture or attachment response". Best-effort: header
 * reads never fail the action. Returns the flag reader and a disarm function.
 */
export function armAttachmentResponseFlag(
  page: Page,
  waiter: DownloadWaiter,
): { saw: () => boolean; disarm: () => void } {
  let saw = false;
  const onResponse = (response: Response): void => {
    try {
      const cd = response.headers()["content-disposition"];
      if (typeof cd === "string" && /attachment/i.test(cd)) {
        saw = true;
        for (const wake of [...waiter.wake]) wake();
      }
    } catch {
      // Best-effort listener — never let a header read fail the action.
    }
  };
  page.on?.("response", onResponse);
  return {
    saw: () => saw,
    disarm: () => page.off?.("response", onResponse),
  };
}

/** Push a completed descriptor onto the session's bounded ring buffer. */
export function pushDownloadDescriptor(
  session: Session,
  descriptor: DownloadArtifactDescriptor,
): void {
  session.downloads.push(descriptor);
  if (session.downloads.length > DOWNLOAD_RING_BUFFER_MAX) {
    // Bounded ring: overwrite the oldest entry.
    session.downloads.splice(0, session.downloads.length - DOWNLOAD_RING_BUFFER_MAX);
  }
}

/**
 * Adopt a popup opened during the last act action (ticket T12): the session
 * FOLLOWS the new page so the agent can snapshot and interact with it (the
 * act result reports the popup's URL/title), older queued popups are closed,
 * and the context's page count is capped so tabs cannot accumulate
 * unreachable. Returns true when the active page changed.
 */
export async function adoptPendingPopup(session: Session): Promise<boolean> {
  const next = session.popupQueue.pop();
  if (next === undefined) return false;
  while (session.popupQueue.length > 0) {
    const stale = session.popupQueue.shift();
    if (stale !== undefined) await stale.close().catch(() => {});
  }
  if (next.isClosed()) return false;
  session.page = next;
  // 0.9.21: the page switched to a popup — the previous page's diff baseline
  // is invalid for the new page (fail-closed, zero cross-page leak).
  session.lastSnapshotBaseline = null;
  // Cap the context's page count: close the oldest non-active pages.
  try {
    const pages = session.context.pages();
    while (pages.length > MAX_SESSION_PAGES) {
      const oldest = pages.find((p) => p !== session.page && !p.isClosed());
      if (oldest === undefined) break;
      await oldest.close().catch(() => {});
      pages.splice(pages.indexOf(oldest), 1);
    }
  } catch {
    // best-effort cap — a wedged pages() read must not block the op
  }
  return true;
}

/**
 * Max age of a context "page" event that is still classified as
 * action-opened AFTER the action promise settles (round-2 regression R2).
 * In production Firefox/Camoucat the event for a target=_blank popup can be
 * delivered after the click promise resolves; act() used to clear
 * actInProgress in its finally immediately after the action and then BLOCK
 * up to this long in a poll loop — the listener classified the late popup
 * correctly, but every non-popup click paid the full wait.
 *
 * SpeedUp Phase 1: the wait is now NON-BLOCKING — act() stamps
 * session.popupGraceUntil = now + this window and returns immediately; the
 * context "page" listener queues any popup arriving within the window (the
 * same classification the blocking poll provided), and the NEXT op adopts
 * it via adoptPendingPopup. Residual boundary (unchanged): an event arriving
 * after the grace window is still classified as spontaneous and closed.
 */
export const POPUP_SETTLE_GRACE_MS = 500;

export interface FillSecretInput {
  username?: string;
  password?: string;
  ref?: string;
  field?: SecretField;
  /**
   * The live page host the Hub validated at fill time (HTTPS; the
   * secret's own `allowed_domains` policy is checked Hub-side). REQUIRED:
   * the navigator re-checks the live page URL against this host immediately
   * before filling (TOCTOU protection). The check is unconditional — a fill
   * without expectedHost is rejected by the DTO before reaching this function.
   */
  expectedHost: string;
}

export interface FillSecretResult {
  filled: string[];
  /**
   * "filled" — at least one field was filled; "no_form" — no matching input
   * exists on the page; "challenge" — an interstitial/challenge page is
   * showing (or could not be ruled out), so a fill would be blind. This
   * distinguishes "not ready" from "no form" instead of returning a bare
   * {filled: []} for both.
   */
  status: BrowserFillStatus;
  /** Present when status is "challenge" — what the scan found. */
  challenge?: ChallengeState;
}

const USERNAME_SELECTORS = [
  'input[autocomplete="username"]',
  'input[type="email"]',
  'input[name*="user" i]',
  'input[id*="user" i]',
  'input[name*="email" i]',
  'input[id*="email" i]',
  'input[name*="login" i]',
  'input[id*="login" i]',
];

// Password fills are strict: ONLY <input type="password"> is accepted.
// No autocomplete="current-password" fallback — a malicious page could use
// <input type="text" autocomplete="current-password"> to receive a visible
// password. The type attribute is the only trustworthy signal.
const PASSWORD_SELECTORS = ['input[type="password"]'];

export async function executeFillSecret(
  session: Session,
  input: FillSecretInput,
): Promise<FillSecretResult> {
  if (session.closed) throw new UnknownSessionError();
  // Follow a popup a previous action opened (ticket T12) — the fill targets
  // the active page, exactly like the Hub's live-URL validation does.
  await adoptPendingPopup(session);
  const { page } = session;
  const filled: string[] = [];
  const ref = input.ref;
  const field = input.field;
  const username = input.username;
  const password = input.password;

  // TOCTOU protection: unconditional re-check of the live page URL
  // immediately before filling. expectedHost is required by the DTO; the
  // navigator independently verifies HTTPS/443 and that the page has not
  // navigated elsewhere (client-side redirect, history.pushState, etc.).
  // Fail closed on any mismatch, non-HTTPS, wrong port, or unparseable URL.
  assertLiveHost(page, input.expectedHost);
  const mainOrigin = mainFrameOrigin(page);

  // Ref without field is rejected — the Hub also checks this, but the
  // navigator enforces it as defense-in-depth. A ref without a field has no
  // well-defined semantics (which value goes into the referenced element?).
  if (ref !== undefined && field === undefined) {
    throw new NavigatorError("ref requires field");
  }

  if (ref !== undefined && field !== undefined) {
    const value = field === "username" ? username : password;
    if (value === undefined) {
      throw new NavigatorError(`no ${field} value provided`);
    }
    // Resolve the aria-ref to an ElementHandle bound to the CURRENT document
    // (ticket T5) — see the fillSecret doc above.
    const handle = await page
      .locator(`aria-ref=${ref}`)
      .elementHandle({ timeout: FILL_TIMEOUT_MS })
      .catch(() => null);
    if (handle === null) {
      throw new NavigatorError(
        `cannot resolve target element for ${field}`,
        "fill_target_unresolvable",
      );
    }
    try {
      // Type + same-origin verification on the resolved handle (tickets
      // T4/T5): a password value must only ever go into an <input
      // type="password"> in the SAME origin as the validated main frame.
      await assertFillTarget(handle, field);
      // Sync re-check immediately before injection — no await between this
      // check and the fill call itself; a navigation during the fill
      // detaches the handle and fails the fill closed.
      assertLiveHost(page, input.expectedHost);
      await fillHandle(handle, value, field);
    } finally {
      await handle.dispose().catch(() => {});
    }
    if (field === "password") {
      trackInjectedPassword(session, page, value);
    }
    filled.push(field);
    // SpeedUp Phase 2: a completed fill is profile-mutating activity.
    session.lastMutationAt = Date.now();
    return { filled, status: "filled" };
  }

  // Generic fill (no ref): fill only the fields that were provided.
  // Target-type validation runs in the generic branch too — a page
  // could name a password input "user_password" and the USERNAME_SELECTORS
  // would match it. Every generic fill target is type-checked before filling.
  const wantUsername = field === "username" || (field === undefined && username !== undefined);
  const wantPassword = field === "password" || (field === undefined && password !== undefined);

  let usernameHandle: ElementHandle | null = null;
  let passwordHandle: ElementHandle | null = null;
  const spent: ElementHandle[] = [];

  if (wantPassword && password !== undefined) {
    const candidates = await visibleFillCandidates(page, PASSWORD_SELECTORS, mainOrigin);
    spent.push(...candidates);
    if (wantUsername && username !== undefined) {
      // Prefer a password field whose own form/container holds a visible
      // username field (same-form pairing, ticket T6).
      for (const candidate of candidates) {
        const paired = await pairedUsernameHandle(candidate, USERNAME_SELECTORS.join(","));
        if (paired !== null) {
          passwordHandle = candidate;
          usernameHandle = paired;
          break;
        }
      }
    }
    if (passwordHandle === null && candidates.length > 0) {
      passwordHandle = candidates[0] as ElementHandle;
    }
  }
  if (usernameHandle === null && wantUsername && username !== undefined) {
    const candidates = await visibleFillCandidates(page, USERNAME_SELECTORS, mainOrigin);
    spent.push(...candidates);
    if (candidates.length > 0) {
      usernameHandle = candidates[0] as ElementHandle;
    }
  }

  try {
    if (usernameHandle !== null && username !== undefined) {
      await assertFillTarget(usernameHandle, "username");
      assertLiveHost(page, input.expectedHost);
      await fillHandle(usernameHandle, username, "username");
      filled.push("username");
    }
    if (passwordHandle !== null && password !== undefined) {
      await assertFillTarget(passwordHandle, "password");
      assertLiveHost(page, input.expectedHost);
      await fillHandle(passwordHandle, password, "password");
      filled.push("password");
      trackInjectedPassword(session, page, password);
    }
  } finally {
    for (const handle of spent) {
      if (handle !== usernameHandle && handle !== passwordHandle) {
        await handle.dispose().catch(() => {});
      }
    }
    if (usernameHandle !== null) await usernameHandle.dispose().catch(() => {});
    if (passwordHandle !== null) await passwordHandle.dispose().catch(() => {});
  }

  if (filled.length > 0) {
    // SpeedUp Phase 2: a completed fill is profile-mutating activity.
    session.lastMutationAt = Date.now();
    return { filled, status: "filled" };
  }
  // Nothing was filled: distinguish "no form on this page" from "a
  // challenge/interstitial is showing" so the agent does not retry the fill
  // blindly against an anti-bot wall. The scan is fail-closed — an
  // unverifiable page reports as a challenge, never as a clean "no_form".
  const challenge = await detectChallenge(page, PAGE_META_TIMEOUT_MS);
  if (challenge.detected) {
    return { filled, status: "challenge", challenge };
  }
  return { filled, status: "no_form" };
}

/**
 * TOCTOU host check: the live page URL must be HTTPS on port 443
 * and its hostname must equal the host the Hub validated at fill time.
 * Fail closed on any mismatch, non-HTTPS, wrong port, or unparseable URL.
 */
function assertLiveHost(page: Page, expectedHost: string): void {
  let liveUrl: URL;
  try {
    liveUrl = new URL(page.url());
  } catch {
    throw new NavigatorError("cannot parse live page URL");
  }
  if (liveUrl.protocol !== "https:") {
    throw new NavigatorError("live page is not HTTPS");
  }
  if (liveUrl.port !== "" && liveUrl.port !== "443") {
    throw new NavigatorError("live page is not on port 443");
  }
  if (liveUrl.hostname.toLowerCase() !== expectedHost.toLowerCase()) {
    throw new NavigatorError("live page host does not match the validated host");
  }
}

/** The main frame's origin — the reference for same-origin fill targets. */
function mainFrameOrigin(page: Page): string {
  try {
    return new URL(page.url()).origin;
  } catch {
    throw new NavigatorError("cannot parse live page URL");
  }
}

/**
 * Record an injected password for screenshot disclosure protection and scope
 * it to the receiving document (tickets T5/T8/T1). Called only AFTER the
 * fill succeeded: a failed fill must not arm the reveal scan. The
 * host-side load baseline is snapshotted here (0.10.4 T1) — no page-world
 * state is touched, so page JS cannot influence the navigation detection.
 */
function trackInjectedPassword(session: Session, page: Page, value: string): void {
  session.injectedPasswords.add(value);
  // Phase 1: a live recording cannot be paused/masked retroactively, so a
  // session that injected a password while recording never yields a video.
  if (session.recordVideo) session.recordingSuppressed = true;
  session.passwordPage = page;
  session.injectedUrlScope = stripHash(page.url());
  session.passwordLoadCount = pageLoadCount(page);
}

/**
 * Ambient bindings for the shared serialized-op sources (serialized-ops.ts,
 * 0.10.14 T43 / DRY-20): withSerializedParts splices the vault prelude into
 * the probe's serialized source, so these names resolve inside the generated
 * function, in the page exactly as in the tests. Declared only (erased at
 * runtime); the raw body below is never called, only the generated export
 * is. Other functions in this module keep their own local bindings.
 */
declare const g: Record<string, unknown>;
declare function vget(key: string, obj: unknown, prop: string): unknown;
declare function vcall(
  key: string,
  thisArg: unknown,
  args: unknown[],
  fallback: () => unknown,
): unknown;

/**
 * Verifies a fill target before injection (tickets T4/T5). The element must
 * be the right kind of input for the field, and its frame must be SAME-ORIGIN
 * with the top (main) frame — a frame-qualified ref into a cross-origin
 * iframe must never receive a secret scoped to the main host (the Hub's
 * allowed_domains check covers the main frame only). Password values must
 * ONLY go into <input type="password"> — the type attribute is the sole
 * trustworthy signal (no autocomplete fallback: a malicious page could use
 * <input type="text" autocomplete="current-password"> to receive a visible
 * password). Username values must not go into password inputs. The check
 * runs on the resolved ElementHandle, which is bound to one document: a
 * navigation detaches it instead of re-resolving in a new document.
 * Throws NavigatorError (sanitized) on mismatch — nothing is filled.
 *
 * Same-origin is probed via the SOP, not via location.origin: reading the
 * TOP frame's location is only allowed when this frame is same-origin with
 * it. Unlike location.origin — which Firefox reports as "null" for
 * about:blank / about:srcdoc frames that genuinely INHERIT the parent origin
 * (review fix: the string comparison refused those same-origin frames and
 * disagreed with frameOrigin) — the probe accepts inherited-origin frames,
 * and still refuses cross-origin frames and sandboxed opaque-origin frames
 * (whose top access throws), failing closed. `top` is [Unforgeable] on
 * Window, so page JS cannot fake the probe.
 *
 * 0.10.4 T19a — the target TYPE is cross-checked, not trusted: the IDL
 * `el.type` getter can be spoofed by page JS (an own getter on the element
 * or an overridden HTMLInputElement.prototype getter) to make a visible
 * text input masquerade as a password input and receive the secret. The
 * evaluate therefore returns the IDL property, the content attribute
 * (getAttribute("type") — the attribute drives the actual masking
 * rendering), and whether the element carries an own ACCESSOR "type"/
 * "tagName" property (a getter spoof — genuine inputs carry both as
 * prototype data/accessor pairs, never as own accessors). The node-side
 * gate requires the property and the attribute to AGREE (a password target
 * must genuinely carry type="password" — the attribute that makes the
 * browser mask the rendering) and refuses own-accessor spoofs, failing
 * closed on disagreement. 0.10.9 T19b: the probe reads through the
 * native-intrinsics vault (native-intrinsics.ts) when present — the
 * captured native type/tagName getters, getAttribute and
 * Object.getOwnPropertyDescriptor are invoked via the captured
 * Reflect.apply, so a page that overrode the prototype getters AND
 * getAttribute after load (the previously documented residual) can no
 * longer mislabel an input; own-property spoofs are bypassed entirely
 * because the captured prototype accessors are called directly. Residual
 * (documented): frames without the vault (pre-installation documents) fall
 * back to the direct-read baseline, where the consistent-override residual
 * remains — the reveal scan (control-value candidates) is the backstop that
 * catches the visible result either way.
 */

/** The result shape of fillTargetProbeOp (crosses the evaluate boundary). */
export interface FillTargetProbeResult {
  tag: string;
  typeProp: string;
  typeAttr: string | null;
  ownTypeAccessor: boolean;
  ownTagAccessor: boolean;
  sameOriginWithTop: boolean;
}

/**
 * The in-page half of the fill-target gate, executed via handle.evaluate on
 * the resolved element (Playwright passes the element as the argument).
 *
 * SELF-CONTAINED BY CONTRACT: Playwright serializes this function's source
 * and runs it inside the page, so it may reference ONLY its parameter and
 * globalThis — no module-scope runtime values, no imports, no closures.
 *
 * 0.10.9 T19b: every assertion-critical read goes through the
 * native-intrinsics vault prelude (captured document-start natives invoked
 * via the captured Reflect.apply — a direct call that
 * Function.prototype.call tampering cannot intercept), spliced in from
 * serialized-ops.ts by withSerializedParts (0.10.14 T43). When the vault or
 * an entry is absent, each read falls back to the direct access (the 0.10.4
 * T19a baseline). The same-origin probe deliberately stays a direct read:
 * `top` is [Unforgeable] on Window, so page JS cannot fake it.
 *
 * Exported for the vm serialization/tamper tests (native-intrinsics.test.ts).
 */
const fillTargetProbeOpBody = (el: unknown): FillTargetProbeResult => {
  const node = el as {
    tagName?: string;
    type?: string;
    getAttribute?: (name: string) => string | null;
  };
  let sameOriginWithTop = false;
  try {
    const top = g.top as { location?: { href?: string } } | null | undefined;
    // Cross-origin access to top.location.href throws a SecurityError;
    // same-origin (including inherited-origin about:blank/srcdoc)
    // frames read it fine. An absent top fails closed below.
    void top?.location?.href;
    sameOriginWithTop = top != null;
  } catch {
    sameOriginWithTop = false;
  }
  // The IDL type property via the captured HTMLInputElement getter when the
  // vault carries it (a page-overridden prototype getter or own accessor is
  // never consulted); direct read otherwise. A captured getter throws for a
  // non-input receiver (textarea etc.) — vget maps that to the direct read,
  // and the node-side tag gate refuses non-inputs anyway.
  const typePropRaw = vget("inputTypeGet", el, "type");
  const tagRaw = vget("tagNameGet", el, "tagName");
  let typeAttr: string | null = null;
  try {
    typeAttr = vcall("elGetAttribute", el, ["type"], () =>
      typeof node.getAttribute === "function" ? node.getAttribute("type") : null,
    ) as string | null;
  } catch {
    typeAttr = null;
  }
  // Own-accessor spoof check (0.10.4 T19a): a getter/setter defined
  // directly on the element shadows the genuine prototype property. 0.10.9
  // T19b: the descriptor read goes through the captured
  // Object.getOwnPropertyDescriptor when the vault carries it — a page that
  // neutered the global cannot blind the check. A missing/neutered
  // descriptor function fails closed (accessor assumed).
  let ownTypeAccessor = true;
  let ownTagAccessor = true;
  try {
    const readDesc = (prop: string): { get?: unknown; set?: unknown } | undefined =>
      vcall("getOwnPropertyDescriptor", undefined, [el, prop], () => {
        const getDesc = (g.Object as { getOwnPropertyDescriptor?: unknown } | undefined)
          ?.getOwnPropertyDescriptor;
        if (typeof getDesc !== "function") {
          throw new Error("Object.getOwnPropertyDescriptor unavailable");
        }
        return (
          getDesc as (o: object, k: string) => { get?: unknown; set?: unknown } | undefined
        ).call(g.Object, el as object, prop);
      }) as { get?: unknown; set?: unknown } | undefined;
    const typeDesc = readDesc("type");
    const tagDesc = readDesc("tagName");
    ownTypeAccessor =
      typeDesc !== undefined && (typeDesc.get !== undefined || typeDesc.set !== undefined);
    ownTagAccessor =
      tagDesc !== undefined && (tagDesc.get !== undefined || tagDesc.set !== undefined);
  } catch {
    ownTypeAccessor = true;
    ownTagAccessor = true;
  }
  return {
    tag: typeof tagRaw === "string" ? tagRaw : "",
    typeProp: typeof typePropRaw === "string" ? typePropRaw : "",
    typeAttr,
    ownTypeAccessor,
    ownTagAccessor,
    sameOriginWithTop,
  };
};

/**
 * The generated fill-target probe: the body above plus the shared vault
 * prelude spliced in from serialized-ops.ts (0.10.14 T43 / DRY-20).
 * Playwright serializes this function's source, so the generated source
 * carries everything inline; the raw body is never called.
 */
export const fillTargetProbeOp = withSerializedParts(
  fillTargetProbeOpBody,
  "fillTargetProbeOp",
) as (el: unknown) => FillTargetProbeResult;

async function assertFillTarget(handle: ElementHandle, field: SecretField): Promise<void> {
  // Read the element's tag/type and run the same-origin probe via a single
  // evaluate of the self-contained fillTargetProbeOp (serialized by
  // Playwright into the element's own frame). Raw values cross unmodified —
  // all normalization happens node-side.
  let info: FillTargetProbeResult | null = null;
  try {
    info = await handle.evaluate(fillTargetProbeOp);
  } catch {
    throw new NavigatorError(`cannot verify target element for ${field}`);
  }
  if (info === null) {
    throw new NavigatorError(`cannot verify target element for ${field}`);
  }
  if (info.sameOriginWithTop !== true) {
    // Cross-origin (or unverifiable-origin) target — refuse. Fail closed.
    throw new NavigatorError("fill target is in a cross-origin frame", "fill_cross_origin_target");
  }

  // 0.10.4 T19a: an own accessor (getter/setter) for "type"/"tagName" on the
  // element is a spoof attempt — refuse closed.
  if (info.ownTypeAccessor || info.ownTagAccessor) {
    throw new NavigatorError("fill target failed the element integrity check");
  }
  // Normalize node-side (the page's String.prototype cannot be trusted).
  const tag = info.tag.toLowerCase();
  const typeProp = info.typeProp.toLowerCase();
  const typeAttr = info.typeAttr === null ? null : info.typeAttr.toLowerCase();

  const isInput = tag === "input";
  // A password target must GENUINELY carry type="password": the content
  // attribute (which makes the browser mask the rendering) and the IDL
  // property must agree. A spoofed getter on an attribute-less or text
  // input fails the attribute check; a spoofed getAttribute fails the
  // property check.
  const isPasswordInput = isInput && typeAttr === "password" && typeProp === "password";
  // Username targets must not be password inputs in either signal, and the
  // effective type (attribute when present, else the IDL default) must be
  // text-like.
  const effectiveType = typeAttr ?? typeProp;
  const isTextInput =
    isInput && ["text", "email", "tel", "url", "search", ""].includes(effectiveType);

  if (field === "password") {
    if (!isPasswordInput) {
      throw new NavigatorError("password target is not a password input");
    }
    return;
  }

  // field === "username"
  if (isInput && (typeAttr === "password" || typeProp === "password")) {
    throw new NavigatorError("username target must not be a password input");
  }
  if (!isTextInput) {
    throw new NavigatorError("username target is not a text-like input");
  }
}

/** Max matches inspected per selector per frame during the generic fill. */
const GENERIC_FILL_MAX_MATCHES_PER_SELECTOR = 8;
/** Max visible candidates collected per field during the generic fill. */
const GENERIC_FILL_MAX_CANDIDATES = 8;

/**
 * Collect visible fill candidates for the generic fill across SAME-ORIGIN
 * frames only (tickets T6/T4). Every match of every selector is inspected —
 * not just the first — so a hidden honeypot or collapsed template input no
 * longer shadows the real visible field. Cross-origin frames are never
 * searched: a secret scoped to the main host must not land in an untrusted
 * frame. Returns resolved ElementHandles (bound to their documents).
 */
async function visibleFillCandidates(
  page: Page,
  selectors: readonly string[],
  mainOrigin: string,
): Promise<ElementHandle[]> {
  const out: ElementHandle[] = [];
  let frames: Frame[];
  try {
    frames = page.frames();
  } catch {
    return out;
  }
  for (const frame of frames) {
    if (out.length >= GENERIC_FILL_MAX_CANDIDATES) break;
    let url: string;
    try {
      url = frame.url();
    } catch {
      continue;
    }
    const origin = frameOrigin(url, mainOrigin);
    if (origin === null || origin !== mainOrigin) continue; // never cross-origin
    for (const selector of selectors) {
      if (out.length >= GENERIC_FILL_MAX_CANDIDATES) break;
      let locator: Locator;
      try {
        locator = frame.locator(selector);
      } catch {
        continue;
      }
      for (
        let i = 0;
        i < GENERIC_FILL_MAX_MATCHES_PER_SELECTOR && out.length < GENERIC_FILL_MAX_CANDIDATES;
        i++
      ) {
        const nth = locator.nth(i);
        const visible = await nth.isVisible().catch(() => false);
        if (!visible) continue;
        const handle = await nth.elementHandle({ timeout: FILL_TIMEOUT_MS }).catch(() => null);
        if (handle !== null) out.push(handle);
      }
    }
  }
  return out;
}

/**
 * Find a username input belonging to the same form (or container) as the
 * given password input (ticket T6 — cross-form pairing): the generic fill
 * must not put the username into one form and the password into another.
 * Returns null when no visible username field shares the container. The
 * password element itself is excluded from the search, and VISIBILITY is
 * checked inside the loop (review fix): a hidden honeypot username earlier
 * in the same form must not shadow the visible field and push the fill into
 * a cross-form fallback.
 */
async function pairedUsernameHandle(
  password: ElementHandle,
  usernameSelector: string,
): Promise<ElementHandle | null> {
  let jsHandle: JSHandle | null = null;
  try {
    jsHandle = await password.evaluateHandle((el, selector) => {
      const node = el as unknown as {
        form?: { querySelectorAll?: (s: string) => ArrayLike<unknown> } | null;
        parentElement?: { querySelectorAll?: (s: string) => ArrayLike<unknown> } | null;
      };
      const root = node.form ?? node.parentElement;
      if (root == null || typeof root.querySelectorAll !== "function") return null;
      const list = root.querySelectorAll(selector);
      for (let i = 0; i < list.length; i++) {
        const candidate = list[i] as { getClientRects?: () => { length: number } };
        if (candidate === el) continue; // never pair a field with itself
        const rects = candidate.getClientRects;
        if (typeof rects !== "function") continue;
        // Hidden honeypot/collapsed inputs have no client rects — skip them
        // and keep looking for a visible username in the same container.
        if (rects.call(candidate).length === 0) continue;
        return candidate;
      }
      return null;
    }, usernameSelector);
  } catch {
    return null;
  }
  const element = jsHandle.asElement();
  if (element === null) {
    await jsHandle.dispose().catch(() => {});
    return null;
  }
  return element;
}

async function fillHandle(handle: ElementHandle, value: string, field: string): Promise<void> {
  try {
    await handle.fill(value, { timeout: FILL_TIMEOUT_MS });
  } catch {
    // Playwright fill errors can echo the value — rethrow without it.
    throw new NavigatorError(`fill failed for ${field}`);
  }
}

export interface ScreenshotResult {
  imageBase64: string;
  mimeType: string;
}

/**
 * HITP Phase 1 PR 2: the live-frame capture answer (POST
 * /sessions/:id/live-frame). Three shapes, discriminated by `kind`:
 * - "frame": a NEW JPEG capture — the raw bytes plus their sha256 and the
 *   CSS-pixel dimensions (parsed from the capture itself; scale:"css"
 *   makes one JPEG pixel equal one CSS pixel at any DPR).
 * - "unchanged": the capture's sha256 matched the requester's lastSha256 —
 *   metadata only, ZERO pixel bytes leave the process.
 * - "suppressed": the disclosure protection refused the capture
 *   (screenshot_blocked_sensitive / screenshot_unmaskable) — the error is
 *   NOT propagated to the caller and NO pixels are returned, only the
 *   reason.
 * Pixel bytes never appear in logs; only this metadata crosses the
 * control API.
 */
export type LiveFrameResult =
  | { kind: "frame"; jpeg: Buffer; sha256: string; width: number; height: number }
  | { kind: "unchanged"; sha256: string; width: number; height: number }
  | { kind: "suppressed"; reason: "sensitive" | "unmaskable" };

/**
 * The artifact-mode screenshot answer: a descriptor with metadata ONLY
 * (never bytes/base64). The Hub passes it through in the op result for
 * clients that advertised `browser_direct_media_v1`; the exclave then
 * downloads the raw bytes over the direct :9444 media path.
 */
export interface ScreenshotArtifactResult {
  artifact: MediaArtifactDescriptor;
}

/**
 * Bounded JPEG quality of the artifact capture. Phase 0 binary streaming
 * (ticket bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq) removed
 * the multi-step resize ladder and the viewport downscale: the artifact
 * budget is 2 MiB (an order above the old 96 KiB ops-frame budget), so ONE
 * capture at a fixed bounded quality is enough — no ladder, no resize.
 */
export const SCREENSHOT_ARTIFACT_QUALITY = 80;

/**
 * Legacy inline-mode quality ladder (bounded steps only — the viewport
 * downscale hack is gone). Used solely for clients that did not advertise
 * `browser_direct_media_v1`, whose op result must stay within the 96 KiB
 * base64 ops-frame budget.
 */
export const INLINE_SCREENSHOT_QUALITIES = [80, 60, 40, 20];

/** Structured error message for a blocked screenshot — actionable, no secrets. */
const SCREENSHOT_BLOCKED_MESSAGE =
  "screenshot withheld: a filled password is visible in plain text; hide it or navigate away before taking a screenshot";

/**
 * Structured error message for a blocked snapshot — actionable, no secrets.
 * Mirrors SCREENSHOT_BLOCKED_MESSAGE: while injected passwords are armed,
 * the snapshot runs the same reveal scan and refuses closed on any plain-text
 * reveal (round-3 finding E38: the reveal scan previously guarded only the
 * screenshot channel, so a page mirroring a filled password into visible
 * text leaked it through browser_snapshot).
 */
export const SNAPSHOT_BLOCKED_MESSAGE =
  "snapshot withheld: a filled password is visible in plain text; hide it or navigate away before taking a snapshot";

/**
 * Structured error message for a screenshot whose disclosure mask cannot be
 * verified — fixed text only, never page content, URLs or raw error details.
 */
export const SCREENSHOT_UNMASKABLE_MESSAGE =
  "screenshot withheld: a page frame could not be verified for password masking";

/**
 * Bounded probe of one frame's evaluability for mask-locator resolution.
 * Healthy frames answer in milliseconds; a wedged frame hangs until the
 * bound fires. Deliberately short next to SCREENSHOT_TIMEOUT_MS.
 */
const MASK_PROBE_TIMEOUT_MS = 2_000;

/**
 * Compute the origin (protocol + host + port) of a URL for same-origin
 * comparison. Returns null for unparseable URLs. `about:blank` and
 * `about:srcdoc` frames inherit their parent's origin, so they are treated
 * as same-origin with the main frame.
 */
function frameOrigin(url: string, mainOrigin: string): string | null {
  if (url === "about:blank" || url === "about:srcdoc") return mainOrigin;
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

/**
 * Fail-closed error configuration for one reveal-scan gate. The screenshot
 * and snapshot channels share the scan but refuse with their own structured
 * code and message (round-3 E38: the snapshot channel previously ran no
 * reveal scan at all).
 */
interface RevealScanGate {
  /** Error thrown when the scan cannot run or finds a reveal (fail-closed). */
  blockedMessage: string;
  blockedCode: NavigatorErrorCode;
  /** Error thrown when one frame's scan evaluation exceeds timeoutMs. */
  timeoutMessage: string;
  timeoutCode: NavigatorErrorCode;
}

const SCREENSHOT_REVEAL_GATE: RevealScanGate = {
  blockedMessage: SCREENSHOT_BLOCKED_MESSAGE,
  blockedCode: "screenshot_blocked_sensitive",
  timeoutMessage: "screenshot reveal scan timed out",
  timeoutCode: "screenshot_timeout",
};

const SNAPSHOT_REVEAL_GATE: RevealScanGate = {
  blockedMessage: SNAPSHOT_BLOCKED_MESSAGE,
  blockedCode: "snapshot_blocked_sensitive",
  timeoutMessage: "snapshot reveal scan timed out",
  timeoutCode: "snapshot_timeout",
};

/**
 * Run the reveal scan in every SAME-ORIGIN frame of the page, each call
 * bounded by `options.timeoutMs`. Read-only: the scan never mutates the DOM.
 *
 * 0.10.4 T19a — candidates out, match here: the in-page op receives NO
 * password values (only the non-secret includePasswordInputs flag) and
 * returns candidate strings (control values, rendered text, attribute
 * values); the matching against `passwords` happens in THIS process via
 * textContainsInjectedPassword. Plaintext secrets never cross into the page
 * main world, so page-JS prototype hooks (overridden
 * String.prototype.includes & friends) can neither observe the secrets nor
 * blind the match. A frame whose extraction hit its bounds (truncated) or
 * whose result is malformed fails closed.
 *
 * Cross-origin frames are never scanned (Antigravity review fix): due to
 * SOP a cross-origin frame cannot read the injected password from another
 * frame's DOM anyway, so scanning it is unnecessary — the password can only
 * appear in the injection frame or same-origin frames (and after the
 * fill_secret cross-origin fix, a secret is never injected into a
 * cross-origin frame at all). about:blank / about:srcdoc frames inherit
 * their parent's origin ONLY when they are not sandboxed: each such frame
 * gets a no-argument SOP probe (top.location.href access — [Unforgeable],
 * throws for sandboxed opaque-origin frames) and is scanned only when the
 * probe proves the inherited origin. No secrets are involved in the probe.
 *
 * `includePasswordInputs` (ticket T8) also extracts password-input VALUES —
 * used by the route-change reconciliation, which must prove a secret is
 * gone from every control before dropping it. The screenshot and snapshot
 * gates leave it off: a masked password input is not a reveal.
 *
 * Unlike the capture itself, a scan timeout does NOT taint the session — the
 * scan is advisory protection layered on top of the capture's own bounded
 * timeout; a wedged scan fails the operation closed instead.
 *
 * Fail-closed (Antigravity review fix): if page.frames() returns an empty
 * list (detached/crashed page), throw so the caller blocks the operation
 * rather than silently passing with zero results.
 */

/** Per-frame scan verdict for the callers (found === true blocks fail-closed). */
interface ScanFrameVerdict {
  found: boolean;
}

async function runRevealScan(
  page: Page,
  passwords: string[],
  options: RevealScanGate & { includePasswordInputs?: boolean; timeoutMs?: number },
): Promise<ScanFrameVerdict[]> {
  const frames = page.frames();
  if (frames.length === 0) {
    throw new NavigatorError(options.blockedMessage, options.blockedCode);
  }
  // Main frame origin — the reference for same-origin comparison.
  let mainOrigin: string;
  try {
    mainOrigin = new URL(page.url()).origin;
  } catch {
    throw new NavigatorError(options.blockedMessage, options.blockedCode);
  }
  const request: RevealScanRequest = {
    ...(options.includePasswordInputs === true ? { includePasswordInputs: true } : {}),
  };
  const timeoutMs = options.timeoutMs ?? SCREENSHOT_TIMEOUT_MS;
  // Same-origin filter (URL classification first; about:blank/srcdoc frames
  // additionally need the SOP probe — see below). No evaluate carries any
  // secret, so the filter protects scan scope, not secret material.
  const sameOriginFrames = frames.filter((frame) => {
    let url: string;
    try {
      url = frame.url();
    } catch {
      return false;
    }
    const origin = frameOrigin(url, mainOrigin);
    return origin !== null && origin === mainOrigin;
  });
  // 0.10.4 T19a: about:blank / about:srcdoc frames are same-origin only
  // when they INHERIT the parent origin — a sandboxed one has an opaque
  // origin. Prove it with a no-argument SOP probe per such frame (the probe
  // carries no secrets; top.location.href is [Unforgeable] and throws for
  // opaque-origin frames). A probe that cannot run excludes the frame
  // (fail-closed for scan scope; no secret is involved either way).
  const scannedFrames: Frame[] = [];
  for (const frame of sameOriginFrames) {
    let url: string;
    try {
      url = frame.url();
    } catch {
      continue;
    }
    if (url !== "about:blank" && url !== "about:srcdoc") {
      scannedFrames.push(frame);
      continue;
    }
    try {
      const inherited = await withTimeout(
        frame.evaluate(() => {
          try {
            const g = globalThis as unknown as { top?: { location?: { href?: string } } };
            void g.top?.location?.href;
            return g.top != null;
          } catch {
            return false;
          }
        }),
        timeoutMs,
        options.timeoutMessage,
        options.timeoutCode,
      );
      if (inherited === true) scannedFrames.push(frame);
    } catch {}
  }
  // SpeedUp Phase 1: the per-frame scans are independent and read-only, so
  // they run CONCURRENTLY. allSettled keeps the fail-closed semantics: every
  // scan settles, then the first failure in FRAME ORDER is thrown (the same
  // frame the sequential loop would have failed on) — a scan failure of any
  // kind still refuses the operation closed via the caller's gate.
  const settled = await Promise.allSettled(
    scannedFrames.map((frame) =>
      withTimeout(
        frame.evaluate(revealScanOp, request),
        timeoutMs,
        options.timeoutMessage,
        options.timeoutCode,
      ),
    ),
  );
  const results: ScanFrameVerdict[] = [];
  for (const entry of settled) {
    if (entry.status === "rejected") throw entry.reason;
    const extracted = entry.value;
    // Malformed results fail closed: a result without a candidates array
    // blocks the operation rather than silently passing.
    if (
      extracted === null ||
      typeof extracted !== "object" ||
      !Array.isArray((extracted as RevealScanResult).candidates)
    ) {
      results.push({ found: true });
      continue;
    }
    const { candidates, truncated } = extracted as RevealScanResult;
    if (truncated === true) {
      // Extraction hit its bounds — fail closed.
      results.push({ found: true });
      continue;
    }
    // Match in the navigator process — the page never saw the passwords.
    let found = false;
    for (const candidate of candidates) {
      if (typeof candidate === "string" && textContainsInjectedPassword(candidate, passwords)) {
        found = true;
        break;
      }
    }
    results.push({ found });
  }
  return results;
}

/**
 * Fail-closed reveal gate: throw screenshot_blocked_sensitive when any frame
 * reveals an injected password in plain text, or when the scan cannot run
 * (evaluation error, detached frame, timeout, empty frame list). The
 * password values never appear in the error — only the fixed actionable
 * message.
 *
 * Malformed results fail closed (Antigravity review fix): a result whose
 * `found` field is not exactly `false` (undefined, wrong type, missing)
 * blocks the screenshot rather than causing an unhandled TypeError or
 * silently passing.
 */
export async function assertNoRevealedPassword(page: Page, passwords: string[]): Promise<void> {
  await assertRevealScanClean(page, passwords, SCREENSHOT_REVEAL_GATE);
}

/**
 * Fail-closed reveal gate for the SNAPSHOT channel (round-3 finding E38):
 * throw snapshot_blocked_sensitive when any same-origin frame reveals an
 * injected password in plain text (rendered text, a clear-typed control, or
 * a CSS attr() reveal — the same coverage the screenshot gate has), or when
 * the scan cannot run. Before this gate existed, a page that copied a filled
 * password into a visible <span> leaked it through browser_snapshot while
 * browser_screenshot was already blocked — the exact asymmetry this closes.
 */
export async function assertNoRevealedPasswordInSnapshot(
  page: Page,
  passwords: string[],
): Promise<void> {
  await assertRevealScanClean(page, passwords, SNAPSHOT_REVEAL_GATE);
}

/**
 * Shared fail-closed reveal gate body (see the two wrappers above). A scan
 * failure of any kind — evaluation error, detached frame, timeout, empty
 * frame list, malformed result — refuses the operation closed with the
 * gate's structured code; the password values never appear in the error.
 */
async function assertRevealScanClean(
  page: Page,
  passwords: string[],
  gate: RevealScanGate,
): Promise<void> {
  let results: ScanFrameVerdict[];
  try {
    results = await runRevealScan(page, passwords, gate);
  } catch (err) {
    if (err instanceof NavigatorError) throw err;
    throw new NavigatorError(gate.blockedMessage, gate.blockedCode);
  }
  for (const result of results) {
    if (result?.found !== false) {
      throw new NavigatorError(gate.blockedMessage, gate.blockedCode);
    }
  }
}

/**
 * Bounded probe of whether a frame can currently evaluate JS — the property
 * Playwright's screenshot mask resolution needs to resolve a frame's mask
 * locators (their bounding boxes are read by evaluating in the frame).
 * Healthy frames answer in milliseconds; a wedged frame (the Cloudflare
 * Turnstile widget iframe on a challenge interstitial) fails fast with a
 * destroyed execution context or hangs on a never-committing navigation
 * until the bound fires. Either way the probe answers "not evaluable".
 * The probe NEVER taints the session — a slow probe is not a wedged op.
 */
async function probeFrameEvaluable(frame: Frame): Promise<boolean> {
  try {
    await withTimeout(
      frame.evaluate(() => true),
      MASK_PROBE_TIMEOUT_MS,
      "frame mask probe timed out",
      "frame_mask_probe_timeout",
      // no onTimeout: probing must never taint the session
    );
    return true;
  } catch {
    return false;
  }
}

/**
 * Build the screenshot disclosure mask across the page's frames, classifying
 * each frame like the snapshot path does (ticket
 * bafyreia45kletk72gpwbyjxoycalfkh5p7tcdjq47rntjkta5otf3cfxkm).
 *
 * Root cause fixed here: the mask used to be built across EVERY frame in
 * page.frames() unconditionally, and page.screenshot() resolves each mask
 * locator by evaluating in its frame — on a challenge page the wedged
 * Turnstile iframe (no committed document, destroyed execution context)
 * made that resolution throw a raw Playwright error, which escaped
 * screenshot()/screenshotArtifact() as a non-NavigatorError and surfaced at
 * the control API as a generic "internal error".
 *
 * Classification of an unevaluable frame (probe failed), in order:
 * - no longer attached (absent from a fresh page.frames()): skipped — a
 *   detached frame renders nothing into the capture;
 * - frame.url() === "" (never committed a document — Playwright sets a
 *   frame's URL only on navigation commit and never resets it): skipped —
 *   the frame holds at most the initial empty document, which cannot
 *   contain a password input, and the capture cannot show its content;
 * - otherwise (a document HAS committed): FAIL CLOSED with
 *   screenshot_unmaskable — the frame may render password content into the
 *   capture and no probe can prove it unmasked.
 *
 * Evaluable frames always contribute both mask locators: masking is never
 * dropped for a frame that can render password content (Antigravity review
 * fix: page.locator() only pierces the main frame, so password inputs
 * inside iframes — fill_secret supports frame-qualified fNeN refs — would
 * otherwise render unmasked). Frames with no matching inputs contribute
 * locators that simply match nothing — Playwright handles empty masks.
 */
export async function buildScreenshotMask(page: Page): Promise<Locator[]> {
  const frames = page.frames();
  if (frames.length === 0) {
    // Detached/crashed page — the capture cannot be verified or masked.
    throw new NavigatorError(SCREENSHOT_UNMASKABLE_MESSAGE, "screenshot_unmaskable");
  }
  const evaluable = await Promise.all(frames.map((frame) => probeFrameEvaluable(frame)));
  const mask: Locator[] = [];
  for (let i = 0; i < frames.length; i++) {
    const frame = frames[i] as Frame;
    if (evaluable[i] === true) {
      mask.push(
        frame.locator('input[type="password"]'),
        frame.locator('input[autocomplete*="password" i]'),
      );
      continue;
    }
    // Unevaluable: classify (see the doc above). The URL is read AFTER the
    // probe, so a frame that committed during the probe window is caught.
    if (!isFrameAttached(page, frame)) continue;
    if (frameUrl(frame) === "") continue;
    throw new NavigatorError(SCREENSHOT_UNMASKABLE_MESSAGE, "screenshot_unmaskable");
  }
  return mask;
}

export interface CloseSessionResult {
  /**
   * The finalized recording descriptor when the closed session had
   * recordVideo enabled and a video materialized (Phase 1), else null.
   * Metadata only — the bytes are fetched over the media paths.
   */
  recording: MediaArtifactDescriptor | null;
  /**
   * Phase 1 persistent profile: true when a profile-bound session was
   * committed back to its saved profile (normal close only).
   */
  profileSaved: boolean;
}
