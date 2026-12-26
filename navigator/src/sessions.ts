import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import { homedir, tmpdir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import type { BrowserAutoScreenshotMode, BrowserSnapshotMode } from "@muzzle/protocol/browser-dto";
import {
  DOWNLOAD_ARTIFACT_MIME_TYPE,
  type DownloadArtifactDescriptor,
  MAX_ACTIVE_MEDIA_STREAMS_PER_SESSION,
  MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES,
  MEDIA_MAX_VIDEO_ARTIFACT_BYTES,
  type MediaArtifactDescriptor,
  sanitizeDownloadFilename,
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
import { ArtifactStore, ArtifactStoreError, type StoredArtifact } from "./artifact-store";
import { BROWSER_ENV_ALLOWLIST } from "./browser-env";
import { type ChallengeState, detectChallenge } from "./challenge";
import { type ConnectProxyHandle, serveConnectProxy } from "./connect-proxy";
import type { ActAction, SecretField } from "./dto";
import {
  type EditableContentRequest,
  type EditableContentResult,
  editableContentOp,
} from "./editable-content";
import { EgressIngress, OPEN_TIMEOUT_MS } from "./egress-ingress";
import { isBrowserChromeShortcut, isNativePickerInputType } from "./native-ui";
import { type PreparedProfile, ProfileStore, ProfileStoreError } from "./profile-store";
import {
  installClosedShadowRegistry,
  type RevealScanRequest,
  type RevealScanResult,
  revealScanOp,
  textContainsInjectedPassword,
} from "./reveal-scan";
import { compactSnapshot } from "./snapshot-compact";

/**
 * Session manager around the official Camoucat npm launcher (ESM-only, driven
 * directly under Bun — no Python sidecar, no Node child).
 *
 * One browser launch per session: the proxy is a launch-level option, not a
 * per-context one, so a session's identity and egress path are fixed for its
 * whole lifetime. The proxy is a per-session loopback CONNECT proxy created
 * here (connect-proxy.ts) with random Basic credentials; its upstream is the
 * session's READY pool on the egress ingress (egress-ingress.ts), which the
 * exclave host dials out to.
 *
 * Security invariants:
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
function closedMediaRetentionMs(): number {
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
function videoDirBase(): string {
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
function createDownloadsDir(): string {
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
const RECORD_VIDEO_SIZE = { width: 640, height: 360 } as const;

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
const MAX_CLOSED_RECORDINGS = 8;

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
let downloadStreamTimeoutMs = DOWNLOAD_STREAM_TIMEOUT_MS;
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
/** Max aria snapshot bytes the control API will return. */
export const MAX_SNAPSHOT_BYTES = 1024 * 1024; // 1 MiB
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

/** Inline base64 ceiling: 48 KiB base64 ≈ 36 KiB raw JPEG. */
export const INLINE_SCREENSHOT_MAX_BASE64_BYTES = 48 * 1024;
/** Inline quality ladder: start at 40, fall back to 20 (at most 2 captures). */
const INLINE_VISUAL_QUALITIES = [40, 20];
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
const INLINE_SCREENSHOT_RESERVE_BYTES = 128;

/**
 * Effective snapshot budget: the session's per-result budget clamped to the
 * absolute cap. Compared against the UTF-8 byte length of the JSON-encoded
 * payload — the wire codec measures UTF-8 BYTES against the ops frame cap,
 * not UTF-16 code units (0.7.14 finding: a CJK-heavy snapshot passes a
 * `.length` check while blowing the wire cap and hard-closing the tunnel).
 */
export function snapshotByteLimit(maxResultBytes: number): number {
  return Math.min(MAX_SNAPSHOT_BYTES, Math.max(1, maxResultBytes));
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
let profileFlushGraceMs = PROFILE_FLUSH_GRACE_MS;

/**
 * Test seam: override the profile flush grace window (null restores the
 * production default). Unit tests use a short override instead of sleeping
 * out the real 6 s; production behavior is unchanged.
 */
export function setProfileFlushGraceMsForTest(ms: number | null): void {
  profileFlushGraceMs = ms ?? PROFILE_FLUSH_GRACE_MS;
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
const BACKSTOP_MARGIN_MS = 5_000;

/** Effective inline capture bounds (test-seam override, see below). */
let inlineScreenshotTimeoutMs = INLINE_SCREENSHOT_TIMEOUT_MS;
let inlineScreenshotBackstopMarginMs = BACKSTOP_MARGIN_MS;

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
function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  timeoutMessage: string,
  timeoutCode?: string,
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
const { Camoucat } = (await import(CAMOUCAT_ENTRY)) as { Camoucat: CamoucatLauncher };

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

let browserLaunch: BrowserLaunchConfig = {};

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

export function configureBrowserLaunch(cfg: BrowserLaunchConfig): void {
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
export function buildBrowserEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  for (const key of BROWSER_ENV_ALLOWLIST) {
    const value = process.env[key];
    if (value !== undefined) env[key] = value;
  }
  if (browserLaunch.home !== undefined) env.HOME = browserLaunch.home;
  return env;
}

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
    readonly code?: string,
  ) {
    super(message);
    this.name = "NavigatorError";
  }
}

/** One structured JSON log line. Fields must never carry page content or secrets. */
export function logLine(fields: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify({ ts: new Date().toISOString(), ...fields })}\n`);
}

interface Session {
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
   * Cleared on real document navigation, on teardown/close, and on SPA
   * route transitions whose prove-it-is-gone scan finds the secret nowhere
   * (ticket T8 — see reconcileInjectedPasswords).
   */
  injectedPasswords: Set<string>;
  /**
   * Marker stamped on the main frame's globalThis to detect document changes.
   * The marker is defined via Object.defineProperty with writable:false,
   * configurable:false under a RANDOM per-stamp key, so page JS cannot delete
   * or overwrite it — the only way it disappears is a real document
   * navigation (a new document gets a fresh globalThis). A hash-only
   * navigation keeps the same document and the marker survives.
   * documentMarkerKey is null when no marker has been (successfully) stamped;
   * documentMarker holds the random value. Both are reset on detected
   * navigation and on teardown.
   */
  documentMarkerKey: string | null;
  documentMarker: string | null;
  /**
   * The page whose document received the current injected passwords (tickets
   * T8/T12): the document marker lives on ITS main frame's globalThis, so
   * reconciliation must read that page even after a followed popup became
   * the active page. Null when no password is injected.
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
   * Per-session downloadsPath dir the browser writes downloaded files into
   * (createDownloadsDir). Removed at teardown like the video dir.
   */
  downloadsDir: string | null;
}

/**
 * Per-op download waiter (navigate/act): armed before the op runs, updated by
 * the page "download" listener while armed, disarmed when the op ends.
 * `captured` marks that a download event fired during the op; `pending`
 * counts ingestions started but not yet settled; `latest`/`failure` hold the
 * most recent ingestion outcome (last outcome wins); `wake` callbacks let a
 * bounded settle-wait sleep until the captured ingestion(s) finish.
 */
interface DownloadWaiter {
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

const sessions = new Map<string, Session>();

/**
 * Closed-session recordings (Phase 1): after a recording session closes, the
 * finalized .webm is held in the ArtifactStore under a short bounded
 * media-retention window so the agent / Hub relay can fetch it; the entry
 * also lets the :9300 control API serve the artifact (Hub-only relay). Wiped
 * at the window end, on revoke, and on navigator teardown (killAll).
 */
interface ClosedRecording {
  exclaveId: string;
  hubBootId: string;
  artifact: MediaArtifactDescriptor;
  expiresAt: number;
  timer: ReturnType<typeof setTimeout>;
}

const closedRecordings = new Map<string, ClosedRecording>();

/**
 * Active control-API artifact download streams (GET
 * /sessions/:id/artifacts/:id), tracked per session with the same cap as
 * the ingress media streams so revoke/close destroy them synchronously.
 */
const controlMediaStreams = new Map<string, Set<ReadableStreamDefaultController<Uint8Array>>>();

/**
 * The egress ingress is wired in by main.ts before the control API starts
 * (setEgressIngress). openSession refuses to run without it — fail-closed:
 * a navigator without an ingress cannot give the browser any egress path.
 */
let egressIngress: EgressIngress | null = null;

export function setEgressIngress(ingress: EgressIngress | null): void {
  egressIngress = ingress;
}

/**
 * The session-scoped artifact store (binary media: screenshots and recordVideo
 * .webm recordings) wired in by main.ts. The egress ingress serves downloads
 * from it (setArtifacts); screenshotArtifact() stores captures into it. Null
 * until wired — screenshotArtifact fails closed without it.
 */
let artifactStore: ArtifactStore | null = null;

export function setArtifactStore(store: ArtifactStore | null): void {
  artifactStore = store;
}

/**
 * The persistent profile store (Phase 1), wired in by main.ts when
 * NAVIGATOR_PROFILES_DIR is set. Null until wired — a profile-bound open
 * fails closed with profile_storage_disabled without it.
 */
let profileStore: ProfileStore | null = null;

export function setProfileStore(store: ProfileStore | null): void {
  profileStore = store;
}

/**
 * Phase 1: revoke a saved profile (Hub-driven cascade / explicit delete).
 * Round-4 finding 3: the revocation is authoritative across a closing
 * commit race — the profile id is tombstoned in the store before the bytes
 * are deleted, and the commit/prepare paths refuse a revoked id. Best-effort
 * — answers false when the store is not configured or the profile is
 * absent. Never throws into the control API.
 */
export function deleteSavedProfile(profileId: string): boolean {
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
export function gcSavedProfiles(keepProfileIds: readonly string[]): { removedProfiles: string[] } {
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

/**
 * In-flight openSession calls tracked by sessionId with a per-open
 * cancellation token, the grant's Hub boot id and the open promise. killAll
 * and revokeStaleHubSessions mark each in-flight open as cancelled and
 * await their promises — a late-completing launch checks its own token and
 * tears down instead of registering an orphan session.
 */
interface InFlightOpen {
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
const inFlightOpens = new Map<string, InFlightOpen>();

export function sessionCount(): number {
  return sessions.size;
}

function getSession(sessionId: string): Session {
  const session = sessions.get(sessionId);
  if (session === undefined) throw new UnknownSessionError();
  return session;
}

/**
 * Run fn under the session's operation lock. Ops serialize on one page;
 * the stored chain never rejects, so one failed op does not poison the queue.
 */
function withSessionLock<T>(session: Session, fn: () => Promise<T>): Promise<T> {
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
// A per-document marker on the main frame's globalThis detects real document
// navigations: a new document gets a fresh globalThis WITHOUT the marker,
// while a hash-only navigation (same document) keeps it.
//
// Security properties (Antigravity review fix):
// - The marker is defined via Object.defineProperty with writable:false and
//   configurable:false, so page JS CANNOT delete or overwrite it — the only
//   way it disappears is a real document navigation (fresh globalThis).
// - The property key is RANDOM per stamp (not a fixed constant), so page JS
//   cannot pre-emptively squat or target it.
// - The stamp is VERIFIED by reading back the property descriptor; a page
//   that neutered Object.defineProperty causes stamp failure, which leaves
//   documentMarkerKey null — and the change-check then fails CLOSED (keeps
//   the passwords) instead of clearing them.
// ---------------------------------------------------------------------------

/**
 * Stamp a fresh random marker on the main frame's globalThis as a
 * non-writable, non-configurable property under a random key, and record it
 * on the session. Called when a password is injected (so the session has a
 * baseline for the document the password went into).
 *
 * Fail-closed: any failure (evaluate error, defineProperty neutered by page
 * JS, verification mismatch) leaves documentMarkerKey null. The
 * change-check treats a null key as "cannot verify" and KEEPS the passwords
 * rather than clearing them.
 */
async function stampDocumentMarker(session: Session, page: Page): Promise<void> {
  const key = `__muzzle_doc_${randomBytes(8).toString("hex")}`;
  const marker = randomBytes(8).toString("hex");
  try {
    const verified = await page.evaluate(
      (arg: { key: string; value: string }) => {
        try {
          Object.defineProperty(globalThis, arg.key, {
            value: arg.value,
            writable: false,
            configurable: false,
            enumerable: false,
          });
        } catch {
          return false;
        }
        // Verify the stamp actually took and is tamper-proof. Page JS could
        // have replaced Object.defineProperty with a no-op; reading back the
        // descriptor catches that.
        const desc = Object.getOwnPropertyDescriptor(globalThis, arg.key);
        return (
          desc !== undefined &&
          desc.value === arg.value &&
          desc.writable === false &&
          desc.configurable === false
        );
      },
      { key, value: marker },
    );
    if (verified === true) {
      session.documentMarkerKey = key;
      session.documentMarker = marker;
    } else {
      session.documentMarkerKey = null;
      session.documentMarker = null;
    }
  } catch {
    session.documentMarkerKey = null;
    session.documentMarker = null;
  }
}

/** URL without the fragment — hash-only changes are the same route. */
function stripHash(url: string): string {
  const index = url.indexOf("#");
  return index === -1 ? url : url.slice(0, index);
}

/** Drop all injected-password tracking state (values, marker, scope). */
function clearInjectedPasswordState(session: Session): void {
  session.injectedPasswords.clear();
  session.documentMarkerKey = null;
  session.documentMarker = null;
  session.passwordPage = null;
  session.injectedUrlScope = null;
}

/**
 * Reconcile the injected-password set with the live document (tickets T8 /
 * T5). Runs under the session lock from navigate, act and the screenshot
 * path.
 *
 * Fail-closed semantics (Antigravity review fix), preserved and extended:
 * - If no marker was ever successfully stamped (documentMarkerKey null —
 *   e.g. stamp failure), RE-STAMP on the document that received the password
 *   (fail-safe when the initial stamp failed: future navigations become
 *   detectable again) and KEEP the passwords either way — clearing on an
 *   unverifiable document would be fail-open.
 * - If the marker read fails (page gone, evaluate error), KEEP the
 *   passwords — an unverifiable document must not silently drop protection.
 * - The marker is non-configurable/non-writable, so page JS cannot delete
 *   or forge it; a missing/mismatched marker can only mean a real document
 *   navigation → clear.
 * - Same document, but the URL path changed (history.pushState route
 *   transition — ticket T8): clear ONLY when a full scan (including
 *   password-input values, via includePasswordInputs) proves the secret is
 *   gone from every same-origin frame. A value still present in any control
 *   or rendered text keeps the set armed — blindly clearing on pushState
 *   would open a reveal window (fail-open), so the scan decides.
 *
 * The marker is read on session.passwordPage (the page that received the
 * password), not necessarily the active page — a followed popup must not
 * clear the original page's protection.
 */
async function reconcileInjectedPasswords(session: Session): Promise<void> {
  if (session.injectedPasswords.size === 0) return; // fast path
  const page = session.passwordPage ?? session.page;
  // Fail-closed: never stamped successfully → re-baseline the marker on the
  // receiving document, then keep the passwords (do NOT clear).
  const markerKey = session.documentMarkerKey;
  if (markerKey === null) {
    await stampDocumentMarker(session, page);
    return;
  }
  let pageMarker: unknown;
  try {
    pageMarker = await page.evaluate((key: string) => {
      const desc = Object.getOwnPropertyDescriptor(globalThis, key);
      return desc !== undefined ? desc.value : undefined;
    }, markerKey);
  } catch {
    return; // cannot verify — keep the passwords (fail-closed)
  }
  if (pageMarker !== session.documentMarker) {
    // Marker is gone or different. Since the property is non-configurable
    // and non-writable, page JS cannot have removed or altered it — this can
    // only be a real document navigation (fresh globalThis without it).
    clearInjectedPasswordState(session);
    return;
  }
  // Same document. Hash-only changes keep the scope; a pushState route
  // transition (path change) triggers the prove-it-is-gone scan below.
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
  const expiresAt = Math.min(artifact.expiresAt, session.grantExpiresAt, Date.now() + retentionMs);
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
export function lookupControlArtifact(
  sessionId: string,
  artifactId: string,
): StoredArtifact | null {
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
export function openControlArtifactStream(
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
  await withTimeout(
    session.proxy.stop(),
    PROXY_STOP_TIMEOUT_MS,
    "proxy stop timed out",
    "proxy_stop_timeout",
  ).catch(() => {});
  // Round-4 finding 1 (live): the flush grace window. Firefox buffers
  // profile storage writes and flushes them to the user-data dir on a ~5 s
  // cadence (see PROFILE_FLUSH_GRACE_MS), so on the clean normal-save path
  // ONLY we wait a bounded grace BEFORE closing the context — otherwise the
  // close kills the browser before the pending writes reach the staging dir
  // and the commit would persist a stale tree while answering
  // profileSaved:true. Forced/no-save/taint/expiry/crash paths never wait
  // (they never save), and a revoked profile skips the wait (finding 3: its
  // staging dir is discarded either way).
  //
  // SpeedUp Phase 2: the wait is IDLE-AWARE — only the REMAINING grace is
  // slept (remainingFlushGraceMs): the cadence runs from the last write, so
  // idle time since the last profile-mutating op already counts toward it.
  // Note (Playwright issue #24021): page.close() is deliberately NOT called
  // before context.close() on persistent contexts — it can disrupt the final
  // profile write sequence; context.close() tears the pages down natively.
  const graceStore = profileStore;
  if (
    saveProfile &&
    session.profileId !== null &&
    session.profileStagingDir !== null &&
    graceStore !== null &&
    !graceStore.isProfileRevoked(session.profileId) &&
    profileFlushGraceMs > 0
  ) {
    const remainingGraceMs = remainingFlushGraceMs(
      session.lastMutationAt,
      Date.now(),
      profileFlushGraceMs,
    );
    if (remainingGraceMs > 0) {
      logLine({
        event: "session.profile_flush_grace",
        sessionId,
        profileId: session.profileId,
        graceMs: remainingGraceMs,
      });
      await delay(remainingGraceMs);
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
          store.commit(session.profileId, sessionId, {
            browserVersion: store.browserVersion,
            fingerprint: session.profileFingerprint ?? {},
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

const MAX_TIMER_MS = 2_147_483_647; // 2^31 - 1: setTimeout overflow limit

/**
 * Arm the grant-expiry close timer. Re-arms safely past the 2^31-1 ms
 * setTimeout overflow limit: a very long TTL schedules at most MAX_TIMER_MS
 * ahead and re-checks the remaining time each time the timer fires. Every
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
      Math.min(remaining, MAX_TIMER_MS),
    );
    session.grantExpiryTimer.unref?.();
  };
  arm();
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
   * Absent (local development): the absolute caps apply.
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
}

export interface OpenSessionResult {
  /** Phase 1: present when the session is bound to a persistent profile. */
  profileStatus?: "created" | "restored";
}

export async function openSession(input: OpenSessionInput): Promise<OpenSessionResult> {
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
    let profileStatus: "created" | "restored" | null = null;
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
        openStream: (host, port, signal) => ingress.openStream(input.sessionId, host, port, signal),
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
        block_webrtc: true,
        disable_coop: true,
        i_know_what_im_doing: true,
        env: buildBrowserEnv(),
        // File downloads: the per-session downloadsPath dir (see
        // createDownloadsDir). Camoucat forwards it through to
        // playwright-core's launch options, which honor downloadsPath.
        downloadsPath,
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
        maxResultBytes: input.maxResultBytes ?? MAX_SNAPSHOT_BYTES,
        autoScreenshot: input.autoScreenshot ?? "off",
        lastScreenshotSha256: null,
        grantExpiryTimer: null,
        lock: Promise.resolve(),
        closed: false,
        injectedPasswords: new Set<string>(),
        documentMarkerKey: null,
        documentMarker: null,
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
      };
      sessions.set(input.sessionId, session);
      // Ownership of the staging dir moves into the session record HERE:
      // any later failure must not wipe the live session's user_data_dir.
      preparedProfile = null;
      // Closed-shadow-root registry for the reveal scan (ticket T1): runs
      // before any page script in every frame of the context. Best-effort —
      // a failure leaves closed roots as a documented boundary rather than
      // bricking every session open; the typeof guard exists for the
      // fake-launcher test seam (a real BrowserContext always has it).
      if (typeof context.addInitScript === "function") {
        try {
          await context.addInitScript(installClosedShadowRegistry);
        } catch {
          logLine({ event: "session.closed_shadow_registry_failed", sessionId: input.sessionId });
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
  } finally {
    inFlightOpens.delete(input.sessionId);
  }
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

export async function navigate(
  sessionId: string,
  url: string,
  options: NavigateOptions = {},
): Promise<NavigateResult> {
  const session = getSession(sessionId);
  return withSessionLock(session, async () => {
    if (session.closed) throw new UnknownSessionError();
    // Follow a popup a previous action opened (ticket T12).
    await adoptPendingPopup(session);
    const { page } = session;
    let httpStatus: number | undefined;
    let effectiveUrl: string | undefined;
    let download: DownloadArtifactDescriptor | undefined;
    // Round-5 finding 9 follow-up: Firefox can reject page.goto with
    // NS_ERROR_NET_EMPTY_RESPONSE (and Chromium with
    // net::ERR_HTTP_RESPONSE_CODE_FAILURE) for a 4xx/5xx response whose body
    // is empty, even though the response WAS received and the browser renders
    // its error page. The response event fired before the rejection carries
    // the real HTTP status and URL, so listen for the main-frame navigation
    // response and treat that exact shape as a successful error-page
    // navigation instead of flattening it to generic navigator_error. The
    // listener also records (best-effort) whether the captured response is
    // an attachment, for the 4xx/5xx attachment case handled below.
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
    // Arm the per-op download waiter BEFORE the goto: a navigation whose
    // response is a file download rejects goto ("Download is starting") and
    // is treated as a SUCCESSFUL navigation carrying the descriptor.
    const downloadWaiter = armDownloadWaiter(session);
    page.on?.("response", onResponse);
    try {
      // The backstop races the goto above its native timeout — a
      // navigation wedged past both taints the session so a late completion
      // cannot mutate a session the caller already saw fail.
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
        NAVIGATE_TIMEOUT_MS + BACKSTOP_MARGIN_MS,
        "navigation timed out",
        "navigate_timeout",
        () => taintSession(sessionId, "navigate timeout"),
      );
      if (response !== null) {
        try {
          httpStatus = response.status();
          effectiveUrl = response.url();
        } catch {
          // Best-effort: a status read failure must not fail the navigation.
        }
      }
      // A download can fire while goto still RESOLVES (e.g. a meta refresh
      // or JS-triggered download during the load wait): attach its descriptor
      // instead of silently omitting it. Downloads firing after this point
      // are the async case — the session ring buffer records them.
      if (downloadWaiter.captured) {
        download = await withTimeout(
          waitForDownload(downloadWaiter),
          DOWNLOAD_SETTLE_TIMEOUT_MS + BACKSTOP_MARGIN_MS,
          "download timed out",
          "download_timeout",
        );
      }
    } catch (err) {
      // Structured failures are NEVER swallowed by the captured-response
      // handling below: a NavigatorError (timeout, taint, download failure)
      // keeps its own code and the proxy-forbidden egress refusal keeps its
      // structured not_allowed mapping, even when a main-frame response was
      // captured before the rejection.
      if (err instanceof NavigatorError) throw err;
      if (err instanceof Error && err.message.includes("NS_ERROR_PROXY_FORBIDDEN")) {
        // Structured code: the Hub maps "not_allowed" onto its own
        // not_allowed error instead of the generic navigator_error.
        throw new NavigatorError("navigation blocked by egress policy", "not_allowed");
      }
      // Follow-up: empty-body 4xx/5xx responses reject goto in Firefox
      // (NS_ERROR_NET_EMPTY_RESPONSE) / Chromium
      // (ERR_HTTP_RESPONSE_CODE_FAILURE) after the response event delivered
      // the status; the browser renders its error page. Treat only that
      // exact captured-response shape as a successful error-page navigation
      // with the real status/URL.
      const message = err instanceof Error ? err.message : "";
      const capturedErrorResponse =
        capturedNavigation !== undefined && capturedNavigation.status >= 400;
      const emptyHttpError =
        capturedErrorResponse &&
        (message.includes("NS_ERROR_NET_EMPTY_RESPONSE") ||
          message.includes("NS_ERROR_NET_ERROR_RESPONSE") ||
          message.includes("ERR_HTTP_RESPONSE_CODE_FAILURE"));
      // 0.9.6: a 4xx/5xx response that IS an attachment (e.g. a 404 with
      // Content-Disposition: attachment and an empty body) rejects goto with
      // NS_BINDING_ABORTED and NO download event fires (the browser never
      // starts a download for an error attachment). Treat ONLY that exact
      // captured shape AND an expected browser abort rejection as a
      // successful error-page navigation with the real status/URL and NO
      // download descriptor (nothing was ingested, the ring buffer stays
      // unchanged) instead of flattening it to generic navigator_error.
      // Timeouts, target-closed and arbitrary errors after a captured 404
      // attachment are NOT converted into fake successes.
      const attachmentErrorResponse =
        capturedErrorResponse &&
        capturedNavigation?.attachment === true &&
        (message.includes("NS_BINDING_ABORTED") || message.includes("ERR_ABORTED"));
      if (emptyHttpError || attachmentErrorResponse) {
        httpStatus = capturedNavigation?.status;
        effectiveUrl = capturedNavigation?.url;
      } else {
        // A navigation that triggers a file download rejects goto with
        // "Download is starting" (the response is an attachment, not a
        // document) — or the download event already fired during the goto.
        // Treat it as a SUCCESSFUL navigation carrying the download
        // descriptor (structured download support replaces the generic
        // navigator_error for attachment navigation); a failed ingestion
        // surfaces its own structured download error instead.
        if (message.includes("Download is starting") || downloadWaiter.captured) {
          download = await withTimeout(
            waitForDownload(downloadWaiter),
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
          if (capturedNavigation !== undefined) {
            httpStatus = capturedNavigation.status;
            effectiveUrl = capturedNavigation.url;
          } else if (downloadWaiter.downloadUrl !== null) {
            effectiveUrl = downloadWaiter.downloadUrl;
          } else {
            effectiveUrl = url;
          }
        } else {
          throw new NavigatorError("navigation failed");
        }
      }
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
      "navigate_timeout",
      () => taintSession(sessionId, "title read timeout"),
    );
    // Challenge state of the final page, so an interstitial is surfaced as
    // an explicit state instead of looking like a failed navigation.
    const challenge = await detectChallenge(page, PAGE_META_TIMEOUT_MS);
    // A completed goto may have loaded a new document — drop any injected
    // passwords from the previous document (hash-only navigations keep the
    // same document and marker, so they do not clear).
    await reconcileInjectedPasswords(session);
    // SpeedUp Phase 2: a completed navigation is profile-mutating activity
    // (cookies/storage may have been written) — it starts the flush-grace
    // idle clock for the close path.
    session.lastMutationAt = Date.now();
    const result: NavigateResult = {
      url: effectiveUrl ?? page.url(),
      title,
      challenge,
      ...(httpStatus !== undefined ? { httpStatus } : {}),
      ...(download !== undefined ? { download } : {}),
    };
    if (options.includeSnapshot === true) {
      const included = await captureIncludedSnapshot(session, sessionId, result, {
        mode: options.snapshotMode,
      });
      if (included.snapshot !== undefined) {
        result.snapshot = included.snapshot;
      } else {
        result.snapshotOmitted = included.omitted;
      }
    }
    // 0.9.3: opt-in inline screenshot (explicit includeScreenshot, or the
    // session's autoScreenshot "on_change" mode) — captured AFTER the
    // included snapshot so the snapshot is budgeted first; a capture
    // problem never fails the navigation.
    applyInlineScreenshot(
      result,
      await captureInlineScreenshot(session, sessionId, result, options.includeScreenshot === true),
    );
    return result;
  });
}

/**
 * The live page URL of a session. Used by the Hub to re-validate the host
 * policy at fill time (TOCTOU protection): the cached currentHost from the
 * last navigate is NOT trusted for fill_secret — the live URL is fetched
 * fresh and re-checked.
 */
export function getCurrentUrl(sessionId: string): string {
  const { page } = getSession(sessionId);
  return page.url();
}

/**
 * The session's completed download descriptors — a COPY of the bounded ring
 * buffer, chronological oldest-first (browser.downloads). Metadata only;
 * the bytes are fetched over the direct :9444 media path. Throws
 * UnknownSessionError for unknown sessions (mirrors getCurrentUrl).
 */
export function listDownloads(sessionId: string): DownloadArtifactDescriptor[] {
  const session = getSession(sessionId);
  return [...session.downloads];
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
export interface SnapshotResult {
  snapshot: string;
  /** Challenge/interstitial state of the page (see challenge.ts). */
  challenge: ChallengeState;
}

/**
 * The aria-capture root selector (ticket T19): "body" for HTML documents
 * that have a body, ":root" for non-HTML/bodiless documents (raw SVG/XML),
 * where a "body" locator matches nothing and the capture fails opaquely.
 * Falls back to "body" when the document shape cannot be read — the
 * battle-tested default. The read is bounded and never taints the session.
 */
async function snapshotRootSelector(page: Page): Promise<string> {
  try {
    const selector = await withTimeout(
      page.evaluate(() => {
        // In-page function: read `document` off globalThis (the navigator
        // compiles without the DOM lib — same pattern as challenge.ts).
        const g = globalThis as unknown as {
          document?: {
            documentElement?: { tagName?: string } | null;
            body?: unknown;
          };
        };
        const doc = g.document;
        const tag = (doc?.documentElement?.tagName ?? "").toLowerCase();
        return tag === "html" && doc?.body != null ? "body" : ":root";
      }),
      PAGE_META_TIMEOUT_MS,
      "snapshot root read timed out",
      "snapshot_timeout",
    );
    return selector === ":root" ? ":root" : "body";
  } catch {
    return "body";
  }
}

/**
 * Internal refusal with a machine-readable reason, so the snapshot driver can
 * distinguish transient frame churn (retry the cycle) from reactive-editor
 * re-dirtying (retry, then the hidden fallback tier). Serializes exactly like
 * the plain snapshot_unredactable NavigatorError it extends.
 */
class UnredactableError extends NavigatorError {
  constructor(
    readonly reason: "frame_unverifiable" | "content_redirtied",
    message: string,
  ) {
    super(message, "snapshot_unredactable");
    this.name = "UnredactableError";
  }
}

/** Max clear->capture->scan cycles one snapshot() call attempts. */
const SNAPSHOT_MAX_CYCLES = 3;
/** Base delay between snapshot cycles; grows linearly per attempt. */
const SNAPSHOT_CYCLE_RETRY_DELAY_MS = 250;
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
let snapshotOverallTimeoutMs = SNAPSHOT_OVERALL_TIMEOUT_MS;

/**
 * Test seam: override the overall snapshot bound (null restores the
 * production default). Unit tests shrink it instead of sleeping out the
 * real 60 s; production behavior is unchanged.
 */
export function setSnapshotOverallTimeoutMsForTests(ms: number | null): void {
  snapshotOverallTimeoutMs = ms ?? SNAPSHOT_OVERALL_TIMEOUT_MS;
}

/** The result of one capture cycle. */
interface SnapshotCycleResult {
  text: string;
  /** The raw capture was empty — a transient document/render state. */
  rawEmpty: boolean;
}

/** 0.9.2: optional snapshot compaction options (default "full" - unchanged). */
export interface SnapshotOptions {
  /**
   * Snapshot mode: "full" (default, byte-identical to pre-0.9.2),
   * "compact" or "interactive". Compaction runs navigator-side on the
   * already-redacted snapshot, AFTER every security gate, and preserves
   * eN/fNeN refs verbatim.
   */
  mode?: BrowserSnapshotMode;
  /** Optional depth cap (1..32, validated at the DTO); top-level = depth 1. */
  maxDepth?: number;
}

export async function snapshot(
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
 * Reserve (bytes) below the per-result budget when measuring an included
 * snapshot, covering the wrapper delta between the result object measured
 * here and the frame the Hub finally encodes: the control-API "ok" flag,
 * the `,"snapshot":` key with its quotes, and the Hub's own re-wrap of the
 * result. Deliberately generous — an omitted snapshot costs one extra
 * browser_snapshot call, an overflowing frame hard-closes the tunnel.
 */
const INCLUDED_SNAPSHOT_RESERVE_BYTES = 64;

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
 */
async function captureIncludedSnapshot(
  session: Session,
  sessionId: string,
  resultWithoutSnapshot: unknown,
  options: { mode?: BrowserSnapshotMode } = {},
): Promise<{ snapshot?: string; omitted?: string }> {
  let text: string;
  try {
    // Deliberately NO onTimeout taint; see the taint decision above.
    const captured = await withTimeout(
      runSnapshot(session, sessionId, { mode: options.mode }),
      snapshotOverallTimeoutMs,
      "snapshot timed out",
      "snapshot_timeout",
    );
    text = captured.snapshot;
  } catch (err) {
    if (err instanceof UnknownSessionError) throw err;
    const reason =
      err instanceof NavigatorError && err.code !== undefined ? err.code : "snapshot_failed";
    logLine({ event: "snapshot.included_omitted", sessionId, reason });
    return { omitted: reason };
  }
  const restBytes = utf8ByteLength(JSON.stringify(resultWithoutSnapshot));
  const snapshotBytes = utf8ByteLength(JSON.stringify(text));
  const budget = session.maxResultBytes - restBytes - INCLUDED_SNAPSHOT_RESERVE_BYTES;
  if (snapshotBytes > Math.max(0, budget)) {
    logLine({ event: "snapshot.included_omitted", sessionId, reason: "snapshot_too_large" });
    return { omitted: "snapshot_too_large" };
  }
  return { snapshot: text };
}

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
async function settleInlineScreenshot(page: Page): Promise<void> {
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
const INLINE_SCREENSHOT_OMISSION_CODES: ReadonlySet<string> = new Set([
  "screenshot_blocked_sensitive",
  "screenshot_unmaskable",
  "screenshot_timeout",
]);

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
 * pixels — the set inherits the non-forgeable document marker and the
 * fail-closed SPA prove-it-is-gone scan. An EXPLICIT includeScreenshot on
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
 */
async function captureInlineScreenshot(
  session: Session,
  sessionId: string,
  resultWithoutScreenshot: unknown,
  explicit: boolean,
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
  try {
    // Bounded visual settle (advisory; never fails or taints the host op).
    await settleInlineScreenshot(session.page);
    const captured = await withScreenshotProtection(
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
 * Apply a captureInlineScreenshot outcome to a navigate/act result. The
 * three fields are mutually exclusive by construction; when the outcome is
 * empty (no capture requested) the result is untouched.
 */
function applyInlineScreenshot(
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
    // Challenge state is scanned AFTER the restore so the cleared window
    // stays as short as possible.
    const challenge = await detectChallenge(page, PAGE_META_TIMEOUT_MS);
    return { snapshot: cycle.text, challenge };
  }
  if (lastRefusal !== null && lastRefusal.reason === "content_redirtied") {
    // Reactive-editor fallback tier (CKEditor and similar): the clear tier
    // cannot win against an editor that re-renders its content within a
    // microtask, so hide the regions from the capture instead. Still
    // fail-closed: verifyHidden refuses when the page un-hides content.
    logLine({ event: "snapshot.hidden_fallback", sessionId });
    const cycle = await snapshotCycle(session, sessionId, "hide", options);
    if (!cycle.rawEmpty) {
      const challenge = await detectChallenge(page, PAGE_META_TIMEOUT_MS);
      return { snapshot: cycle.text, challenge };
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
    return { snapshot: "", challenge };
  }
  throw new NavigatorError(
    "snapshot empty: the page did not settle into renderable content; retry shortly",
    "snapshot_not_settled",
  );
}

/** about:blank / about:srcdoc are the known genuinely-blank documents. */
function isVerifiablyBlankPage(page: Page): boolean {
  try {
    const url = page.url();
    return url === "about:blank" || url === "about:srcdoc";
  } catch {
    return false;
  }
}

/**
 * One capture cycle: the phase-1 op (clear or hide) across every frame, the
 * bounded aria capture, the phase-3 verification op (scan or verifyHidden),
 * the OOM guard, the string redaction, the reveal backstop and (0.9.2) the
 * optional compaction + wire budget on the compacted output - with the
 * matching restore in a finally, exactly like the original single-cycle
 * snapshot.
 */
async function snapshotCycle(
  session: Session,
  sessionId: string,
  tier: "clear" | "hide",
  options: SnapshotOptions = {},
): Promise<SnapshotCycleResult> {
  const { page } = session;
  // Random per-op key: the stash lives in the page under this key between
  // the phase-1 op and the restore.
  const stashKey = `__muzzle_editable_${randomBytes(8).toString("hex")}`;
  // Frames whose phase-1 op SUCCEEDED — the only frames holding a stash
  // under stashKey, hence the only frames the restore may touch.
  const stashedFrames = new Set<Frame>();
  try {
    await runEditableContentPhase1(page, sessionId, tier, stashKey, stashedFrames);
    // Phase 2 — capture. mode "ai" emits [ref=eN] markers for interactable
    // elements (frame-qualified fNeN inside iframes). Bounded snapshot
    // timeout — a wedged page must not hang the control API forever.
    // The capture root is "body" for HTML documents and ":root" for
    // non-HTML/bodiless documents (raw SVG/XML), where a "body" locator
    // matches nothing and the capture would fail opaquely (ticket T19).
    const rootSelector = await snapshotRootSelector(page);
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
    await assertNoEditableContentPhase(page, sessionId, tier);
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
    if (utf8ByteLength(raw) > MAX_RAW_SNAPSHOT_BYTES) {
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
    // 0.9.2: optional navigator-side compaction of the REDACTED tree (after
    // every security gate above). "full" without maxDepth is a byte-identical
    // passthrough; refs are preserved verbatim by construction.
    const output =
      (options.mode !== undefined && options.mode !== "full") || options.maxDepth !== undefined
        ? compactSnapshot(redacted, { mode: options.mode, maxDepth: options.maxDepth })
        : redacted;
    // Enforce the per-result wire budget on the COMPACTED output - a
    // pathological page must not blow past the ops frame cap on the
    // Hub->exclave wire, while a large raw snapshot that compacts under the
    // budget succeeds. Compared against the UTF-8 BYTE length of the
    // JSON-encoded payload (ticket T2).
    if (utf8ByteLength(JSON.stringify(output)) > snapshotByteLimit(session.maxResultBytes)) {
      throw new NavigatorError("snapshot too large", "snapshot_too_large");
    }
    return { text: output, rawEmpty };
  } finally {
    // Phase 4 — restore, best-effort per frame, ONLY in the frames whose
    // phase-1 op succeeded. A restore failure cannot leak (the capture
    // already ran on cleared/hidden regions); it can only leave a region
    // empty or hidden, which is logged without page details.
    await restoreEditableContentPhase(page, sessionId, tier, stashKey, stashedFrames);
  }
}

/**
 * Per-frame options for runEditableContentOp.
 */
interface EditableOpOptions {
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
 * Bounded retries for one frame's op — rides through transient navigation
 * gaps. Round-2 finding (D06/D12): third-party iframes (One Tap, rotating
 * banners, ads) detach/reload while the op runs, so the delays GROW — a
 * churning frame gets a longer window to settle before its failure is
 * classified. Fast-failing frames pay only milliseconds per attempt.
 */
const FRAME_OP_RETRY_DELAYS_MS = [150, 300, 600] as const;
/** Bounded retries for one frame's op — rides through transient navigation gaps. */
const FRAME_OP_MAX_ATTEMPTS = FRAME_OP_RETRY_DELAYS_MS.length + 1;
/**
 * Native bound for the capturability probe. Healthy frames answer in
 * milliseconds; a wedged frame hangs until the bound fires. Deliberately
 * shorter than the capture's own SNAPSHOT_TIMEOUT_MS — see
 * probeFrameCapturable for what that means.
 */
const FRAME_CAPTURABLE_PROBE_TIMEOUT_MS = 2_000;
/** Backstop margin above the probe's native timeout (fires only if the native timeout misbehaves). */
const FRAME_PROBE_BACKSTOP_MS = 500;

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Whether the frame is still attached to the page (present in a fresh
 * page.frames() list). A page that is already gone counts as detached — the
 * capture fails regardless in that case.
 */
function isFrameAttached(page: Page, frame: Frame): boolean {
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
function frameUrl(frame: Frame): string {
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
async function probeFrameCapturable(frame: Frame): Promise<boolean> {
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
 * Run the op on ONE frame with bounded retries, then classify a persistent
 * non-timeout failure (see runEditableContentOp). Returns null when the
 * frame is skipped as provably unable to contribute content to the capture.
 */
async function runFrameEditableContentOp(
  page: Page,
  sessionId: string,
  frame: Frame,
  request: EditableContentRequest,
  options: EditableOpOptions,
): Promise<EditableContentResult | null> {
  for (let attempt = 1; attempt <= FRAME_OP_MAX_ATTEMPTS; attempt++) {
    try {
      return await withTimeout(
        frame.evaluate(editableContentOp, request),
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
export async function runEditableContentPhase1(
  page: Page,
  sessionId: string,
  tier: "clear" | "hide",
  stashKey: string,
  succeededFrames: Set<Frame>,
): Promise<void> {
  try {
    await runEditableContentOp(
      page,
      sessionId,
      { op: tier, stashKey },
      { succeeded: succeededFrames },
    );
  } catch (err) {
    if (err instanceof NavigatorError) throw err;
    throw new UnredactableError(
      "frame_unverifiable",
      "snapshot withheld: cannot verify page content",
    );
  }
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
export async function assertNoEditableContentPhase(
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
 * Phase 4 of a snapshot cycle (DRY #5 — one parameterized helper for the
 * restore and restoreHidden tiers): put the stashed child nodes (clear tier)
 * or the previous inline display (hide tier) back — ONLY in the frames whose
 * phase-1 op succeeded (the only frames holding a stash under stashKey).
 * Skipped/untouched frames never received a stash, so restoring them only
 * produced false-alarm logs and could block the finally on a wedged
 * evaluate. Best-effort per frame — a restore failure cannot leak (the
 * capture already ran on cleared/hidden regions); it can only leave a region
 * empty or hidden, which is logged without page details. Frames that detached
 * since the phase-1 op are skipped: their stash died with the frame. The
 * guard inside the in-page op never clobbers content added during the capture
 * window. Exported for the phase unit tests.
 */
export async function restoreEditableContentPhase(
  page: Page,
  sessionId: string,
  tier: "clear" | "hide",
  stashKey: string,
  frames: Set<Frame>,
): Promise<void> {
  const op = tier === "clear" ? "restore" : "restoreHidden";
  // SpeedUp Phase 1: the per-frame restores are independent and best-effort
  // each (a failure is logged, never thrown), so they run CONCURRENTLY.
  const attached = [...frames].filter((frame) => isFrameAttached(page, frame));
  await Promise.allSettled(
    attached.map((frame) =>
      (async () => {
        try {
          const request: EditableContentRequest = { op, stashKey };
          await withTimeout(
            frame.evaluate(editableContentOp, request),
            SNAPSHOT_TIMEOUT_MS,
            "snapshot timed out",
            "snapshot_timeout",
          );
        } catch {
          logLine({ event: "snapshot.editable_restore_failed", sessionId });
        }
      })(),
    ),
  );
}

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
   * SpeedUp Phase 2: batched actions — multiple whitelisted actions executed
   * in ONE MCP -> Hub -> Navigator round-trip, in order, fail-fast on the
   * first error/dialog/popup. Mutually exclusive with the single-action
   * fields (action/ref/text/key/x/y). Each item is a full single-action
   * shape and keeps every per-action safety check.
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
type ActBlockage = "disabled" | "overlay";

/**
 * Whether an error is a Playwright-native timeout. Detected by name/message
 * pattern only — the raw error is never propagated (it can echo page
 * content or input values).
 */
function isPlaywrightTimeoutError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  if (err.name === "TimeoutError") return true;
  return /Timeout \d+ms exceeded/.test(err.message);
}

/**
 * The structured message for a native action timeout (code act_timeout).
 * Fixed text only. For click the outcome is genuinely uncertain — the click
 * may already have been dispatched and only a post-dispatch wait timed out
 * (round-2 C20: the OSM route rendered while the click "failed") — so the
 * message tells the agent to observe before retrying.
 */
function actTimeoutMessage(action: string, blockage: ActBlockage | null): string {
  if (blockage === "disabled") {
    return `action ${action} timed out: the target is disabled`;
  }
  if (blockage === "overlay") {
    return `action ${action} timed out: another element may be intercepting the click (for example a consent overlay); take a snapshot to check for dialogs`;
  }
  if (action === "click") {
    return "action click timed out; the click may already have been dispatched — take a snapshot before retrying";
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
export async function act(sessionId: string, input: ActInput): Promise<ActResult> {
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
        input.y !== undefined
      ) {
        throw new NavigatorError("actions is mutually exclusive with the single-action fields");
      }
      if (input.actions.length === 0) {
        throw new NavigatorError("actions must be a non-empty array");
      }
    } else if (input.action === undefined) {
      throw new NavigatorError("act requires action or actions");
    }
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
    ): Promise<void> =>
      withTimeout(
        fn(),
        ACT_TIMEOUT_MS + BACKSTOP_MARGIN_MS,
        `action ${action} timed out`,
        "act_timeout",
        () => taintSession(sessionId, "act timeout"),
      ).catch(async (err) => {
        if (err instanceof NavigatorError) throw err;
        if (isPlaywrightTimeoutError(err)) {
          const blockage = classify ? await classify().catch(() => null) : null;
          throw new NavigatorError(actTimeoutMessage(action, blockage), "act_timeout");
        }
        // Playwright action errors can echo input values or page content.
        throw new NavigatorError(`action ${action} failed`);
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
      if (input.includeSnapshot === true) {
        const included = await captureIncludedSnapshot(session, sessionId, result, {
          mode: input.snapshotMode,
        });
        if (included.snapshot !== undefined) {
          result.snapshot = included.snapshot;
        } else {
          result.snapshotOmitted = included.omitted;
        }
      }
      // 0.9.3: opt-in inline screenshot after the included snapshot (same
      // placement and never-fails-host-op contract as navigate).
      applyInlineScreenshot(
        result,
        await captureInlineScreenshot(session, sessionId, result, input.includeScreenshot === true),
      );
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
            err instanceof NavigatorError ? err : new NavigatorError(`action ${itemAction} failed`);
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
    if (input.includeSnapshot === true) {
      const included = await captureIncludedSnapshot(session, sessionId, result, {
        mode: input.snapshotMode,
      });
      if (included.snapshot !== undefined) {
        result.snapshot = included.snapshot;
      } else {
        result.snapshotOmitted = included.omitted;
      }
    }
    // 0.9.3: opt-in inline screenshot after the included snapshot (batch
    // mode captures ONCE after the final action / early-stop).
    applyInlineScreenshot(
      result,
      await captureInlineScreenshot(session, sessionId, result, input.includeScreenshot === true),
    );
    return result;
  });
}

/** The structured message for a JS dialog during an action (ticket T12). */
const ACT_DIALOG_MESSAGE =
  "action triggered a JavaScript dialog, which was auto-dismissed; dialog flows are unsupported";

/** Actions that can open a popup page (fill/type target form fields and cannot). */
function isPopupCapableAction(action: ActAction): boolean {
  return action === "click" || action === "click_at" || action === "press";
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
async function executeActAction(
  session: Session,
  input: ActInput,
  target: (ref: string) => Locator,
  run: (
    action: string,
    fn: () => Promise<void>,
    classify?: () => Promise<ActBlockage | null>,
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
      // or close a tab/window or focus the address bar).
      if (isBrowserChromeShortcut(key)) {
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
      // ACT_TIMEOUT_MS + the backstop taint like every other action.
      await run("click_at", () => session.page.mouse.click(x, y));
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
function armDownloadWaiter(session: Session): DownloadWaiter {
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
function disarmDownloadWaiter(session: Session, waiter: DownloadWaiter): void {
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
function waitForDownload(waiter: DownloadWaiter): Promise<DownloadArtifactDescriptor> {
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
function waitForDownloadSignal(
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
const DOWNLOAD_ACT_GRACE_MS = 500;

/**
 * Bounded event-driven wait for the download event that follows an observed
 * attachment response. The response precedes the download event (verified
 * against the pinned camoucat), so once an attachment response is observed
 * act() waits for the capture instead of returning without the descriptor.
 * Downloads with no network response (blob: URLs) or firing after this
 * window are the async case: the session ring buffer records them
 * (browser.downloads).
 */
const DOWNLOAD_EVENT_WAIT_MS = 10_000;

/**
 * Arm a response listener that flags attachment responses observed on the
 * page while an action runs and wakes the op's download waiter, so act() can
 * wait event-driven on "capture or attachment response". Best-effort: header
 * reads never fail the action. Returns the flag reader and a disarm function.
 */
function armAttachmentResponseFlag(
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
function pushDownloadDescriptor(session: Session, descriptor: DownloadArtifactDescriptor): void {
  session.downloads.push(descriptor);
  if (session.downloads.length > DOWNLOAD_RING_BUFFER_MAX) {
    // Bounded ring: overwrite the oldest entry.
    session.downloads.splice(0, session.downloads.length - DOWNLOAD_RING_BUFFER_MAX);
  }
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
 * Adopt a popup opened during the last act action (ticket T12): the session
 * FOLLOWS the new page so the agent can snapshot and interact with it (the
 * act result reports the popup's URL/title), older queued popups are closed,
 * and the context's page count is capped so tabs cannot accumulate
 * unreachable. Returns true when the active page changed.
 */
async function adoptPendingPopup(session: Session): Promise<boolean> {
  const next = session.popupQueue.pop();
  if (next === undefined) return false;
  while (session.popupQueue.length > 0) {
    const stale = session.popupQueue.shift();
    if (stale !== undefined) await stale.close().catch(() => {});
  }
  if (next.isClosed()) return false;
  session.page = next;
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
const POPUP_SETTLE_GRACE_MS = 500;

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
  status: "filled" | "no_form" | "challenge";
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
 *   only AFTER the fill succeeded, and the document marker is stamped after
 *   the fill (ticket T5/T8): stamping before the fill opened an awaited
 *   window between the host check and the injection, and a failed fill must
 *   not arm the reveal scan.
 *
 * The whole operation runs under the per-session lock with a backstop
 * timeout that taints the session.
 */
export async function fillSecret(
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

async function executeFillSecret(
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
      await stampDocumentMarker(session, page);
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
      await stampDocumentMarker(session, page);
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
 * it to the receiving document (tickets T5/T8). Called only AFTER the fill
 * succeeded: a failed fill must not arm the reveal scan, and the marker is
 * stamped by the caller after this (stamping before the fill opened an
 * awaited window between the host check and the injection).
 */
function trackInjectedPassword(session: Session, page: Page, value: string): void {
  session.injectedPasswords.add(value);
  // Phase 1: a live recording cannot be paused/masked retroactively, so a
  // session that injected a password while recording never yields a video.
  if (session.recordVideo) session.recordingSuppressed = true;
  session.passwordPage = page;
  session.injectedUrlScope = stripHash(page.url());
}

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
 */
async function assertFillTarget(handle: ElementHandle, field: SecretField): Promise<void> {
  // Read the element's tag/type and run the same-origin probe via a single
  // evaluate. The navigator runs in Bun (no DOM lib types), so the callback
  // uses plain property access — Playwright serializes it to the browser
  // where DOM types exist. The evaluate runs in the element's own frame.
  let info: { tag: string; type: string; sameOriginWithTop: boolean } | null = null;
  try {
    info = await handle.evaluate((el) => {
      const node = el as unknown as { tagName?: string; type?: string };
      const tag = (node.tagName ?? "").toLowerCase();
      const g = globalThis as unknown as {
        top?: { location?: { href?: string } } | null;
      };
      let sameOriginWithTop = false;
      try {
        const top = g.top;
        // Cross-origin access to top.location.href throws a SecurityError;
        // same-origin (including inherited-origin about:blank/srcdoc)
        // frames read it fine. An absent top fails closed below.
        void top?.location?.href;
        sameOriginWithTop = top != null;
      } catch {
        sameOriginWithTop = false;
      }
      return {
        tag,
        type: tag === "input" ? (node.type ?? "").toLowerCase() : "",
        sameOriginWithTop,
      };
    });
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

  const isInput = info.tag === "input";
  const isPasswordInput = isInput && info.type === "password";
  const isTextInput = isInput && ["text", "email", "tel", "url", "search", ""].includes(info.type);

  if (field === "password") {
    if (!isPasswordInput) {
      throw new NavigatorError("password target is not a password input");
    }
    return;
  }

  // field === "username"
  if (isPasswordInput) {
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
const SCREENSHOT_ARTIFACT_QUALITY = 80;

/**
 * Legacy inline-mode quality ladder (bounded steps only — the viewport
 * downscale hack is gone). Used solely for clients that did not advertise
 * `browser_direct_media_v1`, whose op result must stay within the 96 KiB
 * base64 ops-frame budget.
 */
const INLINE_SCREENSHOT_QUALITIES = [80, 60, 40, 20];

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
const SNAPSHOT_BLOCKED_MESSAGE =
  "snapshot withheld: a filled password is visible in plain text; hide it or navigate away before taking a snapshot";

/**
 * Structured error message for a screenshot whose disclosure mask cannot be
 * verified — fixed text only, never page content, URLs or raw error details.
 */
const SCREENSHOT_UNMASKABLE_MESSAGE =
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
  blockedCode: string;
  /** Error thrown when one frame's scan evaluation exceeds timeoutMs. */
  timeoutMessage: string;
  timeoutCode: string;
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
 * Run the in-page reveal scan in every SAME-ORIGIN frame of the page, each
 * call bounded by `options.timeoutMs`. Read-only: the scan never mutates the DOM.
 *
 * Cross-origin frames NEVER receive the password values (Antigravity review
 * fix): a third-party iframe's page JS could hook String.prototype.includes
 * or array methods and steal the passwords passed as the evaluate argument.
 * Due to SOP, a cross-origin frame cannot read the injected password from
 * another frame's DOM anyway, so scanning it is unnecessary — the password
 * can only appear in the injection frame or same-origin frames (and after
 * the fill_secret cross-origin fix, a secret is never injected into a
 * cross-origin frame at all).
 *
 * `includePasswordInputs` (ticket T8) also checks password-input VALUES —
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
async function runRevealScan(
  page: Page,
  passwords: string[],
  options: RevealScanGate & { includePasswordInputs?: boolean; timeoutMs?: number },
): Promise<RevealScanResult[]> {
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
    passwords,
    ...(options.includePasswordInputs === true ? { includePasswordInputs: true } : {}),
  };
  const timeoutMs = options.timeoutMs ?? SCREENSHOT_TIMEOUT_MS;
  // Cross-origin frames never receive the password values (filtered before
  // any evaluate is dispatched).
  const sameOriginFrames = frames.filter((frame) => {
    const origin = frameOrigin(frame.url(), mainOrigin);
    return origin !== null && origin === mainOrigin;
  });
  // SpeedUp Phase 1: the per-frame scans are independent and read-only, so
  // they run CONCURRENTLY. allSettled keeps the fail-closed semantics: every
  // scan settles, then the first failure in FRAME ORDER is thrown (the same
  // frame the sequential loop would have failed on) — a scan failure of any
  // kind still refuses the operation closed via the caller's gate.
  const settled = await Promise.allSettled(
    sameOriginFrames.map((frame) =>
      withTimeout(
        frame.evaluate(revealScanOp, request),
        timeoutMs,
        options.timeoutMessage,
        options.timeoutCode,
      ),
    ),
  );
  const results: RevealScanResult[] = [];
  for (const entry of settled) {
    if (entry.status === "rejected") throw entry.reason;
    results.push(entry.value);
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
async function assertNoRevealedPassword(page: Page, passwords: string[]): Promise<void> {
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
async function assertNoRevealedPasswordInSnapshot(page: Page, passwords: string[]): Promise<void> {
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
  let results: RevealScanResult[];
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
async function buildScreenshotMask(page: Page): Promise<Locator[]> {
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
export async function screenshot(sessionId: string): Promise<ScreenshotResult> {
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
export async function screenshotArtifact(sessionId: string): Promise<ScreenshotArtifactResult> {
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

export async function closeSession(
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

export async function killAll(): Promise<void> {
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
export async function revokeStaleHubSessions(hubBootId: string): Promise<number> {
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
