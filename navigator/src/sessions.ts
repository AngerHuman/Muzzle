import { randomBytes } from "node:crypto";
import type { Browser, BrowserContext, Locator, Page } from "playwright-core";
import { type ConnectProxyHandle, serveConnectProxy } from "./connect-proxy";
import type { ActAction, SecretField } from "./dto";
import { EgressIngress, OPEN_TIMEOUT_MS } from "./egress-ingress";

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
// Bounded timeouts and size limits for every browser operation.
// A wedged Camoucat launch, aria snapshot or screenshot must not hang the
// control API forever — each operation races against a deadline and fails
// with a sanitized NavigatorError.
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
/** Max aria snapshot bytes the control API will return. */
export const MAX_SNAPSHOT_BYTES = 1024 * 1024; // 1 MiB
/** Absolute cap for a screenshot base64 payload (96 KiB ≈ 72 KiB binary). */
const MAX_SCREENSHOT_BASE64 = 96 * 1024;

/**
 * Effective snapshot budget: the session's per-result budget clamped to the
 * absolute cap. Compared against the JSON-encoded length (aria snapshots
 * escape newlines/quotes, which inflates them).
 */
export function snapshotByteLimit(maxResultBytes: number): number {
  return Math.min(MAX_SNAPSHOT_BYTES, Math.max(1, maxResultBytes));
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
 * Backstop margin above a Playwright-native timeout. The native timeout
 * aborts the operation inside Playwright; the backstop only fires when the
 * operation is wedged beyond it, and then taints the session (fail-closed).
 */
const BACKSTOP_MARGIN_MS = 5_000;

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
  /** Scrubbed child environment (allowlist — no supervisor secrets). */
  env?: Record<string, string>;
  /** Custom browser executable (the uid-split wrapper in compose). */
  executable_path?: string;
}

export type CamoucatLauncher = (options: CamoucatLaunchOptions) => Promise<Browser>;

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

export function configureBrowserLaunch(cfg: BrowserLaunchConfig): void {
  browserLaunch = cfg;
}

/** Env vars the browser child may inherit; everything else is scrubbed. */
const BROWSER_ENV_ALLOWLIST = ["HOME", "PATH", "TMPDIR", "LANG", "LC_ALL", "TZ"] as const;

/**
 * The browser child environment — an allowlist scrub of the supervisor
 * env (no control token, no TLS key paths, no supervisor secrets). Exported
 * for the unit test; the wrapper additionally refuses to launch if a
 * supervisor secret reaches the child env (fail-closed backstop).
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
  browser: Browser;
  context: BrowserContext;
  page: Page;
  /** The per-session loopback CONNECT proxy (stopped at closeSession). */
  proxy: ConnectProxyHandle;
  /**
   * Hub boot id of the grant — stale-boot sessions are revoked en masse.
   */
  hubBootId: string;
  /** Grant expiry (epoch ms): the session lifetime bound, no renewal. */
  grantExpiresAt: number;
  /** Effective per-result size budget (see OpenSessionInput.maxResultBytes). */
  maxResultBytes: number;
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
}

const sessions = new Map<string, Session>();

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
 * In-flight openSession calls tracked by sessionId with a per-open
 * cancellation token, the grant's Hub boot id and the open promise. killAll
 * and revokeStaleHubSessions mark each in-flight open as cancelled and
 * await their promises — a late-completing launch checks its own token and
 * tears down instead of registering an orphan session.
 */
interface InFlightOpen {
  cancelled: boolean;
  hubBootId: string;
  promise: Promise<void>;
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

/**
 * Teardown shared by closeSession and taintSession. Order matters: the
 * ingress revoke comes FIRST — it kills the READY pool and every active
 * stream the loopback proxy may be waiting on, so the proxy stop and the
 * browser close cannot deadlock on an active CONNECT tunnel. Every await is
 * bounded so a wedged component cannot hang shutdown.
 */
async function teardownSession(session: Session, sessionId: string, reason: string): Promise<void> {
  if (session.grantExpiryTimer !== null) {
    clearTimeout(session.grantExpiryTimer);
    session.grantExpiryTimer = null;
  }
  egressIngress?.revokeSession(sessionId, reason);
  await withTimeout(
    session.proxy.stop(),
    PROXY_STOP_TIMEOUT_MS,
    "proxy stop timed out",
    "proxy_stop_timeout",
  ).catch(() => {});
  await withTimeout(
    session.context.close(),
    CONTEXT_CLOSE_TIMEOUT_MS,
    "context close timed out",
    "context_close_timeout",
  ).catch(() => {});
  await withTimeout(
    session.browser.close(),
    BROWSER_CLOSE_TIMEOUT_MS,
    "browser close timed out",
    "browser_close_timeout",
  ).catch(() => {});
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
  void teardownSession(session, sessionId, reason).catch(() => {});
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
      void closeSession(sessionId).catch(() => {});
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
  allowlist: string[];
  allowedPorts: number[];
  ignoreHTTPSErrors?: boolean;
  /**
   * Per-result size budget in bytes (Hub-derived from the ops frame cap
   * minus envelope headroom). Snapshot and screenshot results are refused
   * with snapshot_too_large/screenshot_too_large when they would exceed it,
   * so a valid navigator response can never blow the Hub->exclave frame cap.
   * Absent (local development): the absolute caps apply.
   */
  maxResultBytes?: number;
}

export async function openSession(input: OpenSessionInput): Promise<void> {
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
    promise: Promise.resolve(),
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

  const doOpen = async (): Promise<void> => {
    let browser: Browser;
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
        allowlist: input.allowlist,
        allowedPorts: input.allowedPorts,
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

      // geoip is explicitly false: auto-geoip would CONNECT to ip-echo services
      // through the proxy and fail on the egress allowlist.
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
      const launch = browserLaunch.launcher ?? Camoucat;
      const launchPromise = launch({
        headless: "virtual",
        proxy: {
          server: `http://127.0.0.1:${proxy.port}`,
          username: proxyUsername,
          password: proxyPassword,
        },
        geoip: false,
        block_webrtc: true,
        i_know_what_im_doing: true,
        env: buildBrowserEnv(),
        ...(browserLaunch.executablePath !== undefined
          ? { executable_path: browserLaunch.executablePath }
          : {}),
      });
      // A launch that completes AFTER the timeout fired must not leak a
      // live browser — close it the moment it resolves.
      let launchTimedOut = false;
      void launchPromise.then(
        (lateBrowser) => {
          if (launchTimedOut) void lateBrowser.close().catch(() => {});
        },
        () => {},
      );
      browser = await withTimeout(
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
      // Launch errors can echo proxy and host details; never surface them raw.
      if (err instanceof NavigatorError) throw err;
      throw new NavigatorError("browser launch failed");
    }

    // Check cancellation after the launch completes. If killAll (or a
    // Hub-driven close) fired during the (up to 120s) launch, tear down
    // instead of registering.
    if (inFlight.cancelled) {
      tearDownEgress();
      await browser.close().catch(() => {});
      throw new NavigatorError("session cancelled during open");
    }
    // Grant expiry is fail-closed at every checkpoint: an expired grant must
    // never register a live browser session, even if the launch outlived it.
    if (input.grantExpiresAt <= Date.now()) {
      tearDownEgress();
      await browser.close().catch(() => {});
      throw new NavigatorError("session grant expired", "grant_expired");
    }

    try {
      // Context/page creation is bounded: a wedged newContext/newPage must
      // not hang openSession (and with it the control API request) forever.
      const context = await withTimeout(
        browser.newContext({
          ignoreHTTPSErrors: input.ignoreHTTPSErrors === true,
        }),
        CONTEXT_CREATE_TIMEOUT_MS,
        "browser context creation timed out",
        "context_create_timeout",
      );
      const page = await withTimeout(
        context.newPage(),
        CONTEXT_CREATE_TIMEOUT_MS,
        "page creation timed out",
        "page_create_timeout",
      );
      // Second cancellation check after context/page creation.
      if (inFlight.cancelled) {
        tearDownEgress();
        await context.close().catch(() => {});
        await browser.close().catch(() => {});
        throw new NavigatorError("session cancelled during open");
      }
      if (input.grantExpiresAt <= Date.now()) {
        tearDownEgress();
        await context.close().catch(() => {});
        await browser.close().catch(() => {});
        throw new NavigatorError("session grant expired", "grant_expired");
      }
      // grantExpiresAt bounds the session lifetime (no renewal). At expiry
      // the navigator session closes itself — ingress revoke first (READY
      // pool + active streams die), then proxy/context/browser.
      const session: Session = {
        browser,
        context,
        page,
        proxy: proxy as ConnectProxyHandle,
        hubBootId: input.hubBootId,
        grantExpiresAt: input.grantExpiresAt,
        maxResultBytes: input.maxResultBytes ?? MAX_SNAPSHOT_BYTES,
        grantExpiryTimer: null,
        lock: Promise.resolve(),
        closed: false,
      };
      sessions.set(input.sessionId, session);
      scheduleGrantExpiry(session, input.sessionId);
      proxy = null; // ownership moved into the session record
      ingressRegistered = false; // ownership moved into the session record
    } catch (err) {
      tearDownEgress();
      // Every failure path closes the browser — including NavigatorError
      // rethrows (a bounded await that timed out must not leak a live
      // browser). close() is idempotent; the explicit closes at the
      // cancellation/expiry checkpoints above are absorbed here.
      await browser.close().catch(() => {});
      if (err instanceof NavigatorError) throw err;
      throw new NavigatorError("session setup failed");
    }
    logLine({ event: "session.open", sessionId: input.sessionId });
  };

  inFlight.promise = doOpen();
  try {
    await inFlight.promise;
  } finally {
    inFlightOpens.delete(input.sessionId);
  }
}

export interface NavigateResult {
  url: string;
  title: string;
}

export async function navigate(sessionId: string, url: string): Promise<NavigateResult> {
  const session = getSession(sessionId);
  return withSessionLock(session, async () => {
    if (session.closed) throw new UnknownSessionError();
    const { page } = session;
    try {
      // The backstop races the goto above its native timeout — a
      // navigation wedged past both taints the session so a late completion
      // cannot mutate a session the caller already saw fail.
      await withTimeout(
        page.goto(url, { timeout: NAVIGATE_TIMEOUT_MS }),
        NAVIGATE_TIMEOUT_MS + BACKSTOP_MARGIN_MS,
        "navigation timed out",
        "navigate_timeout",
        () => taintSession(sessionId, "navigate timeout"),
      );
    } catch (err) {
      if (err instanceof NavigatorError) throw err;
      if (err instanceof Error && err.message.includes("NS_ERROR_PROXY_FORBIDDEN")) {
        // Structured code: the Hub maps "not_allowed" onto its own
        // not_allowed error instead of the generic navigator_error.
        throw new NavigatorError("navigation blocked by egress policy", "not_allowed");
      }
      throw new NavigatorError("navigation failed");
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
    return { url: page.url(), title };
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
 * - a bare trailing `:` on a value-carrying role means child lines follow
 *   that may carry the value (multiline rendering) — the indented subtree is
 *   redacted as well.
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

  // Bare trailing colon: child lines follow. On a value-carrying role those
  // children may carry the value (multiline rendering) — redact the subtree.
  if (line[pos] === ":" && pos + 1 >= line.length) {
    return valueCarrying ? { line, redactBelow: indent } : unchanged;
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
 * Snapshot with form-control values redacted from the snapshot string.
 *
 * Playwright's aria snapshot includes input/textarea/select values
 * as `: value` suffixes. The redaction parser (redactSnapshotValues) handles
 * adversarial values containing `]`, `[`, `:`, quotes, and bracket-pairs
 * correctly because it parses the line structure rather than scanning for
 * patterns.
 *
 * NO DOM mutation is performed: a DOM save/clear/restore via querySelectorAll
 * would be unsafe:
 * - input[type=file] throws InvalidStateError on value restore, aborting
 *   restore for subsequent controls (data loss);
 * - select[multiple] loses all but one selection on restore;
 * - page JS can observe the cleared values during the capture window;
 * - shadow DOM controls are not reached by querySelectorAll.
 *
 * Pure snapshot-string redaction avoids all of these issues.
 *
 * Fail-closed additions:
 * - every operation runs under the per-session lock, with a backstop timeout
 *   that taints the session (a wedged capture cannot mutate a live session);
 * - contenteditable text renders byte-identically to static text in the aria
 *   snapshot, so the string parser cannot tell them apart — when the page
 *   carries non-empty editable content the snapshot is REFUSED with an
 *   explicit error instead of risking a leak — fail-closed until
 *   contenteditable redaction is supported.
 */
export async function snapshot(sessionId: string): Promise<string> {
  const session = getSession(sessionId);
  return withSessionLock(session, async () => {
    if (session.closed) throw new UnknownSessionError();
    const { page } = session;
    await assertSnapshotRedactable(page, sessionId);
    // mode "ai" emits [ref=eN] markers for interactable elements.
    // Bounded snapshot timeout — a wedged page must not hang the
    // control API forever.
    const raw = await withTimeout(
      page.locator("body").ariaSnapshot({ mode: "ai" }),
      SNAPSHOT_TIMEOUT_MS,
      "snapshot timed out",
      "snapshot_timeout",
      () => taintSession(sessionId, "snapshot timeout"),
    );
    // Enforce the per-result budget — a pathological page must not blow past
    // the ops frame cap on the Hub->exclave wire. Compared against the
    // JSON-encoded length: aria snapshots escape newlines/quotes, which
    // inflates them well beyond their raw byte count.
    if (JSON.stringify(raw).length > snapshotByteLimit(session.maxResultBytes)) {
      throw new NavigatorError("snapshot too large", "snapshot_too_large");
    }
    // Re-check after the capture: editable content that appeared during the
    // capture must not slip through either.
    await assertSnapshotRedactable(page, sessionId);
    // Redact form-control values from the snapshot string. The parser handles
    // all adversarial value shapes (brackets, colons, quotes, bracket-pairs).
    return redactSnapshotValues(raw);
  });
}

/**
 * Fail-closed guard: refuse the snapshot when any frame carries non-empty
 * contenteditable content — including inside shadow roots, which aria
 * snapshots pierce. Such text renders as `- generic [ref=eN]: text` —
 * byte-identical in shape to static leaf text — so no string-level rule can
 * distinguish a secret typed into a contenteditable from ordinary page text.
 * Every frame is checked (cross-origin iframes included); a failed check —
 * evaluation error, detached frame, timeout — fails closed as well.
 */
async function assertSnapshotRedactable(page: Page, sessionId: string): Promise<void> {
  try {
    for (const frame of page.frames()) {
      const found = await withTimeout(
        frame.evaluate(() => {
          // Runs in the browser where DOM types exist; this workspace has no
          // DOM lib, hence the structural casts.
          interface DomEl {
            isContentEditable?: boolean;
            textContent?: string | null;
            shadowRoot?: { querySelectorAll: (sel: string) => ArrayLike<unknown> } | null;
          }
          interface DomRoot {
            querySelectorAll: (sel: string) => ArrayLike<unknown>;
          }
          const doc = (globalThis as unknown as { document?: DomRoot }).document;
          if (doc === undefined) return true; // fail closed
          // Iterative walk (no recursion depth limit) covering the light DOM
          // and every nested shadow root.
          const stack: DomEl[] = [];
          const pushAll = (root: DomRoot): void => {
            const all = root.querySelectorAll("*");
            for (let i = 0; i < all.length; i++) stack.push(all[i] as DomEl);
          };
          pushAll(doc);
          while (stack.length > 0) {
            const el = stack.pop() as DomEl;
            if (el.isContentEditable === true && (el.textContent ?? "").trim() !== "") {
              return true;
            }
            if (el.shadowRoot != null) pushAll(el.shadowRoot);
          }
          return false;
        }),
        SNAPSHOT_TIMEOUT_MS,
        "snapshot timed out",
        "snapshot_timeout",
        () => taintSession(sessionId, "snapshot timeout"),
      );
      if (found) {
        throw new NavigatorError(
          "snapshot withheld: page contains unredactable editable content",
          "snapshot_unredactable",
        );
      }
    }
  } catch (err) {
    if (err instanceof NavigatorError) throw err;
    // Evaluation error, detached frame, wedged frame — fail closed.
    throw new NavigatorError(
      "snapshot withheld: cannot verify page content",
      "snapshot_unredactable",
    );
  }
}

export interface ActInput {
  action: ActAction;
  ref?: string;
  text?: string;
  key?: string;
}

/**
 * Whitelisted actions only — no evaluate, no arbitrary selectors, no file://,
 * no navigation. Targets are aria-ref locators from a previous snapshot, so
 * the agent never touches raw CDP/Playwright selectors.
 *
 * Serialized under the per-session lock; each action carries a native
 * Playwright timeout plus a backstop that taints the session when wedged.
 */
export async function act(sessionId: string, input: ActInput): Promise<void> {
  const session = getSession(sessionId);
  return withSessionLock(session, async () => {
    if (session.closed) throw new UnknownSessionError();
    const { page } = session;
    const target = (ref: string): Locator => page.locator(`aria-ref=${ref}`);
    const run = (action: string, fn: () => Promise<void>): Promise<void> =>
      withTimeout(
        fn(),
        ACT_TIMEOUT_MS + BACKSTOP_MARGIN_MS,
        `action ${action} timed out`,
        "act_timeout",
        () => taintSession(sessionId, "act timeout"),
      ).catch((err) => {
        if (err instanceof NavigatorError) throw err;
        // Playwright action errors can echo input values or page content.
        throw new NavigatorError(`action ${action} failed`);
      });
    switch (input.action) {
      case "click": {
        const ref = input.ref;
        if (ref === undefined) throw new NavigatorError("click requires ref");
        await run("click", () => target(ref).click({ timeout: ACT_TIMEOUT_MS }));
        break;
      }
      case "fill": {
        const ref = input.ref;
        const text = input.text;
        if (ref === undefined || text === undefined) {
          throw new NavigatorError("fill requires ref and text");
        }
        await run("fill", () => target(ref).fill(text, { timeout: ACT_TIMEOUT_MS }));
        break;
      }
      case "type": {
        const ref = input.ref;
        const text = input.text;
        if (ref === undefined || text === undefined) {
          throw new NavigatorError("type requires ref and text");
        }
        await run("type", () => target(ref).pressSequentially(text, { timeout: ACT_TIMEOUT_MS }));
        break;
      }
      case "press": {
        const ref = input.ref;
        const key = input.key;
        if (ref === undefined || key === undefined) {
          throw new NavigatorError("press requires ref and key");
        }
        await run("press", () => target(ref).press(key, { timeout: ACT_TIMEOUT_MS }));
        break;
      }
    }
  });
}

export interface FillSecretInput {
  username?: string;
  password?: string;
  ref?: string;
  field?: SecretField;
  /**
   * The host the Hub validated against the allowlist and the secret's
   * allowed_domains at fill time. REQUIRED: the navigator re-checks
   * the live page URL against this host immediately before filling (TOCTOU
   * protection). The check is unconditional — a fill without expectedHost
   * is rejected by the DTO before reaching this function.
   */
  expectedHost: string;
}

export interface FillSecretResult {
  filled: string[];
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
 * responses: every fill goes through fillLocator, which rethrows a sanitized
 * error because Playwright fill errors can echo the value.
 *
 * The whole operation runs under the per-session lock with a backstop
 * timeout that taints the session, and the live-URL host check is re-run
 * IMMEDIATELY before each injection (atomically with the target-type check
 * under the same lock) — the page cannot navigate between validation and
 * fill through any navigator operation, and a page-initiated navigation
 * between the two checks fails the second check closed.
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
    const locator = page.locator(`aria-ref=${ref}`);
    // Verify the target element type immediately before filling: a password
    // value must only ever go into an <input type="password">, and a username
    // must never go into a password input. This prevents a compromised or
    // buggy page from tricking the fill into exposing the password in a
    // text-visible field.
    await assertFieldTargetType(locator, field);
    // Atomic re-check immediately before injection — under the session
    // lock no navigator operation can navigate in between, and a
    // page-initiated navigation fails this second check closed.
    assertLiveHost(page, input.expectedHost);
    await fillLocator(locator, value, field);
    filled.push(field);
    return { filled };
  }

  // Generic fill (no ref): fill only the fields that were provided.
  // Target-type validation runs in the generic branch too — a page
  // could name a password input "user_password" and the USERNAME_SELECTORS
  // would match it. Every generic fill target is type-checked before filling.
  if (field === "username" || (field === undefined && username !== undefined)) {
    if (username !== undefined) {
      const target = await firstVisible(page, USERNAME_SELECTORS);
      if (target !== null) {
        await assertFieldTargetType(target, "username");
        assertLiveHost(page, input.expectedHost);
        await fillLocator(target, username, "username");
        filled.push("username");
      }
    }
  }
  if (field === "password" || (field === undefined && password !== undefined)) {
    if (password !== undefined) {
      const target = await firstVisible(page, PASSWORD_SELECTORS);
      if (target !== null) {
        await assertFieldTargetType(target, "password");
        assertLiveHost(page, input.expectedHost);
        await fillLocator(target, password, "password");
        filled.push("password");
      }
    }
  }
  return { filled };
}

/**
 * TOCTOU host check: the live page URL must be HTTPS on port 443
 * and its hostname must equal the host the Hub validated against the
 * allowlist and the secret's allowed_domains. Fail closed on any mismatch,
 * non-HTTPS, wrong port, or unparseable URL.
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

/**
 * Verifies the target element is the right kind of input for the field being
 * filled. Password values must ONLY go into <input type="password"> — the
 * type attribute is the sole trustworthy signal (no autocomplete fallback: a
 * malicious page could use <input type="text" autocomplete="current-password">
 * to receive a visible password). Username values must not go into password
 * inputs. Throws NavigatorError (sanitized) on mismatch — nothing is filled.
 */
async function assertFieldTargetType(locator: Locator, field: SecretField): Promise<void> {
  // Read the element's tag/type via a single evaluate. The navigator runs in
  // Bun (no DOM lib types), so the callback uses plain property access on the
  // element — Playwright serializes it to the browser where DOM types exist.
  let info: { tag: string; type: string } | null = null;
  try {
    info = await locator.evaluate((el) => {
      const tag = el.tagName.toLowerCase();
      const type = tag === "input" ? ((el as { type?: string }).type ?? "").toLowerCase() : "";
      return { tag, type };
    });
  } catch {
    throw new NavigatorError(`cannot verify target element for ${field}`);
  }
  if (info === null) {
    throw new NavigatorError(`cannot verify target element for ${field}`);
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

async function firstVisible(page: Page, selectors: readonly string[]): Promise<Locator | null> {
  for (const selector of selectors) {
    const locator = page.locator(selector).first();
    const visible = await locator.isVisible().catch(() => false);
    if (visible) return locator;
  }
  return null;
}

async function fillLocator(locator: Locator, value: string, field: string): Promise<void> {
  try {
    await locator.fill(value, { timeout: FILL_TIMEOUT_MS });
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
 * Screenshot with adaptive JPEG compression: starts at quality 80 and steps
 * down (then downscales) until the base64 result fits the ops frame budget.
 * Uncompressed screenshots of real pages routinely exceed the 128 KiB wire
 * cap; JPEG at moderate quality is 5-10x smaller and visually adequate for
 * agent consumption (screenshots are always served as image/jpeg). Returns the smallest attempt that fits, or throws if even the
 * lowest quality cannot fit (the Hub maps this to screenshot_too_large).
 */
export async function screenshot(sessionId: string): Promise<ScreenshotResult> {
  const session = getSession(sessionId);
  return withSessionLock(session, async () => {
    if (session.closed) throw new UnknownSessionError();
    const { page } = session;
    // Native Playwright timeout plus a backstop that taints the session
    // when a capture is wedged past both.
    const capture = (quality: number): Promise<Buffer> =>
      withTimeout(
        page.screenshot({ type: "jpeg", quality, timeout: SCREENSHOT_TIMEOUT_MS }),
        SCREENSHOT_TIMEOUT_MS + BACKSTOP_MARGIN_MS,
        "screenshot timed out",
        "screenshot_timeout",
        () => taintSession(sessionId, "screenshot timeout"),
      );

    // Quality ladder: step down until the result fits. Each step is a real
    // screenshot capture (Playwright re-encodes), so the ladder is short.
    // Each capture attempt is bounded by SCREENSHOT_TIMEOUT_MS.
    const base64Limit = screenshotBase64Limit(session.maxResultBytes);
    const qualities = [80, 60, 40, 20];
    for (const quality of qualities) {
      const buf = await capture(quality);
      const base64 = buf.toString("base64");
      if (base64.length <= base64Limit) {
        return { imageBase64: base64, mimeType: "image/jpeg" };
      }
    }

    // Last resort: downscale the viewport, then re-shoot. The original viewport
    // is restored in `finally` — even when the screenshot throws, the page must
    // not stay resized for subsequent operations.
    const originalViewport = page.viewportSize() ?? { width: 1280, height: 720 };
    try {
      await withTimeout(
        page.setViewportSize({
          width: Math.max(320, Math.floor(originalViewport.width / 2)),
          height: Math.max(240, Math.floor(originalViewport.height / 2)),
        }),
        PAGE_META_TIMEOUT_MS,
        "viewport resize timed out",
        "screenshot_timeout",
        () => taintSession(sessionId, "viewport resize timeout"),
      );
      const buf = await capture(20);
      const base64 = buf.toString("base64");
      if (base64.length <= base64Limit) {
        return { imageBase64: base64, mimeType: "image/jpeg" };
      }
    } catch (err) {
      // Viewport manipulation or capture failed; fall through to the error.
      // The finally block still restores the original viewport.
      if (err instanceof NavigatorError) throw err;
    } finally {
      // The restore is bounded as well — a wedged restore must not hang the
      // session lock.
      await withTimeout(
        page.setViewportSize(originalViewport),
        PAGE_META_TIMEOUT_MS,
        "viewport restore timed out",
        "screenshot_timeout",
      ).catch(() => {});
    }

    throw new NavigatorError("screenshot too large", "screenshot_too_large");
  });
}

export async function closeSession(sessionId: string): Promise<void> {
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
      return;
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
  // Teardown order: ingress revoke first (kills the READY pool and active
  // streams the proxy may be waiting on), then bounded proxy/context/browser
  // closes — an active CONNECT tunnel cannot deadlock shutdown.
  await teardownSession(session, sessionId, "session closed");
  logLine({ event: "session.close", sessionId });
}

export async function killAll(): Promise<void> {
  // Mark every in-flight open as cancelled. Each open checks its own
  // token after every await — a launch that completes after killAll returns
  // will tear down its browser instead of registering an orphan session.
  for (const inFlight of inFlightOpens.values()) {
    inFlight.cancelled = true;
  }
  // Close all registered sessions.
  for (const sessionId of [...sessions.keys()]) {
    await closeSession(sessionId).catch(() => {});
  }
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
      await closeSession(sessionId).catch(() => {});
      closed += 1;
    }
  }
  return closed;
}
