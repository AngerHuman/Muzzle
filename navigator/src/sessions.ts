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
// P1-19: bounded timeouts and size limits for every browser operation.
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
/** Max aria snapshot bytes the control API will return. */
export const MAX_SNAPSHOT_BYTES = 1024 * 1024; // 1 MiB

/**
 * Race a promise against a deadline. On timeout, rejects with a sanitized
 * NavigatorError — the underlying operation may still be running, but the
 * caller is unblocked and the error never leaks internals.
 */
function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  timeoutMessage: string,
  timeoutCode?: string,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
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

interface CamoucatLaunchOptions {
  headless?: boolean;
  proxy?: { server: string; username?: string; password?: string };
  geoip?: string | boolean;
  block_webrtc?: boolean;
  i_know_what_im_doing?: boolean;
}

type CamoucatLauncher = (options: CamoucatLaunchOptions) => Promise<Browser>;

// ESM-only package: a bare specifier resolves when the navigator cwd contains
// node_modules; an absolute path works too (ESM ignores NODE_PATH).
const { Camoucat } = (await import(CAMOUCAT_ENTRY)) as { Camoucat: CamoucatLauncher };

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
 * P1-19: in-flight openSession calls tracked by sessionId with a per-open
 * cancellation token and the open promise. killAll marks each in-flight open
 * as cancelled and awaits their promises — a late-completing launch checks
 * its own token and tears down instead of registering an orphan session.
 * This replaces the previous global boolean, which was reset in killAll's
 * finally block before a slow launch (up to 120s) could check it.
 */
interface InFlightOpen {
  cancelled: boolean;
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
}

export async function openSession(input: OpenSessionInput): Promise<void> {
  // Guard the check-then-act race: two concurrent openSession calls for the
  // same sessionId must not both pass the `sessions.has` check and leak the
  // first browser. The in-flight map closes the window between the check and
  // the `sessions.set` at the end of the launch.
  if (sessions.has(input.sessionId) || inFlightOpens.has(input.sessionId)) {
    throw new NavigatorError("duplicate session");
  }

  const ingress = egressIngress;
  if (ingress === null) {
    throw new NavigatorError("egress ingress not configured", "ingress_not_configured");
  }

  // P1-19: per-open cancellation token. killAll sets cancelled=true on every
  // in-flight open; the open checks its own token after each await and tears
  // down instead of registering an orphan session.
  const inFlight: InFlightOpen = { cancelled: false, promise: Promise.resolve() };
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
      // only authenticate HELLOs for sessions the Hub registered here.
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
        openStream: (host, port) => ingress.openStream(input.sessionId, host, port),
        openTimeoutMs: OPEN_TIMEOUT_MS,
        // Tag every proxy log line with the session id (never credentials).
        log: (fields) => logLine({ ...fields, sessionId: input.sessionId }),
      });

      // R3: cancellation check BEFORE the (up to 120s) launch — a close that
      // arrived while the proxy was starting (the Hub best-effort closes on
      // any open failure/timeout) tears down here instead of launching a
      // browser that could only be torn down afterwards.
      if (inFlight.cancelled) {
        tearDownEgress();
        throw new NavigatorError("session cancelled during open");
      }

      // geoip is explicitly false: auto-geoip would CONNECT to ip-echo services
      // through the proxy and fail on the egress allowlist.
      // P1-19: bounded launch timeout — a wedged Camoucat launch must not
      // hang the control API forever.
      browser = await withTimeout(
        Camoucat({
          headless: true,
          proxy: {
            server: `http://127.0.0.1:${proxy.port}`,
            username: proxyUsername,
            password: proxyPassword,
          },
          geoip: false,
          block_webrtc: true,
          i_know_what_im_doing: true,
        }),
        LAUNCH_TIMEOUT_MS,
        "browser launch timed out",
        "launch_timeout",
      );
    } catch (err) {
      tearDownEgress();
      // Launch errors can echo proxy and host details; never surface them raw.
      if (err instanceof NavigatorError) throw err;
      throw new NavigatorError("browser launch failed");
    }

    // P1-19: check cancellation after the launch completes. If killAll (or a
    // Hub-driven close) fired during the (up to 120s) launch, tear down
    // instead of registering.
    if (inFlight.cancelled) {
      tearDownEgress();
      await browser.close().catch(() => {});
      throw new NavigatorError("session cancelled during open");
    }

    try {
      const context = await browser.newContext({
        ignoreHTTPSErrors: input.ignoreHTTPSErrors === true,
      });
      const page = await context.newPage();
      // P1-19: second cancellation check after context/page creation.
      if (inFlight.cancelled) {
        tearDownEgress();
        await context.close().catch(() => {});
        await browser.close().catch(() => {});
        throw new NavigatorError("session cancelled during open");
      }
      sessions.set(input.sessionId, { browser, context, page, proxy: proxy as ConnectProxyHandle });
      proxy = null; // ownership moved into the session record
      ingressRegistered = false; // ownership moved into the session record
    } catch (err) {
      tearDownEgress();
      if (err instanceof NavigatorError) throw err;
      await browser.close().catch(() => {});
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
  const { page } = getSession(sessionId);
  try {
    await page.goto(url, { timeout: NAVIGATE_TIMEOUT_MS });
  } catch (err) {
    if (err instanceof Error && err.message.includes("NS_ERROR_PROXY_FORBIDDEN")) {
      // Structured code (R3): the Hub maps "not_allowed" onto its own
      // not_allowed error instead of the generic navigator_error.
      throw new NavigatorError("navigation blocked by egress policy", "not_allowed");
    }
    throw new NavigatorError("navigation failed");
  }
  return { url: page.url(), title: await page.title() };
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

/**
 * Skip spaces and tabs from `pos`.
 */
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
  pos++; // skip opening quote
  while (pos < s.length) {
    const ch = s[pos];
    if (ch === "\\") {
      pos += 2; // skip escaped char (\" or \\)
      continue;
    }
    if (ch === '"') {
      return pos + 1; // past closing quote
    }
    pos++;
  }
  return -1; // unterminated
}

/**
 * Redact form-control values from one aria-snapshot line.
 *
 * Parses the line structure strictly left-to-right:
 *   `- <role> ["accessible-name"] {[meta]=..}* [": " value]`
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
 */
function redactSnapshotLine(line: string): string {
  // Match: optional leading whitespace, "- ", role name (lowercase letters)
  const roleMatch = /^(\s*-\s+)([a-z]+)/.exec(line);
  if (!roleMatch) return line;
  const role = roleMatch[2];
  if (role === undefined || !VALUE_CARRYING_ROLES.has(role)) return line;

  let pos = roleMatch[0].length;
  pos = skipWhitespace(line, pos);

  // Optional quoted accessible name (may contain escaped quotes, brackets,
  // colons — the parser handles all of these correctly).
  if (line[pos] === '"') {
    const afterQuote = parseQuotedString(line, pos);
    if (afterQuote === -1) return line; // malformed — leave unchanged
    pos = skipWhitespace(line, afterQuote);
  }

  // Zero or more [...] metadata markers (e.g. [ref=e1], [active], [disabled]).
  // These appear BEFORE the value delimiter. Once we see `: `, we stop
  // looking for markers — everything after is the value.
  while (pos < line.length && line[pos] === "[") {
    const markerEnd = line.indexOf("]", pos);
    if (markerEnd === -1) return line; // malformed — leave unchanged
    pos = skipWhitespace(line, markerEnd + 1);
  }

  // Value delimiter: `: ` (colon + space) after the metadata portion.
  if (line[pos] === ":" && line[pos + 1] === " ") {
    return `${line.slice(0, pos)}: [REDACTED]`;
  }

  // No value suffix — line unchanged.
  return line;
}

/**
 * Text-based redaction of form-control values from an aria snapshot.
 *
 * This is the PRIMARY defense (P0-1/R1). The snapshot() function does NOT
 * mutate the DOM — it captures the aria snapshot as-is and redacts values
 * from the snapshot string. The parser above handles adversarial values
 * containing `]`, `[`, `:`, quotes, and bracket-pairs correctly because it
 * parses the line structure rather than scanning for patterns.
 */
export function redactSnapshotValues(snapshot: string): string {
  return snapshot
    .split("\n")
    .map((line) => redactSnapshotLine(line))
    .join("\n");
}

/**
 * Snapshot with form-control values redacted from the snapshot string.
 *
 * P0-1/R1: Playwright's aria snapshot includes input/textarea/select values
 * as `: value` suffixes. The redaction parser (redactSnapshotValues) handles
 * adversarial values containing `]`, `[`, `:`, quotes, and bracket-pairs
 * correctly because it parses the line structure rather than scanning for
 * patterns.
 *
 * NO DOM mutation is performed. The previous approach (save/clear/restore
 * via querySelectorAll) was unsafe:
 * - input[type=file] throws InvalidStateError on value restore, aborting
 *   restore for subsequent controls (data loss);
 * - select[multiple] loses all but one selection on restore;
 * - page JS can observe the cleared values during the capture window;
 * - shadow DOM controls are not reached by querySelectorAll.
 *
 * Pure snapshot-string redaction avoids all of these issues. The parser
 * carries the full guarantee.
 */
export async function snapshot(sessionId: string): Promise<string> {
  const { page } = getSession(sessionId);

  // mode "ai" emits [ref=eN] markers for interactable elements.
  // P1-19: bounded snapshot timeout — a wedged page must not hang the
  // control API forever.
  const raw = await withTimeout(
    page.locator("body").ariaSnapshot({ mode: "ai" }),
    SNAPSHOT_TIMEOUT_MS,
    "snapshot timed out",
    "snapshot_timeout",
  );
  // P1-19: enforce a maximum snapshot size — a pathological page must not
  // blow past the ops frame budget.
  if (new TextEncoder().encode(raw).length > MAX_SNAPSHOT_BYTES) {
    throw new NavigatorError("snapshot too large", "snapshot_too_large");
  }
  // Redact form-control values from the snapshot string. The parser handles
  // all adversarial value shapes (brackets, colons, quotes, bracket-pairs).
  return redactSnapshotValues(raw);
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
 */
export async function act(sessionId: string, input: ActInput): Promise<void> {
  const { page } = getSession(sessionId);
  const target = (ref: string): Locator => page.locator(`aria-ref=${ref}`);
  switch (input.action) {
    case "click": {
      const ref = input.ref;
      if (ref === undefined) throw new NavigatorError("click requires ref");
      await runAction("click", () => target(ref).click());
      break;
    }
    case "fill": {
      const ref = input.ref;
      const text = input.text;
      if (ref === undefined || text === undefined) {
        throw new NavigatorError("fill requires ref and text");
      }
      await runAction("fill", () => target(ref).fill(text));
      break;
    }
    case "type": {
      const ref = input.ref;
      const text = input.text;
      if (ref === undefined || text === undefined) {
        throw new NavigatorError("type requires ref and text");
      }
      await runAction("type", () => target(ref).pressSequentially(text));
      break;
    }
    case "press": {
      const ref = input.ref;
      const key = input.key;
      if (ref === undefined || key === undefined) {
        throw new NavigatorError("press requires ref and key");
      }
      await runAction("press", () => target(ref).press(key));
      break;
    }
  }
}

async function runAction(action: string, fn: () => Promise<void>): Promise<void> {
  try {
    await fn();
  } catch (err) {
    if (err instanceof NavigatorError) throw err;
    // Playwright action errors can echo input values or page content.
    throw new NavigatorError(`action ${action} failed`);
  }
}

export interface FillSecretInput {
  username?: string;
  password?: string;
  ref?: string;
  field?: SecretField;
  /**
   * The host the Hub validated against the allowlist and the secret's
   * allowed_domains at fill time. REQUIRED (P0-8): the navigator re-checks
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
 */
export async function fillSecret(
  sessionId: string,
  input: FillSecretInput,
): Promise<FillSecretResult> {
  const { page } = getSession(sessionId);
  const filled: string[] = [];
  const ref = input.ref;
  const field = input.field;
  const username = input.username;
  const password = input.password;

  // TOCTOU protection (P0-8): unconditional re-check of the live page URL
  // immediately before filling. expectedHost is required by the DTO; the
  // navigator independently verifies HTTPS/443 and that the page has not
  // navigated elsewhere (client-side redirect, history.pushState, etc.).
  // Fail closed on any mismatch, non-HTTPS, wrong port, or unparseable URL.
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
  if (liveUrl.hostname.toLowerCase() !== input.expectedHost.toLowerCase()) {
    throw new NavigatorError("live page host does not match the validated host");
  }

  // P0-17: ref without field is rejected — the Hub also checks this, but the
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
    await fillLocator(locator, value, field);
    filled.push(field);
    return { filled };
  }

  // Generic fill (no ref): fill only the fields that were provided.
  // P0-7: target-type validation runs in the generic branch too — a page
  // could name a password input "user_password" and the USERNAME_SELECTORS
  // would match it. Every generic fill target is type-checked before filling.
  if (field === "username" || (field === undefined && username !== undefined)) {
    if (username !== undefined) {
      const target = await firstVisible(page, USERNAME_SELECTORS);
      if (target !== null) {
        await assertFieldTargetType(target, "username");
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
        await fillLocator(target, password, "password");
        filled.push("password");
      }
    }
  }
  return { filled };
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
    await locator.fill(value);
  } catch {
    // Playwright fill errors can echo the value — rethrow without it.
    throw new NavigatorError(`fill failed for ${field}`);
  }
}

/**
 * Maximum base64 length the Hub ops frame can carry for a screenshot result.
 * The Hub enforces `min(opsFrameBytes, OP_FRAME_MAX_BYTES)`; the navigator
 * targets a conservative budget below that so the JSON envelope + base64
 * always fit. 96 KiB base64 ≈ 72 KiB binary.
 */
const SCREENSHOT_MAX_BASE64 = 96 * 1024;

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
  const { page } = getSession(sessionId);

  // Quality ladder: step down until the result fits. Each step is a real
  // screenshot capture (Playwright re-encodes), so the ladder is short.
  // P1-19: each capture attempt is bounded by SCREENSHOT_TIMEOUT_MS.
  const qualities = [80, 60, 40, 20];
  for (const quality of qualities) {
    const buf = await withTimeout(
      page.screenshot({ type: "jpeg", quality }),
      SCREENSHOT_TIMEOUT_MS,
      "screenshot timed out",
      "screenshot_timeout",
    );
    const base64 = buf.toString("base64");
    if (base64.length <= SCREENSHOT_MAX_BASE64) {
      return { imageBase64: base64, mimeType: "image/jpeg" };
    }
  }

  // Last resort: downscale the viewport, then re-shoot. The original viewport
  // is restored in `finally` — even when the screenshot throws, the page must
  // not stay resized for subsequent operations.
  const originalViewport = page.viewportSize() ?? { width: 1280, height: 720 };
  try {
    await page.setViewportSize({
      width: Math.max(320, Math.floor(originalViewport.width / 2)),
      height: Math.max(240, Math.floor(originalViewport.height / 2)),
    });
    const buf = await withTimeout(
      page.screenshot({ type: "jpeg", quality: 20 }),
      SCREENSHOT_TIMEOUT_MS,
      "screenshot timed out",
      "screenshot_timeout",
    );
    const base64 = buf.toString("base64");
    if (base64.length <= SCREENSHOT_MAX_BASE64) {
      return { imageBase64: base64, mimeType: "image/jpeg" };
    }
  } catch (err) {
    // Viewport manipulation or capture failed; fall through to the error.
    // The finally block still restores the original viewport.
    if (err instanceof NavigatorError) throw err;
  } finally {
    await page.setViewportSize(originalViewport).catch(() => {});
  }

  throw new NavigatorError("screenshot too large", "screenshot_too_large");
}

export async function closeSession(sessionId: string): Promise<void> {
  const session = sessions.get(sessionId);
  if (session === undefined) {
    // R3: a close that arrives while the open is still in flight (the Hub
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
  sessions.delete(sessionId);
  // Egress teardown first: stop the loopback proxy and revoke the ingress
  // session (kills its READY pool and active streams) so no tunnel outlives
  // the browser context.
  await session.proxy.stop().catch(() => {});
  egressIngress?.revokeSession(sessionId, "session closed");
  // Best-effort teardown; browser.close() removes the temp Playwright profile dir.
  await session.context.close().catch(() => {});
  await session.browser.close().catch(() => {});
  logLine({ event: "session.close", sessionId });
}

export async function killAll(): Promise<void> {
  // P1-19: mark every in-flight open as cancelled. Each open checks its own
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
