import type { Browser, BrowserContext, Locator, Page } from "playwright-core";
import type { ActAction, SecretField } from "./dto";

/**
 * Session manager around the official Camoucat npm launcher (ESM-only, driven
 * directly under Bun — no Python sidecar, no Node child).
 *
 * One browser launch per session: the proxy is a launch-level option, not a
 * per-context one, so a session's identity and egress path are fixed for its
 * whole lifetime.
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

interface CamoucatLaunchOptions {
  headless?: boolean;
  proxy?: { server: string };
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
  constructor(message: string) {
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
}

const sessions = new Map<string, Session>();
/** In-flight openSession calls by sessionId — guards the check-then-act race. */
const openingSessions = new Set<string>();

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
  proxyUrl: string;
  ignoreHTTPSErrors?: boolean;
}

export async function openSession(input: OpenSessionInput): Promise<void> {
  // Guard the check-then-act race: two concurrent openSession calls for the
  // same sessionId must not both pass the `sessions.has` check and leak the
  // first browser. The in-flight set closes the window between the check and
  // the `sessions.set` at the end of the launch.
  if (sessions.has(input.sessionId) || openingSessions.has(input.sessionId)) {
    throw new NavigatorError("duplicate session");
  }
  openingSessions.add(input.sessionId);
  try {
    let browser: Browser;
    try {
      // geoip is explicitly false: auto-geoip would CONNECT to ip-echo services
      // through the proxy and fail on the egress allowlist.
      browser = await Camoucat({
        headless: true,
        proxy: { server: input.proxyUrl },
        geoip: false,
        block_webrtc: true,
        i_know_what_im_doing: true,
      });
    } catch {
      // Launch errors can echo proxy and host details; never surface them raw.
      throw new NavigatorError("browser launch failed");
    }
    try {
      const context = await browser.newContext({
        ignoreHTTPSErrors: input.ignoreHTTPSErrors === true,
      });
      const page = await context.newPage();
      sessions.set(input.sessionId, { browser, context, page });
    } catch {
      await browser.close().catch(() => {});
      throw new NavigatorError("session setup failed");
    }
    logLine({ event: "session.open", sessionId: input.sessionId });
  } finally {
    openingSessions.delete(input.sessionId);
  }
}

export interface NavigateResult {
  url: string;
  title: string;
}

export async function navigate(sessionId: string, url: string): Promise<NavigateResult> {
  const { page } = getSession(sessionId);
  try {
    await page.goto(url, { timeout: 30000 });
  } catch (err) {
    if (err instanceof Error && err.message.includes("NS_ERROR_PROXY_FORBIDDEN")) {
      throw new NavigatorError("navigation blocked by egress policy");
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

export async function snapshot(sessionId: string): Promise<string> {
  const { page } = getSession(sessionId);
  // mode "ai" is required: it emits [ref=eN] markers for interactable elements,
  // which the aria-ref selector engine resolves against the last snapshot taken
  // on the page (the default mode emits no refs at all). Aria snapshots carry
  // roles and accessible names, never input values.
  return await page.locator("body").ariaSnapshot({ mode: "ai" });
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
   * allowed_domains at fill time. The navigator re-checks the live page URL
   * against this host immediately before filling (TOCTOU protection): a
   * client-side redirect or history manipulation between the Hub's check and
   * the fill must not bypass the policy.
   */
  expectedHost?: string;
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

  // TOCTOU protection: re-check the live page URL host immediately before
  // filling. The Hub validated expectedHost against the allowlist and the
  // secret's allowed_domains; the navigator independently verifies the page
  // has not navigated elsewhere (client-side redirect, history.pushState,
  // etc.) since that check. Fail closed on any mismatch or non-HTTPS URL.
  if (input.expectedHost !== undefined) {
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
    if (liveUrl.hostname !== input.expectedHost) {
      throw new NavigatorError("live page host does not match the validated host");
    }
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

  // Generic fill (no ref/field): fill only the fields that were provided.
  // When only `field` is given without `ref`, fill just that field generically.
  if (field === "username" || (field === undefined && username !== undefined)) {
    if (username !== undefined) {
      const target = await firstVisible(page, USERNAME_SELECTORS);
      if (target !== null) {
        await fillLocator(target, username, "username");
        filled.push("username");
      }
    }
  }
  if (field === "password" || (field === undefined && password !== undefined)) {
    if (password !== undefined) {
      const target = await firstVisible(page, PASSWORD_SELECTORS);
      if (target !== null) {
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
 * PNG screenshots of real pages routinely exceed the 128 KiB wire cap; JPEG
 * at moderate quality is 5-10x smaller and visually adequate for agent
 * consumption. Returns the smallest attempt that fits, or throws if even the
 * lowest quality cannot fit (the Hub maps this to screenshot_too_large).
 */
export async function screenshot(sessionId: string): Promise<ScreenshotResult> {
  const { page } = getSession(sessionId);

  // Quality ladder: step down until the result fits. Each step is a real
  // screenshot capture (Playwright re-encodes), so the ladder is short.
  const qualities = [80, 60, 40, 20];
  for (const quality of qualities) {
    const buf = await page.screenshot({ type: "jpeg", quality });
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
    const buf = await page.screenshot({ type: "jpeg", quality: 20 });
    const base64 = buf.toString("base64");
    if (base64.length <= SCREENSHOT_MAX_BASE64) {
      return { imageBase64: base64, mimeType: "image/jpeg" };
    }
  } catch {
    // Viewport manipulation or capture failed; fall through to the error.
    // The finally block still restores the original viewport.
  } finally {
    await page.setViewportSize(originalViewport).catch(() => {});
  }

  throw new NavigatorError("screenshot too large");
}

export async function closeSession(sessionId: string): Promise<void> {
  const session = sessions.get(sessionId);
  if (session === undefined) throw new UnknownSessionError();
  sessions.delete(sessionId);
  // Best-effort teardown; browser.close() removes the temp Playwright profile dir.
  await session.context.close().catch(() => {});
  await session.browser.close().catch(() => {});
  logLine({ event: "session.close", sessionId });
}

export async function killAll(): Promise<void> {
  for (const sessionId of [...sessions.keys()]) {
    await closeSession(sessionId).catch(() => {});
  }
}
