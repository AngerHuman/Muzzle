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
  if (sessions.has(input.sessionId)) {
    throw new NavigatorError("duplicate session");
  }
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

const PASSWORD_SELECTORS = ['input[type="password"]', 'input[autocomplete="current-password"]'];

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

  if (ref !== undefined && field !== undefined) {
    const value = field === "username" ? username : password;
    if (value === undefined) {
      throw new NavigatorError(`no ${field} value provided`);
    }
    await fillLocator(page.locator(`aria-ref=${ref}`), value, field);
    filled.push(field);
    return { filled };
  }

  if (username !== undefined) {
    const target = await firstVisible(page, USERNAME_SELECTORS);
    if (target !== null) {
      await fillLocator(target, username, "username");
      filled.push("username");
    }
  }
  if (password !== undefined) {
    const target = await firstVisible(page, PASSWORD_SELECTORS);
    if (target !== null) {
      await fillLocator(target, password, "password");
      filled.push("password");
    }
  }
  return { filled };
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

export async function screenshot(sessionId: string): Promise<string> {
  const { page } = getSession(sessionId);
  const buf = await page.screenshot({ type: "png" });
  return buf.toString("base64");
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
