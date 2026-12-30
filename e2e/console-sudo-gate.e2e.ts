import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { E2E_API_PORT } from "@muzzle/protocol/vocabulary";
import { type Browser, type BrowserContext, chromium, type Page } from "playwright-core";

/**
 * Console Sudo gate browser smoke — F84 / ticket items 3, 4, 5, 6, 9.
 *
 * Drives the PRODUCTION console (the bundle the muzzle-smoke image serves)
 * in headless Chromium via playwright-core (pinned 1.62.0, the same version
 * the navigator workspace uses). This is deliberately NOT e2e/browser.e2e.ts:
 * that suite tests the navigator egress product and needs the ~2.5 GB Camoucat
 * cache on a self-hosted runner; the Hub admin console only needs a stock
 * Chromium, so this smoke runs on plain GitHub-hosted ubuntu-latest in
 * .github/workflows/docker-smoke.yml.
 *
 * Run explicitly: `bun run test:e2e:console` (the `.e2e.ts` suffix keeps it
 * out of the default unit suite). Requires a running server that serves the
 * production console bundle:
 *
 * - MUZZLE_CONSOLE_URL    base URL of the console (default: the shared
 *                         E2E_API_PORT on 127.0.0.1)
 * - MUZZLE_WEB_PASSWORD   gateway password used to mint a pairing code through
 *                         POST /api/auth/pair, exactly like `bun run pair`
 *                         (default "smoke-test", the docker-smoke value)
 * - MUZZLE_WEB_USERNAME   gateway username for the pairing mint (default "operator")
 * - MUZZLE_SCREENSHOT_DIR where PNG artifacts go (default e2e/.console-screenshots)
 *
 * The scenario uses the real login form (pairing code redeemed in the browser,
 * HttpOnly session cookie), builds a bun-linux-x64 exclave through the Build
 * dialog, opens its detail dialog and drives the production SudoGateSection
 * under AdminLiveProvider: semantic a11y assertions, toggle ON, persistence
 * across a reload, toggle OFF through the ConfirmDialog. Every visible <svg>
 * glyph on the pages touched is audited for non-zero geometry and non-empty
 * SVG primitives (item 3: deterministic DOM/geometry assertions plus PNG
 * artifacts, no font-dependent pixel-diff goldens). Any uncaught pageerror
 * fails the suite.
 */

const CONSOLE_URL = (process.env.MUZZLE_CONSOLE_URL ?? `http://127.0.0.1:${E2E_API_PORT}`).replace(
  /\/+$/,
  "",
);
const WEB_PASSWORD = process.env.MUZZLE_WEB_PASSWORD ?? "smoke-test";
const WEB_USERNAME = process.env.MUZZLE_WEB_USERNAME ?? "operator";
const SCREENSHOT_DIR =
  process.env.MUZZLE_SCREENSHOT_DIR ?? join(import.meta.dir, ".console-screenshots");

/** Generous waits for the in-container exclave compile and server-confirmed mutations. */
const BUILD_TIMEOUT_MS = 120_000;
const MUTATION_TIMEOUT_MS = 30_000;
const PAGE_TIMEOUT_MS = 30_000;

const SVG_PRIMITIVES = "path, circle, rect, line, polyline, polygon, ellipse";

let browser: Browser;
let context: BrowserContext;
let page: Page;
/** Uncaught page errors collected from the very first navigation on. */
const pageErrors: string[] = [];
/** The exclave this run builds; unique so repeated runs never collide on the name. */
const exclaveName = `smoke-gate-${crypto.randomUUID().slice(0, 8)}`;

/** Mints a single-use pairing code exactly like `bun run pair` (HTTP Basic). */
async function mintPairingCode(): Promise<string> {
  const authorization = `Basic ${Buffer.from(`${WEB_USERNAME}:${WEB_PASSWORD}`).toString("base64")}`;
  const response = await fetch(`${CONSOLE_URL}/api/auth/pair`, {
    method: "POST",
    headers: { authorization },
  });
  expect(response.status).toBe(200);
  const body = (await response.json()) as { code?: string };
  if (!body.code || !/^\d{6}$/.test(body.code)) {
    throw new Error("POST /api/auth/pair returned no six-digit code");
  }
  return body.code;
}

interface GlyphAudit {
  total: number;
  checked: number;
  bad: string[];
}

/**
 * Audits every <svg> that is not inside a display:none subtree: non-zero
 * bounding box and at least one SVG primitive child. A glyph that lost its
 * shapes renders as an empty but still-sized <svg> (caught by the primitive
 * count); a glyph broken by CSS renders zero-size (caught by the box check).
 */
async function auditGlyphs(target: Page): Promise<GlyphAudit> {
  return target.evaluate((primitivesSelector) => {
    const hiddenByDisplay = (el: Element): boolean => {
      for (
        let node: Element | null = el;
        node && node !== document.documentElement;
        node = node.parentElement
      ) {
        if (getComputedStyle(node).display === "none") return true;
      }
      return false;
    };
    const svgs = Array.from(document.querySelectorAll("svg"));
    const bad: string[] = [];
    let checked = 0;
    for (const svg of svgs) {
      if (hiddenByDisplay(svg)) continue;
      checked += 1;
      const rect = svg.getBoundingClientRect();
      const primitives = svg.querySelectorAll(primitivesSelector).length;
      if (!(rect.width > 0 && rect.height > 0) || primitives === 0) {
        bad.push(
          `svg.${svg.getAttribute("class") ?? "(no-class)"} ` +
            `${Math.round(rect.width)}x${Math.round(rect.height)} primitives=${primitives}`,
        );
      }
    }
    return { total: svgs.length, checked, bad };
  }, SVG_PRIMITIVES);
}

/**
 * Fails unless every rendered glyph is geometrically non-empty. One re-check
 * after a short settle absorbs transient layout frames (toast enter
 * animations) without weakening the assertion.
 */
async function expectGlyphsHealthy(target: Page, label: string): Promise<void> {
  let audit = await auditGlyphs(target);
  if (audit.bad.length > 0) {
    await target.waitForTimeout(400);
    audit = await auditGlyphs(target);
  }
  expect(audit.bad.map((entry) => `[${label}] ${entry}`)).toEqual([]);
  expect(audit.checked).toBeGreaterThan(0);
}

/** Asserts one key glyph (by container selector) exists, is sized, and has shapes. */
async function expectKeyGlyph(target: Page, selector: string, label: string): Promise<void> {
  const info = await target.evaluate(
    ({ sel, primitivesSelector }) => {
      const svg = document.querySelector(sel);
      if (!svg) return null;
      const rect = svg.getBoundingClientRect();
      return {
        width: rect.width,
        height: rect.height,
        primitives: svg.querySelectorAll(primitivesSelector).length,
      };
    },
    { sel: selector, primitivesSelector: SVG_PRIMITIVES },
  );
  if (info === null) throw new Error(`key glyph ${label} (${selector}) is missing from the page`);
  if (!(info.width > 0 && info.height > 0 && info.primitives > 0)) {
    throw new Error(`key glyph ${label} (${selector}) is broken: ${JSON.stringify(info)}`);
  }
}

async function shot(name: string): Promise<void> {
  await page.screenshot({ path: join(SCREENSHOT_DIR, name), fullPage: true });
}

/** The switch's server-confirmed state, read from the DOM attribute. */
async function switchChecked(): Promise<string | null> {
  return page.getByRole("switch", { name: "Allow sudo" }).getAttribute("aria-checked");
}

async function waitForSwitchChecked(expected: "true" | "false"): Promise<void> {
  await page.waitForFunction(
    (value) => document.querySelector('[role="switch"]')?.getAttribute("aria-checked") === value,
    expected,
    { timeout: MUTATION_TIMEOUT_MS },
  );
}

/** Opens the detail dialog for this run's exclave and waits for the Sudo gate section. */
async function openSudoGateDialog(): Promise<void> {
  const row = page.locator("button.row-activate", { hasText: exclaveName });
  await row.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });
  await row.click();
  await page.locator('section[aria-labelledby="sudo-gate-heading"]').waitFor({
    state: "visible",
    timeout: PAGE_TIMEOUT_MS,
  });
}

beforeAll(async () => {
  rmSync(SCREENSHOT_DIR, { recursive: true, force: true });
  mkdirSync(SCREENSHOT_DIR, { recursive: true });

  try {
    browser = await chromium.launch({ headless: true });
  } catch (error) {
    throw new Error(
      "could not launch headless Chromium via playwright-core; install it first with " +
        "`bunx playwright-core install chromium --with-deps`. " +
        `${error instanceof Error ? error.message : String(error)}`,
    );
  }
  context = await browser.newContext({
    viewport: { width: 1280, height: 800 },
    acceptDownloads: true,
  });
  page = await context.newPage();
  page.on("pageerror", (error) => pageErrors.push(String(error)));
});

afterAll(async () => {
  await context?.close().catch(() => {});
  await browser?.close().catch(() => {});
});

describe("console Sudo gate browser smoke (production bundle, headless Chromium)", () => {
  test(
    "the login page renders with intact glyphs",
    async () => {
      await page.goto(CONSOLE_URL, { waitUntil: "domcontentloaded" });
      await page.getByRole("heading", { name: "Sign in with a pairing code" }).waitFor({
        state: "visible",
        timeout: PAGE_TIMEOUT_MS,
      });
      // Key glyphs on the login page: the lock card icon and the
      // shield/key/server feature icons.
      await expectKeyGlyph(page, ".login-card__icon svg", "login lock");
      const featureIcons = await page.locator(".feature__icon svg").count();
      expect(featureIcons).toBeGreaterThanOrEqual(3);
      await expectGlyphsHealthy(page, "login page");
    },
    PAGE_TIMEOUT_MS,
  );

  test(
    "signs in through the real pairing-code form",
    async () => {
      const code = await mintPairingCode();
      await page.getByLabel("Six-digit pairing code").fill(code);
      await page.getByRole("button", { name: "Sign in" }).click();
      await page.waitForURL("**/exclaves", { timeout: PAGE_TIMEOUT_MS });
      await page.getByRole("heading", { name: "Exclaves", exact: true }).waitFor({
        state: "visible",
        timeout: PAGE_TIMEOUT_MS,
      });
    },
    PAGE_TIMEOUT_MS,
  );

  test(
    "the exclaves page passes the page-level glyph integrity check",
    async () => {
      // Key glyphs: the shield/terminal/lock stat cards.
      const statIcons = await page.locator(".stats-grid svg").count();
      expect(statIcons).toBeGreaterThanOrEqual(3);
      await expectGlyphsHealthy(page, "exclaves page");
      await shot("console-exclaves-glyphs.png");
    },
    PAGE_TIMEOUT_MS,
  );

  test(
    "builds a bun-linux-x64 exclave through the Build dialog",
    async () => {
      await page.getByRole("button", { name: "Build exclave" }).first().click();
      const dialog = page.getByRole("dialog");
      await dialog.getByRole("heading", { name: "Build a new exclave" }).waitFor({
        state: "visible",
        timeout: PAGE_TIMEOUT_MS,
      });

      const url = new URL(CONSOLE_URL);
      await dialog.locator("#exclave-name").fill(exclaveName);
      await dialog.locator("#server-url").fill(url.origin);
      await dialog.locator("#server-port").fill(url.port || "8081");
      await dialog.locator("#build-target").selectOption("bun-linux-x64");
      await dialog.getByRole("button", { name: "Build exclave" }).click();

      // The server compiles the artifact inside the container; the dialog
      // switches to the success phase when the build answer lands.
      await dialog.getByText("Artifact ready").waitFor({
        state: "visible",
        timeout: BUILD_TIMEOUT_MS,
      });
      await dialog.getByRole("button", { name: "Done" }).click();
      await page.locator("button.row-activate", { hasText: exclaveName }).waitFor({
        state: "visible",
        timeout: PAGE_TIMEOUT_MS,
      });
    },
    BUILD_TIMEOUT_MS + PAGE_TIMEOUT_MS,
  );

  test(
    "the detail dialog shows the Sudo gate off with correct semantics",
    async () => {
      await openSudoGateDialog();

      const section = page.locator('section[aria-labelledby="sudo-gate-heading"]');
      expect(await section.isVisible()).toBe(true);

      const toggle = page.getByRole("switch", { name: "Allow sudo" });
      expect(await toggle.isVisible()).toBe(true);
      expect(await toggle.getAttribute("aria-checked")).toBe("false");
      expect(await toggle.isEnabled()).toBe(true);

      expect(await page.getByRole("button", { name: "Refresh posture" }).isVisible()).toBe(true);
      // Gate off: no Revoke & Kill anywhere (its ConfirmDialog stays unmounted).
      expect(await page.getByRole("button", { name: "Revoke & Kill" }).count()).toBe(0);

      // Key glyphs inside the dialog: the refresh icon button and the token lock.
      await expectKeyGlyph(page, 'button[aria-label="Refresh posture"] svg', "refresh posture");
      await expectKeyGlyph(page, ".token-badge svg", "token lock");
      await expectGlyphsHealthy(page, "exclave detail dialog");
      await shot("sudo-gate-off.png");
    },
    PAGE_TIMEOUT_MS,
  );

  test(
    "turns the gate on, and the ON state survives a reload",
    async () => {
      await page.getByRole("switch", { name: "Allow sudo" }).click();
      await waitForSwitchChecked("true");
      // Gate on: Revoke & Kill appears.
      await page.getByRole("button", { name: "Revoke & Kill" }).waitFor({
        state: "visible",
        timeout: MUTATION_TIMEOUT_MS,
      });
      await shot("sudo-gate-on.png");

      // Persistence: reload re-authenticates from the session cookie and the
      // gate state comes back from SQLite through the live snapshot.
      await page.reload({ waitUntil: "domcontentloaded" });
      await openSudoGateDialog();
      expect(await switchChecked()).toBe("true");
    },
    PAGE_TIMEOUT_MS + MUTATION_TIMEOUT_MS,
  );

  test(
    "turns the gate off through the ConfirmDialog",
    async () => {
      await page.getByRole("switch", { name: "Allow sudo" }).click();

      const confirm = page.getByRole("alertdialog");
      await confirm.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });
      await confirm.getByRole("heading", { name: "Turn off sudo?" }).waitFor({
        state: "visible",
        timeout: PAGE_TIMEOUT_MS,
      });
      await shot("sudo-gate-confirm.png");

      await confirm.getByRole("button", { name: "Turn off sudo" }).click();
      await confirm.waitFor({ state: "hidden", timeout: MUTATION_TIMEOUT_MS });
      await waitForSwitchChecked("false");
      expect(await page.getByRole("button", { name: "Revoke & Kill" }).count()).toBe(0);
    },
    PAGE_TIMEOUT_MS + MUTATION_TIMEOUT_MS,
  );

  test("no uncaught page errors occurred during the whole scenario", () => {
    expect(pageErrors).toEqual([]);
  });
});
