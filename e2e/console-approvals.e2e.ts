import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { cpSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import type { ApprovalsListResponse, SecretRecord } from "@muzzle/protocol/admin";
import { type Browser, type BrowserContext, chromium, type Page } from "playwright-core";
import { McpProcess } from "./helpers/mcp";
import { type BuiltExclave, E2eServer } from "./helpers/server";

/**
 * Console approvals browser smoke — 0.10.0 PR 4.
 *
 * Drives the PRODUCTION console bundle in headless Chromium against an
 * ISOLATED Hub (e2e/helpers/server.ts: temp DB, random port, real build
 * endpoint), so it never touches a development or production server. The
 * suite builds the web bundle when `web/dist` is missing, copies it into the
 * isolated server's static directory, and signs in through the real
 * pairing-code form.
 *
 * The approval itself is created by a real compiled exclave client (MCP over
 * stdio, the same harness e2e/sudo.e2e.ts uses): a `get_plain_secret` call
 * against a `requireApproval` secret makes the Hub create a `waiting_human`
 * operation, which the console must show live — toast, sidebar badge, queue
 * row, detail dialog, approve/deny with a note. API edge cases (401, the
 * cookie-CSRF guard, the 409 decide race) are asserted from the test process.
 *
 * Run explicitly: `bun run test:e2e:console`. Env overrides:
 * - MUZZLE_SCREENSHOT_DIR  where PNG artifacts go (default
 *   e2e/.console-screenshots/approvals)
 */

const REPO_ROOT = join(import.meta.dir, "..");
const WEB_DIST = join(REPO_ROOT, "web", "dist");
const SCREENSHOT_DIR = join(
  process.env.MUZZLE_SCREENSHOT_DIR ?? join(import.meta.dir, ".console-screenshots"),
  "approvals",
);

const SETUP_TIMEOUT_MS = 240_000;
const TEST_TIMEOUT_MS = 60_000;
const PAGE_TIMEOUT_MS = 30_000;
const APPROVAL_TIMEOUT_MS = 20_000;

const SECRET_KEY = "e2e_approval_secret";
const SECRET_VALUE = "e2e-gated-plaintext-value";

let server: E2eServer;
let built: BuiltExclave;
let client: McpProcess;
let browser: Browser;
let context: BrowserContext;
let page: Page;
/** Uncaught page errors collected from the very first navigation on. */
const pageErrors: string[] = [];
/** The operation ids this run created, in creation order. */
const operationIds: string[] = [];

/** Mints a single-use pairing code exactly like `bun run pair` (HTTP Basic). */
async function mintPairingCode(): Promise<string> {
  const authorization = `Basic ${Buffer.from(`operator:${server.password}`).toString("base64")}`;
  const response = await fetch(`${server.baseUrl}/api/auth/pair`, {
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

/** The waiting_human queue as the Hub reports it (admin Bearer auth). */
async function waitingApprovals(): Promise<ApprovalsListResponse["approvals"]> {
  const response = await server.api("/api/approvals?status=waiting_human");
  expect(response.status).toBe(200);
  const body = (await response.json()) as ApprovalsListResponse;
  return body.approvals;
}

/** Polls the queue until `predicate` holds; returns the matching rows. */
async function waitForApprovals(
  predicate: (approvals: ApprovalsListResponse["approvals"]) => boolean,
  label: string,
): Promise<ApprovalsListResponse["approvals"]> {
  const deadline = Date.now() + APPROVAL_TIMEOUT_MS;
  while (Date.now() < deadline) {
    const approvals = await waitingApprovals();
    if (predicate(approvals)) return approvals;
    await Bun.sleep(100);
  }
  throw new Error(
    `timed out waiting for ${label}; queue: ${JSON.stringify(await waitingApprovals())}`,
  );
}

/**
 * Asks the exclave client for the gated secret WITHOUT awaiting: the Hub
 * creates the operation at request time, and the tool then holds its ~5 s
 * inline wait. The caller asserts the live console while the wait runs and
 * awaits `settled` afterwards.
 */
function requestGatedSecret(): { settled: Promise<string> } {
  const settled = client
    .callTool("get_plain_secret", { key: SECRET_KEY })
    .catch((error: unknown) => String(error));
  return { settled };
}

async function shot(name: string): Promise<void> {
  await page.screenshot({ path: join(SCREENSHOT_DIR, name), fullPage: true });
}

/** Navigates through the sidebar, the way an operator does. */
async function navigate(path: string): Promise<void> {
  // A leftover modal would intercept the sidebar click; close it first.
  if ((await page.locator('[role="dialog"]').count()) > 0) {
    await page.keyboard.press("Escape");
    await page.locator('[role="dialog"]').waitFor({ state: "hidden", timeout: PAGE_TIMEOUT_MS });
  }
  await page.locator(`.sidebar__nav a[href="${path}"]`).click();
  await page.waitForURL(`**${path}`, { timeout: PAGE_TIMEOUT_MS });
}

beforeAll(async () => {
  rmSync(SCREENSHOT_DIR, { recursive: true, force: true });
  mkdirSync(SCREENSHOT_DIR, { recursive: true });

  // The production bundle the isolated Hub serves. Always rebuilt: a stale
  // `web/dist` from an earlier run would test yesterday's console (PR 4
  // review). The build takes about a second; `web/dist` is gitignored.
  const build = Bun.spawnSync([process.execPath, "run", "build:web"], {
    cwd: REPO_ROOT,
    stdout: "pipe",
    stderr: "pipe",
  });
  if (build.exitCode !== 0) {
    throw new Error(`web build failed: ${build.stderr.toString()}`);
  }

  server = await E2eServer.start();
  // Static files resolve per request, so copying after the start is enough.
  cpSync(WEB_DIST, join(server.dir, "static"), { recursive: true });

  await server.createSecret({
    key: SECRET_KEY,
    value: SECRET_VALUE,
    modes: { plain: true, inject: false, browser: false },
    requireApproval: true,
  });

  built = await server.buildExclave("approvals");
  // 0.10.10: the spawned binary enrolls on first run and writes its identity
  // into its runtime dir — keep that inside the e2e temp dir, not the real $HOME.
  client = new McpProcess(built.binaryPath, {
    MUZZLE_RUNTIME_DIR: join(server.dir, "runtime"),
  });
  await client.initialize();
  await server.waitForConnected(built.exclaveId);

  try {
    browser = await chromium.launch({ headless: true });
  } catch (error) {
    throw new Error(
      "could not launch headless Chromium via playwright-core; install it first with " +
        "`bunx playwright-core install chromium --with-deps`. " +
        `${error instanceof Error ? error.message : String(error)}`,
    );
  }
  context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  page = await context.newPage();
  page.on("pageerror", (error) => pageErrors.push(String(error)));
}, SETUP_TIMEOUT_MS);

afterAll(async () => {
  await client?.stop().catch(() => {});
  await context?.close().catch(() => {});
  await browser?.close().catch(() => {});
  await server?.dispose().catch(() => {});
}, SETUP_TIMEOUT_MS);

describe("console approvals browser smoke (production bundle, isolated Hub)", () => {
  test(
    "signs in through the real pairing-code form",
    async () => {
      await page.goto(server.baseUrl, { waitUntil: "domcontentloaded" });
      await page.getByRole("heading", { name: "Sign in with a pairing code" }).waitFor({
        state: "visible",
        timeout: PAGE_TIMEOUT_MS,
      });

      const code = await mintPairingCode();
      await page.getByLabel("Six-digit pairing code").fill(code);
      await page.getByRole("button", { name: "Sign in" }).click();
      await page.waitForURL("**/exclaves", { timeout: PAGE_TIMEOUT_MS });
      await page.getByRole("heading", { name: "Exclaves", exact: true }).waitFor({
        state: "visible",
        timeout: PAGE_TIMEOUT_MS,
      });
    },
    TEST_TIMEOUT_MS,
  );

  test(
    "a gated secret request raises the live toast and the sidebar badge",
    async () => {
      const { settled } = requestGatedSecret();

      // The Hub creates the operation at request time; the console learns it
      // over the admin socket while the client holds its inline wait. The
      // toast auto-dismisses after ~4 s, so the queue poll and the toast wait
      // run CONCURRENTLY — under load a sequential poll could eat the window
      // (PR 4 review).
      const toast = page.locator(".toast--info", { hasText: "Approval requested" });
      const [approvals] = await Promise.all([
        waitForApprovals((rows) => rows.length === 1, "the first waiting_human operation"),
        toast.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS }),
      ]);
      operationIds.push(approvals[0]?.operationId ?? "");
      expect(approvals[0]?.kind).toBe("secret.plain");
      expect(approvals[0]?.requiresApproval).toBe(true);

      // One read of the toast carries the key and the Review action.
      const toastText = await toast.textContent();
      expect(toastText).toContain(SECRET_KEY);
      expect(toastText).toContain("Review");

      const badge = page.locator(".nav-item__badge");
      await badge.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });
      expect(await badge.textContent()).toBe("1");
      await shot("approvals-toast-badge.png");

      // The client's inline wait ends with a structured waiting_human answer.
      const result = await settled;
      expect(result).toContain("waiting_human");
    },
    TEST_TIMEOUT_MS,
  );

  test(
    "the queue lists the pending row with kind, exclave, countdown and status",
    async () => {
      await navigate("/approvals");
      await page.getByRole("heading", { name: "Approvals", exact: true }).waitFor({
        state: "visible",
        timeout: PAGE_TIMEOUT_MS,
      });

      const row = page.locator("tbody tr", { hasText: SECRET_KEY });
      await row.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });
      const text = await row.textContent();
      expect(text).toContain("Secret plain");
      expect(text).toContain(built.name);
      expect(text).toContain("waiting_human");
      // A live m:ss countdown, not a raw ISO timestamp.
      expect(text).toMatch(/\d+:\d{2}/);
      await shot("approvals-pending.png");
    },
    TEST_TIMEOUT_MS,
  );

  test(
    "the detail dialog shows sanitized details and approves with a note",
    async () => {
      await page.locator("tbody tr", { hasText: SECRET_KEY }).click();
      const dialog = page.getByRole("dialog");
      await dialog.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });
      // The shell renders before the detail read lands; wait for loaded
      // content (the note field mounts with the snapshot), not just the shell.
      await dialog
        .locator("#approval-note")
        .waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });

      const text = await dialog.textContent();
      // Sanitized metadata only: the key and mode, never the value.
      expect(text).toContain(SECRET_KEY);
      expect(text).toContain("waiting_human");
      expect(text).not.toContain(SECRET_VALUE);

      await dialog.locator("#approval-note").fill("Approved in the console e2e.");
      await dialog.getByRole("button", { name: "Approve" }).click();
      await dialog.waitFor({ state: "hidden", timeout: PAGE_TIMEOUT_MS });

      // The decision is confirmed with a toast and the row leaves Pending.
      await page.locator(".toast--success", { hasText: "Operation approved" }).waitFor({
        state: "visible",
        timeout: PAGE_TIMEOUT_MS,
      });
      await page.getByText("No pending approvals").waitFor({
        state: "visible",
        timeout: PAGE_TIMEOUT_MS,
      });

      // History holds the decided row (ready: approved, awaiting the claim).
      await page.locator(".filter-chip", { hasText: "History" }).click();
      const historyRow = page.locator("tbody tr", { hasText: SECRET_KEY });
      await historyRow.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });
      expect(await historyRow.textContent()).toContain("ready");
      await shot("approvals-history-ready.png");
    },
    TEST_TIMEOUT_MS,
  );

  test(
    "the decide API enforces 401, the cookie-CSRF guard and the 409 race",
    async () => {
      const operationId = operationIds[0];
      expect(operationId).toBeTruthy();
      const decideBody = JSON.stringify({ decision: "approve" });

      // 401: no credentials at all.
      const anonymous = await fetch(`${server.baseUrl}/api/approvals/${operationId}/decide`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: decideBody,
      });
      expect(anonymous.status).toBe(401);

      // CSRF: a valid session cookie with a cross-site Origin is refused.
      const code = await mintPairingCode();
      // A real browser sends Origin on the redeem POST; the strict guard
      // (0.10.5) requires the non-empty same-origin one.
      const redeemed = await fetch(`${server.baseUrl}/api/auth/pair/redeem`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: server.baseUrl },
        body: JSON.stringify({ code }),
      });
      expect(redeemed.status).toBe(200);
      const cookie = redeemed.headers.get("set-cookie") ?? "";
      expect(cookie).not.toBe("");
      const crossSite = await fetch(`${server.baseUrl}/api/approvals/${operationId}/decide`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          cookie,
          origin: "https://evil.example",
        },
        body: decideBody,
      });
      expect(crossSite.status).toBe(403);

      // 409: the operation already left waiting_human (approved in the UI).
      const raced = await server.api(`/api/approvals/${operationId}/decide`, {
        method: "POST",
        body: decideBody,
      });
      expect(raced.status).toBe(409);
      const body = (await raced.json()) as { code?: string };
      expect(body.code).toBe("operation_conflict");
    },
    TEST_TIMEOUT_MS,
  );

  test(
    "a second request can be denied from the queue with a note",
    async () => {
      const firstId = operationIds[0];
      const { settled } = requestGatedSecret();
      const approvals = await waitForApprovals(
        (rows) => rows.some((row) => row.operationId !== firstId),
        "the second waiting_human operation",
      );
      const second = approvals.find((row) => row.operationId !== firstId);
      operationIds.push(second?.operationId ?? "");

      // Let the client's inline wait finish first (it answers waiting_human),
      // so the deny below is asserted purely through the console.
      const result = await settled;
      expect(result).toContain("waiting_human");

      await navigate("/approvals");
      // The tab state survives a same-route navigation: pick Pending
      // explicitly so the row under the cursor is the new waiting one.
      await page.locator(".filter-chip", { hasText: "Pending" }).click();
      const row = page.locator("tbody tr", { hasText: SECRET_KEY });
      await row.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });
      // Open through the row's real Review button (keyboard/AT path), not
      // only the pointer row activation.
      await row.getByRole("button", { name: /Review operation/ }).click();

      const dialog = page.getByRole("dialog");
      await dialog.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });
      await dialog.locator("#approval-note").fill("Denied in the console e2e.");
      await dialog.getByRole("button", { name: "Deny" }).click();
      await dialog.waitFor({ state: "hidden", timeout: PAGE_TIMEOUT_MS });

      await page.locator(".toast--success", { hasText: "Operation denied" }).waitFor({
        state: "visible",
        timeout: PAGE_TIMEOUT_MS,
      });

      await page.locator(".filter-chip", { hasText: "History" }).click();
      const historyRow = page.locator("tbody tr", { hasText: SECRET_KEY }).first();
      await historyRow.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });
      expect(await historyRow.textContent()).toContain("denied");
      await shot("approvals-history-denied.png");
    },
    TEST_TIMEOUT_MS,
  );

  test(
    "the sudo policy selector opens approve and persists it",
    async () => {
      await navigate("/exclaves");
      const row = page.locator("button.row-activate", { hasText: built.name });
      await row.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });
      await row.click();

      const section = page.locator('section[aria-labelledby="sudo-gate-heading"]');
      await section.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });

      const select = section.locator("#sudo-policy");
      await select.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });
      // Lease stays disabled: admitted by the wire, unsupported server-side.
      expect(await select.locator('option[value="lease"]').isDisabled()).toBe(true);
      expect(await select.locator('option[value="approve"]').isDisabled()).toBe(false);

      await select.selectOption("approve");
      // The server confirms through the record; the section re-renders.
      await page.waitForFunction(
        () => document.querySelector<HTMLSelectElement>("#sudo-policy")?.value === "approve",
        undefined,
        { timeout: PAGE_TIMEOUT_MS },
      );

      const record = await server.exclave(built.exclaveId);
      expect(record.sudo?.policy).toBe("approve");
      await shot("approvals-sudo-policy.png");
      await page.keyboard.press("Escape");
    },
    TEST_TIMEOUT_MS,
  );

  test(
    "the secret dialog shows and edits the requireApproval state",
    async () => {
      await navigate("/secrets");
      const edit = page.locator(`button[aria-label="Edit ${SECRET_KEY}"]`);
      await edit.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });
      await edit.click();

      const dialog = page.getByRole("dialog");
      await dialog.waitFor({ state: "visible", timeout: PAGE_TIMEOUT_MS });
      const toggle = dialog.locator("#secret-require-approval");
      // Wait for the HYDRATED state, not just visibility: the dialog
      // initializes the toggle from the record on its first render, and this
      // wait makes the assertion deterministic even if a slower build ever
      // reintroduces a post-mount sync (PR 4 CI fix).
      await page.waitForFunction(
        () =>
          document.querySelector("#secret-require-approval")?.getAttribute("aria-pressed") ===
          "true",
        undefined,
        { timeout: PAGE_TIMEOUT_MS },
      );
      // Created with requireApproval: true through the API.
      expect(await toggle.getAttribute("aria-pressed")).toBe("true");

      // Turn it off through the UI and save.
      await toggle.click();
      await page.waitForFunction(
        () =>
          document.querySelector("#secret-require-approval")?.getAttribute("aria-pressed") ===
          "false",
        undefined,
        { timeout: PAGE_TIMEOUT_MS },
      );
      expect(await toggle.getAttribute("aria-pressed")).toBe("false");
      await dialog.getByRole("button", { name: "Save changes" }).click();
      await dialog.waitFor({ state: "hidden", timeout: PAGE_TIMEOUT_MS });

      const response = await server.api("/api/secrets");
      const secrets = (await response.json()) as SecretRecord[];
      const stored = secrets.find((secret) => secret.key === SECRET_KEY);
      expect(stored?.requireApproval).toBe(false);
    },
    TEST_TIMEOUT_MS,
  );

  test("no uncaught page errors occurred during the whole scenario", () => {
    expect(pageErrors).toEqual([]);
  });
});
