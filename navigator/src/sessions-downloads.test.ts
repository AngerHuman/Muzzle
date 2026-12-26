/**
 * Navigator file-download tests (navigator/src/sessions.ts download layer):
 * a fake browser launcher whose page emits Playwright-style "download"
 * events, against a real egress ingress, a real ArtifactStore and a real
 * control API server.
 *
 * Coverage:
 * - navigate whose goto rejects with "Download is starting" (the response is
 *   an attachment) resolves as a SUCCESSFUL navigation carrying the
 *   metadata-only download descriptor (sanitized filename) instead of the
 *   generic navigator_error;
 * - a 4xx/5xx ATTACHMENT response (goto rejecting with NS_BINDING_ABORTED,
 *   no download event fires) resolves as a SUCCESSFUL navigation carrying
 *   httpStatus and NO download descriptor (0.9.6 fix) - nothing is ingested
 *   and the ring buffer stays empty; the negative scope (a captured 4xx
 *   WITHOUT the attachment header) still throws the generic navigation
 *   failed;
 * - a click-triggered download during act attaches the descriptor to the
 *   ActResult; a download firing asynchronously AFTER act returns lands in
 *   the session ring buffer (listDownloads / browser.downloads);
 * - the ring buffer is bounded at 16 entries (oldest overwritten);
 * - an over-cap download fails with the structured download_too_large code
 *   and the Playwright temp file is deleted (finally) + the download
 *   cancelled;
 * - the ingestion concurrency cap (2 per session) cancels the excess;
 * - teardown cancels in-flight downloads, wipes the store and drops the ring;
 * - the control-API POST /sessions/:id/downloads answer shape and the
 *   navigate answer carrying `download`.
 *
 * Playwright defaults acceptDownloads to true — no explicit flag is set
 * anywhere (binding decision; pinned here by the fake-launcher seam).
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES } from "@muzzle/protocol/egress-policy";
import type { Browser, BrowserContext, Download, Page } from "playwright-core";
import { ArtifactStore } from "./artifact-store";
import { startControlApi } from "./control-api";
import { EgressIngress } from "./egress-ingress";
import { SessionService } from "./session-service";
import {
  DOWNLOAD_RING_BUFFER_MAX,
  NavigatorError,
  setDownloadStreamTimeoutMsForTest,
  UnknownSessionError,
} from "./sessions";

// ---------------------------------------------------------------------------
// SessionService wiring (ticket 6f274): the stateful session operations are
// bound instance properties of a constructor-injected SessionService; the
// control API server below is started against the SAME instance.
// ---------------------------------------------------------------------------

let service: SessionService;
let act: SessionService["act"];
let closeSession: SessionService["closeSession"];
let configureBrowserLaunch: SessionService["configureBrowserLaunch"];
let killAll: SessionService["killAll"];
let listDownloads: SessionService["listDownloads"];
let navigate: SessionService["navigate"];
let openSession: SessionService["openSession"];
let sessionCount: SessionService["sessionCount"];

function useService(next: SessionService): void {
  service = next;
  ({
    act,
    closeSession,
    configureBrowserLaunch,
    killAll,
    listDownloads,
    navigate,
    openSession,
    sessionCount,
  } = next);
}

const hasOpenssl = Bun.which("openssl") !== null;

const TOKEN = "a".repeat(64);
const CONTROL_TOKEN = "control-token-downloads";
const BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";
const GRANT_EXPIRES_AT = Date.now() + 3_600_000;

let dir: string;
let ingress: EgressIngress;
let store: ArtifactStore;
let control: ReturnType<typeof startControlApi>;
let controlBase: string;

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for these tests");
  dir = mkdtempSync(join(tmpdir(), "muzzle-navigator-downloads-"));
  const result = Bun.spawnSync({
    cmd: [
      "openssl",
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-keyout",
      "ingress.key",
      "-out",
      "ingress.crt",
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=localhost",
    ],
    cwd: dir,
    stdout: "pipe",
    stderr: "pipe",
  });
  if (result.exitCode !== 0) throw new Error("openssl failed");
  store = new ArtifactStore({ log: () => {} });
  ingress = new EgressIngress({
    host: "127.0.0.1",
    port: 0,
    tlsKeyPath: join(dir, "ingress.key"),
    tlsCertPath: join(dir, "ingress.crt"),
    artifacts: store,
  });
  await ingress.start();
  useService(
    new SessionService({ egressIngress: ingress, artifactStore: store, profileStore: null }),
  );
  control = startControlApi({ port: 0, token: CONTROL_TOKEN, service });
  controlBase = `http://127.0.0.1:${control.port}`;
});

afterEach(async () => {
  await killAll().catch(() => {});
  configureBrowserLaunch({});
});

afterAll(async () => {
  store.wipeAll();
  await ingress.stop().catch(() => {});
  await control.stop(true);
  rmSync(dir, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// Fake browser surface with Playwright-style download events
// ---------------------------------------------------------------------------

interface FakeDownloadControls {
  suggestedFilename: string;
  /** The payload bytes; a single chunk is emitted (over-cap tests use one big chunk). */
  data: Buffer;
  /** download.failure() answer (null = success). */
  failure?: string | null;
  /** download.url() answer; when absent the fake throws (no URL available). */
  url?: string;
  /** When true, createReadStream returns a stream that never ends until cancel() ends it. */
  hang?: boolean;
  cancelled: boolean;
  deleted: boolean;
  readStreamRequested: boolean;
  /** The hung stream, so a test can end it explicitly. */
  stream?: Readable;
}

function makeFakeDownload(controls: FakeDownloadControls): Download {
  return {
    suggestedFilename: () => controls.suggestedFilename,
    url: () => {
      if (controls.url === undefined) throw new Error("fake download has no url");
      return controls.url;
    },
    createReadStream: async () => {
      controls.readStreamRequested = true;
      if (controls.hang === true) {
        const stream = new Readable({
          read() {
            // Never pushes on its own — ended explicitly or via cancel().
          },
        });
        controls.stream = stream;
        return stream;
      }
      return Readable.from([controls.data]);
    },
    failure: async () => controls.failure ?? null,
    cancel: async () => {
      controls.cancelled = true;
      controls.failure = "canceled";
      // A real cancel kills the download: end a hung stream so the bounded
      // ingestion read settles instead of waiting out the full timeout.
      controls.stream?.push(null);
    },
    delete: async () => {
      controls.deleted = true;
    },
  } as unknown as Download;
}

interface FakePageControls {
  url: string;
  title: string;
  /** When set, page.goto rejects with this error (after onGoto ran). */
  gotoError: Error | null;
  /** Hook run INSIDE page.goto before it resolves/rejects. */
  onGoto?: () => void;
  /** Hook run INSIDE page.mouse.click. */
  onClickAt?: () => void;
  /**
   * Fake aria-ref click target: the tag/attributes the click pre-check reads
   * plus the hook run inside locator.click().
   */
  refTarget?: {
    tagName: string;
    attributes?: Record<string, string>;
    onClick?: () => void;
  };
  handlers: Record<string, Array<(arg: unknown) => void>>;
  /** The fake main frame (assigned by makeFakeBrowser); a navigation response event must carry it. */
  mainFrame?: unknown;
}

function makeFakePageControls(overrides: Partial<FakePageControls> = {}): FakePageControls {
  return {
    url: "https://example.com/",
    title: "Fake",
    gotoError: null,
    handlers: {},
    ...overrides,
  };
}

function makeFakeBrowser(controls: FakePageControls): Browser {
  const frame = {
    evaluate: async () => ({ kind: null }), // no challenge markers
    url: () => controls.url,
    locator: () => ({}),
  };
  controls.mainFrame = frame;
  const page = {
    frames: () => [frame],
    mainFrame: () => frame,
    locator: (selector: string) => ({
      ariaSnapshot: async () => '- heading "Fake"',
      // aria-ref resolution for the click pre-check (inspectClickTarget) and
      // the ref-click action path: a fake element carrying the configured
      // tag/attributes, plus the click hook. Unconfigured refs resolve to
      // null exactly like an unresolvable aria-ref.
      elementHandle: async () => {
        const t = controls.refTarget;
        if (t === undefined || !selector.startsWith("aria-ref=")) return null;
        const el = {
          tagName: t.tagName,
          getAttribute: (name: string) => t.attributes?.[name] ?? null,
        };
        return {
          evaluate: async (fn: (el: unknown) => unknown) => fn(el),
          dispose: async () => {},
        };
      },
      click: async () => {
        controls.refTarget?.onClick?.();
      },
    }),
    evaluate: async () => true,
    url: () => controls.url,
    title: async () => controls.title,
    goto: async (url: string) => {
      controls.onGoto?.();
      if (controls.gotoError !== null) throw controls.gotoError;
      controls.url = url;
      return null;
    },
    viewportSize: () => ({ width: 1280, height: 720 }),
    setViewportSize: async () => {},
    mouse: {
      click: async () => {
        controls.onClickAt?.();
      },
    },
    on: (event: string, cb: (arg: unknown) => void) => {
      const handlers = controls.handlers[event] ?? [];
      handlers.push(cb);
      controls.handlers[event] = handlers;
    },
    off: (event: string, cb: (arg: unknown) => void) => {
      const handlers = controls.handlers[event] ?? [];
      controls.handlers[event] = handlers.filter((h) => h !== cb);
    },
    close: async () => {},
    isClosed: () => false,
  } as unknown as Page;
  const context = {
    newPage: async () => page,
    pages: () => [page],
    close: async () => {},
  } as unknown as BrowserContext;
  return {
    newContext: async () => context,
    close: async () => {},
  } as unknown as Browser;
}

/** Fire a Playwright-style "download" event on the fake page. */
function fireDownload(controls: FakePageControls, download: Download): void {
  for (const cb of controls.handlers.download ?? []) cb(download);
}

/** Fire a Playwright-style "response" event carrying an attachment header. */
function fireAttachmentResponse(controls: FakePageControls, url: string): void {
  const response = {
    url: () => url,
    headers: () => ({ "content-disposition": 'attachment; filename="report.pdf"' }),
  };
  for (const cb of controls.handlers.response ?? []) cb(response);
}

/** Fire a Playwright-style main-frame navigation "response" event. */
function fireNavigationResponse(
  controls: FakePageControls,
  init: { status: number; url: string; headers?: Record<string, string> },
): void {
  const response = {
    url: () => init.url,
    status: () => init.status,
    headers: () => init.headers ?? {},
    request: () => ({ isNavigationRequest: () => true }),
    frame: () => controls.mainFrame,
  };
  for (const cb of controls.handlers.response ?? []) cb(response);
}

function openInput(overrides: Record<string, unknown> = {}) {
  return {
    sessionId: "bs_dl-1",
    exclaveId: "ex_dl-1",
    token: TOKEN,
    grantExpiresAt: GRANT_EXPIRES_AT,
    hubBootId: BOOT_ID,
    ...overrides,
  };
}

/** Poll until cond() holds (bounded) — ingestions settle asynchronously. */
async function waitFor(cond: () => boolean, timeoutMs = 5_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (cond()) return;
    if (Date.now() > deadline) throw new Error("waitFor timed out");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function controlAuth(): Record<string, string> {
  return { authorization: `Bearer ${CONTROL_TOKEN}`, "content-type": "application/json" };
}

// ---------------------------------------------------------------------------
// navigate: an attachment response is a SUCCESSFUL navigation with `download`
// ---------------------------------------------------------------------------

describe("navigate with a download-triggering response", () => {
  test("goto rejecting with 'Download is starting' resolves with the download descriptor", async () => {
    const pageControls = makeFakePageControls();
    const dl: FakeDownloadControls = {
      suggestedFilename: "../../etc/passwd",
      data: Buffer.from("file-bytes-0123"),
      url: "https://example.com/report.pdf",
      cancelled: false,
      deleted: false,
      readStreamRequested: false,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-nav-1" }));
    pageControls.gotoError = new Error("Page.navigate failed: Download is starting");
    pageControls.onGoto = () => fireDownload(pageControls, makeFakeDownload(dl));

    const result = await navigate("bs_dl-nav-1", "https://example.com/report.pdf");
    // A successful navigation carrying the metadata-only descriptor.
    expect(result.download).toBeDefined();
    expect(result.download?.mimeType).toBe("application/octet-stream");
    expect(result.download?.byteLength).toBe("file-bytes-0123".length);
    expect(result.download?.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(result.download?.artifactId).toMatch(/^[0-9a-f]{32}$/);
    // sanitizeDownloadFilename applied to the traversal suggestedFilename.
    expect(result.download?.filename).toBe("passwd");
    // The page stays on its previous URL, but the result URL describes the
    // attachment request (the Download's URL fallback) so the Hub's
    // final-URL HTTPS check passes even on a fresh about:blank session.
    expect(result.url).toBe("https://example.com/report.pdf");
    expect(result.title).toBe("Fake");
    // The temp file is always deleted; the descriptor also reached the ring.
    expect(dl.deleted).toBe(true);
    const stored = listDownloads("bs_dl-nav-1");
    expect(stored).toHaveLength(1);
    expect(stored[0]?.artifactId).toBe(result.download?.artifactId);
  });

  test("a normal navigation carries no download field", async () => {
    const pageControls = makeFakePageControls();
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-nav-2" }));
    const result = await navigate("bs_dl-nav-2", "https://example.com/page");
    expect(result.download).toBeUndefined();
    expect(result.url).toBe("https://example.com/page");
    expect(listDownloads("bs_dl-nav-2")).toEqual([]);
  });

  test("a non-download navigation failure still throws the generic navigator_error", async () => {
    const pageControls = makeFakePageControls({
      gotoError: new Error("NS_ERROR_CONNECTION_REFUSED"),
    });
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-nav-3" }));
    await expect(navigate("bs_dl-nav-3", "https://example.com/x")).rejects.toThrow(
      "navigation failed",
    );
  });
});

// ---------------------------------------------------------------------------
// navigate: a 4xx/5xx ATTACHMENT response (0.9.6 fix) is a successful
// error-page navigation carrying httpStatus and NO download descriptor -
// the browser never starts a download for an error attachment (goto rejects
// with NS_BINDING_ABORTED and no download event fires), so the result must
// not flatten to the generic navigator_error and nothing is ingested.
// Structured errors (NavigatorError, proxy-forbidden) and unrecognized
// rejections (native timeouts, target-closed) are NEVER swallowed by this
// path - they keep their own failure, and only the expected browser abort
// shapes convert a captured 4xx attachment into a success.
// ---------------------------------------------------------------------------

describe("navigate with a 4xx/5xx attachment response", () => {
  test("a 404 attachment rejecting goto with NS_BINDING_ABORTED resolves with httpStatus and no download", async () => {
    const pageControls = makeFakePageControls();
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-err-att-1" }));
    pageControls.gotoError = new Error("goto: NS_BINDING_ABORTED");
    pageControls.onGoto = () =>
      fireNavigationResponse(pageControls, {
        status: 404,
        url: "https://example.com/missing.bin",
        headers: { "content-disposition": 'attachment; filename="missing.bin"' },
      });

    const result = await navigate("bs_dl-err-att-1", "https://example.com/missing.bin");
    // A successful navigation carrying the captured status and URL.
    expect(result.httpStatus).toBe(404);
    expect(result.url).toBe("https://example.com/missing.bin");
    expect(result.title).toBe("Fake");
    // No download descriptor and nothing ingested: no download event fired,
    // so the ring buffer and the artifact store stay empty.
    expect(result.download).toBeUndefined();
    expect(listDownloads("bs_dl-err-att-1")).toEqual([]);
    expect(store.artifactCount("bs_dl-err-att-1")).toBe(0);
    // The session stays healthy and usable for the next navigation.
    pageControls.gotoError = null;
    pageControls.onGoto = undefined;
    const next = await navigate("bs_dl-err-att-1", "https://example.com/page");
    expect(next.url).toBe("https://example.com/page");
    expect(next.download).toBeUndefined();
  });

  for (const status of [403, 500]) {
    test(`a ${status} attachment rejecting goto with NS_BINDING_ABORTED resolves with httpStatus ${status}`, async () => {
      const pageControls = makeFakePageControls();
      configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
      const sessionId = `bs_dl-err-att-${status}`;
      await openSession(openInput({ sessionId }));
      pageControls.gotoError = new Error("goto: NS_BINDING_ABORTED");
      pageControls.onGoto = () =>
        fireNavigationResponse(pageControls, {
          status,
          url: `https://example.com/err-${status}.bin`,
          headers: { "content-disposition": 'attachment; filename="err.bin"' },
        });

      const result = await navigate(sessionId, `https://example.com/err-${status}.bin`);
      expect(result.httpStatus).toBe(status);
      expect(result.url).toBe(`https://example.com/err-${status}.bin`);
      expect(result.download).toBeUndefined();
      expect(listDownloads(sessionId)).toEqual([]);
    });
  }

  test("a captured 404 WITHOUT the attachment header still throws the generic navigation failed", async () => {
    // Negative scope pin: the 4xx/5xx attachment branch requires the
    // Content-Disposition attachment header - a plain error response whose
    // goto rejects with an unrecognized error keeps the fail-closed generic
    // NavigatorError("navigation failed").
    const pageControls = makeFakePageControls();
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-err-att-neg" }));
    pageControls.gotoError = new Error("goto: NS_BINDING_ABORTED");
    pageControls.onGoto = () =>
      fireNavigationResponse(pageControls, {
        status: 404,
        url: "https://example.com/missing-page",
        headers: { "content-type": "text/html" },
      });

    await expect(navigate("bs_dl-err-att-neg", "https://example.com/missing-page")).rejects.toThrow(
      "navigation failed",
    );
    expect(listDownloads("bs_dl-err-att-neg")).toEqual([]);
  });

  test("a captured 404 attachment with the empty-response error still resolves with httpStatus (no download wait)", async () => {
    // The pre-existing empty-body error-page path and the new attachment
    // path compose: either captured shape resolves with the status, and the
    // attachment shape never waits for a download event.
    const pageControls = makeFakePageControls();
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-err-att-empty" }));
    pageControls.gotoError = new Error("goto: NS_ERROR_NET_EMPTY_RESPONSE");
    pageControls.onGoto = () =>
      fireNavigationResponse(pageControls, {
        status: 404,
        url: "https://example.com/empty-att.bin",
        headers: { "content-disposition": 'attachment; filename="empty-att.bin"' },
      });

    const result = await navigate("bs_dl-err-att-empty", "https://example.com/empty-att.bin");
    expect(result.httpStatus).toBe(404);
    expect(result.url).toBe("https://example.com/empty-att.bin");
    expect(result.download).toBeUndefined();
    expect(listDownloads("bs_dl-err-att-empty")).toEqual([]);
  });

  test("a NavigatorError after a captured 404 attachment is rethrown, not swallowed", async () => {
    // Review follow-up: structured failures (timeout, taint, download
    // failure) keep their own code even when a 404 attachment response was
    // captured before the rejection - they must never be converted into a
    // fake success by the captured-response handling.
    const pageControls = makeFakePageControls();
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-err-att-naverr" }));
    pageControls.gotoError = new NavigatorError("navigation timed out", "navigate_timeout");
    pageControls.onGoto = () =>
      fireNavigationResponse(pageControls, {
        status: 404,
        url: "https://example.com/missing.bin",
        headers: { "content-disposition": 'attachment; filename="missing.bin"' },
      });

    let caught: unknown = null;
    try {
      await navigate("bs_dl-err-att-naverr", "https://example.com/missing.bin");
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(NavigatorError);
    expect((caught as NavigatorError).code).toBe("navigate_timeout");
    expect((caught as NavigatorError).message).toBe("navigation timed out");
    expect(listDownloads("bs_dl-err-att-naverr")).toEqual([]);
  });

  for (const { label, gotoMessage } of [
    { label: "native timeout", gotoMessage: "page.goto: Timeout 30000ms exceeded." },
    {
      label: "target closed",
      gotoMessage: "page.goto: Target page, context or browser has been closed",
    },
  ]) {
    test(`a ${label} rejection after a captured 404 attachment still throws navigation failed`, async () => {
      // Review follow-up: only the expected browser abort shapes
      // (NS_BINDING_ABORTED / ERR_ABORTED) convert a captured 4xx attachment
      // into a success - native timeouts, target-closed and arbitrary errors
      // keep the fail-closed generic NavigatorError.
      const pageControls = makeFakePageControls();
      configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
      const sessionId = `bs_dl-err-att-${label.replace(" ", "-")}`;
      await openSession(openInput({ sessionId }));
      pageControls.gotoError = new Error(gotoMessage);
      pageControls.onGoto = () =>
        fireNavigationResponse(pageControls, {
          status: 404,
          url: "https://example.com/missing.bin",
          headers: { "content-disposition": 'attachment; filename="missing.bin"' },
        });

      await expect(navigate(sessionId, "https://example.com/missing.bin")).rejects.toThrow(
        "navigation failed",
      );
      expect(listDownloads(sessionId)).toEqual([]);
    });
  }

  test("a redirect chain ending in a 404 attachment returns the final status and post-redirect URL", async () => {
    // The listener keeps the LAST main-frame navigation response, so a 302
    // hop followed by the 404 attachment captures the final hop: the result
    // carries the final status and the post-redirect URL, no descriptor.
    const pageControls = makeFakePageControls();
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-err-att-redirect" }));
    pageControls.gotoError = new Error("goto: NS_BINDING_ABORTED");
    pageControls.onGoto = () => {
      fireNavigationResponse(pageControls, {
        status: 302,
        url: "https://example.com/start",
        headers: { location: "https://example.com/missing.bin" },
      });
      fireNavigationResponse(pageControls, {
        status: 404,
        url: "https://example.com/missing.bin",
        headers: { "content-disposition": 'attachment; filename="missing.bin"' },
      });
    };

    const result = await navigate("bs_dl-err-att-redirect", "https://example.com/start");
    expect(result.httpStatus).toBe(404);
    expect(result.url).toBe("https://example.com/missing.bin");
    expect(result.download).toBeUndefined();
    expect(listDownloads("bs_dl-err-att-redirect")).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// act: click-triggered downloads attach to the result; async ones ring-buffer
// ---------------------------------------------------------------------------

describe("act with downloads", () => {
  test("a click-triggered download during act attaches the descriptor to the ActResult", async () => {
    const pageControls = makeFakePageControls();
    const dl: FakeDownloadControls = {
      suggestedFilename: "report.pdf",
      data: Buffer.from("pdf-bytes"),
      cancelled: false,
      deleted: false,
      readStreamRequested: false,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-act-1" }));
    pageControls.onClickAt = () => fireDownload(pageControls, makeFakeDownload(dl));

    const result = await act("bs_dl-act-1", { action: "click_at", x: 10, y: 10 });
    expect(result.ok).toBe(true);
    expect(result.download).toBeDefined();
    expect(result.download?.filename).toBe("report.pdf");
    expect(result.download?.mimeType).toBe("application/octet-stream");
    expect(result.download?.byteLength).toBe("pdf-bytes".length);
    expect(dl.deleted).toBe(true);
    expect(listDownloads("bs_dl-act-1")).toHaveLength(1);
  });

  test("an act without a download carries no download field", async () => {
    const pageControls = makeFakePageControls();
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-act-2" }));
    const result = await act("bs_dl-act-2", { action: "click_at", x: 10, y: 10 });
    expect(result.ok).toBe(true);
    expect(result.download).toBeUndefined();
  });

  test("a download firing asynchronously AFTER act returns lands in the ring buffer", async () => {
    const pageControls = makeFakePageControls();
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-act-3" }));
    const result = await act("bs_dl-act-3", { action: "click_at", x: 10, y: 10 });
    expect(result.download).toBeUndefined();
    // The download fires after the op returned — no waiter is armed, so the
    // session-level listener captures it into the ring buffer.
    const dl: FakeDownloadControls = {
      suggestedFilename: "late.bin",
      data: Buffer.from("late-bytes"),
      cancelled: false,
      deleted: false,
      readStreamRequested: false,
    };
    fireDownload(pageControls, makeFakeDownload(dl));
    await waitFor(() => listDownloads("bs_dl-act-3").length === 1);
    const downloads = listDownloads("bs_dl-act-3");
    expect(downloads[0]?.filename).toBe("late.bin");
    expect(downloads[0]?.byteLength).toBe("late-bytes".length);
  });

  test("the ring buffer is bounded at 16 entries, overwriting the oldest", async () => {
    const pageControls = makeFakePageControls();
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-ring-1" }));
    const total = DOWNLOAD_RING_BUFFER_MAX + 4;
    for (let i = 0; i < total; i++) {
      const dl: FakeDownloadControls = {
        suggestedFilename: `f${i}.bin`,
        data: Buffer.from(`payload-${i}`),
        cancelled: false,
        deleted: false,
        readStreamRequested: false,
      };
      fireDownload(pageControls, makeFakeDownload(dl));
      // Sequential firing (each ingestion settles before the next event) —
      // the concurrency cap of 2 is exercised in its own test below. Wait for
      // THIS download to land as the newest ring entry.
      await waitFor(() => {
        const downloads = listDownloads("bs_dl-ring-1");
        return (
          downloads.length === Math.min(i + 1, DOWNLOAD_RING_BUFFER_MAX) &&
          downloads[downloads.length - 1]?.filename === `f${i}.bin`
        );
      });
    }
    const downloads = listDownloads("bs_dl-ring-1");
    expect(downloads).toHaveLength(DOWNLOAD_RING_BUFFER_MAX);
    // Chronological oldest-first: the first 4 were overwritten.
    expect(downloads[0]?.filename).toBe("f4.bin");
    expect(downloads[DOWNLOAD_RING_BUFFER_MAX - 1]?.filename).toBe(`f${total - 1}.bin`);
  });

  test("an over-cap download fails with download_too_large, is cancelled and deleted", async () => {
    const pageControls = makeFakePageControls();
    const dl: FakeDownloadControls = {
      suggestedFilename: "too-big.bin",
      data: Buffer.alloc(MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES + 1, 7),
      cancelled: false,
      deleted: false,
      readStreamRequested: false,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-big-1" }));
    pageControls.onClickAt = () => fireDownload(pageControls, makeFakeDownload(dl));

    let caught: unknown = null;
    try {
      await act("bs_dl-big-1", { action: "click_at", x: 10, y: 10 });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(NavigatorError);
    expect((caught as NavigatorError).code).toBe("download_too_large");
    // Refused mid-stream: cancelled + the temp file deleted in the finally.
    expect(dl.cancelled).toBe(true);
    await waitFor(() => dl.deleted);
    // Nothing was stored and nothing reached the ring buffer.
    expect(store.artifactCount("bs_dl-big-1")).toBe(0);
    expect(listDownloads("bs_dl-big-1")).toEqual([]);
  });

  test("the ingestion concurrency cap cancels the excess download", async () => {
    const pageControls = makeFakePageControls();
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-cap-1" }));
    const hung = (name: string): FakeDownloadControls => ({
      suggestedFilename: name,
      data: Buffer.from("x"),
      hang: true,
      cancelled: false,
      deleted: false,
      readStreamRequested: false,
    });
    const first = hung("first.bin");
    const second = hung("second.bin");
    const third = hung("third.bin");
    // Three events fire synchronously: two ingestions hold the cap, the
    // third is cancelled and refused with download_failed.
    fireDownload(pageControls, makeFakeDownload(first));
    fireDownload(pageControls, makeFakeDownload(second));
    fireDownload(pageControls, makeFakeDownload(third));
    await waitFor(() => third.cancelled && third.deleted);
    expect(first.cancelled).toBe(false);
    expect(second.cancelled).toBe(false);
    expect(listDownloads("bs_dl-cap-1")).toEqual([]);
    // Cleanup: cancel the two in-flight ingestions so no bounded read outlives
    // the test (a real cancel ends the stream; the ingestion then fails with
    // download_failed and deletes the temp file in its finally).
    first.stream?.push(null);
    first.failure = "canceled";
    second.stream?.push(null);
    second.failure = "canceled";
    await waitFor(() => first.deleted && second.deleted);
  });
});

// ---------------------------------------------------------------------------
// listDownloads and teardown
// ---------------------------------------------------------------------------

describe("listDownloads and teardown", () => {
  test("listDownloads throws UnknownSessionError for an unknown session", () => {
    expect(() => listDownloads("bs_dl-nope")).toThrow(UnknownSessionError);
  });

  test("closeSession cancels in-flight downloads, wipes the store and drops the ring", async () => {
    const pageControls = makeFakePageControls();
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-close-1" }));
    // One completed download: ring + store both hold it.
    const done: FakeDownloadControls = {
      suggestedFilename: "done.bin",
      data: Buffer.from("done-bytes"),
      cancelled: false,
      deleted: false,
      readStreamRequested: false,
    };
    fireDownload(pageControls, makeFakeDownload(done));
    await waitFor(() => listDownloads("bs_dl-close-1").length === 1);
    expect(store.artifactCount("bs_dl-close-1")).toBe(1);
    // One in-flight (hung) download when the close arrives.
    const hung: FakeDownloadControls = {
      suggestedFilename: "hung.bin",
      data: Buffer.from("x"),
      hang: true,
      cancelled: false,
      deleted: false,
      readStreamRequested: false,
    };
    fireDownload(pageControls, makeFakeDownload(hung));
    await waitFor(() => hung.readStreamRequested);

    await closeSession("bs_dl-close-1");
    // Teardown cancelled the in-flight download; its ingestion then settles
    // (download_failed) and deletes the temp file in the finally.
    expect(hung.cancelled).toBe(true);
    await waitFor(() => hung.deleted);
    // The store was wiped and the session (with its ring) is gone.
    expect(store.artifactCount("bs_dl-close-1")).toBe(0);
    expect(() => listDownloads("bs_dl-close-1")).toThrow(UnknownSessionError);
    expect(sessionCount()).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Control API: the downloads route and the navigate answer carrying `download`
// ---------------------------------------------------------------------------

describe("control API downloads surface", () => {
  test("POST /sessions/:id/downloads answers the ring buffer oldest-first", async () => {
    const pageControls = makeFakePageControls();
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-api-1" }));
    for (const name of ["a.bin", "b.bin"]) {
      const dl: FakeDownloadControls = {
        suggestedFilename: name,
        data: Buffer.from(`bytes-${name}`),
        cancelled: false,
        deleted: false,
        readStreamRequested: false,
      };
      fireDownload(pageControls, makeFakeDownload(dl));
      await waitFor(() => listDownloads("bs_dl-api-1").some((d) => d.filename === name));
    }
    const res = await fetch(`${controlBase}/sessions/bs_dl-api-1/downloads`, {
      method: "POST",
      headers: controlAuth(),
      body: "{}",
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      ok: boolean;
      downloads: Array<Record<string, unknown>>;
    };
    expect(body.ok).toBe(true);
    expect(body.downloads).toHaveLength(2);
    expect(body.downloads[0]?.filename).toBe("a.bin");
    expect(body.downloads[1]?.filename).toBe("b.bin");
    const first = body.downloads[0] as Record<string, unknown>;
    expect(first.mimeType).toBe("application/octet-stream");
    expect(first.artifactId).toMatch(/^[0-9a-f]{32}$/);
    expect(first.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(typeof first.byteLength).toBe("number");
    expect(typeof first.expiresAt).toBe("number");
  });

  test("the navigate answer carries the download descriptor", async () => {
    const pageControls = makeFakePageControls();
    const dl: FakeDownloadControls = {
      suggestedFilename: "via-api.zip",
      data: Buffer.from("zip-bytes"),
      cancelled: false,
      deleted: false,
      readStreamRequested: false,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-api-2" }));
    pageControls.gotoError = new Error("Page.navigate failed: Download is starting");
    pageControls.onGoto = () => fireDownload(pageControls, makeFakeDownload(dl));

    const res = await fetch(`${controlBase}/sessions/bs_dl-api-2/navigate`, {
      method: "POST",
      headers: controlAuth(),
      body: JSON.stringify({ url: "https://example.com/archive.zip" }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      ok: boolean;
      url: string;
      download?: Record<string, unknown>;
    };
    expect(body.ok).toBe(true);
    // No Download.url() on this fake and no captured response: the result
    // URL falls back to the REQUESTED url (last-resort fallback), which the
    // Hub can re-validate as HTTPS.
    expect(body.url).toBe("https://example.com/archive.zip");
    expect(body.download).toBeDefined();
    expect(body.download?.filename).toBe("via-api.zip");
    expect(body.download?.mimeType).toBe("application/octet-stream");
    expect(body.download?.byteLength).toBe("zip-bytes".length);
  });

  test("the act answer carries the download descriptor", async () => {
    const pageControls = makeFakePageControls();
    const dl: FakeDownloadControls = {
      suggestedFilename: "via-act.csv",
      data: Buffer.from("csv-bytes"),
      cancelled: false,
      deleted: false,
      readStreamRequested: false,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-api-3" }));
    pageControls.onClickAt = () => fireDownload(pageControls, makeFakeDownload(dl));

    const res = await fetch(`${controlBase}/sessions/bs_dl-api-3/act`, {
      method: "POST",
      headers: controlAuth(),
      body: JSON.stringify({ action: "click_at", x: 10, y: 10 }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean; download?: Record<string, unknown> };
    expect(body.ok).toBe(true);
    expect(body.download?.filename).toBe("via-act.csv");
    expect(body.download?.byteLength).toBe("csv-bytes".length);
  });
});

// ---------------------------------------------------------------------------
// Review follow-ups: normal-path capture, teardown race guard, stream timeout
// ---------------------------------------------------------------------------

describe("download review follow-ups", () => {
  test("goto RESOLVING while a download fires during the load still attaches the descriptor", async () => {
    // SHOULD-FIX: a meta-refresh / JS-on-load download can fire while
    // page.goto() resolves normally — the descriptor must not be omitted.
    const pageControls = makeFakePageControls();
    const dl: FakeDownloadControls = {
      suggestedFilename: "onload.bin",
      data: Buffer.from("onload-bytes"),
      url: "https://example.com/onload.bin",
      cancelled: false,
      deleted: false,
      readStreamRequested: false,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-fix-1" }));
    // No gotoError: goto resolves; the download event fires during the load.
    pageControls.onGoto = () => fireDownload(pageControls, makeFakeDownload(dl));

    const result = await navigate("bs_dl-fix-1", "https://example.com/page");
    expect(result.download?.filename).toBe("onload.bin");
    expect(result.download?.byteLength).toBe("onload-bytes".length);
    expect(dl.deleted).toBe(true);
    await closeSession("bs_dl-fix-1");
  });

  test("a download event after session close never re-populates the wiped store", async () => {
    // MUST-FIX (teardown race): teardownSession wipes the ArtifactStore; a
    // late download event must fail closed (download_failed) instead of
    // re-inserting bytes into the dead session's store.
    const pageControls = makeFakePageControls();
    const dl: FakeDownloadControls = {
      suggestedFilename: "late.bin",
      data: Buffer.from("late-bytes"),
      cancelled: false,
      deleted: false,
      readStreamRequested: false,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-fix-2" }));
    await closeSession("bs_dl-fix-2");
    expect(store.artifactCount("bs_dl-fix-2")).toBe(0);

    // The page's download listener is still attached (the fake browser close
    // is a no-op): the event reaches ingestDownload on a dead session.
    fireDownload(pageControls, makeFakeDownload(dl));
    await waitFor(() => dl.deleted);

    expect(store.artifactCount("bs_dl-fix-2")).toBe(0);
    expect(store.usageOf("bs_dl-fix-2")).toBe(0);
    // The Playwright temp file is still deleted in the finally.
    expect(dl.deleted).toBe(true);
  });

  test("a stream-read timeout cancels the Playwright download and deletes the temp file", async () => {
    // SHOULD-FIX: the stream-read timeout must cancel() the download, not
    // only destroy the stream — a stalled remote response must not keep
    // downloading to tmpfs in the background.
    const pageControls = makeFakePageControls();
    const dl: FakeDownloadControls = {
      suggestedFilename: "hung.bin",
      data: Buffer.from("hung-bytes"),
      hang: true,
      cancelled: false,
      deleted: false,
      readStreamRequested: false,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-fix-3" }));
    setDownloadStreamTimeoutMsForTest(100);
    try {
      pageControls.gotoError = new Error("Page.navigate failed: Download is starting");
      pageControls.onGoto = () => fireDownload(pageControls, makeFakeDownload(dl));

      await expect(navigate("bs_dl-fix-3", "https://example.com/hung.bin")).rejects.toMatchObject({
        code: "download_timeout",
      });
      expect(dl.cancelled).toBe(true);
      expect(dl.deleted).toBe(true);
      expect(store.artifactCount("bs_dl-fix-3")).toBe(0);
    } finally {
      setDownloadStreamTimeoutMsForTest(null);
      await closeSession("bs_dl-fix-3").catch(() => {});
    }
  });

  test("a click on an explicit download link attaches the descriptor even when the download event fires after the click resolves", async () => {
    // SHOULD-FIX (direct-click reliability): in the e2e container the click
    // promise can resolve BEFORE Playwright delivers the "download" event.
    // The click pre-check detects the <a download> target and arms the
    // event-driven grace, which catches the late capture.
    const dl: FakeDownloadControls = {
      suggestedFilename: "report.pdf",
      data: Buffer.from("pdf-bytes"),
      cancelled: false,
      deleted: false,
      readStreamRequested: false,
    };
    const pageControls = makeFakePageControls({
      refTarget: {
        tagName: "A",
        attributes: { download: "", href: "/report.pdf" },
        onClick: () => {
          // Late event: fires ~50 ms AFTER locator.click() resolves.
          setTimeout(() => fireDownload(pageControls, makeFakeDownload(dl)), 50);
        },
      },
    });
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-fix-4" }));
    try {
      const result = await act("bs_dl-fix-4", { action: "click", ref: "e1" });
      expect(result.ok).toBe(true);
      expect(result.download?.filename).toBe("report.pdf");
      expect(result.download?.byteLength).toBe("pdf-bytes".length);
      expect(dl.deleted).toBe(true);
      expect(listDownloads("bs_dl-fix-4")).toHaveLength(1);
    } finally {
      await closeSession("bs_dl-fix-4").catch(() => {});
    }
  });

  test("a click on a non-download target pays no download grace", async () => {
    // SpeedUp Phase 1 contract: only clicks whose target declared download
    // intent (<a download>) arm the post-action wait — every other click
    // returns immediately (the 500 ms grace would show up as elapsed time).
    const pageControls = makeFakePageControls({ refTarget: { tagName: "BUTTON" } });
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-fix-5" }));
    try {
      const started = Date.now();
      const result = await act("bs_dl-fix-5", { action: "click", ref: "e1" });
      const elapsed = Date.now() - started;
      expect(result.ok).toBe(true);
      expect(result.download).toBeUndefined();
      expect(elapsed).toBeLessThan(400);
    } finally {
      await closeSession("bs_dl-fix-5").catch(() => {});
    }
  });

  test("an attachment response observed during a click makes act wait for the late download event", async () => {
    // The attachment-response signal is unconditional (zero tax when no
    // attachment is seen): a server-driven attachment download triggered by a
    // plain button click still attaches the descriptor when the response
    // arrived during the action, even though the target declared no download
    // intent and the download event fires late.
    const dl: FakeDownloadControls = {
      suggestedFilename: "report.pdf",
      data: Buffer.from("pdf-bytes"),
      cancelled: false,
      deleted: false,
      readStreamRequested: false,
    };
    const pageControls = makeFakePageControls({
      refTarget: {
        tagName: "BUTTON",
        onClick: () => {
          fireAttachmentResponse(pageControls, "https://example.com/report.pdf");
          setTimeout(() => fireDownload(pageControls, makeFakeDownload(dl)), 100);
        },
      },
    });
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(pageControls) });
    await openSession(openInput({ sessionId: "bs_dl-fix-6" }));
    try {
      const result = await act("bs_dl-fix-6", { action: "click", ref: "e1" });
      expect(result.ok).toBe(true);
      expect(result.download?.filename).toBe("report.pdf");
      expect(dl.deleted).toBe(true);
    } finally {
      await closeSession("bs_dl-fix-6").catch(() => {});
    }
  });
});
