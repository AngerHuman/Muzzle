/**
 * Integration tests for the 0.7.14 navigator fix tickets, using a fake
 * browser launcher (the configureBrowserLaunch seam) against a real egress
 * ingress and loopback proxy — the same pattern as sessions-open.test.ts.
 *
 * Covered tickets:
 * - T4: fill_secret refuses cross-origin iframe targets (ref and generic);
 *   same-origin iframe targets still fill.
 * - T5: fill targets are ElementHandles bound to one document — a navigation
 *   between resolution and injection detaches the handle and fails the fill
 *   closed, and the password is never armed.
 * - T6: generic fill inspects every match (hidden honeypot no longer shadows
 *   the visible field), searches same-origin frames, and prefers same-form
 *   username/password pairs.
 * - T8: SPA pushState route transitions reconcile the injected-password set
 *   via a prove-it-is-gone scan (fail-closed when the secret is still
 *   present); real navigations clear; a failed marker stamp is re-attempted.
 * - T9: browser_act fill refuses non-fillable targets (button, heading, file
 *   input) with a sanitized error instead of silent no-op success.
 * - T12: popups opened during an action are followed (adopted) and reported;
 *   spontaneous popups are closed; JS dialogs are auto-dismissed and turn
 *   the action into an explicit error; a closed active page reverts.
 * - T19: non-HTML/bodiless documents snapshot via ":root" and capture
 *   failures are sanitized.
 * - Round-3 E02/E04/E23: browser-chrome shortcuts (press) and native picker
 *   controls (click) are refused FAST with structured codes before any
 *   input dispatch; ordinary keys/clicks are unchanged.
 * - 0.9.1: a stale/missing/unresolvable act ref fails FAST with the
 *   structured act_target_unresolvable code (single and batch, trailing
 *   batch items not executed) instead of wedging the op past the host op
 *   deadline; frame-qualified refs and post-navigation refs still resolve.
 * - Round-3 E38: while injected passwords are armed, the snapshot runs the
 *   reveal scan (pre/post capture) plus a string-level backstop and refuses
 *   closed with snapshot_blocked_sensitive on any plain-text reveal —
 *   including a password that reached the capture through an accessible
 *   name; no false positives for a password only inside its own password
 *   input, for unarmed sessions, or for a stale set after a real navigation.
 *
 * The fake browser runs the REAL in-page functions (marker stamp/check,
 * reveal scan, challenge scan, target checks) inside per-frame node:vm
 * contexts — each context is a fresh globalThis, so a simulated navigation
 * naturally loses non-configurable marker properties, exactly like a real
 * browser.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import vm from "node:vm";
import type { Browser, BrowserContext, Page } from "playwright-core";
import { EgressIngress } from "./egress-ingress";
import { SessionService } from "./session-service";
import {
  NavigatorError,
  setActTargetResolutionTimeoutMsForTests,
  setInlineScreenshotTimeoutMsForTests,
  setSnapshotOverallTimeoutMsForTests,
} from "./sessions";

// ---------------------------------------------------------------------------
// SessionService wiring (ticket 6f274): the stateful session operations are
// bound instance properties of a constructor-injected SessionService; the
// shared bindings below are re-pointed by useService() where a test needs a
// differently-configured service.
// ---------------------------------------------------------------------------

let act: SessionService["act"];
let closeSession: SessionService["closeSession"];
let configureBrowserLaunch: SessionService["configureBrowserLaunch"];
let fillSecret: SessionService["fillSecret"];
let killAll: SessionService["killAll"];
let navigate: SessionService["navigate"];
let openSession: SessionService["openSession"];
let screenshot: SessionService["screenshot"];
let sessionCount: SessionService["sessionCount"];
let snapshot: SessionService["snapshot"];

function useService(next: SessionService): void {
  ({
    act,
    closeSession,
    configureBrowserLaunch,
    fillSecret,
    killAll,
    navigate,
    openSession,
    screenshot,
    sessionCount,
    snapshot,
  } = next);
}

const hasOpenssl = Bun.which("openssl") !== null;

const TOKEN = "a".repeat(64);
const BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";
const SESSION = "bs_ticket-test";
const PASSWORD = "s3cret-ticket-pass";

let dir: string;
let ingress: EgressIngress;

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for these tests");
  dir = mkdtempSync(join(tmpdir(), "muzzle-navigator-tickets-"));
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
  if (result.exitCode !== 0) {
    throw new Error(`openssl failed: ${result.stderr.toString()}`);
  }
  ingress = new EgressIngress({
    host: "127.0.0.1",
    port: 0,
    tlsKeyPath: join(dir, "ingress.key"),
    tlsCertPath: join(dir, "ingress.crt"),
  });
  await ingress.start();
  useService(
    new SessionService({ egressIngress: ingress, artifactStore: null, profileStore: null }),
  );
});

afterEach(async () => {
  await killAll().catch(() => {});
  configureBrowserLaunch({});
});

afterAll(async () => {
  await ingress.stop().catch(() => {});
  rmSync(dir, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// Fake browser harness
// ---------------------------------------------------------------------------

/** A fake DOM node for the reveal scan (structural subset). */
interface FakeDomNode {
  nodeType: number;
  tagName?: string;
  type?: string;
  value?: string;
  textContent?: string;
  childNodes?: FakeDomNode[];
  style?: { display?: string } | null;
  shadowRoot?: FakeDomNode | null;
}

const domText = (text: string): FakeDomNode => ({ nodeType: 3, textContent: text });
const domEl = (
  tagName: string,
  children: FakeDomNode[] = [],
  extra: Partial<FakeDomNode> = {},
): FakeDomNode => ({ nodeType: 1, tagName, childNodes: children, ...extra });

interface TicketField {
  id: string;
  /** Selector parts this field matches (e.g. 'input[type="password"]'). */
  matches: string[];
  tag?: string;
  type?: string;
  visible?: boolean;
  editable?: boolean;
  /** Form id — fields sharing one are pair candidates (T6). */
  form?: string;
  /** aria-ref that resolves to this field. */
  ref?: string;
  /** Cached fake handle (harness-internal). */
  __handle?: unknown;
  /** Cached fake element (harness-internal; identity matters for === checks). */
  __el?: unknown;
}

interface TicketFrameSpec {
  url: string;
  title?: string;
  bodyText?: string;
  fields?: TicketField[];
  /** DOM childNodes for the reveal scan (default: empty). Read lazily. */
  dom?: FakeDomNode[];
  evaluateThrows?: boolean;
}

interface TicketPageSpec {
  url: string;
  title?: string;
  frames: TicketFrameSpec[];
  snapshotText?: string;
  /** Main-frame document shape for the snapshot root selector (T19). */
  documentShape?: "html" | "svg" | "bodiless-html";
  /** Hook run after each locator action; may simulate popups/dialogs. */
  onAction?: (action: string, page: PageRuntime) => void;
  /**
   * 0.9.1 fail-fast tests: aria-ref elementHandle never settles (a wedged
   * resolution that ignores the native timeout option); the navigator's
   * resolution backstop must fire and map to act_target_unresolvable.
   */
  hangRefs?: boolean;
  /**
   * 0.9.1 included-snapshot tests: the aria capture takes this many
   * milliseconds (a slow capture that must hit the overall snapshot bound
   * and degrade to a structured omission).
   */
  ariaSnapshotDelayMs?: number;
  /**
   * 0.9.3 inline-screenshot tests: custom capture bytes per call (receives
   * the page.screenshot options, so tests can vary the body by quality or
   * by call count for the dedup/ladder scenarios). Absent keeps the default
   * fixed 100-byte body.
   */
  screenshotBody?: (options: Record<string, unknown>) => Buffer | Promise<Buffer>;
}

interface FrameRuntime {
  spec: TicketFrameSpec;
  ctx: vm.Context;
  /** Owning page — a navigation rebuilds page.frames, detaching old frames. */
  pageRt?: PageRuntime;
  /** Cached frame wrapper (stable identity across page.frames() calls). */
  wrapper?: unknown;
}

interface PageRuntime {
  spec: TicketPageSpec;
  frames: FrameRuntime[];
  closed: boolean;
  handlers: Record<string, Array<(arg: unknown) => void>>;
  page: Page;
  /** Rebuild every frame context (fresh globalThis) — a real navigation. */
  simulateNavigation: () => void;
}

interface HarnessState {
  fillLog: Array<{ fieldId: string; value: string }>;
  captureSelectors: string[];
  actions: string[];
  screenshotOptions: Array<Record<string, unknown>>;
  /** The options object of every page.goto call (SpeedUp Phase 2 waitUntil). */
  gotoOptions: Array<Record<string, unknown> | undefined>;
  pages: PageRuntime[];
  /** Hook run after each handle evaluate — used to simulate mid-fill
   *  navigation deterministically (T5). */
  onHandleEvaluate?: () => void;
}

interface Harness {
  browser: Browser;
  state: HarnessState;
  mainPage: PageRuntime;
  simulateNavigation: () => void;
  openPopup: (popupSpec: TicketPageSpec) => PageRuntime;
  fireDialog: (pageRt: PageRuntime) => { dismissed: boolean };
}

const originOf = (url: string, mainOrigin: string): string => {
  if (url === "about:blank" || url === "about:srcdoc") return mainOrigin;
  try {
    return new URL(url).origin;
  } catch {
    return "null";
  }
};

function makeHarness(spec: TicketPageSpec): Harness {
  const state: HarnessState = {
    fillLog: [],
    captureSelectors: [],
    actions: [],
    screenshotOptions: [],
    gotoOptions: [],
    pages: [],
  };

  const runInCtx = (ctx: vm.Context, fn: (arg?: unknown) => unknown, arg?: unknown): unknown => {
    const fnStr = fn.toString();
    const argStr = arg === undefined ? "undefined" : JSON.stringify(arg);
    return vm.runInContext(`(${fnStr})(${argStr})`, ctx);
  };

  const buildFrameCtx = (
    frameSpec: TicketFrameSpec,
    mainOrigin: string,
    shape: string,
    topValue?: unknown,
  ): vm.Context => {
    // Getters, so test-side mutations of the spec (dom swaps, text changes)
    // are visible to the in-page functions without rebuilding the context.
    const documentObj = {
      get title() {
        return frameSpec.title ?? "";
      },
      get body() {
        return shape === "svg" || shape === "bodiless-html"
          ? null
          : { innerText: frameSpec.bodyText ?? "" };
      },
      get childNodes() {
        return frameSpec.dom ?? [];
      },
      documentElement: { tagName: shape === "svg" ? "svg" : "html" },
      designMode: "off",
      querySelector: () => null,
      querySelectorAll: () => [],
    };
    const ctx = vm.createContext({
      location: { origin: originOf(frameSpec.url, mainOrigin), href: frameSpec.url },
      document: documentObj,
      window: { innerWidth: 1280, innerHeight: 720 },
      ...(topValue !== undefined ? { top: topValue } : {}),
    });
    return ctx;
  };

  /**
   * SOP simulation for the same-origin top probe (T4 review fix): reading
   * top.location.href throws for cross-origin frames and succeeds for
   * same-origin ones — including about:blank/srcdoc frames, which inherit
   * the main origin (originOf maps them to mainOrigin).
   */
  const makeTopProxy = (
    frameSpec: TicketFrameSpec,
    pageSpec: TicketPageSpec,
    mainOrigin: string,
  ) => ({
    location: {
      get href(): string {
        const mainUrl = pageSpec.frames[0]?.url ?? pageSpec.url;
        if (originOf(frameSpec.url, mainOrigin) === mainOrigin) return mainUrl;
        throw new Error(
          "SecurityError: Blocked a frame with origin from accessing a cross-origin frame.",
        );
      },
    },
  });

  const makeFakeForm = (frameRt: FrameRuntime, field: TicketField) => ({
    querySelectorAll: (selector: string) => {
      const parts = selector.split(",");
      // No visibility pre-filter: the REAL pairing callback must skip hidden
      // honeypots itself (T6 review fix) — the fake elements carry
      // getClientRects so the in-page check is exercised for real.
      return (frameRt.spec.fields ?? [])
        .filter(
          (f) => f !== field && f.form === field.form && parts.some((p) => f.matches.includes(p)),
        )
        .map((f) => getFakeEl(frameRt, f));
    },
  });

  const makeFakeEl = (frameRt: FrameRuntime, field: TicketField, handle: unknown): unknown => ({
    tagName: (field.tag ?? "input").toUpperCase(),
    type: field.type ?? "text",
    isContentEditable: field.editable === true,
    form: field.form !== undefined ? makeFakeForm(frameRt, field) : null,
    parentElement: null,
    getClientRects: () => (field.visible === false ? [] : [{}]),
    __handle: handle,
  });

  /**
   * Cached fake element per field — identity matters: the pairing callback
   * excludes the password element via `candidate === el`, which only works
   * if querySelectorAll returns the SAME object for the same field (like a
   * real DOM).
   */
  const getFakeEl = (frameRt: FrameRuntime, field: TicketField): unknown => {
    if (field.__el === undefined) {
      field.__el = makeFakeEl(frameRt, field, getHandle(frameRt, field));
    }
    return field.__el;
  };

  const getHandle = (frameRt: FrameRuntime, field: TicketField): unknown => {
    if (field.__handle !== undefined) return field.__handle;
    const ctxAtResolve = frameRt.ctx;
    // A handle is bound to its document: a navigation rebuilds the page's
    // frame list (new FrameRuntime objects + fresh contexts), which detaches
    // every previously resolved handle — exactly like a real browser.
    const isAttached = () =>
      frameRt.pageRt?.frames.includes(frameRt) === true && frameRt.ctx === ctxAtResolve;
    const handle = {
      evaluate: async (fn: (el: unknown) => unknown) => {
        if (!isAttached()) throw new Error("element is not attached");
        frameRt.ctx.__el = getFakeEl(frameRt, field);
        const result = vm.runInContext(`(${fn.toString()})(__el)`, frameRt.ctx);
        state.onHandleEvaluate?.();
        return result;
      },
      evaluateHandle: async (fn: (el: unknown, arg: unknown) => unknown, arg: unknown) => {
        if (!isAttached()) throw new Error("element is not attached");
        frameRt.ctx.__el = getFakeEl(frameRt, field);
        const result = vm.runInContext(
          `(${fn.toString()})(__el, ${JSON.stringify(arg)})`,
          frameRt.ctx,
        ) as { __handle?: unknown } | null;
        return {
          asElement: () =>
            result !== null && result.__handle !== undefined ? result.__handle : null,
          dispose: async () => {},
        };
      },
      fill: async (value: string) => {
        if (!isAttached()) throw new Error("element is not attached");
        state.fillLog.push({ fieldId: field.id, value });
      },
      dispose: async () => {},
    };
    field.__handle = handle;
    return handle;
  };

  const makeLocator = (frameRt: FrameRuntime, pageRt: PageRuntime, selector: string) => {
    const matches = (frameRt.spec.fields ?? []).filter((f) => f.matches.includes(selector));
    const firstVisible = () => matches.find((f) => f.visible !== false);
    return {
      ariaSnapshot: async () => {
        state.captureSelectors.push(selector);
        const delayMs = pageRt.spec.ariaSnapshotDelayMs ?? 0;
        if (delayMs > 0) await new Promise((resolve) => setTimeout(resolve, delayMs));
        return pageRt.spec.snapshotText ?? '- heading "Fake"';
      },
      nth: (i: number) => ({
        isVisible: async () => (matches[i] !== undefined ? matches[i].visible !== false : false),
        elementHandle: async () =>
          matches[i] !== undefined && matches[i].visible !== false
            ? getHandle(frameRt, matches[i] as TicketField)
            : null,
      }),
      isVisible: async () => firstVisible() !== undefined,
      elementHandle: async () => {
        const f = firstVisible();
        return f !== undefined ? getHandle(frameRt, f) : null;
      },
      click: async () => {
        state.actions.push("click");
        pageRt.spec.onAction?.("click", pageRt);
      },
      fill: async () => {
        state.actions.push("fill");
        pageRt.spec.onAction?.("fill", pageRt);
      },
      pressSequentially: async () => {
        state.actions.push("type");
        pageRt.spec.onAction?.("type", pageRt);
      },
      press: async () => {
        state.actions.push("press");
        pageRt.spec.onAction?.("press", pageRt);
      },
    };
  };

  const makePageRuntime = (pageSpec: TicketPageSpec, isMain: boolean): PageRuntime => {
    const mainOrigin = originOf(pageSpec.frames[0]?.url ?? pageSpec.url, "https://example.com");
    const shape = isMain ? (pageSpec.documentShape ?? "html") : "html";
    const pageRt = {
      spec: pageSpec,
      frames: [] as FrameRuntime[],
      closed: false,
      handlers: {} as Record<string, Array<(arg: unknown) => void>>,
      page: null as unknown as Page,
      simulateNavigation: () => {},
    } as PageRuntime;

    const buildFrames = () => {
      pageRt.frames = pageSpec.frames.map((frameSpec, index) => {
        const isMainFrame = index === 0;
        // Same-origin probe wiring (T4 review fix): the main frame's top is
        // its own globalThis; iframe frames get an SOP-simulating proxy whose
        // location.href getter throws for cross-origin frames and succeeds
        // for same-origin ones (including inherited-origin about:blank).
        const topValue = isMainFrame ? undefined : makeTopProxy(frameSpec, pageSpec, mainOrigin);
        const ctx = buildFrameCtx(frameSpec, mainOrigin, isMainFrame ? shape : "html", topValue);
        if (isMainFrame) {
          vm.runInContext("globalThis.top = globalThis;", ctx);
        }
        return { spec: frameSpec, ctx, pageRt };
      });
    };
    buildFrames();
    pageRt.simulateNavigation = buildFrames;

    const frameObjects = () =>
      pageRt.frames.map((frameRt) => {
        if (frameRt.wrapper === undefined) {
          frameRt.wrapper = {
            url: () => frameRt.spec.url,
            evaluate: async (fn: (arg?: unknown) => unknown, arg?: unknown) => {
              if (frameRt.spec.evaluateThrows === true) throw new Error("frame detached");
              return runInCtx(frameRt.ctx, fn, arg);
            },
            locator: (selector: string) => makeLocator(frameRt, pageRt, selector),
          };
        }
        return frameRt.wrapper;
      });

    const findRefField = (ref: string): { frameRt: FrameRuntime; field: TicketField } | null => {
      for (const frameRt of pageRt.frames) {
        for (const field of frameRt.spec.fields ?? []) {
          if (field.ref === ref) return { frameRt, field };
        }
      }
      return null;
    };

    const page = {
      frames: () => frameObjects(),
      locator: (selector: string) => {
        if (selector.startsWith("aria-ref=")) {
          const ref = selector.slice("aria-ref=".length);
          const found = findRefField(ref);
          return {
            elementHandle: async () => {
              if (pageSpec.hangRefs === true) {
                // Wedged resolution: never settles, whatever timeout option
                // the caller passed (the navigator backstop must fire).
                return await new Promise<null>(() => {});
              }
              return found !== null && found.field.visible !== false
                ? getHandle(found.frameRt, found.field)
                : null;
            },
            isVisible: async () => found !== null && found.field.visible !== false,
            click: async () => {
              state.actions.push("click");
              pageSpec.onAction?.("click", pageRt);
            },
            fill: async () => {
              state.actions.push("fill");
              pageSpec.onAction?.("fill", pageRt);
            },
            pressSequentially: async () => {
              state.actions.push("type");
              pageSpec.onAction?.("type", pageRt);
            },
            press: async () => {
              state.actions.push("press");
              pageSpec.onAction?.("press", pageRt);
            },
          };
        }
        return makeLocator(pageRt.frames[0] as FrameRuntime, pageRt, selector);
      },
      evaluate: async (fn: (arg?: unknown) => unknown, arg?: unknown) =>
        runInCtx((pageRt.frames[0] as FrameRuntime).ctx, fn, arg),
      goto: async (url: string, options?: Record<string, unknown>) => {
        state.gotoOptions.push(options);
        pageSpec.url = url;
        const main = pageSpec.frames[0];
        if (main !== undefined) main.url = url;
      },
      url: () => pageSpec.url,
      title: async () => pageSpec.title ?? "Fake",
      screenshot: async (options: Record<string, unknown>) => {
        state.screenshotOptions.push(options);
        if (pageSpec.screenshotBody !== undefined) {
          return await pageSpec.screenshotBody(options);
        }
        return Buffer.alloc(100, 0xab);
      },
      viewportSize: () => ({ width: 1280, height: 720 }),
      setViewportSize: async () => {},
      mouse: {
        click: async () => {
          state.actions.push("click_at");
          pageSpec.onAction?.("click_at", pageRt);
        },
      },
      on: (event: string, cb: (arg: unknown) => void) => {
        const handlers = pageRt.handlers[event] ?? [];
        handlers.push(cb);
        pageRt.handlers[event] = handlers;
      },
      close: async () => {
        pageRt.closed = true;
        for (const cb of pageRt.handlers.close ?? []) cb(undefined);
      },
      isClosed: () => pageRt.closed,
    } as unknown as Page;
    pageRt.page = page;
    return pageRt;
  };

  const mainPage = makePageRuntime(spec, true);
  state.pages.push(mainPage);

  const contextHandlers: Record<string, Array<(p: Page) => void>> = {};
  const context = {
    newPage: async () => mainPage.page,
    on: (event: string, cb: (p: Page) => void) => {
      const handlers = contextHandlers[event] ?? [];
      handlers.push(cb);
      contextHandlers[event] = handlers;
    },
    pages: () => state.pages.filter((p) => !p.closed).map((p) => p.page),
    close: async () => {
      for (const p of state.pages) await p.page.close().catch(() => {});
    },
  } as unknown as BrowserContext;

  const browser = {
    newContext: async () => context,
    close: async () => {},
  } as unknown as Browser;

  return {
    browser,
    state,
    mainPage,
    simulateNavigation: () => {
      for (const p of state.pages) p.simulateNavigation();
    },
    openPopup: (popupSpec: TicketPageSpec) => {
      const popupRt = makePageRuntime(popupSpec, false);
      state.pages.push(popupRt);
      for (const cb of contextHandlers.page ?? []) cb(popupRt.page);
      return popupRt;
    },
    fireDialog: (pageRt: PageRuntime) => {
      const dialog = {
        dismissed: false,
        dismiss: async () => {
          dialog.dismissed = true;
        },
      };
      for (const cb of pageRt.handlers.dialog ?? []) cb(dialog);
      return dialog;
    },
  };
}

function openInput(overrides: Record<string, unknown> = {}) {
  return {
    sessionId: SESSION,
    exclaveId: "ex_ticket-test",
    token: TOKEN,
    grantExpiresAt: Date.now() + 60_000,
    hubBootId: BOOT_ID,
    maxResultBytes: 100_000,
    ...overrides,
  };
}

const USERNAME_SELECTOR = 'input[autocomplete="username"]';
const PASSWORD_SELECTOR = 'input[type="password"]';

const usernameField = (id: string, extra: Partial<TicketField> = {}): TicketField => ({
  id,
  matches: [USERNAME_SELECTOR],
  type: "text",
  ...extra,
});

const passwordField = (id: string, extra: Partial<TicketField> = {}): TicketField => ({
  id,
  matches: [PASSWORD_SELECTOR],
  type: "password",
  ...extra,
});

/** Points the main page (and its main frame) at a new URL — an SPA pushState. */
const pushState = (harness: Harness, url: string): void => {
  harness.mainPage.spec.url = url;
  const main = harness.mainPage.spec.frames[0];
  if (main !== undefined) main.url = url;
};

// ---------------------------------------------------------------------------
// T4: cross-origin iframe fill refusal
// ---------------------------------------------------------------------------

describe("T4: fill_secret cross-origin iframe policy", () => {
  test("a ref into a cross-origin iframe is refused; nothing is filled", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        { url: "https://example.com/", fields: [] },
        {
          url: "https://evil.example/iframe",
          fields: [passwordField("evil-pw", { ref: "f1e1" })],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const err = await fillSecret(SESSION, {
        password: PASSWORD,
        ref: "f1e1",
        field: "password",
        expectedHost: "example.com",
      }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as Error).message).toBe("fill target is in a cross-origin frame");
      expect((err as NavigatorError).code).toBe("fill_cross_origin_target");
      expect(harness.state.fillLog).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a ref into an about:blank iframe (inherited origin) still fills — SOP probe, not origin string", async () => {
    // Review fix: location.origin is "null" for about:blank frames in
    // Firefox, which made the old string comparison refuse these genuinely
    // same-origin frames. The SOP top-probe accepts them, consistent with
    // frameOrigin.
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        { url: "https://example.com/", fields: [] },
        {
          url: "about:blank",
          fields: [passwordField("blank-pw", { ref: "f1e1" })],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const fill = await fillSecret(SESSION, {
        password: PASSWORD,
        ref: "f1e1",
        field: "password",
        expectedHost: "example.com",
      });
      expect(fill).toEqual({ filled: ["password"], status: "filled" });
      expect(harness.state.fillLog).toEqual([{ fieldId: "blank-pw", value: PASSWORD }]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a ref into a same-origin iframe still fills", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        { url: "https://example.com/", fields: [] },
        {
          url: "https://example.com/login-iframe",
          fields: [passwordField("iframe-pw", { ref: "f1e1" })],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const fill = await fillSecret(SESSION, {
        password: PASSWORD,
        ref: "f1e1",
        field: "password",
        expectedHost: "example.com",
      });
      expect(fill).toEqual({ filled: ["password"], status: "filled" });
      expect(harness.state.fillLog).toEqual([{ fieldId: "iframe-pw", value: PASSWORD }]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("generic fill finds a login form inside a same-origin iframe (T6 frame-aware)", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        { url: "https://example.com/", fields: [] },
        {
          url: "https://example.com/widget",
          fields: [usernameField("iw", { form: "f1" }), passwordField("ip", { form: "f1" })],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const fill = await fillSecret(SESSION, {
        username: "alice",
        password: PASSWORD,
        expectedHost: "example.com",
      });
      expect(fill.status).toBe("filled");
      expect(harness.state.fillLog).toEqual([
        { fieldId: "iw", value: "alice" },
        { fieldId: "ip", value: PASSWORD },
      ]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("generic fill never searches a cross-origin iframe (T4)", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        { url: "https://example.com/", fields: [] },
        {
          url: "https://evil.example/iframe",
          fields: [usernameField("evil-u"), passwordField("evil-p")],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const fill = await fillSecret(SESSION, {
        username: "alice",
        password: PASSWORD,
        expectedHost: "example.com",
      });
      expect(fill).toEqual({ filled: [], status: "no_form" });
      expect(harness.state.fillLog).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// T5: TOCTOU — handle-bound fills fail closed on navigation
// ---------------------------------------------------------------------------

describe("T5: fill TOCTOU handle binding", () => {
  test("a navigation during the target check detaches the handle; the fill fails closed and the password is never armed", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        {
          url: "https://example.com/",
          fields: [passwordField("pw", { ref: "e1" })],
          // The password is visible in the DOM from the start.
          dom: [domEl("input", [], { type: "text", value: PASSWORD })],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      // Deterministic mid-fill navigation: the first handle evaluate (the
      // assertFillTarget read) triggers a real navigation afterwards. The
      // handle was resolved against the old document, so the fill must fail.
      harness.state.onHandleEvaluate = () => harness.simulateNavigation();
      const err = await fillSecret(SESSION, {
        password: PASSWORD,
        ref: "e1",
        field: "password",
        expectedHost: "example.com",
      }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect(harness.state.fillLog).toEqual([]);
      // The password was never armed (tracking happens only after a
      // successful fill): a screenshot with the password visible in the DOM
      // succeeds because no reveal scan runs without an armed set.
      harness.state.onHandleEvaluate = undefined;
      const shot = await screenshot(SESSION);
      expect(shot.mimeType).toBe("image/jpeg");
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// T6: generic fill selection
// ---------------------------------------------------------------------------

describe("T6: generic fill selection", () => {
  test("a hidden honeypot no longer shadows the visible password field", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        {
          url: "https://example.com/",
          fields: [passwordField("honeypot", { visible: false }), passwordField("real-pw")],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const fill = await fillSecret(SESSION, {
        password: PASSWORD,
        expectedHost: "example.com",
      });
      expect(fill).toEqual({ filled: ["password"], status: "filled" });
      expect(harness.state.fillLog).toEqual([{ fieldId: "real-pw", value: PASSWORD }]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("username and password are paired within the same form", async () => {
    // DOM order: form A holds only a password, form B holds username+password.
    // Independent first-match selection would pair form A's password with
    // form B's username — the pairing preference must choose form B's pair.
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        {
          url: "https://example.com/",
          fields: [
            passwordField("pw-a", { form: "formA" }),
            usernameField("user-b", { form: "formB" }),
            passwordField("pw-b", { form: "formB" }),
          ],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const fill = await fillSecret(SESSION, {
        username: "alice",
        password: PASSWORD,
        expectedHost: "example.com",
      });
      expect(fill.status).toBe("filled");
      expect(harness.state.fillLog).toEqual([
        { fieldId: "user-b", value: "alice" },
        { fieldId: "pw-b", value: PASSWORD },
      ]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("without a form pair, the first visible candidates are filled (fallback preserved)", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        {
          url: "https://example.com/",
          fields: [usernameField("loose-user"), passwordField("loose-pw")],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const fill = await fillSecret(SESSION, {
        username: "alice",
        password: PASSWORD,
        expectedHost: "example.com",
      });
      expect(fill.status).toBe("filled");
      expect(harness.state.fillLog).toEqual([
        { fieldId: "loose-user", value: "alice" },
        { fieldId: "loose-pw", value: PASSWORD },
      ]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("review fix: a hidden honeypot username in the same form is skipped INSIDE the pairing loop", async () => {
    // The first pairing implementation returned the first querySelectorAll
    // match and checked visibility outside, so a hidden honeypot username
    // earlier in the form returned null and the fill fell back to a
    // cross-form independent selection (the decoy below, listed first).
    // Visibility is now checked inside the loop: the honeypot is skipped and
    // the visible same-form username is paired.
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        {
          url: "https://example.com/",
          fields: [
            // Decoy visible username in a DIFFERENT form, listed first — the
            // independent fallback would pick this one.
            usernameField("decoy-user", { form: "formDecoy" }),
            // The real form: hidden honeypot username first, then the visible one.
            usernameField("honeypot-user", { form: "formA", visible: false }),
            usernameField("real-user", { form: "formA" }),
            passwordField("pw-a", { form: "formA" }),
          ],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const fill = await fillSecret(SESSION, {
        username: "alice",
        password: PASSWORD,
        expectedHost: "example.com",
      });
      expect(fill.status).toBe("filled");
      expect(harness.state.fillLog).toEqual([
        { fieldId: "real-user", value: "alice" },
        { fieldId: "pw-a", value: PASSWORD },
      ]);
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// T8: SPA route-transition reconciliation of injected passwords
// ---------------------------------------------------------------------------

describe("T8: SPA pushState injected-password reconciliation", () => {
  const fillPassword = async () => {
    const fill = await fillSecret(SESSION, {
      password: PASSWORD,
      ref: "e1",
      field: "password",
      expectedHost: "example.com",
    });
    expect(fill.status).toBe("filled");
  };

  test("pushState route change with the secret still in a password input KEEPS the set (fail-closed)", async () => {
    const pwInput: FakeDomNode = domEl("input", [], { type: "password", value: PASSWORD });
    const harness = makeHarness({
      url: "https://example.com/login",
      frames: [
        {
          url: "https://example.com/login",
          fields: [passwordField("pw", { ref: "e1" })],
          dom: [pwInput],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      await fillPassword();
      // SPA route transition: same document (marker survives), new path.
      pushState(harness, "https://example.com/dashboard");
      // Trigger reconciliation via an act, then reveal the password by
      // flipping the input type — the set must still be armed.
      await act(SESSION, { action: "click", ref: "e1" });
      pwInput.type = "text";
      await expect(screenshot(SESSION)).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("pushState route change with the secret gone from the DOM CLEARS the set", async () => {
    const harness = makeHarness({
      url: "https://example.com/login",
      frames: [
        {
          url: "https://example.com/login",
          fields: [passwordField("pw", { ref: "e1" })],
          dom: [domEl("input", [], { type: "password", value: PASSWORD })],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      await fillPassword();
      // The SPA moved on: the login form (and the secret) is gone from the
      // DOM, and the route changed.
      (harness.mainPage.spec.frames[0] as TicketFrameSpec).dom = [];
      pushState(harness, "https://example.com/dashboard");
      await act(SESSION, { action: "click", ref: "e1" });
      // Proof the set was cleared: now plant the password as visible text —
      // an armed set would block the screenshot, a cleared one would not.
      (harness.mainPage.spec.frames[0] as TicketFrameSpec).dom = [
        domEl("div", [domText(`leaked ${PASSWORD}`)]),
      ];
      const shot = await screenshot(SESSION);
      expect(shot.mimeType).toBe("image/jpeg");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a real navigation clears the set (marker lost)", async () => {
    const harness = makeHarness({
      url: "https://example.com/login",
      frames: [
        {
          url: "https://example.com/login",
          fields: [passwordField("pw", { ref: "e1" })],
          dom: [],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      await fillPassword();
      harness.simulateNavigation();
      await navigate(SESSION, "https://example.com/other");
      // Plant the password as visible text — a cleared set cannot block.
      (harness.mainPage.spec.frames[0] as TicketFrameSpec).dom = [
        domEl("div", [domText(`leaked ${PASSWORD}`)]),
      ];
      const shot = await screenshot(SESSION);
      expect(shot.mimeType).toBe("image/jpeg");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a failed marker stamp is re-attempted on reconcile (fail-safe)", async () => {
    const harness = makeHarness({
      url: "https://example.com/login",
      frames: [
        {
          url: "https://example.com/login",
          fields: [passwordField("pw", { ref: "e1" })],
          dom: [],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const mainCtx = (harness.mainPage.frames[0] as FrameRuntime).ctx;
      // Neuter Object.defineProperty so the fill-time stamp fails.
      vm.runInContext(
        "globalThis.__origDefineProperty = Object.defineProperty; Object.defineProperty = () => { throw new Error('neutered'); };",
        mainCtx,
      );
      await fillPassword();
      // Restore defineProperty, then trigger reconcile via an act: the
      // re-stamp must succeed, re-baselining the marker.
      vm.runInContext("Object.defineProperty = globalThis.__origDefineProperty;", mainCtx);
      await act(SESSION, { action: "click", ref: "e1" });
      // Now a real navigation must clear the set (the re-stamped marker is
      // gone). Without the re-stamp the key would still be null and the set
      // would be kept forever.
      harness.simulateNavigation();
      await navigate(SESSION, "https://example.com/other");
      (harness.mainPage.spec.frames[0] as TicketFrameSpec).dom = [
        domEl("div", [domText(`leaked ${PASSWORD}`)]),
      ];
      const shot = await screenshot(SESSION);
      expect(shot.mimeType).toBe("image/jpeg");
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// T9: act fill refuses non-fillable targets
// ---------------------------------------------------------------------------

describe("T9: act fill target gate", () => {
  const fillRef = async (ref: string) =>
    act(SESSION, { action: "fill", ref, text: "hello" }).catch((e: unknown) => e);

  test("fill on a button is refused with a sanitized error", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        {
          url: "https://example.com/",
          fields: [{ id: "btn", matches: [], tag: "button", ref: "e1" }],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const err = await fillRef("e1");
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as Error).message).toBe("fill target is not a fillable element");
      expect((err as NavigatorError).code).toBe("act_fill_not_fillable");
      expect(harness.state.fillLog).toEqual([]);
      expect(sessionCount()).toBe(1); // refused, not tainted
    } finally {
      await closeSession(SESSION);
    }
  });

  test("fill on a file input is refused (no native file dialog path)", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        {
          url: "https://example.com/",
          fields: [{ id: "file", matches: [], tag: "input", type: "file", ref: "e1" }],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const err = await fillRef("e1");
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as Error).message).toBe("fill target is not a fillable element");
      expect((err as NavigatorError).code).toBe("act_fill_not_fillable");
      expect(harness.state.fillLog).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("fill on a heading is refused", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        { url: "https://example.com/", fields: [{ id: "h", matches: [], tag: "h1", ref: "e1" }] },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const err = await fillRef("e1");
      expect((err as Error).message).toBe("fill target is not a fillable element");
      expect((err as NavigatorError).code).toBe("act_fill_not_fillable");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("fill on a text input succeeds and records the value", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        {
          url: "https://example.com/",
          fields: [{ id: "txt", matches: [], tag: "input", type: "text", ref: "e1" }],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const result = await act(SESSION, { action: "fill", ref: "e1", text: "hello" });
      expect(result.urlChanged).toBe(false);
      expect(harness.state.fillLog).toEqual([{ fieldId: "txt", value: "hello" }]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("fill on a contenteditable element succeeds", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        {
          url: "https://example.com/",
          fields: [{ id: "ed", matches: [], tag: "div", editable: true, ref: "e1" }],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      await act(SESSION, { action: "fill", ref: "e1", text: "hello" });
      expect(harness.state.fillLog).toEqual([{ fieldId: "ed", value: "hello" }]);
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// T12: popups and JS dialogs
// ---------------------------------------------------------------------------

describe("T12: popups and JS dialogs", () => {
  test("R2: a popup whose page event arrives AFTER the click promise settles is still adopted (non-blocking grace)", async () => {
    // Production ordering (regression R2): the context "page" event for a
    // target=_blank popup can be delivered after the click promise resolves.
    // The old code cleared actInProgress in act's finally immediately after
    // the action and then BLOCKED up to 500 ms in a poll loop so the listener
    // classified the late popup correctly — every non-popup click paid the
    // full wait. SpeedUp Phase 1 made the grace NON-BLOCKING: act() stamps
    // session.popupGraceUntil and returns immediately; the listener queues a
    // popup arriving within the window and the NEXT op adopts it.
    const harness = makeHarness({
      url: "https://example.com/windows",
      frames: [
        { url: "https://example.com/windows", fields: [{ id: "link", matches: [], ref: "e1" }] },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const result = await act(SESSION, { action: "click", ref: "e1" });
      // act returned WITHOUT waiting out the grace — the click landed on the
      // original page and no popup exists yet.
      expect(result.url).toBe("https://example.com/windows");
      expect(result.urlChanged).toBe(false);
      // The late page event arrives now — after the action promise settled,
      // inside the grace window act stamped. The listener must QUEUE it (not
      // close it as spontaneous).
      harness.openPopup({
        url: "https://example.com/windows/new",
        title: "New Window",
        frames: [{ url: "https://example.com/windows/new" }],
        snapshotText: '- heading "New Window"',
      });
      // The NEXT op adopts the queued popup instead of closing it.
      const snap = await snapshot(SESSION);
      expect(snap.snapshot).toContain("New Window");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("SpeedUp Phase 1: a click that opens no popup does not wait out the grace window", async () => {
    // The old blocking waitForLatePopup polled the full 500 ms grace when no
    // popup was queued; the non-blocking popupGraceUntil stamp returns
    // immediately. The fake-browser click path takes milliseconds, so an
    // elapsed time well under the grace proves the wait is gone.
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [{ url: "https://example.com/", fields: [{ id: "btn", matches: [], ref: "e1" }] }],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const started = Date.now();
      await act(SESSION, { action: "click", ref: "e1" });
      const elapsed = Date.now() - started;
      expect(elapsed).toBeLessThan(400);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a popup opened during a click is followed and reported", async () => {
    let harness: Harness;
    harness = makeHarness({
      url: "https://example.com/windows",
      frames: [
        { url: "https://example.com/windows", fields: [{ id: "link", matches: [], ref: "e1" }] },
      ],
      onAction: (action) => {
        if (action === "click") {
          harness.openPopup({
            url: "https://example.com/windows/new",
            title: "New Window",
            frames: [{ url: "https://example.com/windows/new" }],
            snapshotText: '- heading "New Window"',
          });
        }
      },
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const result = await act(SESSION, { action: "click", ref: "e1" });
      // The act result reports the POPUP's URL — the agent sees the follow.
      expect(result.url).toBe("https://example.com/windows/new");
      expect(result.urlChanged).toBe(true);
      // Subsequent ops work on the popup.
      const snap = await snapshot(SESSION);
      expect(snap.snapshot).toContain("New Window");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a spontaneous popup (outside an action) is closed immediately", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [{ url: "https://example.com/", fields: [] }],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const popup = harness.openPopup({
        url: "https://example.com/ad",
        frames: [{ url: "https://example.com/ad" }],
      });
      // The context "page" handler closes non-action popups synchronously.
      expect(popup.closed).toBe(true);
      // The active page is unchanged.
      const result = await act(SESSION, { action: "click_at", x: 5, y: 5 });
      expect(result.url).toBe("https://example.com/");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a JS dialog during a click turns the action into an explicit error", async () => {
    // Wrapper object: TS cannot track closure assignments to a plain local.
    const dialogResult: { current: { dismissed: boolean } | null } = { current: null };
    const harness = makeHarness({
      url: "https://example.com/alerts",
      frames: [
        { url: "https://example.com/alerts", fields: [{ id: "btn", matches: [], ref: "e1" }] },
      ],
      onAction: (action, pageRt) => {
        if (action === "click") {
          dialogResult.current = harness.fireDialog(pageRt);
        }
      },
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const err = await act(SESSION, { action: "click", ref: "e1" }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as Error).message).toContain("JavaScript dialog");
      expect((err as NavigatorError).code).toBe("act_dialog_auto_dismissed");
      expect(dialogResult.current?.dismissed).toBe(true);
      expect(sessionCount()).toBe(1); // not tainted
    } finally {
      await closeSession(SESSION);
    }
  });

  test("when the followed popup closes, the session reverts to the previous page", async () => {
    let popupRt: PageRuntime | null = null;
    let harness: Harness;
    harness = makeHarness({
      url: "https://example.com/windows",
      frames: [
        { url: "https://example.com/windows", fields: [{ id: "link", matches: [], ref: "e1" }] },
      ],
      onAction: (action) => {
        if (action === "click" && popupRt === null) {
          popupRt = harness.openPopup({
            url: "https://example.com/windows/new",
            frames: [{ url: "https://example.com/windows/new" }],
          });
        }
      },
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const result = await act(SESSION, { action: "click", ref: "e1" });
      expect(result.url).toBe("https://example.com/windows/new");
      // The popup finishes its flow and closes itself.
      await (popupRt as PageRuntime | null)?.page.close();
      // The next op works on the reverted (original) page.
      const after = await act(SESSION, { action: "click_at", x: 5, y: 5 });
      expect(after.url).toBe("https://example.com/windows");
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// T19: non-HTML / bodiless document snapshots
// ---------------------------------------------------------------------------

describe("T19: non-HTML document snapshots", () => {
  test("an SVG document snapshots via :root instead of failing opaquely", async () => {
    const harness = makeHarness({
      url: "https://example.com/shapes.svg",
      documentShape: "svg",
      snapshotText: '- image "rect"',
      frames: [{ url: "https://example.com/shapes.svg" }],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const result = await snapshot(SESSION);
      expect(result.snapshot).toContain("rect");
      expect(harness.state.captureSelectors).toContain(":root");
      expect(harness.state.captureSelectors).not.toContain("body");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a bodiless HTML document snapshots via :root", async () => {
    const harness = makeHarness({
      url: "https://example.com/frameset",
      documentShape: "bodiless-html",
      snapshotText: "- generic",
      frames: [{ url: "https://example.com/frameset" }],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      await snapshot(SESSION);
      expect(harness.state.captureSelectors).toContain(":root");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an ordinary HTML document still captures via body", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      snapshotText: '- heading "Fake"',
      frames: [{ url: "https://example.com/" }],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      await snapshot(SESSION);
      expect(harness.state.captureSelectors).toContain("body");
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// Round-3 findings (0.7.16 fix round): native browser-UI refusals (E02/E04/
// E23) and the snapshot reveal scan (E38).
// ---------------------------------------------------------------------------

describe("round-3 E02/E04: browser-chrome shortcuts are refused fast", () => {
  const pressKey = async (key: string) =>
    act(SESSION, { action: "press", ref: "e1", key }).catch((e: unknown) => e);

  const makeSession = async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        {
          url: "https://example.com/",
          fields: [{ id: "target", matches: [], ref: "e1" }],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    return harness;
  };

  test("the observed wedge keys are refused with act_native_shortcut and nothing is dispatched", async () => {
    const harness = await makeSession();
    try {
      for (const key of [
        "Control+t",
        "Control+w",
        "Control+n",
        "Control+plus",
        "Control+minus",
        "Control+0",
      ]) {
        const err = await pressKey(key);
        expect(err).toBeInstanceOf(NavigatorError);
        expect((err as NavigatorError).code).toBe("act_native_shortcut");
        // Sanitized: no key material beyond the fixed message, no page content.
        expect((err as Error).message).not.toContain("example.com");
      }
      // Nothing was ever dispatched to the page.
      expect(harness.state.actions).toEqual([]);
      expect(sessionCount()).toBe(1); // refused fast, not tainted
    } finally {
      await closeSession(SESSION);
    }
  });

  test("tab-switching and chrome-focus combos are refused too (confinement invariant)", async () => {
    const harness = await makeSession();
    try {
      for (const key of ["Control+Tab", "Control+1", "Control+l", "Alt+F4", "F6"]) {
        const err = await pressKey(key);
        expect((err as NavigatorError).code).toBe("act_native_shortcut");
      }
      expect(harness.state.actions).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("ordinary page keys and the observed fast no-op shortcuts still dispatch", async () => {
    const harness = await makeSession();
    try {
      const enter = await act(SESSION, { action: "press", ref: "e1", key: "Enter" });
      expect(enter.urlChanged).toBe(false);
      // E01: Control+p/s/f were observed as page-confined fast no-ops — they
      // stay allowed (the denylist covers only chrome-reserved combos).
      await act(SESSION, { action: "press", ref: "e1", key: "Control+p" });
      expect(harness.state.actions).toEqual(["press", "press"]);
    } finally {
      await closeSession(SESSION);
    }
  });
});

describe("round-3 E23: native picker control clicks are refused fast", () => {
  const makeSession = async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        {
          url: "https://example.com/",
          fields: [
            { id: "date", matches: [], tag: "input", type: "date", ref: "e9" },
            { id: "color", matches: [], tag: "input", type: "color", ref: "e8" },
            { id: "file", matches: [], tag: "input", type: "file", ref: "e7" },
            { id: "txt", matches: [], tag: "input", type: "text", ref: "e1" },
          ],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    return harness;
  };

  test("date/color/file inputs are refused with act_native_control before any click dispatch", async () => {
    const harness = await makeSession();
    try {
      for (const ref of ["e9", "e8", "e7"]) {
        const err = await act(SESSION, { action: "click", ref }).catch((e: unknown) => e);
        expect(err).toBeInstanceOf(NavigatorError);
        expect((err as NavigatorError).code).toBe("act_native_control");
      }
      expect(harness.state.actions).toEqual([]);
      expect(sessionCount()).toBe(1); // refused fast, not tainted
    } finally {
      await closeSession(SESSION);
    }
  });

  test("ordinary clicks still dispatch (text input), and an unresolvable ref fails fast (0.9.1)", async () => {
    const harness = await makeSession();
    try {
      const ok = await act(SESSION, { action: "click", ref: "e1" });
      expect(ok.urlChanged).toBe(false);
      expect(harness.state.actions).toEqual(["click"]);
      // 0.9.1: a ref the bounded resolution cannot resolve fails fast with
      // the structured code instead of falling through to the full
      // actionability wait past the host op deadline.
      harness.state.actions.length = 0;
      const err = await act(SESSION, { action: "click", ref: "e999" }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("act_target_unresolvable");
      expect(harness.state.actions).toEqual([]);
      expect(sessionCount()).toBe(1); // refused fast, not tainted
    } finally {
      await closeSession(SESSION);
    }
  });
});

describe("round-3 E38: snapshot reveal scan for injected passwords", () => {
  const fillPassword = async () => {
    const fill = await fillSecret(SESSION, {
      password: PASSWORD,
      ref: "e1",
      field: "password",
      expectedHost: "example.com",
    });
    expect(fill.status).toBe("filled");
  };

  test("a page mirroring the filled password into visible text refuses the snapshot closed", async () => {
    const harness = makeHarness({
      url: "https://example.com/login",
      snapshotText: `- textbox "Password" [ref=e1]: ${PASSWORD}\n- text: "${PASSWORD}"`,
      frames: [
        {
          url: "https://example.com/login",
          fields: [passwordField("pw", { ref: "e1" })],
          dom: [
            domEl("input", [], { type: "password", value: PASSWORD }),
            domEl("span", [domText(PASSWORD)]),
          ],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      await fillPassword();
      const err = await snapshot(SESSION).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("snapshot_blocked_sensitive");
      // No secret material in the error.
      expect((err as Error).message).not.toContain(PASSWORD);
      expect(sessionCount()).toBe(1); // refused, not tainted
    } finally {
      await closeSession(SESSION);
    }
  });

  test("string backstop: a password that reached the capture through an accessible name refuses the snapshot", async () => {
    // The DOM walk is clean (no rendered text carries the password), but the
    // aria capture carries it inside an accessible name — the DOM scan cannot
    // see attribute-borne names, so the string-level backstop must catch it.
    const harness = makeHarness({
      url: "https://example.com/login",
      snapshotText: `- generic "password hint: ${PASSWORD}" [ref=e2]`,
      frames: [
        {
          url: "https://example.com/login",
          fields: [passwordField("pw", { ref: "e1" })],
          dom: [domEl("input", [], { type: "password", value: PASSWORD })],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      await fillPassword();
      const err = await snapshot(SESSION).catch((e: unknown) => e);
      expect((err as NavigatorError).code).toBe("snapshot_blocked_sensitive");
      expect((err as Error).message).not.toContain(PASSWORD);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("no false positive: the password only inside its own password input still snapshots (value redacted)", async () => {
    const harness = makeHarness({
      url: "https://example.com/login",
      snapshotText: `- textbox "Password" [ref=e1]: ${PASSWORD}`,
      frames: [
        {
          url: "https://example.com/login",
          fields: [passwordField("pw", { ref: "e1" })],
          dom: [domEl("input", [], { type: "password", value: PASSWORD })],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      await fillPassword();
      const result = await snapshot(SESSION);
      expect(result.snapshot).toContain("[REDACTED]");
      expect(result.snapshot).not.toContain(PASSWORD);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("fail-closed: a scan that cannot run refuses the snapshot with snapshot_blocked_sensitive", async () => {
    const harness = makeHarness({
      url: "https://example.com/login",
      snapshotText: '- textbox "Password" [ref=e1]: [REDACTED]',
      frames: [
        {
          url: "https://example.com/login",
          fields: [passwordField("pw", { ref: "e1" })],
          dom: [],
          evaluateThrows: true, // every frame evaluate fails — the scan cannot run
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      await fillPassword();
      const err = await snapshot(SESSION).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("snapshot_blocked_sensitive");
      expect((err as Error).message).not.toContain(PASSWORD);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a real navigation clears the set — a stale password never false-blocks the new document", async () => {
    const harness = makeHarness({
      url: "https://example.com/login",
      snapshotText: `- text: "leaked ${PASSWORD}"`,
      frames: [
        {
          url: "https://example.com/login",
          fields: [passwordField("pw", { ref: "e1" })],
          dom: [],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      await fillPassword();
      harness.simulateNavigation();
      await navigate(SESSION, "https://example.com/other");
      // Plant the old password as visible text on the NEW document — a stale
      // armed set would block this snapshot; a cleared one must not.
      (harness.mainPage.spec.frames[0] as TicketFrameSpec).dom = [
        domEl("div", [domText(`leaked ${PASSWORD}`)]),
      ];
      const result = await snapshot(SESSION);
      expect(result.snapshot).toContain("leaked");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an unarmed session snapshots normally even when the page text resembles a password", async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      snapshotText: `- text: "${PASSWORD}"`,
      frames: [{ url: "https://example.com/", dom: [domEl("div", [domText(PASSWORD)])] }],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      // No fill_secret ever ran — the scan is disarmed and pays nothing.
      const result = await snapshot(SESSION);
      expect(result.snapshot).toContain(PASSWORD);
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// SpeedUp Phase 1+2: navigate options, includeSnapshot, batched actions
// ---------------------------------------------------------------------------

describe("SpeedUp Phase 1+2: navigate options, includeSnapshot, batched actions", () => {
  const basicSpec = (): TicketPageSpec => ({
    url: "https://example.com/",
    title: "Fake",
    snapshotText: '- heading "Fake"\n- textbox "User" [ref=e1]',
    frames: [
      {
        url: "https://example.com/",
        fields: [
          { id: "txt", matches: [], tag: "input", type: "text", ref: "e1" },
          { id: "btn", matches: [], tag: "button", ref: "e2" },
          { id: "date", matches: [], tag: "input", type: "date", ref: "e9" },
        ],
      },
    ],
  });

  const makeSession = async (spec: TicketPageSpec, openOverrides: Record<string, unknown> = {}) => {
    const harness = makeHarness(spec);
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput(openOverrides));
    return harness;
  };

  test("navigate passes waitUntil to page.goto (default load, opt-in domcontentloaded)", async () => {
    const harness = await makeSession(basicSpec());
    try {
      const first = await navigate(SESSION, "https://example.com/a");
      expect(first.snapshot).toBeUndefined();
      expect(first.snapshotOmitted).toBeUndefined();
      expect(harness.state.gotoOptions[0]).toMatchObject({ waitUntil: "load" });
      await navigate(SESSION, "https://example.com/b", { waitUntil: "domcontentloaded" });
      expect(harness.state.gotoOptions[1]).toMatchObject({ waitUntil: "domcontentloaded" });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("navigate includeSnapshot returns the bounded post-navigation snapshot", async () => {
    await makeSession(basicSpec());
    try {
      const result = await navigate(SESSION, "https://example.com/", { includeSnapshot: true });
      expect(result.url).toBe("https://example.com/");
      expect(result.snapshot).toContain('- heading "Fake"');
      expect(result.snapshotOmitted).toBeUndefined();
    } finally {
      await closeSession(SESSION);
    }
  });

  test("navigate includeSnapshot omits an over-budget snapshot without failing the navigation", async () => {
    // A tiny per-result budget: the snapshot cannot fit next to the result
    // wrapper, so it is omitted with a structured reason — the navigation
    // itself still succeeds.
    await makeSession(basicSpec(), { maxResultBytes: 100 });
    try {
      const result = await navigate(SESSION, "https://example.com/", { includeSnapshot: true });
      expect(result.url).toBe("https://example.com/");
      expect(result.title).toBe("Fake");
      expect(result.snapshot).toBeUndefined();
      expect(result.snapshotOmitted).toBe("snapshot_too_large");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("act includeSnapshot returns the bounded post-op snapshot", async () => {
    await makeSession(basicSpec());
    try {
      const result = await act(SESSION, { action: "click", ref: "e2", includeSnapshot: true });
      expect(result.ok).toBe(true);
      expect(result.snapshot).toContain('- heading "Fake"');
      expect(result.snapshotOmitted).toBeUndefined();
    } finally {
      await closeSession(SESSION);
    }
  });

  test("act includeSnapshot omits a blocked snapshot without failing the action", async () => {
    // A filled password mirrored into visible text blocks the snapshot
    // (snapshot_blocked_sensitive) — the action itself still succeeds and
    // the result carries the structured omission reason.
    await makeSession({
      url: "https://example.com/login",
      title: "Login",
      snapshotText: `- textbox "Password" [ref=e1]: ${PASSWORD}\n- text: "${PASSWORD}"`,
      frames: [
        {
          url: "https://example.com/login",
          fields: [
            passwordField("pw", { ref: "e1" }),
            { id: "btn", matches: [], tag: "button", ref: "e2" },
          ],
          dom: [
            domEl("input", [], { type: "password", value: PASSWORD }),
            domEl("span", [domText(PASSWORD)]),
          ],
        },
      ],
    });
    try {
      const fill = await fillSecret(SESSION, {
        password: PASSWORD,
        ref: "e1",
        field: "password",
        expectedHost: "example.com",
      });
      expect(fill.status).toBe("filled");
      const result = await act(SESSION, { action: "click", ref: "e2", includeSnapshot: true });
      expect(result.ok).toBe(true);
      expect(result.snapshot).toBeUndefined();
      expect(result.snapshotOmitted).toBe("snapshot_blocked_sensitive");
      // No secret material in the result.
      expect(JSON.stringify(result)).not.toContain(PASSWORD);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("batched actions execute in order in one call with per-action statuses", async () => {
    const harness = await makeSession(basicSpec());
    try {
      const result = await act(SESSION, {
        actions: [
          { action: "fill", ref: "e1", text: "alice" },
          { action: "press", ref: "e1", key: "Enter" },
          { action: "click", ref: "e2" },
        ],
      });
      expect(result.ok).toBe(true);
      expect(result.stoppedReason).toBeUndefined();
      expect(result.actions).toEqual([
        { action: "fill", ok: true },
        { action: "press", ok: true },
        { action: "click", ok: true },
      ]);
      expect(result.url).toBe("https://example.com/");
      expect(result.urlChanged).toBe(false);
      // Every item ran through the same per-action path as single mode.
      expect(harness.state.fillLog).toEqual([{ fieldId: "txt", value: "alice" }]);
      expect(harness.state.actions).toEqual(["press", "click"]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("batched actions fail fast on a security refusal with per-action statuses", async () => {
    const harness = await makeSession(basicSpec());
    try {
      const result = await act(SESSION, {
        actions: [
          { action: "fill", ref: "e1", text: "alice" },
          { action: "click", ref: "e9" }, // date input — native picker refusal
          { action: "click", ref: "e2" }, // never executed
        ],
      });
      expect(result.ok).toBe(false);
      expect(result.stoppedReason).toBe("error");
      expect(result.actions?.length).toBe(2);
      expect(result.actions?.[0]).toEqual({ action: "fill", ok: true });
      expect(result.actions?.[1]?.action).toBe("click");
      expect(result.actions?.[1]?.ok).toBe(false);
      expect(result.actions?.[1]?.code).toBe("act_native_control");
      // The refused click never dispatched and the third item never ran.
      expect(harness.state.actions).toEqual([]);
      expect(harness.state.fillLog).toEqual([{ fieldId: "txt", value: "alice" }]);
      expect(sessionCount()).toBe(1); // refused fast, not tainted
    } finally {
      await closeSession(SESSION);
    }
  });

  test("batched actions fail fast on a browser-chrome shortcut refusal", async () => {
    const harness = await makeSession(basicSpec());
    try {
      const result = await act(SESSION, {
        actions: [
          { action: "press", ref: "e1", key: "Control+t" },
          { action: "click", ref: "e2" },
        ],
      });
      expect(result.ok).toBe(false);
      expect(result.stoppedReason).toBe("error");
      expect(result.actions?.[0]?.code).toBe("act_native_shortcut");
      expect(harness.state.actions).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("batched actions fail fast on a JS dialog", async () => {
    let harness: Harness;
    harness = makeHarness({
      ...basicSpec(),
      onAction: (action, pageRt) => {
        if (action === "click") harness.fireDialog(pageRt);
      },
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const result = await act(SESSION, {
        actions: [
          { action: "click", ref: "e2" },
          { action: "click", ref: "e2" },
        ],
      });
      expect(result.ok).toBe(false);
      expect(result.stoppedReason).toBe("dialog");
      expect(result.actions?.length).toBe(1);
      expect(result.actions?.[0]?.ok).toBe(false);
      expect(result.actions?.[0]?.code).toBe("act_dialog_auto_dismissed");
      // The dialog was auto-dismissed; the second click never ran.
      expect(harness.state.actions).toEqual(["click"]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("batched actions fail fast when an item opens a popup (and adopt it)", async () => {
    let harness: Harness;
    harness = makeHarness({
      ...basicSpec(),
      onAction: (action) => {
        if (action === "click") {
          harness.openPopup({
            url: "https://example.com/new",
            title: "New Window",
            frames: [{ url: "https://example.com/new" }],
            snapshotText: '- heading "New Window"',
          });
        }
      },
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    try {
      const result = await act(SESSION, {
        actions: [
          { action: "click", ref: "e2" },
          { action: "click", ref: "e2" },
        ],
      });
      expect(result.ok).toBe(false);
      expect(result.stoppedReason).toBe("popup");
      expect(result.actions).toEqual([{ action: "click", ok: true }]);
      // The popup was adopted — the final page state reports it.
      expect(result.url).toBe("https://example.com/new");
      expect(result.urlChanged).toBe(true);
      // Only the first click dispatched.
      expect(harness.state.actions).toEqual(["click"]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("batched actions with includeSnapshot return the final bounded snapshot", async () => {
    const harness = await makeSession(basicSpec());
    try {
      const result = await act(SESSION, {
        actions: [
          { action: "fill", ref: "e1", text: "alice" },
          { action: "click", ref: "e2" },
        ],
        includeSnapshot: true,
      });
      expect(result.ok).toBe(true);
      expect(result.snapshot).toContain('- heading "Fake"');
    } finally {
      await closeSession(SESSION);
    }
  });

  test("act re-checks the single-or-batch mode contract at runtime (fail-closed)", async () => {
    const harness = await makeSession(basicSpec());
    try {
      await expect(
        act(SESSION, { action: "click", ref: "e2", actions: [{ action: "click", ref: "e2" }] }),
      ).rejects.toThrow("mutually exclusive");
      await expect(act(SESSION, { actions: [] })).rejects.toThrow("non-empty");
      await expect(act(SESSION, {})).rejects.toThrow("requires action or actions");
      expect(harness.state.actions).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("single-action mode still throws on failure (strictly backward-compatible)", async () => {
    const harness = await makeSession(basicSpec());
    try {
      const err = await act(SESSION, { action: "click", ref: "e9" }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("act_native_control");
      // No structured batch fields on the single-action path.
      expect(harness.state.actions).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// 0.9.1: stale/missing act ref fails fast (act_target_unresolvable)
// ---------------------------------------------------------------------------

describe("0.9.1: stale/missing act ref fails fast with act_target_unresolvable", () => {
  const spec = (): TicketPageSpec => ({
    url: "https://example.com/",
    title: "Fake",
    snapshotText: '- heading "Fake"\n- textbox "User" [ref=e1]\n- button "Go" [ref=e2]',
    frames: [
      {
        url: "https://example.com/",
        fields: [
          { id: "txt", matches: [], tag: "input", type: "text", ref: "e1" },
          { id: "btn", matches: [], tag: "button", ref: "e2" },
        ],
      },
      {
        url: "https://example.com/frame",
        fields: [{ id: "fbtn", matches: [], tag: "button", ref: "f1e2" }],
      },
    ],
  });

  const makeSession = async (pageSpec: TicketPageSpec) => {
    const harness = makeHarness(pageSpec);
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    return harness;
  };

  test("single stale-ref click throws the structured code without dispatching", async () => {
    const harness = await makeSession(spec());
    try {
      const err = await act(SESSION, { action: "click", ref: "e999" }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("act_target_unresolvable");
      expect((err as NavigatorError).message).toContain("stale or missing");
      // The click never dispatched and the refusal did not taint the session.
      expect(harness.state.actions).toEqual([]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("single stale-ref fill, type and press throw the structured code without dispatching", async () => {
    const harness = await makeSession(spec());
    try {
      const fillErr = await act(SESSION, { action: "fill", ref: "e999", text: "x" }).catch(
        (e: unknown) => e,
      );
      expect((fillErr as NavigatorError).code).toBe("act_target_unresolvable");
      const typeErr = await act(SESSION, { action: "type", ref: "e999", text: "x" }).catch(
        (e: unknown) => e,
      );
      expect((typeErr as NavigatorError).code).toBe("act_target_unresolvable");
      const pressErr = await act(SESSION, { action: "press", ref: "e999", key: "Enter" }).catch(
        (e: unknown) => e,
      );
      expect((pressErr as NavigatorError).code).toBe("act_target_unresolvable");
      expect(harness.state.actions).toEqual([]);
      expect(harness.state.fillLog).toEqual([]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("batch fails fast on a stale-ref item and trailing items do not execute", async () => {
    const harness = await makeSession(spec());
    try {
      const result = await act(SESSION, {
        actions: [
          { action: "fill", ref: "e1", text: "alice" },
          { action: "click", ref: "e999" },
          { action: "fill", ref: "e1", text: "MUST NOT EXECUTE" },
        ],
      });
      expect(result.ok).toBe(false);
      expect(result.stoppedReason).toBe("error");
      expect(result.actions?.length).toBe(2);
      expect(result.actions?.[0]).toEqual({ action: "fill", ok: true });
      expect(result.actions?.[1]?.action).toBe("click");
      expect(result.actions?.[1]?.ok).toBe(false);
      expect(result.actions?.[1]?.code).toBe("act_target_unresolvable");
      // Only the first fill ran; the stale click never dispatched and the
      // trailing fill never executed.
      expect(harness.state.fillLog).toEqual([{ fieldId: "txt", value: "alice" }]);
      expect(harness.state.actions).toEqual([]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("frame-qualified refs still resolve and dispatch", async () => {
    const harness = await makeSession(spec());
    try {
      const result = await act(SESSION, { action: "click", ref: "f1e2" });
      expect(result.ok).toBe(true);
      expect(harness.state.actions).toEqual(["click"]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("refs from a previous document are stale after navigation and fail fast", async () => {
    const harness = await makeSession(spec());
    try {
      // Simulate a real navigation: the document is replaced, so the old
      // snapshot's refs no longer resolve while the new document's do.
      harness.simulateNavigation();
      const main = harness.mainPage.spec.frames[0];
      if (main !== undefined) {
        main.fields = [{ id: "newbtn", matches: [], tag: "button", ref: "e50" }];
      }
      const err = await act(SESSION, { action: "click", ref: "e2" }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("act_target_unresolvable");
      expect(harness.state.actions).toEqual([]);
      // The new document's ref resolves and dispatches normally.
      const ok = await act(SESSION, { action: "click", ref: "e50" });
      expect(ok.ok).toBe(true);
      expect(harness.state.actions).toEqual(["click"]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a wedged ref resolution hits the bound and fails fast, not the 35 s host timeout", async () => {
    const harness = await makeSession({ ...spec(), hangRefs: true });
    setActTargetResolutionTimeoutMsForTests(50);
    try {
      const started = Date.now();
      const err = await act(SESSION, { action: "click", ref: "e2" }).catch((e: unknown) => e);
      const elapsed = Date.now() - started;
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("act_target_unresolvable");
      // The shrunk bound (50 ms native + 1 s backstop) fired, nowhere near
      // the 35 s host op timeout that 0.9.0 produced on a stale ref.
      expect(elapsed).toBeLessThan(5_000);
      expect(harness.state.actions).toEqual([]);
      expect(sessionCount()).toBe(1); // fail-fast refusal, not a wedge taint
    } finally {
      setActTargetResolutionTimeoutMsForTests(null);
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// 0.9.1: the included snapshot is bounded by the overall snapshot timeout
// ---------------------------------------------------------------------------

describe("0.9.1: included snapshot degrades to snapshot_timeout omission on the overall bound", () => {
  const slowSpec = (): TicketPageSpec => ({
    url: "https://example.com/",
    title: "Fake",
    snapshotText: '- heading "Fake"\n- textbox "User" [ref=e1]\n- button "Go" [ref=e2]',
    // A slow capture: longer than the shrunk overall bound, shorter than
    // every inner per-phase bound.
    ariaSnapshotDelayMs: 300,
    frames: [
      {
        url: "https://example.com/",
        fields: [
          { id: "txt", matches: [], tag: "input", type: "text", ref: "e1" },
          { id: "btn", matches: [], tag: "button", ref: "e2" },
        ],
      },
    ],
  });

  const makeSession = async () => {
    const harness = makeHarness(slowSpec());
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    // Shrink the overall snapshot bound so the test does not sleep out the
    // real 60 s; the slow capture (300 ms) must breach it.
    setSnapshotOverallTimeoutMsForTests(100);
    return harness;
  };

  test("navigate includeSnapshot omits a slow snapshot without failing the navigation", async () => {
    await makeSession();
    try {
      const result = await navigate(SESSION, "https://example.com/", { includeSnapshot: true });
      // The navigation itself succeeded and the result was still returned.
      expect(result.url).toBe("https://example.com/");
      expect(result.title).toBe("Fake");
      expect(result.snapshot).toBeUndefined();
      expect(result.snapshotOmitted).toBe("snapshot_timeout");
      // The omission did not taint the session (deliberate 0.9.1 decision).
      expect(sessionCount()).toBe(1);
    } finally {
      setSnapshotOverallTimeoutMsForTests(null);
      await closeSession(SESSION);
    }
  });

  test("act includeSnapshot omits a slow snapshot without failing the action", async () => {
    const harness = await makeSession();
    try {
      const result = await act(SESSION, { action: "click", ref: "e2", includeSnapshot: true });
      expect(result.ok).toBe(true);
      expect(harness.state.actions).toEqual(["click"]);
      expect(result.snapshot).toBeUndefined();
      expect(result.snapshotOmitted).toBe("snapshot_timeout");
      expect(sessionCount()).toBe(1);
    } finally {
      setSnapshotOverallTimeoutMsForTests(null);
      await closeSession(SESSION);
    }
  });

  test("batched act includeSnapshot omits a slow snapshot without failing the batch", async () => {
    await makeSession();
    try {
      const result = await act(SESSION, {
        actions: [
          { action: "fill", ref: "e1", text: "alice" },
          { action: "click", ref: "e2" },
        ],
        includeSnapshot: true,
      });
      expect(result.ok).toBe(true);
      expect(result.actions).toEqual([
        { action: "fill", ok: true },
        { action: "click", ok: true },
      ]);
      expect(result.snapshot).toBeUndefined();
      expect(result.snapshotOmitted).toBe("snapshot_timeout");
      expect(sessionCount()).toBe(1);
    } finally {
      setSnapshotOverallTimeoutMsForTests(null);
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// 0.9.2 compact interactive-only snapshot mode (security ordering + wiring)
// ---------------------------------------------------------------------------

describe("0.9.2 compact snapshot mode", () => {
  const makeSession = async (spec: TicketPageSpec, openOverrides: Record<string, unknown> = {}) => {
    const harness = makeHarness(spec);
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput(openOverrides));
    return harness;
  };

  test("the reveal backstop runs on the FULL redacted tree before interactive compaction", async () => {
    // The DOM is clean (the password lives only in its own masked input -
    // the no-false-positive shape), but the aria capture carries the password
    // in a STATIC TEXT node that interactive mode would prune. If the
    // string-level backstop ran after compaction, the reveal would slip
    // through; it must refuse the snapshot closed on the full redacted tree.
    await makeSession({
      url: "https://example.com/login",
      snapshotText: `- textbox "Password" [ref=e1]: ${PASSWORD}\n- text "mirrored: ${PASSWORD}"`,
      frames: [
        {
          url: "https://example.com/login",
          fields: [passwordField("pw", { ref: "e1" })],
          dom: [domEl("input", [], { type: "password", value: PASSWORD })],
        },
      ],
    });
    try {
      const fill = await fillSecret(SESSION, {
        password: PASSWORD,
        ref: "e1",
        field: "password",
        expectedHost: "example.com",
      });
      expect(fill.status).toBe("filled");
      const err = await snapshot(SESSION, { mode: "interactive" }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("snapshot_blocked_sensitive");
      // No secret material in the error.
      expect((err as Error).message).not.toContain(PASSWORD);
      expect(sessionCount()).toBe(1); // refused, not tainted
    } finally {
      await closeSession(SESSION);
    }
  });

  test("navigate includeSnapshot + snapshotMode interactive returns the compacted snapshot", async () => {
    await makeSession({
      url: "https://example.com/",
      title: "Fake",
      snapshotText: '- heading "Fake"\n- text "static paragraph"\n- textbox "User" [ref=e1]',
      frames: [
        {
          url: "https://example.com/",
          fields: [{ id: "txt", matches: [], tag: "input", type: "text", ref: "e1" }],
        },
      ],
    });
    try {
      const result = await navigate(SESSION, "https://example.com/", {
        includeSnapshot: true,
        snapshotMode: "interactive",
      });
      expect(result.url).toBe("https://example.com/");
      expect(result.snapshotOmitted).toBeUndefined();
      expect(result.snapshot).toContain('- textbox "User" [ref=e1]');
      expect(result.snapshot).not.toContain("static paragraph");
      expect(result.snapshot).not.toContain("Fake");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("navigate includeSnapshot + snapshotMode interactive avoids a snapshot_too_large omission", async () => {
    // The full snapshot (~3 KB of static text) cannot fit next to the result
    // wrapper in an 800-byte budget; the interactive compaction (~30 B) can.
    const longText = "a".repeat(3000);
    await makeSession(
      {
        url: "https://example.com/",
        title: "Fake",
        snapshotText: [`- text "${longText}"`, '- textbox "User" [ref=e1]'].join("\n"),
        frames: [
          {
            url: "https://example.com/",
            fields: [{ id: "txt", matches: [], tag: "input", type: "text", ref: "e1" }],
          },
        ],
      },
      { maxResultBytes: 800 },
    );
    try {
      const full = await navigate(SESSION, "https://example.com/", { includeSnapshot: true });
      expect(full.snapshot).toBeUndefined();
      expect(full.snapshotOmitted).toBe("snapshot_too_large");
      // The navigation itself succeeded in both cases.
      expect(full.url).toBe("https://example.com/");

      const compacted = await navigate(SESSION, "https://example.com/", {
        includeSnapshot: true,
        snapshotMode: "interactive",
      });
      expect(compacted.snapshotOmitted).toBeUndefined();
      expect(compacted.snapshot).toContain('- textbox "User" [ref=e1]');
      expect(compacted.snapshot).not.toContain(longText);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("act includeSnapshot + snapshotMode compact returns the compacted post-op snapshot", async () => {
    await makeSession({
      url: "https://example.com/",
      title: "Fake",
      snapshotText: '- heading "Fake"\n- textbox "User" [ref=e1]\n- button "Go" [ref=e2]',
      frames: [
        {
          url: "https://example.com/",
          fields: [
            { id: "txt", matches: [], tag: "input", type: "text", ref: "e1" },
            { id: "btn", matches: [], tag: "button", ref: "e2" },
          ],
        },
      ],
    });
    try {
      const result = await act(SESSION, {
        action: "click",
        ref: "e2",
        includeSnapshot: true,
        snapshotMode: "compact",
      });
      expect(result.ok).toBe(true);
      expect(result.snapshotOmitted).toBeUndefined();
      expect(result.snapshot).toContain('- heading "Fake"');
      expect(result.snapshot).toContain("[ref=e1]");
      expect(result.snapshot).toContain("[ref=e2]");
    } finally {
      await closeSession(SESSION);
    }
  });

  // -------------------------------------------------------------------------
  // 0.9.15 budget-aware snapshot fitting (snapshot-budget-ssot ticket)
  // -------------------------------------------------------------------------

  // Multi-byte text built from code points keeps the repo Latin-script-only
  // (AGENTS.md) while exercising the UTF-8 byte measurement (2 bytes/char).
  const CYR = String.fromCodePoint(0x0410);
  const jsonBytes = (text: string): number => Buffer.byteLength(JSON.stringify(text), "utf8");

  /** A large tracker-like page: 2000 multi-byte rows (~200 KiB raw), a ref
   *  at the top and a ref-carrying challenge iframe at the very bottom. */
  const largePageSpec = (rows: number): TicketPageSpec => {
    const lines: string[] = ["- main:", '  - button "Act" [ref=e1]'];
    for (let i = 1; i <= rows; i++) {
      lines.push(`  - text "${CYR.repeat(40)} row ${i}"`);
    }
    lines.push('- iframe "Turnstile widget":');
    lines.push("  - generic:");
    lines.push('    - checkbox "Verify you are human" [ref=f1e2]');
    return {
      url: "https://example.com/",
      title: "Fake",
      snapshotText: lines.join("\n"),
      frames: [
        {
          url: "https://example.com/",
          fields: [{ id: "btn", matches: [], tag: "button", ref: "e1" }],
        },
      ],
    };
  };

  /** A large page of interactive controls: interactive mode keeps every
   *  button, so the compacted output exceeds a tight budget and the fitting
   *  ladder (and its telemetry) must run in interactive mode too. */
  const largeInteractiveSpec = (buttons: number): TicketPageSpec => {
    const lines: string[] = ["- main:"];
    for (let i = 1; i <= buttons; i++) {
      lines.push(`  - button "Action ${i}" [ref=e${i}]`);
    }
    return {
      url: "https://example.com/",
      title: "Fake",
      snapshotText: lines.join("\n"),
      frames: [
        {
          url: "https://example.com/",
          fields: [{ id: "btn", matches: [], tag: "button", ref: "e1" }],
        },
      ],
    };
  };

  test("navigate inline compact fits a large page to the inline budget instead of omitting (0.9.15)", async () => {
    // Session budget 300_000 (> the 128 KiB inline cap): the inline snapshot
    // must be capped at min(maxResultBytes, 128 KiB) minus the wrapper, so
    // the ~300 KiB raw page is truncated with an explicit marker and
    // ATTACHED — not omitted with snapshot_too_large.
    await makeSession(largePageSpec(3000), { maxResultBytes: 300_000 });
    try {
      const result = await navigate(SESSION, "https://example.com/", {
        includeSnapshot: true,
        snapshotMode: "compact",
      });
      expect(result.url).toBe("https://example.com/");
      expect(result.snapshotOmitted).toBeUndefined();
      expect(result.snapshot).toBeDefined();
      const text = result.snapshot as string;
      expect(jsonBytes(text)).toBeLessThanOrEqual(128 * 1024);
      // The inline cap forced the pass-3 truncation...
      expect(text).toContain("lines omitted to fit budget");
      // ...the top prefix (with its ref) is kept...
      expect(text).toContain("[ref=e1]");
      // ...and the ref-carrying iframe at the very bottom survives.
      expect(text).toContain("[ref=f1e2]");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("standalone snapshot compact uses the full session budget beyond the inline cap (0.9.15)", async () => {
    await makeSession(largePageSpec(2000), { maxResultBytes: 300_000 });
    try {
      const { snapshot: text } = await snapshot(SESSION, { mode: "compact" });
      // Larger than the 128 KiB inline cap — the standalone path gets the
      // full session budget...
      expect(jsonBytes(text)).toBeGreaterThan(128 * 1024);
      expect(jsonBytes(text)).toBeLessThanOrEqual(300_000);
      // ...and the ~200 KiB compact output fits at pass 1: no marker, and
      // the tail (row 2000) is present.
      expect(text).not.toContain("omitted to fit budget");
      expect(text).toContain("row 2000");
      expect(text).toContain("[ref=f1e2]");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("full mode stays strict while compact fits the same page (0.9.15)", async () => {
    await makeSession(largePageSpec(2000), { maxResultBytes: 150_000 });
    try {
      // "full" is verbatim: the ~200 KiB output exceeds the 150_000 budget
      // and is refused with snapshot_too_large.
      await expect(snapshot(SESSION, { mode: "full" })).rejects.toMatchObject({
        code: "snapshot_too_large",
      });
      expect(sessionCount()).toBe(1); // refused, not tainted
      // "compact" fits the same page to the budget with a marker.
      const { snapshot: text } = await snapshot(SESSION, { mode: "compact" });
      expect(jsonBytes(text)).toBeLessThanOrEqual(150_000);
      expect(text).toContain("lines omitted to fit budget");
      expect(text).toContain("[ref=f1e2]");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("snapshot telemetry distinguishes raw/compact stages and logs compacted_to_budget with mode/delivery (0.9.15/0.9.16)", async () => {
    const logged: Array<Record<string, unknown>> = [];
    const original = process.stdout.write;
    process.stdout.write = ((chunk: unknown) => {
      try {
        const parsed = JSON.parse(String(chunk)) as Record<string, unknown>;
        if (typeof parsed.event === "string") logged.push(parsed);
      } catch {
        // not a JSON log line
      }
      return true;
    }) as typeof process.stdout.write;
    try {
      await makeSession(largePageSpec(2000), { maxResultBytes: 150_000 });
      try {
        // Compact fitting runs -> compacted_to_budget with byte counts.
        await snapshot(SESSION, { mode: "compact" });
        const fitted = logged.find((l) => l.event === "snapshot.compacted_to_budget");
        expect(fitted).toBeDefined();
        expect(typeof fitted?.rawBytes).toBe("number");
        expect(typeof fitted?.compactBytes).toBe("number");
        expect(typeof fitted?.finalBytes).toBe("number");
        expect((fitted?.finalBytes as number) <= 150_000).toBe(true);
        expect((fitted?.omittedLines as number) > 0).toBe(true);
        expect(fitted?.limitBytes).toBe(150_000);
        // 0.9.16: the effective mode and the delivery path are logged, so
        // organic telemetry can distinguish standalone compact fittings.
        expect(fitted?.mode).toBe("compact");
        expect(fitted?.delivery).toBe("standalone");

        // Full-mode refusal -> snapshot.too_large with stage "compact".
        logged.length = 0;
        await expect(snapshot(SESSION, { mode: "full" })).rejects.toMatchObject({
          code: "snapshot_too_large",
        });
        const compactRefusal = logged.find((l) => l.event === "snapshot.too_large");
        expect(compactRefusal?.stage).toBe("compact");
      } finally {
        await closeSession(SESSION);
      }

      // 0.9.16: an INLINE compact fitting (navigate includeSnapshot) logs
      // delivery "inline" with the same mode.
      logged.length = 0;
      await makeSession(largePageSpec(3000), { maxResultBytes: 300_000 });
      try {
        const nav = await navigate(SESSION, "https://example.com/", {
          includeSnapshot: true,
          snapshotMode: "compact",
        });
        expect(nav.snapshotOmitted).toBeUndefined();
        expect(nav.snapshot).toBeDefined();
        const inlineFitted = logged.find((l) => l.event === "snapshot.compacted_to_budget");
        expect(inlineFitted).toBeDefined();
        expect(inlineFitted?.mode).toBe("compact");
        expect(inlineFitted?.delivery).toBe("inline");
        expect((inlineFitted?.omittedLines as number) > 0).toBe(true);
      } finally {
        await closeSession(SESSION);
      }

      // 0.9.16: an INTERACTIVE standalone fitting logs mode "interactive"
      // (a page of controls interactive mode cannot shrink below the budget).
      logged.length = 0;
      await makeSession(largeInteractiveSpec(2000), { maxResultBytes: 40_000 });
      try {
        const { snapshot: text } = await snapshot(SESSION, { mode: "interactive" });
        expect(jsonBytes(text)).toBeLessThanOrEqual(40_000);
        const interactiveFitted = logged.find((l) => l.event === "snapshot.compacted_to_budget");
        expect(interactiveFitted).toBeDefined();
        expect(interactiveFitted?.mode).toBe("interactive");
        expect(interactiveFitted?.delivery).toBe("standalone");
        expect((interactiveFitted?.omittedLines as number) > 0).toBe(true);
      } finally {
        await closeSession(SESSION);
      }

      // Raw capture over the 2 MiB OOM guard -> stage "raw".
      logged.length = 0;
      const huge = largePageSpec(1);
      huge.snapshotText = "x".repeat(2_100_000);
      await makeSession(huge, { maxResultBytes: 300_000 });
      try {
        await expect(snapshot(SESSION, { mode: "compact" })).rejects.toMatchObject({
          code: "snapshot_too_large",
        });
        const rawRefusal = logged.find((l) => l.event === "snapshot.too_large");
        expect(rawRefusal?.stage).toBe("raw");
      } finally {
        await closeSession(SESSION);
      }
    } finally {
      process.stdout.write = original;
    }
  });
});

// ---------------------------------------------------------------------------
// 0.9.3 inline visual feedback: opt-in inline screenshots on navigate/act
// (explicit includeScreenshot, or the session's autoScreenshot "on_change"
// mode with sha256 frame dedup and the sensitive_page suppression gate).
// ---------------------------------------------------------------------------

describe("0.9.3 inline visual feedback", () => {
  const inlineSpec = (): TicketPageSpec => ({
    url: "https://example.com/",
    title: "Fake",
    snapshotText: '- heading "Fake"\n- textbox "User" [ref=e1]\n- button "Go" [ref=e2]',
    frames: [
      {
        url: "https://example.com/",
        fields: [
          { id: "txt", matches: [], tag: "input", type: "text", ref: "e1" },
          { id: "btn", matches: [], tag: "button", ref: "e2" },
        ],
      },
    ],
  });

  const makeInlineSession = async (
    spec: TicketPageSpec,
    openOverrides: Record<string, unknown> = {},
  ) => {
    const harness = makeHarness(spec);
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput(openOverrides));
    return harness;
  };

  const loginSpec = (mirrorPassword: boolean): TicketPageSpec => ({
    url: "https://example.com/login",
    title: "Login",
    snapshotText: mirrorPassword
      ? `- textbox "Password" [ref=e1]: ${PASSWORD}\n- text: "${PASSWORD}"\n- button "Log in" [ref=e2]`
      : '- textbox "Password" [ref=e1]\n- button "Log in" [ref=e2]',
    frames: [
      {
        url: "https://example.com/login",
        fields: [
          passwordField("pw", { ref: "e1" }),
          { id: "btn", matches: [], tag: "button", ref: "e2" },
        ],
        dom: mirrorPassword
          ? [
              domEl("input", [], { type: "password", value: PASSWORD }),
              domEl("span", [domText(PASSWORD)]),
            ]
          : [domEl("input", [], { type: "password", value: PASSWORD })],
      },
    ],
  });

  const fillLoginPassword = async () => {
    const fill = await fillSecret(SESSION, {
      password: PASSWORD,
      ref: "e1",
      field: "password",
      expectedHost: "example.com",
    });
    expect(fill.status).toBe("filled");
  };

  test("navigate without a screenshot request attaches no screenshot fields and captures nothing", async () => {
    const harness = await makeInlineSession(inlineSpec());
    try {
      const result = await navigate(SESSION, "https://example.com/");
      expect(result.screenshot).toBeUndefined();
      expect(result.screenshotOmitted).toBeUndefined();
      expect(result.screenshotUnchanged).toBeUndefined();
      expect(harness.state.screenshotOptions).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("navigate includeScreenshot returns a bounded, disclosure-protected inline JPEG", async () => {
    const harness = await makeInlineSession(inlineSpec());
    try {
      const result = await navigate(SESSION, "https://example.com/", {
        includeScreenshot: true,
      });
      expect(result.screenshot?.mimeType).toBe("image/jpeg");
      expect(result.screenshot?.bytes).toBe(100);
      expect(result.screenshot?.imageBase64).toBe(Buffer.alloc(100, 0xab).toString("base64"));
      expect(result.screenshotOmitted).toBeUndefined();
      expect(result.screenshotUnchanged).toBeUndefined();
      // The capture ran under the disclosure protection (password-input
      // masking) at the top of the inline quality ladder.
      expect(harness.state.screenshotOptions[0]).toMatchObject({
        type: "jpeg",
        quality: 40,
        maskColor: "#000000",
      });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("act includeScreenshot returns a bounded inline JPEG in single and batch mode", async () => {
    const harness = await makeInlineSession(inlineSpec());
    try {
      const single = await act(SESSION, { action: "click", ref: "e2", includeScreenshot: true });
      expect(single.ok).toBe(true);
      expect(single.screenshot?.bytes).toBe(100);
      expect(harness.state.screenshotOptions.length).toBe(1);
      // Batch mode captures ONCE after the final action.
      const batch = await act(SESSION, {
        actions: [
          { action: "fill", ref: "e1", text: "alice" },
          { action: "click", ref: "e2" },
        ],
        includeScreenshot: true,
      });
      expect(batch.ok).toBe(true);
      expect(batch.screenshot?.bytes).toBe(100);
      expect(harness.state.screenshotOptions.length).toBe(2);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("autoScreenshot on_change attaches on navigate and dedups an identical frame", async () => {
    const harness = await makeInlineSession(inlineSpec(), { autoScreenshot: "on_change" });
    try {
      const first = await navigate(SESSION, "https://example.com/");
      expect(first.screenshot?.bytes).toBe(100);
      const capturesAfterFirst = harness.state.screenshotOptions.length;
      // A no-op act on the unchanged page: the capture RUNS (hash-based
      // dedup, not capture-skipping) but 0 image bytes are re-sent.
      const second = await act(SESSION, { action: "click", ref: "e2" });
      expect(second.ok).toBe(true);
      expect(second.screenshot).toBeUndefined();
      expect(second.screenshotOmitted).toBeUndefined();
      expect(second.screenshotUnchanged).toBe(true);
      expect(harness.state.screenshotOptions.length).toBe(capturesAfterFirst + 1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("autoScreenshot on_change re-attaches when the frame hash changes", async () => {
    let calls = 0;
    const spec = inlineSpec();
    spec.screenshotBody = () => Buffer.alloc(100, ++calls);
    await makeInlineSession(spec, { autoScreenshot: "on_change" });
    try {
      const first = await navigate(SESSION, "https://example.com/");
      expect(first.screenshot).toBeDefined();
      const second = await act(SESSION, { action: "click", ref: "e2" });
      expect(second.screenshot).toBeDefined();
      expect(second.screenshotUnchanged).toBeUndefined();
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an explicit includeScreenshot always returns the image, even on an unchanged frame", async () => {
    await makeInlineSession(inlineSpec(), { autoScreenshot: "on_change" });
    try {
      await navigate(SESSION, "https://example.com/"); // auto attach (hash stored)
      const explicit = await act(SESSION, {
        action: "click",
        ref: "e2",
        includeScreenshot: true,
      });
      expect(explicit.screenshot?.bytes).toBe(100);
      expect(explicit.screenshotUnchanged).toBeUndefined();
    } finally {
      await closeSession(SESSION);
    }
  });

  test("autoScreenshot is suppressed with sensitive_page while a password is armed and resumes after a real navigation", async () => {
    const harness = await makeInlineSession(loginSpec(false), {
      autoScreenshot: "on_change",
    });
    try {
      await fillLoginPassword();
      // fill_secret NEVER captures, even with autoScreenshot on_change.
      expect(harness.state.screenshotOptions).toEqual([]);
      // An act on the password page: suppressed WITHOUT touching pixels.
      const onPasswordPage = await act(SESSION, { action: "click", ref: "e2" });
      expect(onPasswordPage.ok).toBe(true);
      expect(onPasswordPage.screenshot).toBeUndefined();
      expect(onPasswordPage.screenshotOmitted).toBe("sensitive_page");
      expect(harness.state.screenshotOptions).toEqual([]);
      // A real navigation clears the armed set (marker lost) — the automatic
      // capture resumes.
      harness.simulateNavigation();
      const away = await navigate(SESSION, "https://example.com/other");
      expect(away.screenshot?.bytes).toBe(100);
      expect(away.screenshotOmitted).toBeUndefined();
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an explicit includeScreenshot on an armed page runs the disclosure gate (a plain-text reveal blocks)", async () => {
    await makeInlineSession(loginSpec(true));
    try {
      await fillLoginPassword();
      const result = await act(SESSION, { action: "click", ref: "e2", includeScreenshot: true });
      // The host action still succeeds; the capture is refused closed.
      expect(result.ok).toBe(true);
      expect(result.screenshot).toBeUndefined();
      expect(result.screenshotOmitted).toBe("screenshot_blocked_sensitive");
      expect(JSON.stringify(result)).not.toContain(PASSWORD);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an inline capture that fits neither quality is omitted with too_large (96 KiB cap)", async () => {
    const spec = inlineSpec();
    spec.screenshotBody = () => Buffer.alloc(80_000, 0xcd); // ~107 KiB base64 at any quality
    const harness = await makeInlineSession(spec);
    try {
      const result = await navigate(SESSION, "https://example.com/", {
        includeScreenshot: true,
      });
      expect(result.url).toBe("https://example.com/");
      expect(result.screenshot).toBeUndefined();
      expect(result.screenshotOmitted).toBe("too_large");
      // Both ladder steps were attempted.
      expect(harness.state.screenshotOptions.map((o) => o.quality)).toEqual([40, 20]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an inline capture between the old 48 KiB and the new 96 KiB ceiling is attached (0.9.15)", async () => {
    const spec = inlineSpec();
    spec.screenshotBody = () => Buffer.alloc(60_000, 0xcd); // ~80 KiB base64
    const harness = await makeInlineSession(spec);
    try {
      const result = await navigate(SESSION, "https://example.com/", {
        includeScreenshot: true,
      });
      expect(result.screenshot?.bytes).toBe(60_000);
      expect(result.screenshotOmitted).toBeUndefined();
      // Fits at the first ladder step under the raised 96 KiB ceiling —
      // under the old 48 KiB ceiling this was omitted with too_large.
      expect(harness.state.screenshotOptions.map((o) => o.quality)).toEqual([40]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("the remaining wire budget bounds the inline capture (snapshot budgeted first)", async () => {
    // A tiny per-result budget leaves no room next to the result wrapper:
    // the omission short-circuits BEFORE any settle/disclosure-scan/capture
    // (review fix) — no pixels are touched at all.
    const harness = await makeInlineSession(inlineSpec(), { maxResultBytes: 100 });
    try {
      const result = await navigate(SESSION, "https://example.com/", {
        includeSnapshot: true,
        includeScreenshot: true,
      });
      expect(result.url).toBe("https://example.com/");
      expect(result.screenshot).toBeUndefined();
      expect(result.screenshotOmitted).toBe("too_large");
      // No capture ran: the budget short-circuit fired before the ladder.
      expect(harness.state.screenshotOptions).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("the quality ladder steps down from 40 to 20 until the base64 fits", async () => {
    const spec = inlineSpec();
    // q=40 yields ~107 KiB base64 — over the 96 KiB inline ceiling — so the
    // ladder steps down to q=20, whose tiny capture fits.
    spec.screenshotBody = (options) =>
      options.quality === 40 ? Buffer.alloc(80_000, 0xcd) : Buffer.alloc(100, 0xab);
    const harness = await makeInlineSession(spec);
    try {
      const result = await navigate(SESSION, "https://example.com/", {
        includeScreenshot: true,
      });
      expect(result.screenshot?.bytes).toBe(100);
      expect(harness.state.screenshotOptions.map((o) => o.quality)).toEqual([40, 20]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a wedged inline capture degrades to screenshot_timeout WITHOUT tainting the session", async () => {
    setInlineScreenshotTimeoutMsForTests(50);
    const spec = inlineSpec();
    spec.screenshotBody = () => new Promise<Buffer>(() => {}); // never resolves
    await makeInlineSession(spec);
    try {
      const result = await navigate(SESSION, "https://example.com/", {
        includeScreenshot: true,
      });
      expect(result.url).toBe("https://example.com/");
      expect(result.screenshot).toBeUndefined();
      expect(result.screenshotOmitted).toBe("screenshot_timeout");
      // Not tainted: the session still serves the next op.
      expect(sessionCount()).toBe(1);
      const after = await navigate(SESSION, "https://example.com/after");
      expect(after.url).toBe("https://example.com/after");
    } finally {
      setInlineScreenshotTimeoutMsForTests(null);
      await closeSession(SESSION);
    }
  });

  test("a capture failure never fails the host action and never leaks the raw error", async () => {
    const spec = inlineSpec();
    spec.screenshotBody = () => {
      throw new Error("raw playwright error echoing page content");
    };
    await makeInlineSession(spec);
    try {
      const result = await act(SESSION, { action: "click", ref: "e2", includeScreenshot: true });
      expect(result.ok).toBe(true);
      expect(result.screenshot).toBeUndefined();
      expect(result.screenshotOmitted).toBe("screenshot_unmaskable");
      expect(JSON.stringify(result)).not.toContain("raw playwright error");
    } finally {
      await closeSession(SESSION);
    }
  });
});
