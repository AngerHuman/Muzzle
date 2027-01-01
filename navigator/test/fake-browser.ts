/**
 * Shared fake-browser harness for the navigator session tests (extracted
 * from sessions-tickets.test.ts in 0.9.19 so the drag/reload/deadline suites
 * exercise the same fake Page/Context/Browser surface). The fake browser
 * runs the REAL in-page functions (reveal scan, challenge scan, target
 * checks, editable-content ops) inside per-frame node:vm contexts — each
 * context is a fresh globalThis, so a simulated navigation naturally gets a
 * fresh document, exactly like a real browser.
 *
 * 0.10.4 T1: simulateNavigation() additionally fires the page's 'load'
 * handlers — the host-side cross-document signal the injected-password
 * lifecycle now runs on (a real navigation fires 'load'; a same-document
 * pushState/hash change does not, and the harness's URL-only pushState
 * helpers model exactly that).
 *
 * 0.9.19 extensions for the drag/reload suites: page.mouse.move/down/up
 * recording, locator.boundingBox for aria-ref endpoints, page.reload
 * recording, and never-resolving capture hooks (hangRefs / hangBox /
 * hangAriaSnapshot / screenshotBody / reloadBody).
 *
 * This module constructs ONLY the fake Playwright objects — never the
 * SessionService/EgressIngress root objects (architecture rule: main.ts is
 * the sole composition root; test files wire those themselves).
 */
import vm from "node:vm";
import type { Browser, BrowserContext, Frame, Page } from "playwright-core";

// ---------------------------------------------------------------------------
// Fake browser harness
// ---------------------------------------------------------------------------

/** A fake DOM node for the reveal scan (structural subset). */
export interface FakeDomNode {
  nodeType: number;
  tagName?: string;
  type?: string;
  value?: string;
  textContent?: string;
  childNodes?: FakeDomNode[];
  style?: { display?: string } | null;
  shadowRoot?: FakeDomNode | null;
}

export const domText = (text: string): FakeDomNode => ({ nodeType: 3, textContent: text });
export const domEl = (
  tagName: string,
  children: FakeDomNode[] = [],
  extra: Partial<FakeDomNode> = {},
): FakeDomNode => ({ nodeType: 1, tagName, childNodes: children, ...extra });

export interface TicketField {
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
  /**
   * 0.9.19 drag tests: the boundingBox this field's aria-ref locator
   * returns (main-frame CSS viewport pixels). Absent keeps a default box;
   * explicit null makes the locator resolve to null (unresolvable endpoint).
   */
  box?: { x: number; y: number; width: number; height: number } | null;
  /**
   * 0.9.19 drag tests: this field's boundingBox never settles (a wedged
   * endpoint resolution that ignores the native timeout option).
   */
  hangBox?: boolean;
  /** Cached fake handle (harness-internal). */
  __handle?: unknown;
  /** Cached fake element (harness-internal; identity matters for === checks). */
  __el?: unknown;
}

export interface TicketFrameSpec {
  url: string;
  title?: string;
  bodyText?: string;
  fields?: TicketField[];
  /** DOM childNodes for the reveal scan (default: empty). Read lazily. */
  dom?: FakeDomNode[];
  evaluateThrows?: boolean;
}

export interface TicketPageSpec {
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
  /**
   * 0.9.19 deadline tests: the aria capture never settles (a wedged capture
   * that must hit the op capture budget and degrade to a structured
   * omission instead of hanging the host op).
   */
  hangAriaSnapshot?: boolean;
  /**
   * 0.9.19 reload tests: custom page.reload behavior (receives the reload
   * options; may resolve with a fake response, throw, or never settle).
   * Absent keeps the default no-op reload returning null.
   */
  reloadBody?: (options: Record<string, unknown> | undefined) => unknown;
  /**
   * 0.9.19 drag tests: every page.mouse.move/down/up call never settles (a
   * wedged input dispatch that must hit the act backstop).
   */
  hangMouse?: boolean;
  /**
   * 0.9.19 drag tests: page.mouse.move throws this error (driver failure /
   * native-timeout-shaped error mapping tests).
   */
  mouseError?: Error;
}

export interface FrameRuntime {
  spec: TicketFrameSpec;
  ctx: vm.Context;
  /** Owning page — a navigation rebuilds page.frames, detaching old frames. */
  pageRt?: PageRuntime;
  /** Cached frame wrapper (stable identity across page.frames() calls). */
  wrapper?: unknown;
}

export interface PageRuntime {
  spec: TicketPageSpec;
  frames: FrameRuntime[];
  closed: boolean;
  handlers: Record<string, Array<(arg: unknown) => void>>;
  page: Page;
  /** Rebuild every frame context (fresh globalThis) and fire 'load' — a real navigation. */
  simulateNavigation: () => void;
}

export interface HarnessState {
  fillLog: Array<{ fieldId: string; value: string }>;
  captureSelectors: string[];
  actions: string[];
  screenshotOptions: Array<Record<string, unknown>>;
  /** The options object of every page.goto call (SpeedUp Phase 2 waitUntil). */
  gotoOptions: Array<Record<string, unknown> | undefined>;
  /**
   * 0.9.19 drag tests: every page.mouse.move/down/up call, in order
   * (move entries carry x/y and the steps option when passed).
   * HITP Phase 1 PR 2: extended with the operator-input dispatches —
   * click/dblclick entries carry x/y (and the button when passed), wheel
   * entries carry deltaX/deltaY, down/up entries carry the button when
   * passed. Existing move/down/up entry shapes are unchanged.
   */
  mouseEvents: Array<{
    type: string;
    x?: number;
    y?: number;
    steps?: number;
    button?: string;
    deltaX?: number;
    deltaY?: number;
  }>;
  /**
   * HITP Phase 1 PR 2: every page.keyboard.down/up/press/insertText call,
   * in order (insertText entries carry the text).
   */
  keyboardEvents: Array<{ type: string; key?: string; text?: string }>;
  /** 0.9.19 reload tests: the options object of every page.reload call. */
  reloadOptions: Array<Record<string, unknown> | undefined>;
  pages: PageRuntime[];
  /** Hook run after each handle evaluate — used to simulate mid-fill
   *  navigation deterministically (T5). */
  onHandleEvaluate?: () => void;
}

export interface Harness {
  browser: Browser;
  state: HarnessState;
  mainPage: PageRuntime;
  simulateNavigation: () => void;
  openPopup: (popupSpec: TicketPageSpec) => PageRuntime;
  fireDialog: (pageRt: PageRuntime) => { dismissed: boolean };
}

export const originOf = (url: string, mainOrigin: string): string => {
  if (url === "about:blank" || url === "about:srcdoc") return mainOrigin;
  try {
    return new URL(url).origin;
  } catch {
    return "null";
  }
};

/**
 * 0.10.4 T19a: a fake driver JSHandle over an in-page op result (the
 * phase-1 clear/hide/prep result held for the phase-4 restore). Playwright
 * passes handle args BY REFERENCE, so the fake tags its handles and
 * runFakeInCtx substitutes the live in-page result object they wrap instead
 * of JSON-round-tripping them (which would drop the non-enumerable stash).
 * Exported so every vm-backed fake harness shares one implementation.
 */
export interface FakeOpHandle {
  __muzzleFakeOpHandle: true;
  __opResult: unknown;
  evaluate: (summaryFn: (r: never) => unknown) => Promise<unknown>;
  dispose: () => Promise<void>;
}

export const isFakeOpHandle = (v: unknown): v is FakeOpHandle =>
  typeof v === "object" &&
  v !== null &&
  (v as Record<string, unknown>).__muzzleFakeOpHandle === true;

const containsFakeOpHandle = (v: unknown): boolean => {
  if (isFakeOpHandle(v)) return true;
  if (Array.isArray(v)) return v.some(containsFakeOpHandle);
  if (typeof v === "object" && v !== null) {
    return Object.values(v).some(containsFakeOpHandle);
  }
  return false;
};

export const substituteFakeOpHandles = (v: unknown): unknown => {
  if (isFakeOpHandle(v)) return v.__opResult;
  if (Array.isArray(v)) return v.map(substituteFakeOpHandles);
  if (typeof v === "object" && v !== null) {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v)) out[k] = substituteFakeOpHandles(val);
    return out;
  }
  return v;
};

/**
 * Run an in-page function in a vm context, JSON-serializing the argument
 * like Playwright does for plain values — unless the argument carries a
 * fake op handle, which is substituted by reference (the phase-4 restore
 * request carries the phase-1 result handle as `result`).
 */
export const runFakeInCtx = (
  ctx: vm.Context,
  fn: (arg?: unknown) => unknown,
  arg?: unknown,
): unknown => {
  const fnStr = fn.toString();
  if (containsFakeOpHandle(arg)) {
    (ctx as Record<string, unknown>).__arg = substituteFakeOpHandles(arg);
    return vm.runInContext(`(${fnStr})(__arg)`, ctx);
  }
  const argStr = arg === undefined ? "undefined" : JSON.stringify(arg);
  return vm.runInContext(`(${fnStr})(${argStr})`, ctx);
};

/**
 * Host-side variant of makeFakeOpHandle for fakes that run the in-page ops
 * directly in the test process (no vm context): handle.evaluate applies the
 * summary fn to the result host-side, and runFakeInCtx-style arg
 * substitution (substituteFakeOpHandles) passes the result back by
 * reference when the handle rides on a later request.
 */
export function makeHostOpHandle(result: unknown): FakeOpHandle {
  return {
    __muzzleFakeOpHandle: true,
    __opResult: result,
    evaluate: async (summaryFn: (r: never) => unknown) => summaryFn(result as never),
    dispose: async () => {},
  };
}

/**
 * Wrap an in-page op result as a fake driver JSHandle: handle.evaluate runs
 * the summary fn IN THE SAME CONTEXT against the live result object (the
 * non-enumerable stash stays in-page), dispose releases the context global.
 */
export function makeFakeOpHandle(ctx: vm.Context, result: unknown): FakeOpHandle {
  (ctx as Record<string, unknown>).__opResult = result;
  return {
    __muzzleFakeOpHandle: true,
    __opResult: result,
    evaluate: async (summaryFn: (r: never) => unknown) =>
      vm.runInContext(`(${summaryFn.toString()})(__opResult)`, ctx),
    dispose: async () => {
      delete (ctx as Record<string, unknown>).__opResult;
    },
  };
}

export function makeHarness(spec: TicketPageSpec): Harness {
  const state: HarnessState = {
    fillLog: [],
    captureSelectors: [],
    actions: [],
    screenshotOptions: [],
    gotoOptions: [],
    mouseEvents: [],
    keyboardEvents: [],
    reloadOptions: [],
    pages: [],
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
    // 0.10.4 T19a: the fill-target gate cross-checks the IDL type property
    // against the content attribute — the fake carries both consistently.
    getAttribute: (name: string) => (name === "type" ? (field.type ?? "text") : null),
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
        if (pageRt.spec.hangAriaSnapshot === true) {
          // 0.9.19 wedged capture: never settles, whatever bound the caller
          // passed (the op capture budget must fire and degrade to an
          // omission instead of hanging the host op).
          return await new Promise<string>(() => {});
        }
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
    // 0.10.4 T1: a real navigation replaces the document AND fires the
    // driver 'load' event — the host-side signal reconcileInjectedPasswords
    // runs on. Same-document pushState/hash helpers only change the URL and
    // deliberately fire nothing.
    pageRt.simulateNavigation = () => {
      buildFrames();
      for (const cb of pageRt.handlers.load ?? []) cb(undefined);
    };

    const frameObjects = () =>
      pageRt.frames.map((frameRt) => {
        if (frameRt.wrapper === undefined) {
          frameRt.wrapper = {
            url: () => frameRt.spec.url,
            evaluate: async (fn: (arg?: unknown) => unknown, arg?: unknown) => {
              if (frameRt.spec.evaluateThrows === true) throw new Error("frame detached");
              return runFakeInCtx(frameRt.ctx, fn, arg);
            },
            // 0.10.4 T19a: phase-1 ops run through evaluateHandle — the op
            // result (carrying the non-enumerable stash) is held as a driver
            // handle; handle.evaluate runs the summary fn IN THE SAME
            // CONTEXT against the live result object.
            evaluateHandle: async (fn: (arg?: unknown) => unknown, arg?: unknown) => {
              if (frameRt.spec.evaluateThrows === true) throw new Error("frame detached");
              return makeFakeOpHandle(frameRt.ctx, runFakeInCtx(frameRt.ctx, fn, arg));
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
      // 0.9.21: the fused snapshot prep phase identity-compares each frame
      // against page.mainFrame() to set isMainFrame — the wrapper cache
      // above keeps the identity stable across frames()/mainFrame() calls.
      mainFrame: () => frameObjects()[0] as unknown as Frame,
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
            // 0.9.19 drag endpoints: bounded boundingBox in main-frame CSS
            // viewport pixels. Explicit field.box === null resolves to null
            // (unresolvable endpoint); field.hangBox (or hangRefs) never
            // settles; absent box keeps a default 100x20 box at (10,10).
            boundingBox: async () => {
              if (pageSpec.hangRefs === true || found?.field.hangBox === true) {
                return await new Promise<null>(() => {});
              }
              if (found === null || found.field.visible === false) return null;
              if (found.field.box === null) return null;
              return found.field.box ?? { x: 10, y: 10, width: 100, height: 20 };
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
        runFakeInCtx((pageRt.frames[0] as FrameRuntime).ctx, fn, arg),
      goto: async (url: string, options?: Record<string, unknown>) => {
        state.gotoOptions.push(options);
        pageSpec.url = url;
        const main = pageSpec.frames[0];
        if (main !== undefined) main.url = url;
      },
      // 0.9.19: page.reload — records the options and delegates to the
      // spec's reloadBody when present (fake response / throw / hang).
      reload: async (options?: Record<string, unknown>) => {
        state.reloadOptions.push(options);
        if (pageSpec.reloadBody !== undefined) {
          return (await pageSpec.reloadBody(options)) as never;
        }
        return null;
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
        click: async (x?: number, y?: number, options?: { button?: string }) => {
          state.actions.push("click_at");
          state.mouseEvents.push({
            type: "click",
            ...(x !== undefined ? { x } : {}),
            ...(y !== undefined ? { y } : {}),
            ...(options?.button !== undefined ? { button: options.button } : {}),
          });
          pageSpec.onAction?.("click_at", pageRt);
        },
        // 0.9.19 drag tests: the raw mouse sequence, recorded in order.
        move: async (x: number, y: number, options?: { steps?: number }) => {
          state.mouseEvents.push({
            type: "move",
            x,
            y,
            ...(options?.steps !== undefined ? { steps: options.steps } : {}),
          });
          pageSpec.onAction?.("mouse_move", pageRt);
          if (pageSpec.hangMouse === true) return await new Promise<void>(() => {});
          if (pageSpec.mouseError !== undefined) throw pageSpec.mouseError;
        },
        down: async (options?: { button?: string }) => {
          state.mouseEvents.push({
            type: "down",
            ...(options?.button !== undefined ? { button: options.button } : {}),
          });
          pageSpec.onAction?.("mouse_down", pageRt);
          if (pageSpec.hangMouse === true) return await new Promise<void>(() => {});
        },
        up: async (options?: { button?: string }) => {
          state.mouseEvents.push({
            type: "up",
            ...(options?.button !== undefined ? { button: options.button } : {}),
          });
          pageSpec.onAction?.("mouse_up", pageRt);
          if (pageSpec.hangMouse === true) return await new Promise<void>(() => {});
        },
        // HITP Phase 1 PR 2: the operator-input dispatches.
        dblclick: async (x: number, y: number, options?: { button?: string }) => {
          state.mouseEvents.push({
            type: "dblclick",
            x,
            y,
            ...(options?.button !== undefined ? { button: options.button } : {}),
          });
          pageSpec.onAction?.("dblclick", pageRt);
          if (pageSpec.hangMouse === true) return await new Promise<void>(() => {});
        },
        wheel: async (deltaX: number, deltaY: number) => {
          state.mouseEvents.push({ type: "wheel", deltaX, deltaY });
          pageSpec.onAction?.("wheel", pageRt);
          if (pageSpec.hangMouse === true) return await new Promise<void>(() => {});
        },
      },
      // HITP Phase 1 PR 2: the operator-input keyboard dispatches.
      keyboard: {
        down: async (key: string) => {
          state.keyboardEvents.push({ type: "down", key });
        },
        up: async (key: string) => {
          state.keyboardEvents.push({ type: "up", key });
        },
        press: async (key: string) => {
          state.keyboardEvents.push({ type: "press", key });
        },
        insertText: async (text: string) => {
          state.keyboardEvents.push({ type: "insertText", text });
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
