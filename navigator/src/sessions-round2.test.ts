/**
 * Round-2 fix tests (0.7.15 browser MCP findings):
 * - snapshot retry driver: transient frame churn rides through cycle
 *   retries; transient empty captures are retried and then either settle or
 *   fail with the structured snapshot_not_settled error (never a silent
 *   {snapshot:""} success on a non-blank page);
 * - reactive-editor hidden fallback tier (CKEditor shape): re-dirtied
 *   editable content falls back to display:none hiding and succeeds, or
 *   refuses fail-closed when the page un-hides the region;
 * - act timeout semantics: a Playwright-native timeout maps to the
 *   structured act_timeout code with an uncertain-outcome message plus a
 *   best-effort blockage classification (disabled / overlay);
 * - the fill disabled/readonly gate (D03): no more false-success fills.
 *
 * The fake browser runs the REAL in-page functions (editableContentOp,
 * detectChallengeInPage, the snapshot root read, the act/fill target reads)
 * inside per-frame node:vm contexts against a fake DOM — the same pattern as
 * sessions-tickets.test.ts — so the tests exercise the production in-page
 * code, not a re-implementation.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import vm from "node:vm";
import type { Browser, BrowserContext, Page } from "playwright-core";
import { makeFakeOpHandle, runFakeInCtx } from "../test/fake-browser";
import { EgressIngress } from "./egress-ingress";
import { SessionService } from "./session-service";
import {
  DEFAULT_TYPE_BUDGET,
  FILL_ENABLED_WAIT_MS,
  NavigatorError,
  setFillEnabledWaitMsForTests,
  setTypeBudgetForTests,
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
let killAll: SessionService["killAll"];
let openSession: SessionService["openSession"];
let sessionCount: SessionService["sessionCount"];
let snapshot: SessionService["snapshot"];

function useService(next: SessionService): void {
  ({ act, closeSession, configureBrowserLaunch, killAll, openSession, sessionCount, snapshot } =
    next);
}

const hasOpenssl = Bun.which("openssl") !== null;

const TOKEN = "a".repeat(64);
const BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";
const SESSION = "bs_round2-test";

let dir: string;
let ingress: EgressIngress;

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for these tests");
  dir = mkdtempSync(join(tmpdir(), "muzzle-navigator-round2-"));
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
  setFillEnabledWaitMsForTests(FILL_ENABLED_WAIT_MS);
  setTypeBudgetForTests(DEFAULT_TYPE_BUDGET);
});

afterAll(async () => {
  await ingress.stop().catch(() => {});
  rmSync(dir, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// Fake DOM — the surface the real in-page functions touch.
// ---------------------------------------------------------------------------

class FakeNode {
  readonly nodeType: number = 0;
  childNodes: FakeNode[] = [];
  parent: FakeNode | null = null;

  get isConnected(): boolean {
    let node: FakeNode | null = this;
    while (node !== null) {
      if (node instanceof FakeDocument) return true;
      if (node instanceof FakeShadowRoot) {
        node = node.host;
        continue;
      }
      node = node.parent;
    }
    return false;
  }

  get parentElement(): FakeEl | null {
    return this.parent instanceof FakeEl ? this.parent : null;
  }

  getRootNode(): FakeNode {
    let node: FakeNode = this;
    while (node.parent !== null) node = node.parent;
    return node;
  }

  append(...nodes: FakeNode[]): void {
    for (const node of nodes) {
      node.parent = this;
      this.childNodes.push(node);
    }
  }

  replaceChildren(...nodes: FakeNode[]): void {
    for (const child of this.childNodes) child.parent = null;
    this.childNodes = [];
    this.append(...nodes);
  }

  get textContent(): string {
    let out = "";
    for (const child of this.childNodes) out += child.textContent;
    return out;
  }
}

class FakeText extends FakeNode {
  override readonly nodeType = 3;
  constructor(private readonly text: string) {
    super();
  }
  override get textContent(): string {
    return this.text;
  }
}

class FakeEl extends FakeNode {
  override readonly nodeType = 1;
  tagName = "div";
  type = "";
  isContentEditable = false;
  nextElementSibling: FakeEl | null = null;
  shadowRoot: FakeShadowRoot | null = null;
  style: { display: string } = { display: "" };
  disabled = false;
  readOnly = false;
  /** act/fill target surface. */
  rect = { x: 0, y: 0, width: 10, height: 10 };
  hitTarget: FakeEl | null = null;

  getBoundingClientRect() {
    return this.rect;
  }

  contains(other: unknown): boolean {
    let node = other as FakeNode | null;
    while (node !== null) {
      if (node === this) return true;
      node = node.parent;
    }
    return false;
  }

  get ownerDocument() {
    const root = this.getRootNode();
    const doc = root instanceof FakeDocument ? root : null;
    return {
      elementFromPoint: (_x: number, _y: number) => this.hitTarget,
      title: doc?.title ?? "",
    };
  }
}

class FakeShadowRoot extends FakeNode {
  override readonly nodeType = 11;
  host: FakeEl | null = null;
}

class FakeDocument extends FakeNode {
  override readonly nodeType = 9;
  designMode = "off";
  documentElement: FakeEl | null = null;
  title = "";
  body = { innerText: "" };
  querySelector(): null {
    return null;
  }
  querySelectorAll(): [] {
    return [];
  }
}

function el(options: {
  tag?: string;
  editable?: boolean;
  text?: string;
  children?: FakeNode[];
  disabled?: boolean;
  readOnly?: boolean;
}): FakeEl {
  const node = new FakeEl();
  if (options.tag !== undefined) node.tagName = options.tag;
  node.isContentEditable = options.editable === true;
  node.disabled = options.disabled === true;
  node.readOnly = options.readOnly === true;
  if (options.text !== undefined) node.append(new FakeText(options.text));
  if (options.children !== undefined) node.append(...options.children);
  return node;
}

// ---------------------------------------------------------------------------
// Fake browser harness
// ---------------------------------------------------------------------------

interface Round2FrameSpec {
  url: string;
  dom?: FakeNode[];
  title?: string;
  /** Throw from evaluate while the call count is <= this number. */
  failEvaluates?: number;
  attached?: () => boolean;
  /** Capturability probe result for the never-committed classification. */
  probe?: "ok" | "fail";
}

interface Round2Spec {
  url: string;
  title?: string;
  frames: Round2FrameSpec[];
  /**
   * ariaSnapshot results, shifted per call; the last entry repeats. A
   * function entry runs (and may mutate the fake DOM — a reactive editor
   * re-dirtying during the capture window) and returns the capture text.
   */
  captures: Array<string | (() => string)>;
  /** aria-ref targets for act/fill. */
  refs?: Record<string, FakeEl>;
  /** Error thrown by every ref click (a native-timeout shape for the act tests). */
  clickError?: Error | null;
  /** Per-chunk delay for ref pressSequentially (simulates humanized typing latency). */
  pressDelayMs?: number;
}

interface Round2State {
  captures: number;
  fills: Array<{ ref: string; value: string }>;
  clicks: string[];
  dispatches: string[];
}

function makeRound2Browser(spec: Round2Spec): { browser: Browser; state: Round2State } {
  const state: Round2State = { captures: 0, fills: [], clicks: [], dispatches: [] };

  // 0.10.4 T19a: shared vm runner + fake op handles (handle args pass by
  // reference, like Playwright) — imported from the common fake harness.
  const runInCtx = runFakeInCtx;

  const buildCtx = (frameSpec: Round2FrameSpec, doc: FakeDocument): vm.Context =>
    vm.createContext({
      document: doc,
      window: { innerWidth: 1280, innerHeight: 720 },
      location: { origin: "https://example.com", href: frameSpec.url },
      getComputedStyle: (node: unknown) => ({
        display: (node as FakeEl).style?.display || "block",
      }),
    });

  const buildDoc = (frameSpec: Round2FrameSpec): FakeDocument => {
    const doc = new FakeDocument();
    doc.title = frameSpec.title ?? "";
    const html = el({ tag: "html" });
    const body = el({ tag: "body" });
    html.append(body);
    doc.append(html);
    doc.documentElement = html;
    // The op walks doc.childNodes; the body carries the spec DOM.
    for (const node of frameSpec.dom ?? []) body.append(node);
    return doc;
  };

  interface FrameRt {
    spec: Round2FrameSpec;
    ctx: vm.Context;
    doc: FakeDocument;
    evaluateCalls: number;
    wrapper: unknown;
  }

  const frames: FrameRt[] = spec.frames.map((frameSpec) => {
    const doc = buildDoc(frameSpec);
    const rt: FrameRt = {
      spec: frameSpec,
      ctx: buildCtx(frameSpec, doc),
      doc,
      evaluateCalls: 0,
      wrapper: null,
    };
    rt.wrapper = {
      url: () => frameSpec.url,
      evaluate: async (fn: (arg?: unknown) => unknown, arg?: unknown) => {
        rt.evaluateCalls += 1;
        if (frameSpec.failEvaluates !== undefined && rt.evaluateCalls <= frameSpec.failEvaluates) {
          throw new Error("evaluate: Execution context was destroyed");
        }
        return runInCtx(rt.ctx, fn, arg);
      },
      // 0.10.4 T19a: phase-1 ops run through evaluateHandle; the fake op
      // handle keeps the result (with its non-enumerable stash) in-page.
      evaluateHandle: async (fn: (arg?: unknown) => unknown, arg?: unknown) => {
        rt.evaluateCalls += 1;
        if (frameSpec.failEvaluates !== undefined && rt.evaluateCalls <= frameSpec.failEvaluates) {
          throw new Error("evaluate: Execution context was destroyed");
        }
        return makeFakeOpHandle(rt.ctx, runInCtx(rt.ctx, fn, arg));
      },
      locator: (_selector: string) => ({
        ariaSnapshot: async () => {
          if (frameSpec.probe === "ok") return "- generic [ref=e1]";
          throw new Error("probe: frame not capturable");
        },
      }),
    };
    return rt;
  });

  const attachedFrames = (): FrameRt[] =>
    frames.filter((rt) => rt.spec.attached === undefined || rt.spec.attached());

  const nextCapture = async (): Promise<string> => {
    const index = Math.min(state.captures, spec.captures.length - 1);
    state.captures += 1;
    const entry = spec.captures[index] as string | (() => string);
    return typeof entry === "function" ? entry() : entry;
  };

  const makeHandle = (ref: string, target: FakeEl, mainCtx: vm.Context) => ({
    evaluate: async (fn: (el: unknown) => unknown) => {
      mainCtx.__el = target;
      return vm.runInContext(`(${fn.toString()})(__el)`, mainCtx);
    },
    fill: async (value: string) => {
      state.fills.push({ ref, value });
    },
    dispose: async () => {},
  });

  const mainCtx = frames[0]?.ctx ?? buildCtx({ url: spec.url }, buildDoc({ url: spec.url }));

  const refLocator = (ref: string) => {
    const target = spec.refs?.[ref];
    return {
      click: async () => {
        state.clicks.push(ref);
        if (spec.clickError != null) throw spec.clickError;
      },
      dispatchEvent: async () => {
        state.dispatches.push(ref);
      },
      evaluate: async () => {
        state.dispatches.push(ref);
      },
      fill: async () => {},
      press: async () => {},
      pressSequentially: async (_chunk: string, _options?: { timeout?: number }) => {
        // Simulate driver-side humanize latency; the native timeout option is
        // deliberately ignored (humanized delays sit outside Playwright's
        // timeout accounting).
        void _options;
        if (spec.pressDelayMs !== undefined) await Bun.sleep(spec.pressDelayMs);
      },
      elementHandle: async () => (target === undefined ? null : makeHandle(ref, target, mainCtx)),
    };
  };

  const page = {
    // 0.9.21: the fused prep phase identity-compares frame === page.mainFrame()
    // to set isMainFrame — must return the SAME object identity that
    // page.frames() lists (frames[0] is the main frame in every spec here).
    mainFrame: () => frames[0]?.wrapper,
    frames: () => attachedFrames().map((rt) => rt.wrapper),
    locator: (selector: string) => {
      if (selector.startsWith("aria-ref=")) {
        return refLocator(selector.slice("aria-ref=".length));
      }
      return { ariaSnapshot: nextCapture };
    },
    evaluate: async (fn: (arg?: unknown) => unknown, arg?: unknown) => runInCtx(mainCtx, fn, arg),
    url: () => spec.url,
    title: async () => spec.title ?? "",
    viewportSize: () => ({ width: 1280, height: 720 }),
    mouse: { click: async () => {} },
    on: () => {},
    isClosed: () => false,
    close: async () => {},
  } as unknown as Page;

  const context = {
    newPage: async () => page,
    on: () => {},
    addInitScript: async () => {},
    pages: () => [page],
    close: async () => {},
  } as unknown as BrowserContext;

  const browser = {
    newContext: async () => context,
    close: async () => {},
  } as unknown as Browser;

  return { browser, state };
}

function openInput(overrides: Record<string, unknown> = {}) {
  return {
    sessionId: SESSION,
    exclaveId: "ex_round2-test",
    token: TOKEN,
    grantExpiresAt: Date.now() + 60_000,
    hubBootId: BOOT_ID,
    maxResultBytes: 100_000,
    ...overrides,
  };
}

/** A healthy single-frame page spec with an empty DOM. */
function healthySpec(overrides: Partial<Round2Spec> = {}): Round2Spec {
  return {
    url: "https://example.com/",
    title: "Fake",
    frames: [{ url: "https://example.com/" }],
    captures: ['- heading "Fake"'],
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Snapshot retry driver — transient empty captures (round-2 C02/C17/C24/D19)
// ---------------------------------------------------------------------------

describe("snapshot retry driver: transient empty captures", () => {
  test("a transiently empty capture is retried and the settled snapshot is returned", async () => {
    const spec = healthySpec({ captures: ["", "", '- heading "Fake"'] });
    const { browser, state } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const result = await snapshot(SESSION);
      expect(result.snapshot).toContain("Fake");
      expect(result.challenge).toEqual({ detected: false, kind: null });
      expect(state.captures).toBe(3);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a persistently empty capture on a non-blank page fails with snapshot_not_settled", async () => {
    const spec = healthySpec({ captures: [""] });
    const { browser, state } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      await expect(snapshot(SESSION)).rejects.toMatchObject({
        code: "snapshot_not_settled",
      });
      // Every cycle captured empty; the last capture entry repeats.
      expect(state.captures).toBe(3);
      expect(sessionCount()).toBe(1); // refused, not tainted
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a verifiably blank page (about:blank) still snapshots to an empty string", async () => {
    const spec = healthySpec({ url: "about:blank", captures: [""] });
    const { browser } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const result = await snapshot(SESSION);
      expect(result.snapshot).toBe("");
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// Snapshot retry driver — transient frame churn (round-2 D06/D12)
// ---------------------------------------------------------------------------

describe("snapshot retry driver: transient frame churn", () => {
  test("a frame that fails a whole cycle then recovers rides through the retry", async () => {
    // The third-party frame fails all 4 clear attempts of cycle 1 (committed
    // URL -> frame_unverifiable refusal), then evaluates normally from
    // cycle 2 on — the snapshot succeeds instead of locking the agent out.
    const spec = healthySpec({
      frames: [
        { url: "https://example.com/" },
        { url: "https://third-party.example/widget", failEvaluates: 4 },
      ],
    });
    const { browser } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const result = await snapshot(SESSION);
      expect(result.snapshot).toContain("Fake");
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a frame that keeps failing refuses after the bounded cycles (fail-closed)", async () => {
    const spec = healthySpec({
      frames: [
        { url: "https://example.com/" },
        { url: "https://third-party.example/widget", failEvaluates: 1_000 },
      ],
    });
    const { browser } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      await expect(snapshot(SESSION)).rejects.toMatchObject({
        code: "snapshot_unredactable",
      });
      expect(sessionCount()).toBe(1); // refused, not tainted
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// Reactive-editor hidden fallback tier (round-2 C18/C26/C27 — CKEditor)
// ---------------------------------------------------------------------------

describe("reactive-editor hidden fallback tier", () => {
  /**
   * Builds the CKEditor shape: an editable region whose content re-appears
   * during every capture window (the capture hook re-dirties it), while the
   * region itself keeps whatever display the current tier set.
   */
  function reactiveSpec(unhideDuringCapture: boolean): {
    spec: Round2Spec;
    editable: FakeEl;
  } {
    const editable = el({ editable: true, text: "typed secret" });
    const spec = healthySpec({
      frames: [{ url: "https://example.com/", dom: [editable] }],
      captures: [
        () => {
          // The reactive editor re-renders its content within the capture
          // window; on the fallback tier it may also revert the hiding.
          if (editable.textContent === "") {
            editable.append(new FakeText("typed secret"));
          }
          if (unhideDuringCapture) editable.style.display = "";
          return '- heading "Fake"';
        },
      ],
    });
    return { spec, editable };
  }

  test("re-dirtied content falls back to the hidden tier and the snapshot succeeds", async () => {
    const { spec, editable } = reactiveSpec(false);
    const { browser } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const result = await snapshot(SESSION);
      expect(result.snapshot).toContain("Fake");
      // The hidden tier never mutated the content, and the restore put the
      // previous inline display back.
      expect(editable.textContent).toBe("typed secret");
      expect(editable.style.display).toBe("");
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("the fallback refuses fail-closed when the page un-hides the region during the capture", async () => {
    const { spec } = reactiveSpec(true);
    const { browser } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      await expect(snapshot(SESSION)).rejects.toMatchObject({
        code: "snapshot_unredactable",
      });
      expect(sessionCount()).toBe(1); // refused, not tainted
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// Act timeout semantics (round-2 C20, D03/D09/D10/D11/D19)
// ---------------------------------------------------------------------------

describe("act timeout semantics", () => {
  const timeoutError = (): Error => {
    const err = new Error("Locator.click: Timeout 30000ms exceeded.");
    err.name = "TimeoutError";
    return err;
  };

  test("a native click timeout maps to structured act_timeout with the uncertain-outcome message", async () => {
    const target = el({ tag: "button" });
    const spec = healthySpec({
      refs: { e1: target },
      clickError: timeoutError(),
    });
    const { browser } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const err = await act(SESSION, { action: "click", ref: "e1" }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("act_timeout");
      expect((err as NavigatorError).message).toBe(
        "action click timed out; the click may already have been dispatched — take a snapshot before retrying",
      );
      // A native timeout does not taint the session.
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("the blockage probe reports an intercepting overlay", async () => {
    const target = el({ tag: "button" });
    target.hitTarget = el({ tag: "div" }); // a different element at the click point
    const spec = healthySpec({ refs: { e1: target }, clickError: timeoutError() });
    const { browser } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const err = await act(SESSION, { action: "click", ref: "e1" }).catch((e: unknown) => e);
      expect((err as NavigatorError).code).toBe("act_timeout");
      expect((err as NavigatorError).message).toContain("intercepting the click");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("the blockage probe reports a disabled target", async () => {
    const target = el({ tag: "button", disabled: true });
    const spec = healthySpec({ refs: { e1: target }, clickError: timeoutError() });
    const { browser } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const err = await act(SESSION, { action: "click", ref: "e1" }).catch((e: unknown) => e);
      expect((err as NavigatorError).code).toBe("act_timeout");
      expect((err as NavigatorError).message).toBe(
        "action click timed out: the target is disabled",
      );
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a non-timeout click error keeps the sanitized generic message", async () => {
    const spec = healthySpec({
      refs: { e1: el({ tag: "button" }) },
      clickError: new Error('strict mode violation: "SECRET-CONTENT" resolved to 2 elements'),
    });
    const { browser } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const err = await act(SESSION, { action: "click", ref: "e1" }).catch((e: unknown) => e);
      expect((err as NavigatorError).message).toBe("action click failed");
      expect(String(err)).not.toContain("SECRET-CONTENT");
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// Hidden checkbox/radio click fallback (round-5 finding 8, review-hardened)
// ---------------------------------------------------------------------------

describe("hidden checkbox click fallback", () => {
  const timeoutError = (): Error => {
    const err = new Error("Locator.click: Timeout 30000ms exceeded.");
    err.name = "TimeoutError";
    return err;
  };

  function hiddenCheckboxWithLabel(): { input: FakeEl; label: FakeEl } {
    const label = el({ tag: "label" });
    label.rect = { x: 0, y: 0, width: 40, height: 20 };
    const input = el({ tag: "input" });
    input.type = "checkbox";
    input.style.display = "none"; // visually hidden / zero-visibility TodoMVC shape
    input.nextElementSibling = label;
    input.hitTarget = label; // label is the top interactive surface
    return { input, label };
  }

  test("an enabled hidden checkbox with an unobstructed label uses the click-event fallback", async () => {
    const { input } = hiddenCheckboxWithLabel();
    const spec = healthySpec({ refs: { e1: input } });
    const { browser, state } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      await act(SESSION, { action: "click", ref: "e1" });
      expect(state.dispatches).toEqual(["e1"]);
      expect(state.clicks).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a visible checkbox keeps the normal trusted click path", async () => {
    const input = el({ tag: "input" });
    input.type = "checkbox";
    input.rect = { x: 0, y: 0, width: 20, height: 20 };
    const spec = healthySpec({ refs: { e1: input } });
    const { browser, state } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      await act(SESSION, { action: "click", ref: "e1" });
      expect(state.clicks).toEqual(["e1"]);
      expect(state.dispatches).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a disabled hidden checkbox never uses the fallback (normal click reports disabled)", async () => {
    const { input } = hiddenCheckboxWithLabel();
    input.disabled = true;
    const spec = healthySpec({
      refs: { e1: input },
      clickError: timeoutError(),
    });
    const { browser, state } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const err = await act(SESSION, { action: "click", ref: "e1" }).catch((e: unknown) => e);
      expect((err as NavigatorError).code).toBe("act_timeout");
      expect((err as NavigatorError).message).toBe(
        "action click timed out: the target is disabled",
      );
      expect(state.dispatches).toEqual([]);
      expect(state.clicks).toEqual(["e1"]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a hidden checkbox covered by an unrelated overlay keeps the normal path (overlay refused)", async () => {
    const { input } = hiddenCheckboxWithLabel();
    const overlay = el({ tag: "div" });
    input.hitTarget = overlay; // top element at the label center is a modal overlay
    const spec = healthySpec({
      refs: { e1: input },
      clickError: timeoutError(),
    });
    const { browser, state } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const err = await act(SESSION, { action: "click", ref: "e1" }).catch((e: unknown) => e);
      expect((err as NavigatorError).code).toBe("act_timeout");
      expect((err as NavigatorError).message).toContain("intercepting the click");
      expect(state.dispatches).toEqual([]);
      expect(state.clicks).toEqual(["e1"]);
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// Fill disabled/readonly gate (round-2 D03)
// ---------------------------------------------------------------------------

describe("fill disabled/readonly gate", () => {
  test("fill on a disabled input refuses with act_fill_disabled and never fills", async () => {
    setFillEnabledWaitMsForTests(300);
    const target = el({ tag: "input", disabled: true });
    target.tagName = "INPUT";
    const spec = healthySpec({ refs: { e9: target } });
    const { browser, state } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const err = await act(SESSION, { action: "fill", ref: "e9", text: "Test" }).catch(
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("act_fill_disabled");
      expect((err as NavigatorError).message).toBe("fill target is disabled or read-only");
      expect(state.fills).toEqual([]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("fill on a readonly input refuses with act_fill_disabled", async () => {
    setFillEnabledWaitMsForTests(300);
    const target = el({ tag: "input", readOnly: true });
    target.tagName = "INPUT";
    const spec = healthySpec({ refs: { e9: target } });
    const { browser, state } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const err = await act(SESSION, { action: "fill", ref: "e9", text: "Test" }).catch(
        (e: unknown) => e,
      );
      expect((err as NavigatorError).code).toBe("act_fill_disabled");
      expect(state.fills).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("fill waits for a loading form to enable the field, then fills", async () => {
    setFillEnabledWaitMsForTests(2_000);
    const target = el({ tag: "input", disabled: true });
    target.tagName = "INPUT";
    const spec = healthySpec({ refs: { e9: target } });
    const { browser, state } = makeRound2Browser(spec);
    // The loading form enables the field after ~250 ms.
    const timer = setTimeout(() => {
      target.disabled = false;
    }, 250);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const result = await act(SESSION, { action: "fill", ref: "e9", text: "Test" });
      expect(result.urlChanged).toBe(false);
      expect(state.fills).toEqual([{ ref: "e9", value: "Test" }]);
    } finally {
      clearTimeout(timer);
      await closeSession(SESSION);
    }
  });

  test("fill on an enabled input still fills (gate pass-through)", async () => {
    const target = el({ tag: "input" });
    target.tagName = "INPUT";
    const spec = healthySpec({ refs: { e9: target } });
    const { browser, state } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      await act(SESSION, { action: "fill", ref: "e9", text: "Test" });
      expect(state.fills).toEqual([{ ref: "e9", value: "Test" }]);
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// R1: T21 humanized typing wedge regression (session tainted at ~8 s)
// ---------------------------------------------------------------------------

describe("R1: humanized typing wedge regression", () => {
  test("slow humanized chunks complete and the session survives", async () => {
    // Production humanize needs ~8 s per 64-char chunk; scaled to 300 ms per
    // chunk here. 200 chars = 4 chunks ≈ 1.2 s, well under the soft deadline.
    setTypeBudgetForTests({ chunkChars: 64, softDeadlineMs: 60_000 });
    const target = el({ tag: "input" });
    target.tagName = "INPUT";
    const spec = healthySpec({ refs: { e17: target }, pressDelayMs: 300 });
    const { browser } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const result = await act(SESSION, { action: "type", ref: "e17", text: "a".repeat(200) });
      expect(result.urlChanged).toBe(false);
      expect(sessionCount()).toBe(1);
      // Page state alive: a snapshot still works.
      const snap = await snapshot(SESSION);
      expect(snap.snapshot).toContain("Fake");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("exceeding the soft deadline fails non-tainting act_timeout with the session alive", async () => {
    // 500 ms soft deadline, 300 ms chunks: chunk 1 (0-300 ms), chunk 2
    // (300-600 ms), then the between-chunks check throws. The old per-chunk
    // wedge bound tainted the session on exactly this shape; the session
    // must survive with page state intact.
    setTypeBudgetForTests({ chunkChars: 64, softDeadlineMs: 500 });
    const target = el({ tag: "input" });
    target.tagName = "INPUT";
    const spec = healthySpec({ refs: { e17: target }, pressDelayMs: 300 });
    const { browser } = makeRound2Browser(spec);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput());
    try {
      const err = await act(SESSION, { action: "type", ref: "e17", text: "a".repeat(500) }).catch(
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("act_timeout");
      expect((err as Error).message).toContain("partially entered");
      // The session was NOT tainted: still registered and usable.
      expect(sessionCount()).toBe(1);
      const snap = await snapshot(SESSION);
      expect(snap.snapshot).toContain("Fake");
    } finally {
      await closeSession(SESSION);
    }
  });
});
