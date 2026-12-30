/**
 * Unit tests for the in-page editable-content op (navigator/src/editable-content.ts).
 *
 * The op is self-contained by contract (Playwright serializes its source into
 * the page), so it is tested here by calling it directly in Bun against a fake
 * globalThis.document — the same code path the browser runs. Covered:
 * - clear/scan/restore round-trip on plain, nested, and shadow-DOM editables;
 * - outermost-only clearing (nested editables go away with their ancestor);
 * - the restore guards (never clobber content added during the capture
 *   window; skip detached regions);
 * - fail-closed shapes (no document, designMode); the stash rides
 *   non-enumerably on the op result, never on globalThis (0.10.4 T19a);
 * - the reactive-editor fallback tier: hide/verifyHidden/restoreHidden
 *   (display:none hiding, computed-style ancestor walk, restore guards).
 *
 * The snapshot() orchestration around the op (phase ordering, fail-closed
 * mapping, restore-in-finally) is tested in sessions-open.test.ts.
 */
import { afterEach, describe, expect, test } from "bun:test";
import vm from "node:vm";
import { detectChallengeInPage } from "./challenge";
import {
  type EditableContentRequest,
  type EditableContentResult,
  type EditableStash,
  editableContentOp,
  snapshotPrepOp,
} from "./editable-content";
import { installNativeIntrinsics } from "./native-intrinsics";

// ---------------------------------------------------------------------------
// Minimal fake DOM — exactly the surface the in-page op touches.
// ---------------------------------------------------------------------------

class FakeNode {
  readonly nodeType: number = 0;
  childNodes: FakeNode[] = [];
  parent: FakeNode | null = null;

  get isConnected(): boolean {
    let node: FakeNode | null = this;
    while (node !== null) {
      if (node instanceof FakeDocument) return true;
      // Shadow-including tree: continue from the shadow root's host.
      if (node instanceof FakeShadowRoot) {
        node = node.host;
        continue;
      }
      node = node.parent;
    }
    return false;
  }

  /** Real-DOM shape: parentElement is null inside a shadow tree. */
  get parentElement(): FakeEl | null {
    return this.parent instanceof FakeEl ? this.parent : null;
  }

  /** Real-DOM shape: the shadow root (with host) or the document. */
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
  isContentEditable = false;
  tagName = "div";
  shadowRoot: FakeShadowRoot | null = null;
  /** Inline style — the hide tier reads/writes display here. */
  style: { display: string } = { display: "" };

  attachShadow(): FakeShadowRoot {
    const root = new FakeShadowRoot();
    root.host = this;
    this.shadowRoot = root;
    return root;
  }
}

class FakeShadowRoot extends FakeNode {
  override readonly nodeType = 11;
  host: FakeEl | null = null;

  override get isConnected(): boolean {
    return this.host === null ? false : this.host.isConnected;
  }
}

class FakeDocument extends FakeNode {
  override readonly nodeType = 9;
  designMode = "off";
  documentElement: FakeEl | null = null;
}

function el(options: { editable?: boolean; text?: string; children?: FakeNode[] }): FakeEl {
  const node = new FakeEl();
  node.isContentEditable = options.editable === true;
  if (options.text !== undefined) node.append(new FakeText(options.text));
  if (options.children !== undefined) node.append(...options.children);
  return node;
}

/** Install a fake document on globalThis for the duration of one test. */
function withDocument(doc: FakeDocument | undefined, fn: () => void): void {
  const g = globalThis as unknown as Record<string, unknown>;
  const previous = g.document;
  g.document = doc;
  try {
    fn();
  } finally {
    if (previous === undefined) delete g.document;
    else g.document = previous;
  }
}

/**
 * Install a fake document AND a fake getComputedStyle (the verifyHidden op
 * reads computed display off globalThis) for the duration of one test. The
 * fake computed style reports the element's own inline display, like the
 * real getComputedStyle does — the op walks ancestors itself.
 */
function withDom(
  doc: FakeDocument | undefined,
  computedDisplay: (el: FakeNode) => string,
  fn: () => void,
): void {
  const g = globalThis as unknown as Record<string, unknown>;
  const previousDoc = g.document;
  const previousGcs = g.getComputedStyle;
  g.document = doc;
  g.getComputedStyle = (el: unknown) => ({ display: computedDisplay(el as FakeNode) });
  try {
    fn();
  } finally {
    if (previousDoc === undefined) delete g.document;
    else g.document = previousDoc;
    if (previousGcs === undefined) delete g.getComputedStyle;
    else g.getComputedStyle = previousGcs;
  }
}

// The repo's test preload (web/test/setup.ts) registers a happy-dom
// globalThis.document for the whole `bun test` process — these tests must
// restore whatever document was there before, never delete it.
const ORIGINAL_DOCUMENT = (globalThis as unknown as Record<string, unknown>).document;

afterEach(() => {
  const g = globalThis as unknown as Record<string, unknown>;
  if (ORIGINAL_DOCUMENT === undefined) delete g.document;
  else g.document = ORIGINAL_DOCUMENT;
  heldResult = undefined;
});

/**
 * Test-local mirror of the production stash flow (0.10.4 T19a): the
 * clear/hide/prep RESULT object is held here (production holds it as a
 * driver JSHandle) and passed back to the restore op as the request's
 * `result`. Consumed on restore, like the old globalThis slot was deleted.
 * The stash itself never touches globalThis in these tests either.
 */
let heldResult: { stash?: EditableStash } | undefined;

function runOp(request: EditableContentRequest): EditableContentResult {
  const isRestore = request.op === "restore" || request.op === "restoreHidden";
  const result = editableContentOp(
    isRestore ? { ...request, result: request.result ?? heldResult } : request,
  );
  if (isRestore) {
    heldResult = undefined;
  } else if (result.stash !== undefined) {
    heldResult = result;
  }
  return result;
}

// ---------------------------------------------------------------------------
// clear / scan / restore round-trip
// ---------------------------------------------------------------------------

describe("editableContentOp clear+scan+restore", () => {
  test("clears a plain editable, scan sees nothing, restore brings the nodes back", () => {
    const doc = new FakeDocument();
    const editable = el({ editable: true, text: "secret typed text" });
    const staticText = el({ text: "ordinary page text" });
    doc.append(editable, staticText);

    withDocument(doc, () => {
      const cleared = runOp({ op: "clear" });
      expect(cleared.cleared).toBe(1);
      expect(editable.textContent).toBe("");
      expect(editable.childNodes.length).toBe(0);
      // Static text is untouched.
      expect(staticText.textContent).toBe("ordinary page text");

      expect(runOp({ op: "scan" })).toEqual({ found: false });

      const restored = runOp({ op: "restore" });
      expect(restored).toEqual({ restored: 1, skipped: 0 });
      expect(editable.textContent).toBe("secret typed text");
      // The stash is consumed.
      expect(runOp({ op: "restore" })).toEqual({
        restored: 0,
        skipped: 0,
      });
    });
  });

  test("a page without editables clears nothing and restores nothing", () => {
    const doc = new FakeDocument();
    doc.append(el({ text: "static" }));
    withDocument(doc, () => {
      expect(runOp({ op: "clear" })).toEqual({ cleared: 0 });
      expect(runOp({ op: "scan" })).toEqual({ found: false });
      expect(runOp({ op: "restore" })).toEqual({
        restored: 0,
        skipped: 0,
      });
    });
  });

  test("whitespace-only editable content is not cleared (nothing to leak)", () => {
    const doc = new FakeDocument();
    const editable = el({ editable: true, text: "   \n\t " });
    doc.append(editable);
    withDocument(doc, () => {
      expect(runOp({ op: "clear" })).toEqual({ cleared: 0 });
      expect(runOp({ op: "scan" })).toEqual({ found: false });
    });
  });

  test("multiple independent editables are each cleared and restored", () => {
    const doc = new FakeDocument();
    const a = el({ editable: true, text: "first secret" });
    const b = el({ editable: true, text: "second secret" });
    doc.append(a, el({ text: "between" }), b);
    withDocument(doc, () => {
      expect(runOp({ op: "clear" })).toEqual({ cleared: 2 });
      expect(a.textContent).toBe("");
      expect(b.textContent).toBe("");
      expect(runOp({ op: "restore" })).toEqual({
        restored: 2,
        skipped: 0,
      });
      expect(a.textContent).toBe("first secret");
      expect(b.textContent).toBe("second secret");
    });
  });

  test("scan detects non-empty editable content (read-only)", () => {
    const doc = new FakeDocument();
    doc.append(el({ editable: true, text: "typed secret" }));
    withDocument(doc, () => {
      expect(runOp({ op: "scan" })).toEqual({ found: true });
      // Scan must not mutate anything.
      expect(runOp({ op: "scan" })).toEqual({ found: true });
    });
  });

  test("deeply nested static structure around an editable is walked iteratively", () => {
    const doc = new FakeDocument();
    let cursor: FakeNode = doc;
    for (let i = 0; i < 500; i++) {
      const wrapper = el({});
      cursor.append(wrapper);
      cursor = wrapper;
    }
    const editable = el({ editable: true, text: "deep secret" });
    cursor.append(editable);
    withDocument(doc, () => {
      expect(runOp({ op: "clear" })).toEqual({ cleared: 1 });
      expect(runOp({ op: "restore" })).toEqual({
        restored: 1,
        skipped: 0,
      });
      expect(editable.textContent).toBe("deep secret");
    });
  });
});

// ---------------------------------------------------------------------------
// Nested editables — outermost-only clearing
// ---------------------------------------------------------------------------

describe("nested editables", () => {
  test("a nested editable goes away with its outermost ancestor and is restored with it", () => {
    const doc = new FakeDocument();
    // Real DOM: isContentEditable is inherited, so the inner div reports true.
    const inner = el({ editable: true, text: "inner secret" });
    const outer = el({ editable: true, children: [inner] });
    outer.append(new FakeText("outer secret"));
    doc.append(outer);

    withDocument(doc, () => {
      // Only the outermost region is chosen — the walk never descends into a
      // chosen region, so the inner content leaves the rendered tree with its
      // ancestor and is restored with it.
      expect(runOp({ op: "clear" })).toEqual({ cleared: 1 });
      expect(outer.textContent).toBe("");
      expect(runOp({ op: "scan" })).toEqual({ found: false });

      expect(runOp({ op: "restore" })).toEqual({
        restored: 1,
        skipped: 0,
      });
      expect(outer.textContent).toBe("inner secretouter secret");
      expect(inner.textContent).toBe("inner secret");
      expect(inner.parent).toBe(outer);
    });
  });

  test("an editable nested in static wrappers inside an editable is still outermost-only", () => {
    const doc = new FakeDocument();
    const deep = el({ editable: true, text: "deep secret" });
    const wrapper = el({ children: [deep] });
    const outer = el({ editable: true, children: [wrapper] });
    doc.append(outer);

    withDocument(doc, () => {
      expect(runOp({ op: "clear" })).toEqual({ cleared: 1 });
      expect(runOp({ op: "restore" })).toEqual({
        restored: 1,
        skipped: 0,
      });
      expect(deep.textContent).toBe("deep secret");
      expect(deep.parent).toBe(wrapper);
      expect(wrapper.parent).toBe(outer);
    });
  });
});

// ---------------------------------------------------------------------------
// Shadow DOM
// ---------------------------------------------------------------------------

describe("shadow DOM", () => {
  test("an editable inside a shadow root is cleared and restored", () => {
    const doc = new FakeDocument();
    const host = el({ text: "host light text" });
    const shadow = host.attachShadow();
    const innerEditable = el({ editable: true, text: "shadow secret" });
    shadow.append(innerEditable);
    doc.append(host);

    withDocument(doc, () => {
      expect(runOp({ op: "clear" })).toEqual({ cleared: 1 });
      expect(innerEditable.textContent).toBe("");
      // The host's own light text is static and untouched.
      expect(host.textContent).toBe("host light text");
      expect(runOp({ op: "scan" })).toEqual({ found: false });

      expect(runOp({ op: "restore" })).toEqual({
        restored: 1,
        skipped: 0,
      });
      expect(innerEditable.textContent).toBe("shadow secret");
    });
  });

  test("an editable host's own shadow content is cleared too (replaceChildren spares it)", () => {
    const doc = new FakeDocument();
    const host = el({ editable: true, text: "light secret" });
    const shadow = host.attachShadow();
    shadow.append(new FakeText("shadow secret"));
    doc.append(host);

    withDocument(doc, () => {
      // One chosen region (the host), but two stash entries: light + shadow.
      expect(runOp({ op: "clear" })).toEqual({ cleared: 1 });
      expect(host.textContent).toBe("");
      expect(shadow.textContent).toBe("");
      expect(runOp({ op: "scan" })).toEqual({ found: false });

      expect(runOp({ op: "restore" })).toEqual({
        restored: 2,
        skipped: 0,
      });
      expect(host.textContent).toBe("light secret");
      expect(shadow.textContent).toBe("shadow secret");
    });
  });

  test("an editable inside the shadow root of an editable host is not double-cleared", () => {
    const doc = new FakeDocument();
    const host = el({ editable: true, text: "light secret" });
    const shadow = host.attachShadow();
    const innerEditable = el({ editable: true, text: "shadow secret" });
    shadow.append(innerEditable);
    doc.append(host);

    withDocument(doc, () => {
      // The walk never descends into the chosen host: the inner editable goes
      // away with the host's shadow root and is restored with it — one chosen
      // region, two stash entries (host light + host shadow).
      expect(runOp({ op: "clear" })).toEqual({ cleared: 1 });
      expect(host.textContent).toBe("");
      expect(shadow.textContent).toBe("");
      expect(runOp({ op: "restore" })).toEqual({
        restored: 2,
        skipped: 0,
      });
      expect(host.textContent).toBe("light secret");
      expect(innerEditable.textContent).toBe("shadow secret");
      expect(innerEditable.parent).toBe(shadow);
    });
  });

  test("scan pierces shadow roots", () => {
    const doc = new FakeDocument();
    const host = el({});
    const shadow = host.attachShadow();
    shadow.append(el({ editable: true, text: "shadow secret" }));
    doc.append(host);
    withDocument(doc, () => {
      expect(runOp({ op: "scan" })).toEqual({ found: true });
    });
  });
});

// ---------------------------------------------------------------------------
// Restore guards
// ---------------------------------------------------------------------------

describe("restore guards", () => {
  test("content added during the capture window is never clobbered", () => {
    const doc = new FakeDocument();
    const editable = el({ editable: true, text: "original secret" });
    doc.append(editable);

    withDocument(doc, () => {
      expect(runOp({ op: "clear" })).toEqual({ cleared: 1 });
      // Page JS (or the user) types new content while the capture runs.
      editable.append(new FakeText("new content"));
      const restored = runOp({ op: "restore" });
      expect(restored).toEqual({ restored: 0, skipped: 1 });
      // The new content survives; the stashed original is dropped, not merged.
      expect(editable.textContent).toBe("new content");
    });
  });

  test("a region whose element left the document is skipped", () => {
    const doc = new FakeDocument();
    const editable = el({ editable: true, text: "original secret" });
    const wrapper = el({ children: [editable] });
    doc.append(wrapper);

    withDocument(doc, () => {
      expect(runOp({ op: "clear" })).toEqual({ cleared: 1 });
      // The page re-renders and drops the region mid-capture.
      wrapper.replaceChildren();
      const restored = runOp({ op: "restore" });
      expect(restored).toEqual({ restored: 0, skipped: 1 });
    });
  });

  test("restore with no stash is a no-op", () => {
    const doc = new FakeDocument();
    withDocument(doc, () => {
      expect(runOp({ op: "restore" })).toEqual({
        restored: 0,
        skipped: 0,
      });
    });
  });
});

// ---------------------------------------------------------------------------
// Fail-closed shapes
// ---------------------------------------------------------------------------

describe("fail-closed shapes", () => {
  test("clear and scan throw without a document; restore is a no-op", () => {
    withDocument(undefined, () => {
      expect(() => runOp({ op: "clear" })).toThrow("no document");
      expect(() => runOp({ op: "scan" })).toThrow("no document");
      expect(runOp({ op: "restore" })).toEqual({
        restored: 0,
        skipped: 0,
      });
    });
  });

  test("clear needs no stash key: the stash rides NON-ENUMERABLY on the result (0.10.4 T19a)", () => {
    const doc = new FakeDocument();
    const editable = el({ editable: true, text: "secret typed text" });
    doc.append(editable);
    withDocument(doc, () => {
      const result = runOp({ op: "clear" });
      expect(result.cleared).toBe(1);
      // The stash is readable by name (the caller holds the result as a
      // driver JSHandle and passes it back to the restore op) ...
      expect(result.stash).toBeDefined();
      // ... but it is NON-ENUMERABLE: it never participates in result-shape
      // equality or any serialization of the primitive fields, and it never
      // touches the page's globalThis.
      expect(Object.keys(result)).not.toContain("stash");
      expect(JSON.stringify(result)).not.toContain("stash");
      expect((globalThis as unknown as Record<string, unknown>).stash).toBeUndefined();
    });
  });
});

// ---------------------------------------------------------------------------
// designMode and document structure — 0.7.14 test finding: with
// document.designMode = "on" every element reports isContentEditable and the
// old walk chose <html> as an editable host, then replaceChildren() detached
// <head>/<body> before the capture. Now such documents are refused BEFORE
// any mutation, and the root/head are never clear/scan targets.
// ---------------------------------------------------------------------------

describe("designMode and document structure", () => {
  /** Builds the 0.7.14 repro shape: html (editable) > head + body (editable). */
  function designModeDoc(): { doc: FakeDocument; html: FakeEl; head: FakeEl; body: FakeEl } {
    const doc = new FakeDocument();
    doc.designMode = "on";
    const html = new FakeEl();
    html.tagName = "html";
    html.isContentEditable = true;
    const head = new FakeEl();
    head.tagName = "head";
    head.isContentEditable = true;
    head.append(new FakeText("title text"));
    const body = new FakeEl();
    body.tagName = "body";
    body.isContentEditable = true;
    body.append(new FakeText("page text"));
    html.append(head, body);
    doc.append(html);
    doc.documentElement = html;
    return { doc, html, head, body };
  }

  test("designMode=on: clear and scan throw BEFORE any mutation; restore still works", () => {
    const { doc, html, head, body } = designModeDoc();
    withDocument(doc, () => {
      expect(() => runOp({ op: "clear" })).toThrow("designMode document");
      expect(() => runOp({ op: "scan" })).toThrow("designMode document");
      // Nothing was mutated: the document structure is fully intact.
      expect(html.childNodes.length).toBe(2);
      expect(head.textContent).toBe("title text");
      expect(body.textContent).toBe("page text");
      // Restore is exempt from the refusal (it must always be able to run).
      expect(runOp({ op: "restore" })).toEqual({
        restored: 0,
        skipped: 0,
      });
    });
  });

  test("an editable document root is never chosen — the walk descends to the body editable", () => {
    // <html contenteditable="true"> without designMode: the root reports
    // editable, but emptying it would detach <body>. The root is descended
    // into without an editability test, so the body-level editable is found.
    const doc = new FakeDocument();
    const html = new FakeEl();
    html.tagName = "html";
    html.isContentEditable = true;
    const head = new FakeEl();
    head.tagName = "head";
    head.isContentEditable = true;
    head.append(new FakeText("title text"));
    const body = new FakeEl();
    body.tagName = "body";
    body.isContentEditable = true;
    body.append(new FakeText("page secret"));
    html.append(head, body);
    doc.append(html);
    doc.documentElement = html;

    withDocument(doc, () => {
      const cleared = runOp({ op: "clear" });
      // Only the body region is chosen — the root and head are untouched.
      expect(cleared.cleared).toBe(1);
      expect(html.childNodes.length).toBe(2);
      expect(head.textContent).toBe("title text");
      expect(body.textContent).toBe("");
      // Scan sees nothing (body empty; head skipped; root not tested).
      expect(runOp({ op: "scan" })).toEqual({ found: false });
      const restored = runOp({ op: "restore" });
      expect(restored).toEqual({ restored: 1, skipped: 0 });
      expect(body.textContent).toBe("page secret");
    });
  });

  test("head content is neither cleared nor scanned (the capture is body-scoped)", () => {
    const doc = new FakeDocument();
    const html = new FakeEl();
    html.tagName = "html";
    const head = new FakeEl();
    head.tagName = "head";
    head.isContentEditable = true;
    head.append(new FakeText("editable head secret"));
    const body = new FakeEl();
    body.tagName = "body";
    html.append(head, body);
    doc.append(html);
    doc.documentElement = html;

    withDocument(doc, () => {
      expect(runOp({ op: "clear" })).toEqual({ cleared: 0 });
      expect(runOp({ op: "scan" })).toEqual({ found: false });
      expect(head.textContent).toBe("editable head secret");
    });
  });

  test("a document without documentElement behaves exactly as before", () => {
    // Fake documents in the older tests carry no documentElement — the
    // structural guards must not change their behavior.
    const doc = new FakeDocument();
    doc.append(el({ editable: true, text: "secret" }));
    withDocument(doc, () => {
      expect(runOp({ op: "clear" })).toEqual({ cleared: 1 });
    });
  });
});

// ---------------------------------------------------------------------------
// Reactive-editor fallback tier — hide / verifyHidden / restoreHidden
// (round-2 finding: CKEditor re-renders cleared content within a microtask,
// so the clear tier refuses every snapshot; the hide tier never mutates
// content, it removes the regions from the capture via display:none).
// ---------------------------------------------------------------------------

describe("reactive-editor fallback tier (hide/verifyHidden/restoreHidden)", () => {
  /** Fake computed style: the element's own inline display, like the real one. */
  const visibleDisplay = (node: FakeNode): string =>
    node instanceof FakeEl ? node.style.display || "block" : "block";

  test("hide sets display:none on non-empty editables only; restoreHidden puts the previous value back", () => {
    const doc = new FakeDocument();
    const editable = el({ editable: true, text: "secret" });
    editable.style.display = "inline-block"; // previous inline value
    const emptyEditable = el({ editable: true });
    const staticEl = el({ text: "static" });
    doc.append(editable, emptyEditable, staticEl);

    withDom(doc, visibleDisplay, () => {
      expect(runOp({ op: "hide" })).toEqual({ hidden: 1 });
      expect(editable.style.display).toBe("none");
      // Content is NOT mutated — the editor's state survives the window.
      expect(editable.textContent).toBe("secret");
      expect(emptyEditable.style.display).toBe("");
      expect(staticEl.style.display).toBe("");

      expect(runOp({ op: "verifyHidden" })).toEqual({ found: false });

      expect(runOp({ op: "restoreHidden" })).toEqual({
        restored: 1,
        skipped: 0,
      });
      expect(editable.style.display).toBe("inline-block");
      // The stash is consumed.
      expect(runOp({ op: "restoreHidden" })).toEqual({
        restored: 0,
        skipped: 0,
      });
    });
  });

  test("verifyHidden refuses while a non-empty editable is visible", () => {
    const doc = new FakeDocument();
    doc.append(el({ editable: true, text: "secret" }));
    withDom(doc, visibleDisplay, () => {
      expect(runOp({ op: "verifyHidden" })).toEqual({ found: true });
    });
  });

  test("verifyHidden accepts a region hidden by an ANCESTOR's display:none (ancestor walk)", () => {
    const doc = new FakeDocument();
    const wrapper = el({});
    wrapper.style.display = "none";
    const editable = el({ editable: true, text: "secret" });
    wrapper.append(editable);
    doc.append(wrapper);
    withDom(doc, visibleDisplay, () => {
      // The region itself carries no inline display; the walk finds the wrapper.
      expect(editable.style.display).toBe("");
      expect(runOp({ op: "verifyHidden" })).toEqual({ found: false });
    });
  });

  test("verifyHidden walks through shadow hosts", () => {
    const doc = new FakeDocument();
    const host = el({});
    host.style.display = "none";
    const shadow = host.attachShadow();
    shadow.append(el({ editable: true, text: "shadow secret" }));
    doc.append(host);
    withDom(doc, visibleDisplay, () => {
      expect(runOp({ op: "verifyHidden" })).toEqual({ found: false });
    });
  });

  test("verifyHidden fails closed when getComputedStyle is unavailable", () => {
    const doc = new FakeDocument();
    const editable = el({ editable: true, text: "secret" });
    editable.style.display = "none";
    doc.append(editable);
    const g = globalThis as unknown as Record<string, unknown>;
    const previousDoc = g.document;
    const previousGcs = g.getComputedStyle;
    g.document = doc;
    delete g.getComputedStyle;
    try {
      expect(runOp({ op: "verifyHidden" })).toEqual({ found: true });
    } finally {
      if (previousDoc === undefined) delete g.document;
      else g.document = previousDoc;
      if (previousGcs === undefined) delete g.getComputedStyle;
      else g.getComputedStyle = previousGcs;
    }
  });

  test("restoreHidden never clobbers a page change made during the window", () => {
    const doc = new FakeDocument();
    const editable = el({ editable: true, text: "secret" });
    doc.append(editable);
    withDom(doc, visibleDisplay, () => {
      expect(runOp({ op: "hide" })).toEqual({ hidden: 1 });
      // Page JS re-shows the region itself during the capture window.
      editable.style.display = "block";
      expect(runOp({ op: "restoreHidden" })).toEqual({
        restored: 0,
        skipped: 1,
      });
      expect(editable.style.display).toBe("block");
    });
  });

  test("restoreHidden skips a region that left the document", () => {
    const doc = new FakeDocument();
    const editable = el({ editable: true, text: "secret" });
    const wrapper = el({ children: [editable] });
    doc.append(wrapper);
    withDom(doc, visibleDisplay, () => {
      expect(runOp({ op: "hide" })).toEqual({ hidden: 1 });
      wrapper.replaceChildren();
      expect(runOp({ op: "restoreHidden" })).toEqual({
        restored: 0,
        skipped: 1,
      });
    });
  });

  test("hide/verifyHidden fail closed (no document, designMode); restoreHidden is a no-op without a document", () => {
    withDocument(undefined, () => {
      expect(() => runOp({ op: "hide" })).toThrow("no document");
      expect(() => runOp({ op: "verifyHidden" })).toThrow("no document");
      expect(runOp({ op: "restoreHidden" })).toEqual({
        restored: 0,
        skipped: 0,
      });
    });
    const designModeDoc = new FakeDocument();
    designModeDoc.designMode = "on";
    withDocument(designModeDoc, () => {
      expect(() => runOp({ op: "hide" })).toThrow("designMode document");
      expect(() => runOp({ op: "verifyHidden" })).toThrow("designMode document");
    });
    // 0.10.4 T19a: no stash key is required anymore — a plain document
    // simply has nothing to hide and allocates no stash.
    const plain = new FakeDocument();
    withDocument(plain, () => {
      const result = runOp({ op: "hide" });
      expect(result.hidden).toBe(0);
      expect(result.stash).toBeUndefined();
    });
  });
});

// ---------------------------------------------------------------------------
// 0.9.21 fused snapshot prep op (snapshotPrepOp)
//
// The fused pre-capture evaluate merges the phase-1 clear/hide op, the
// main-frame root selector and the per-frame challenge detection into one
// self-contained frame.evaluate. These tests pin its contract directly (the
// same code path the browser runs); the snapshot() orchestration around it
// is tested in sessions-open.test.ts.
// ---------------------------------------------------------------------------

describe("snapshotPrepOp (0.9.21 fused pre-capture op)", () => {
  const PREP = (overrides: Partial<Parameters<typeof snapshotPrepOp>[0]> = {}) => ({
    op: "prep" as const,
    tier: "clear" as const,
    isMainFrame: false,
    ...overrides,
  });

  test("a clean page preps nothing, allocates NO stash and reports zero editables", () => {
    const doc = new FakeDocument();
    doc.append(el({ text: "static" }));
    withDocument(doc, () => {
      expect(snapshotPrepOp(PREP())).toEqual({
        cleared: 0,
        hidden: 0,
        editableElementsFound: 0,
        stashed: false,
        challengeKind: null,
      });
      // No stash was created — the caller skips the phase-4 restore (0 IPC).
      expect(snapshotPrepOp(PREP()).stash).toBeUndefined();
    });
  });

  test("a non-empty editable is cleared with a stash created, and the classic restore round-trips it", () => {
    const doc = new FakeDocument();
    const editable = el({ editable: true, text: "secret typed text" });
    doc.append(editable, el({ text: "ordinary page text" }));
    withDocument(doc, () => {
      const result = snapshotPrepOp(PREP());
      expect(result).toEqual({
        cleared: 1,
        hidden: 0,
        editableElementsFound: 1,
        stashed: true,
        challengeKind: null,
      });
      expect(editable.textContent).toBe("");
      // 0.10.4 T19a: the stash rides on the result object (production holds
      // the result as a driver JSHandle) — never on globalThis.
      expect(result.stash).toBeDefined();
      expect((globalThis as unknown as Record<string, unknown>).__test_stash__).toBeUndefined();
      // The stash stays compatible with the classic phase-4 restore op.
      expect(runOp({ op: "restore", result })).toEqual({
        restored: 1,
        skipped: 0,
      });
      expect(editable.textContent).toBe("secret typed text");
    });
  });

  test("an EMPTY contenteditable counts in editableElementsFound but is not cleared and allocates no stash", () => {
    // The fast-path gate relies on this count: an empty editor hydrated
    // mid-capture must disable the phase-3 skip even though cleared === 0.
    const doc = new FakeDocument();
    const empty = el({ editable: true });
    const whitespace = el({ editable: true, text: "   \n\t " });
    doc.append(empty, whitespace, el({ text: "static" }));
    withDocument(doc, () => {
      const result = snapshotPrepOp(PREP());
      expect(result.cleared).toBe(0);
      expect(result.editableElementsFound).toBe(2);
      expect(result.stashed).toBe(false);
      expect(result.stash).toBeUndefined();
      // Nothing was mutated.
      expect(whitespace.textContent).toBe("   \n\t ");
    });
  });

  test("the hide tier hides non-empty regions, reports hidden+stashed and restoreHidden round-trips", () => {
    const doc = new FakeDocument();
    const editable = el({ editable: true, text: "secret" });
    doc.append(editable);
    withDocument(doc, () => {
      const result = snapshotPrepOp(PREP({ tier: "hide" }));
      expect(result).toEqual({
        cleared: 0,
        hidden: 1,
        editableElementsFound: 1,
        stashed: true,
        challengeKind: null,
      });
      expect(editable.style.display).toBe("none");
      expect(editable.textContent).toBe("secret"); // hide never mutates content
      expect(runOp({ op: "restoreHidden", result })).toEqual({
        restored: 1,
        skipped: 0,
      });
      expect(editable.style.display).toBe("");
    });
  });

  test("rootSelector is computed only for the main frame: body for HTML, :root for bodiless documents", () => {
    // HTML document with a body → "body" (main frame only).
    const htmlDoc = new FakeDocument();
    const root = new FakeEl();
    root.tagName = "html";
    htmlDoc.documentElement = root;
    htmlDoc.append(root);
    const bodyHolder = { innerText: "" };
    Object.assign(htmlDoc, { body: bodyHolder, title: "" });
    withDocument(htmlDoc, () => {
      expect(snapshotPrepOp(PREP({ isMainFrame: true })).rootSelector).toBe("body");
      expect(snapshotPrepOp(PREP({ isMainFrame: false })).rootSelector).toBeUndefined();
    });
    // Bodiless non-HTML document (raw SVG/XML, ticket T19) → ":root".
    const svgDoc = new FakeDocument();
    const svgRoot = new FakeEl();
    svgRoot.tagName = "svg";
    svgDoc.documentElement = svgRoot;
    svgDoc.append(svgRoot);
    Object.assign(svgDoc, { body: null, title: "" });
    withDocument(svgDoc, () => {
      expect(snapshotPrepOp(PREP({ isMainFrame: true })).rootSelector).toBe(":root");
    });
  });

  test("fail-closed shapes: no document and designMode refuse BEFORE any mutation", () => {
    withDocument(undefined, () => {
      expect(() => snapshotPrepOp(PREP())).toThrow("no document");
    });
    const designModeDoc = new FakeDocument();
    designModeDoc.designMode = "on";
    const editable = el({ editable: true, text: "secret" });
    designModeDoc.append(editable);
    withDocument(designModeDoc, () => {
      expect(() => snapshotPrepOp(PREP())).toThrow("designMode document");
      // No mutation happened before the refusal.
      expect(editable.textContent).toBe("secret");
      expect(heldResult).toBeUndefined();
    });
  });

  test("challenge detection runs on the REAL innerText, before the clear mutation", () => {
    // The marker text lives inside the editable region that the clear tier
    // empties: detection must see it (kind cloudflare) even though the region
    // is cleared in the same atomic turn. body.innerText derives from the
    // live DOM text, so a post-clear detection would read "" and miss it.
    const doc = new FakeDocument();
    const editable = el({ editable: true, text: "verify you are human" });
    doc.append(editable);
    const challengeDoc = Object.assign(doc, {
      title: "",
      get body() {
        return {
          get innerText() {
            return doc.textContent;
          },
        };
      },
      querySelector: () => ({}),
      querySelectorAll: () => [],
    });
    withDocument(challengeDoc, () => {
      const result = snapshotPrepOp(PREP());
      expect(result.challengeKind).toBe("cloudflare");
      expect(result.cleared).toBe(1);
      expect(editable.textContent).toBe("");
    });
  });
});

// ---------------------------------------------------------------------------
// Challenge parity: snapshotPrepOp's inline detection vs detectChallengeInPage
//
// Playwright serializes each in-page function standalone, so the challenge
// logic is duplicated inside snapshotPrepOp. This matrix runs BOTH functions
// over the same fixture set (mirroring challenge.test.ts) and asserts
// identical kinds — the sync guarantee between the two copies.
// ---------------------------------------------------------------------------

interface ParityDocSpec {
  title?: string;
  innerText?: string;
  /** Whether an interactive element exists (default: true). */
  interactive?: boolean;
  /** Script srcs the page loads (default: none). */
  scriptSrcs?: string[];
  /** When true, the body getter throws (the scan must not crash on it). */
  throwingBody?: boolean;
}

/** Materialize a spec into the combined surface BOTH in-page functions read. */
function materializeParityDoc(spec: ParityDocSpec): unknown {
  const interactive = spec.interactive !== false;
  const scriptSrcs = spec.scriptSrcs ?? [];
  return {
    // Editable-walk surface (snapshotPrepOp refuses without childNodes).
    childNodes: [],
    designMode: "off",
    documentElement: null,
    // Challenge surface (getters, so a throwing body stays lazy).
    get title() {
      return spec.title;
    },
    get body() {
      if (spec.throwingBody === true) throw new Error("layout exploded");
      // biome-ignore lint/performance/useDomNodeTextContent: the fake mirrors the real innerText surface the in-page scan reads
      return { innerText: spec.innerText ?? "" };
    },
    querySelector: () => (interactive ? {} : null),
    querySelectorAll: () => scriptSrcs.map((src) => ({ src })),
  };
}

describe("snapshotPrepOp challenge parity with detectChallengeInPage", () => {
  const ruChallenge = String.fromCodePoint(
    0x043f,
    0x0440,
    0x043e,
    0x0432,
    0x0435,
    0x0440,
    0x044f,
    0x0435,
    0x043c,
    0x002c,
    0x0020,
    0x0447,
    0x0442,
    0x043e,
    0x0020,
    0x0432,
    0x044b,
    0x0020,
    0x043d,
    0x0435,
    0x0020,
    0x0431,
    0x043e,
    0x0442,
  );
  const ruDenied = String.fromCodePoint(
    0x0434,
    0x043e,
    0x0441,
    0x0442,
    0x0443,
    0x043f,
    0x0020,
    0x0437,
    0x0430,
    0x043f,
    0x0440,
    0x0435,
    0x0449,
    0x0451,
    0x043d,
  );
  const longArticle = `Skip to content search header body ${"lorem ipsum ".repeat(600)}`;

  const cases: Array<{ name: string; spec: ParityDocSpec; expected: string | null }> = [
    {
      name: "no markers",
      spec: { title: "Welcome", innerText: "ordinary page content" },
      expected: null,
    },
    {
      name: "Cloudflare interstitial title",
      spec: { title: "Just a moment...", innerText: "" },
      expected: "cloudflare",
    },
    {
      name: "Cloudflare block page title",
      spec: { title: "Attention Required! | Cloudflare", innerText: "" },
      expected: "cloudflare",
    },
    {
      name: "Turnstile widget text",
      spec: { title: "", innerText: "Verify you are human" },
      expected: "cloudflare",
    },
    {
      name: "case-insensitive matching",
      spec: { title: "JUST A MOMENT...", innerText: "VERIFY YOU ARE HUMAN" },
      expected: "cloudflare",
    },
    {
      name: "Anubis English challenge",
      spec: { title: "Making sure you're not a bot!", innerText: "Why am I seeing this?" },
      expected: "anubis",
    },
    {
      name: "Anubis Russian-locale challenge",
      spec: { title: "", innerText: ruChallenge },
      expected: "anubis",
    },
    {
      name: "Anubis Russian-locale denial",
      spec: { title: "", innerText: ruDenied },
      expected: "anubis",
    },
    {
      name: "generic wall: checking your browser",
      spec: { title: "", innerText: "Checking your browser before accessing the site" },
      expected: "generic",
    },
    {
      name: "generic wall: confirm you are human",
      spec: { title: "", innerText: "Please confirm you are human" },
      expected: "generic",
    },
    {
      name: "generic wall: are you a robot",
      spec: { title: "", innerText: "Are you a robot?" },
      expected: "generic",
    },
    {
      name: "generic wall: complete the security check",
      spec: { title: "", innerText: "Complete the security check to continue" },
      expected: "generic",
    },
    {
      name: "marker past the 4096-char scan window",
      spec: { title: "", innerText: `${"x".repeat(100_000)}verify you are human` },
      expected: null,
    },
    { name: "throwing body getter", spec: { title: "", throwingBody: true }, expected: null },
    {
      name: "long article whose title quotes a marker (0.7.14)",
      spec: {
        title: 'Cloudflare Turnstile: the "verify you are human" box',
        innerText: longArticle,
      },
      expected: null,
    },
    {
      name: "long prose containing a marker",
      spec: {
        title: "Docs",
        innerText: `Learn how to add verify you are human to your login form. ${"more text ".repeat(300)}`,
      },
      expected: null,
    },
    {
      name: "short marker prose with NO interactive element",
      spec: { title: "", innerText: "are you a robot", interactive: false },
      expected: null,
    },
    {
      name: "documented residual: short marker prose WITH a control",
      spec: { title: "", innerText: "verify you are human", interactive: true },
      expected: "cloudflare",
    },
    {
      name: "strong title marker stays unconditional on long pages",
      spec: { title: "Just a moment...", innerText: "x".repeat(10_000) },
      expected: "cloudflare",
    },
    {
      name: "Cloudflare vendor script on a wall-shaped page",
      spec: {
        title: "Welcome",
        innerText: "Please verify to continue",
        scriptSrcs: ["https://challenges.cloudflare.com/turnstile/v0/api.js"],
      },
      expected: "cloudflare",
    },
    {
      name: "Cloudflare vendor script on a LONG page (0.9.5)",
      spec: {
        title: "Welcome",
        innerText: "x".repeat(10_000),
        scriptSrcs: ["https://challenges.cloudflare.com/turnstile/v0/api.js"],
      },
      expected: null,
    },
    {
      name: "hCaptcha wall reports generic",
      spec: { title: "", innerText: "", scriptSrcs: ["https://js.hcaptcha.com/1/api.js"] },
      expected: "generic",
    },
    {
      name: "reCAPTCHA wall reports generic",
      spec: { title: "", innerText: "", scriptSrcs: ["https://www.google.com/recaptcha/api.js"] },
      expected: "generic",
    },
    {
      name: "DataDome wall reports generic",
      spec: { title: "", innerText: "", scriptSrcs: ["https://tags.datadome.co/tags.js"] },
      expected: "generic",
    },
    {
      name: "captcha-delivery wall reports generic",
      spec: {
        title: "",
        innerText: "",
        scriptSrcs: ["https://cdn.captcha-delivery.com/captcha.js"],
      },
      expected: "generic",
    },
    {
      name: "vendor scripts on a LONG normal page (0.9.5 Reddit)",
      spec: {
        title: "Welcome",
        innerText: "x".repeat(74_000),
        scriptSrcs: ["https://www.google.com/recaptcha/api.js", "https://example.com/app.js"],
      },
      expected: null,
    },
    {
      name: "vendor script on a sparse page with NO interactive element",
      spec: {
        title: "",
        innerText: "short page",
        interactive: false,
        scriptSrcs: ["https://www.google.com/recaptcha/api.js"],
      },
      expected: null,
    },
    {
      name: "ordinary scripts do not trigger the vendor signal",
      spec: {
        title: "Welcome",
        innerText: "ordinary page",
        scriptSrcs: ["https://example.com/app.js", "https://cdn.example.com/lib.js"],
      },
      expected: null,
    },
  ];

  for (const { name, spec, expected } of cases) {
    test(`parity: ${name}`, () => {
      withDocument(materializeParityDoc(spec) as FakeDocument, () => {
        const classic = detectChallengeInPage();
        const fused = snapshotPrepOp({
          op: "prep",
          tier: "clear",
          isMainFrame: false,
        });
        expect(classic.kind).toBe(expected);
        expect(fused.challengeKind).toBe(expected);
        expect(fused.challengeKind).toBe(classic.kind);
      });
    });
  }

  test("parity: no document — the classic scan answers null while the fused op refuses (fail-closed)", () => {
    withDocument(undefined, () => {
      expect(detectChallengeInPage()).toEqual({ kind: null });
      expect(() => snapshotPrepOp({ op: "prep", tier: "clear", isMainFrame: false })).toThrow(
        "no document",
      );
    });
  });
});

// ---------------------------------------------------------------------------
// 0.10.9 T19b — main-world tampering cannot blind the editable-content ops.
//
// Same pattern as the reveal-scan T19b tests: the serialized ops run in a vm
// realm whose prototypes carry the accessors the vault captures; page JS then
// redefines them AFTER load. With the vault installed at "document-start"
// the ops still see the TRUE state; the control runs without the vault show
// the same tampering blinding them (the vault is load-bearing).
// ---------------------------------------------------------------------------

describe("0.10.9 T19b: post-load main-world tampering cannot blind the editable ops", () => {
  /** Browser-like realm: prototypes carry the captured accessors/methods. */
  const REALM_JS = `
(() => {
  const accessor = (get, set) => ({ get, set, configurable: true });
  const proto = (parent, defs) => {
    const p = parent ? Object.create(parent) : {};
    for (const k of Object.keys(defs)) Object.defineProperty(p, k, defs[k]);
    return p;
  };
  const nodeProto = proto(null, {
    nodeType: accessor(function () { return this.__nodeType; }),
    childNodes: accessor(function () { return this.__children; }),
    textContent: accessor(function () { return this.__text; }),
    isConnected: accessor(function () { return this.__connected === undefined ? true : this.__connected; }),
    parentElement: accessor(function () { return this.__parent === undefined ? null : this.__parent; }),
  });
  nodeProto.getRootNode = function () {
    return this.__root === undefined ? null : this.__root;
  };
  const elementProto = proto(nodeProto, {
    tagName: accessor(function () { return this.__tag; }),
    shadowRoot: accessor(function () { return this.__shadow === undefined ? null : this.__shadow; }),
  });
  elementProto.append = function () {
    for (let i = 0; i < arguments.length; i++) {
      this.__children[this.__children.length] = arguments[i];
    }
  };
  elementProto.replaceChildren = function () { this.__children = []; };
  elementProto.getAttribute = function () { return null; };
  const htmlElementProto = proto(elementProto, {
    style: accessor(function () { return this.__style === undefined ? null : this.__style; }),
    isContentEditable: accessor(function () { return this.__editable === undefined ? false : this.__editable; }),
    innerText: accessor(function () { return this.__innerText; }),
  });
  const cssProto = proto(null, {
    display: accessor(
      function () { return this.__display; },
      function (v) { this.__display = v; },
    ),
  });
  const shadowProto = proto(nodeProto, {
    host: accessor(function () { return this.__host === undefined ? null : this.__host; }),
  });
  const docProto = proto(nodeProto, {
    designMode: accessor(function () { return this.__designMode === undefined ? "off" : this.__designMode; }),
    documentElement: accessor(function () { return this.__docEl === undefined ? null : this.__docEl; }),
    body: accessor(function () { return this.__body === undefined ? null : this.__body; }),
    title: accessor(function () { return this.__title === undefined ? "" : this.__title; }),
  });
  docProto.querySelector = function () {
    return this.__qsResult === undefined ? null : this.__qsResult;
  };
  docProto.querySelectorAll = function () {
    return this.__qsaResult === undefined ? [] : this.__qsaResult;
  };
  const mk = (p, props) => Object.assign(Object.create(p), props);
  globalThis.Node = { prototype: nodeProto };
  globalThis.Element = { prototype: elementProto };
  globalThis.HTMLElement = { prototype: htmlElementProto };
  globalThis.CSSStyleDeclaration = { prototype: cssProto };
  globalThis.ShadowRoot = { prototype: shadowProto };
  globalThis.Document = { prototype: docProto };
  globalThis.getComputedStyle = function (el) {
    const d = el && el.__style ? el.__style.__display : "";
    return mk(cssProto, { __display: d });
  };
  globalThis.__t = {
    nodeProto, elementProto, htmlElementProto, cssProto, shadowProto, docProto, mk,
  };
})()
`;

  /** A document with one non-empty contenteditable region. */
  const BUILD_EDITABLE_DOC_JS = `
(() => {
  const style = __t.mk(__t.cssProto, { __display: "" });
  const text = __t.mk(__t.nodeProto, { __nodeType: 3, __text: "typed secret", __children: [] });
  const div = __t.mk(__t.htmlElementProto, {
    __nodeType: 1, __tag: "DIV", __editable: true, __text: "typed secret",
    __children: [text], __style: style, __connected: true, __parent: null,
  });
  globalThis.document = __t.mk(__t.docProto, {
    __nodeType: 9, __children: [div], __designMode: "off", __docEl: null,
  });
  globalThis.__t.div = div;
  globalThis.__t.style = style;
})()
`;

  const buildCtx = (docJs: string, installVault: boolean, tamperJs: string): vm.Context => {
    const ctx = vm.createContext({});
    vm.runInContext(REALM_JS, ctx);
    vm.runInContext(docJs, ctx);
    if (installVault) {
      // "document-start": the init script runs before the page tampering.
      vm.runInContext(`(${installNativeIntrinsics.toString()})()`, ctx);
    }
    vm.runInContext(tamperJs, ctx);
    return ctx;
  };

  const runOp = (ctx: vm.Context, fn: (...args: never[]) => unknown, req: unknown): unknown =>
    vm.runInContext(`(${fn.toString()})(${JSON.stringify(req)})`, ctx);

  describe("scan/clear vs tampered isContentEditable / textContent / trim / replaceChildren", () => {
    const TAMPER_JS = `
(() => {
  Object.defineProperty(__t.htmlElementProto, "isContentEditable", {
    get: function () { return false; }, configurable: true,
  });
  Object.defineProperty(__t.nodeProto, "textContent", {
    get: function () { return ""; }, configurable: true,
  });
  String.prototype.trim = function () { return ""; };
  __t.elementProto.replaceChildren = function () {};
})()
`;

    test("with the vault, scan still finds the region and clear still empties it", () => {
      const ctx = buildCtx(BUILD_EDITABLE_DOC_JS, true, TAMPER_JS);
      const scan = runOp(ctx, editableContentOp as never, { op: "scan" }) as { found: boolean };
      expect(scan.found).toBe(true);
      const clear = runOp(ctx, editableContentOp as never, { op: "clear" }) as {
        cleared: number;
      };
      expect(clear.cleared).toBe(1);
      // The captured replaceChildren actually emptied the region despite the
      // tampered no-op prototype method.
      expect(vm.runInContext(`__t.div.__children.length`, ctx)).toBe(0);
    });

    test("control — WITHOUT the vault the same tampering hides the region", () => {
      const ctx = buildCtx(BUILD_EDITABLE_DOC_JS, false, TAMPER_JS);
      const scan = runOp(ctx, editableContentOp as never, { op: "scan" }) as { found: boolean };
      expect(scan.found).toBe(false);
      const clear = runOp(ctx, editableContentOp as never, { op: "clear" }) as {
        cleared: number;
      };
      expect(clear.cleared).toBe(0);
      expect(vm.runInContext(`__t.div.__children.length`, ctx)).toBe(1);
    });
  });

  describe("verifyHidden vs a lying getComputedStyle", () => {
    // Page JS makes getComputedStyle always report display:none — without
    // the vault a VISIBLE region would pass the post-capture check (leak
    // direction); with the vault the captured native tells the truth.
    const TAMPER_JS = `
(() => {
  globalThis.getComputedStyle = function () {
    return __t.mk(__t.cssProto, { __display: "none" });
  };
})()
`;

    test("with the vault, a visible region still refuses the snapshot", () => {
      const ctx = buildCtx(BUILD_EDITABLE_DOC_JS, true, TAMPER_JS);
      const result = runOp(ctx, editableContentOp as never, { op: "verifyHidden" }) as {
        found: boolean;
      };
      expect(result.found).toBe(true);
    });

    test("control — WITHOUT the vault the lie makes the visible region pass", () => {
      const ctx = buildCtx(BUILD_EDITABLE_DOC_JS, false, TAMPER_JS);
      const result = runOp(ctx, editableContentOp as never, { op: "verifyHidden" }) as {
        found: boolean;
      };
      expect(result.found).toBe(false);
    });
  });

  describe("snapshotPrepOp challenge detection vs tampered String methods / getters", () => {
    const BUILD_CHALLENGE_DOC_JS = `
(() => {
  const body = __t.mk(__t.htmlElementProto, { __innerText: "" });
  globalThis.document = __t.mk(__t.docProto, {
    __nodeType: 9, __children: [], __designMode: "off", __docEl: null,
    __body: body, __title: "Just a moment...",
    __qsResult: {}, __qsaResult: [],
  });
})()
`;

    const TAMPER_JS = `
(() => {
  String.prototype.toLowerCase = function () { return ""; };
  String.prototype.includes = function () { return false; };
  Object.defineProperty(__t.docProto, "title", {
    get: function () { return ""; }, configurable: true,
  });
  Object.defineProperty(__t.htmlElementProto, "innerText", {
    get: function () { return ""; }, configurable: true,
  });
  __t.docProto.querySelector = function () { return null; };
})()
`;

    test("with the vault, the Cloudflare title marker is still detected", () => {
      const ctx = buildCtx(BUILD_CHALLENGE_DOC_JS, true, TAMPER_JS);
      const result = runOp(ctx, snapshotPrepOp as never, {
        op: "prep",
        tier: "clear",
        isMainFrame: false,
      }) as { challengeKind: string | null };
      expect(result.challengeKind).toBe("cloudflare");
    });

    test("control — WITHOUT the vault the tampering blinds the detection", () => {
      const ctx = buildCtx(BUILD_CHALLENGE_DOC_JS, false, TAMPER_JS);
      const result = runOp(ctx, snapshotPrepOp as never, {
        op: "prep",
        tier: "clear",
        isMainFrame: false,
      }) as { challengeKind: string | null };
      expect(result.challengeKind).toBe(null);
    });
  });
});
