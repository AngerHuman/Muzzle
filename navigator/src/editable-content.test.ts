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
 * - fail-closed shapes (no document, missing stash key);
 * - the reactive-editor fallback tier: hide/verifyHidden/restoreHidden
 *   (display:none hiding, computed-style ancestor walk, restore guards).
 *
 * The snapshot() orchestration around the op (phase ordering, fail-closed
 * mapping, restore-in-finally) is tested in sessions-open.test.ts.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { editableContentOp } from "./editable-content";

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

const STASH = "__test_stash__";

// The repo's test preload (web/test/setup.ts) registers a happy-dom
// globalThis.document for the whole `bun test` process — these tests must
// restore whatever document was there before, never delete it.
const ORIGINAL_DOCUMENT = (globalThis as unknown as Record<string, unknown>).document;

afterEach(() => {
  const g = globalThis as unknown as Record<string, unknown>;
  if (ORIGINAL_DOCUMENT === undefined) delete g.document;
  else g.document = ORIGINAL_DOCUMENT;
  delete g[STASH];
});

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
      const cleared = editableContentOp({ op: "clear", stashKey: STASH });
      expect(cleared.cleared).toBe(1);
      expect(editable.textContent).toBe("");
      expect(editable.childNodes.length).toBe(0);
      // Static text is untouched.
      expect(staticText.textContent).toBe("ordinary page text");

      expect(editableContentOp({ op: "scan" })).toEqual({ found: false });

      const restored = editableContentOp({ op: "restore", stashKey: STASH });
      expect(restored).toEqual({ restored: 1, skipped: 0 });
      expect(editable.textContent).toBe("secret typed text");
      // The stash is consumed.
      expect(editableContentOp({ op: "restore", stashKey: STASH })).toEqual({
        restored: 0,
        skipped: 0,
      });
    });
  });

  test("a page without editables clears nothing and restores nothing", () => {
    const doc = new FakeDocument();
    doc.append(el({ text: "static" }));
    withDocument(doc, () => {
      expect(editableContentOp({ op: "clear", stashKey: STASH })).toEqual({ cleared: 0 });
      expect(editableContentOp({ op: "scan" })).toEqual({ found: false });
      expect(editableContentOp({ op: "restore", stashKey: STASH })).toEqual({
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
      expect(editableContentOp({ op: "clear", stashKey: STASH })).toEqual({ cleared: 0 });
      expect(editableContentOp({ op: "scan" })).toEqual({ found: false });
    });
  });

  test("multiple independent editables are each cleared and restored", () => {
    const doc = new FakeDocument();
    const a = el({ editable: true, text: "first secret" });
    const b = el({ editable: true, text: "second secret" });
    doc.append(a, el({ text: "between" }), b);
    withDocument(doc, () => {
      expect(editableContentOp({ op: "clear", stashKey: STASH })).toEqual({ cleared: 2 });
      expect(a.textContent).toBe("");
      expect(b.textContent).toBe("");
      expect(editableContentOp({ op: "restore", stashKey: STASH })).toEqual({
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
      expect(editableContentOp({ op: "scan" })).toEqual({ found: true });
      // Scan must not mutate anything.
      expect(editableContentOp({ op: "scan" })).toEqual({ found: true });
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
      expect(editableContentOp({ op: "clear", stashKey: STASH })).toEqual({ cleared: 1 });
      expect(editableContentOp({ op: "restore", stashKey: STASH })).toEqual({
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
      expect(editableContentOp({ op: "clear", stashKey: STASH })).toEqual({ cleared: 1 });
      expect(outer.textContent).toBe("");
      expect(editableContentOp({ op: "scan" })).toEqual({ found: false });

      expect(editableContentOp({ op: "restore", stashKey: STASH })).toEqual({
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
      expect(editableContentOp({ op: "clear", stashKey: STASH })).toEqual({ cleared: 1 });
      expect(editableContentOp({ op: "restore", stashKey: STASH })).toEqual({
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
      expect(editableContentOp({ op: "clear", stashKey: STASH })).toEqual({ cleared: 1 });
      expect(innerEditable.textContent).toBe("");
      // The host's own light text is static and untouched.
      expect(host.textContent).toBe("host light text");
      expect(editableContentOp({ op: "scan" })).toEqual({ found: false });

      expect(editableContentOp({ op: "restore", stashKey: STASH })).toEqual({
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
      expect(editableContentOp({ op: "clear", stashKey: STASH })).toEqual({ cleared: 1 });
      expect(host.textContent).toBe("");
      expect(shadow.textContent).toBe("");
      expect(editableContentOp({ op: "scan" })).toEqual({ found: false });

      expect(editableContentOp({ op: "restore", stashKey: STASH })).toEqual({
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
      expect(editableContentOp({ op: "clear", stashKey: STASH })).toEqual({ cleared: 1 });
      expect(host.textContent).toBe("");
      expect(shadow.textContent).toBe("");
      expect(editableContentOp({ op: "restore", stashKey: STASH })).toEqual({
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
      expect(editableContentOp({ op: "scan" })).toEqual({ found: true });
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
      expect(editableContentOp({ op: "clear", stashKey: STASH })).toEqual({ cleared: 1 });
      // Page JS (or the user) types new content while the capture runs.
      editable.append(new FakeText("new content"));
      const restored = editableContentOp({ op: "restore", stashKey: STASH });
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
      expect(editableContentOp({ op: "clear", stashKey: STASH })).toEqual({ cleared: 1 });
      // The page re-renders and drops the region mid-capture.
      wrapper.replaceChildren();
      const restored = editableContentOp({ op: "restore", stashKey: STASH });
      expect(restored).toEqual({ restored: 0, skipped: 1 });
    });
  });

  test("restore with no stash is a no-op", () => {
    const doc = new FakeDocument();
    withDocument(doc, () => {
      expect(editableContentOp({ op: "restore", stashKey: STASH })).toEqual({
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
      expect(() => editableContentOp({ op: "clear", stashKey: STASH })).toThrow("no document");
      expect(() => editableContentOp({ op: "scan" })).toThrow("no document");
      expect(editableContentOp({ op: "restore", stashKey: STASH })).toEqual({
        restored: 0,
        skipped: 0,
      });
    });
  });

  test("clear requires a stash key", () => {
    const doc = new FakeDocument();
    withDocument(doc, () => {
      expect(() => editableContentOp({ op: "clear" })).toThrow("stash key");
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
      expect(() => editableContentOp({ op: "clear", stashKey: STASH })).toThrow(
        "designMode document",
      );
      expect(() => editableContentOp({ op: "scan" })).toThrow("designMode document");
      // Nothing was mutated: the document structure is fully intact.
      expect(html.childNodes.length).toBe(2);
      expect(head.textContent).toBe("title text");
      expect(body.textContent).toBe("page text");
      // Restore is exempt from the refusal (it must always be able to run).
      expect(editableContentOp({ op: "restore", stashKey: STASH })).toEqual({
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
      const cleared = editableContentOp({ op: "clear", stashKey: STASH });
      // Only the body region is chosen — the root and head are untouched.
      expect(cleared.cleared).toBe(1);
      expect(html.childNodes.length).toBe(2);
      expect(head.textContent).toBe("title text");
      expect(body.textContent).toBe("");
      // Scan sees nothing (body empty; head skipped; root not tested).
      expect(editableContentOp({ op: "scan" })).toEqual({ found: false });
      const restored = editableContentOp({ op: "restore", stashKey: STASH });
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
      expect(editableContentOp({ op: "clear", stashKey: STASH })).toEqual({ cleared: 0 });
      expect(editableContentOp({ op: "scan" })).toEqual({ found: false });
      expect(head.textContent).toBe("editable head secret");
    });
  });

  test("a document without documentElement behaves exactly as before", () => {
    // Fake documents in the older tests carry no documentElement — the
    // structural guards must not change their behavior.
    const doc = new FakeDocument();
    doc.append(el({ editable: true, text: "secret" }));
    withDocument(doc, () => {
      expect(editableContentOp({ op: "clear", stashKey: STASH })).toEqual({ cleared: 1 });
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
      expect(editableContentOp({ op: "hide", stashKey: STASH })).toEqual({ hidden: 1 });
      expect(editable.style.display).toBe("none");
      // Content is NOT mutated — the editor's state survives the window.
      expect(editable.textContent).toBe("secret");
      expect(emptyEditable.style.display).toBe("");
      expect(staticEl.style.display).toBe("");

      expect(editableContentOp({ op: "verifyHidden" })).toEqual({ found: false });

      expect(editableContentOp({ op: "restoreHidden", stashKey: STASH })).toEqual({
        restored: 1,
        skipped: 0,
      });
      expect(editable.style.display).toBe("inline-block");
      // The stash is consumed.
      expect(editableContentOp({ op: "restoreHidden", stashKey: STASH })).toEqual({
        restored: 0,
        skipped: 0,
      });
    });
  });

  test("verifyHidden refuses while a non-empty editable is visible", () => {
    const doc = new FakeDocument();
    doc.append(el({ editable: true, text: "secret" }));
    withDom(doc, visibleDisplay, () => {
      expect(editableContentOp({ op: "verifyHidden" })).toEqual({ found: true });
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
      expect(editableContentOp({ op: "verifyHidden" })).toEqual({ found: false });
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
      expect(editableContentOp({ op: "verifyHidden" })).toEqual({ found: false });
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
      expect(editableContentOp({ op: "verifyHidden" })).toEqual({ found: true });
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
      expect(editableContentOp({ op: "hide", stashKey: STASH })).toEqual({ hidden: 1 });
      // Page JS re-shows the region itself during the capture window.
      editable.style.display = "block";
      expect(editableContentOp({ op: "restoreHidden", stashKey: STASH })).toEqual({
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
      expect(editableContentOp({ op: "hide", stashKey: STASH })).toEqual({ hidden: 1 });
      wrapper.replaceChildren();
      expect(editableContentOp({ op: "restoreHidden", stashKey: STASH })).toEqual({
        restored: 0,
        skipped: 1,
      });
    });
  });

  test("hide/verifyHidden fail closed (no document, designMode, missing stash key); restoreHidden is a no-op without a document", () => {
    withDocument(undefined, () => {
      expect(() => editableContentOp({ op: "hide", stashKey: STASH })).toThrow("no document");
      expect(() => editableContentOp({ op: "verifyHidden" })).toThrow("no document");
      expect(editableContentOp({ op: "restoreHidden", stashKey: STASH })).toEqual({
        restored: 0,
        skipped: 0,
      });
    });
    const designModeDoc = new FakeDocument();
    designModeDoc.designMode = "on";
    withDocument(designModeDoc, () => {
      expect(() => editableContentOp({ op: "hide", stashKey: STASH })).toThrow(
        "designMode document",
      );
      expect(() => editableContentOp({ op: "verifyHidden" })).toThrow("designMode document");
    });
    const plain = new FakeDocument();
    withDocument(plain, () => {
      expect(() => editableContentOp({ op: "hide" })).toThrow("stash key");
    });
  });
});
