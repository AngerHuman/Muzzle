/**
 * Unit tests for the in-page reveal-scan op (navigator/src/reveal-scan.ts).
 *
 * The op is self-contained by contract (Playwright serializes its source into
 * the page), so it is tested here by calling it directly in Bun against a fake
 * globalThis.document — the same code path the browser runs. Covered:
 * - (A) input/textarea holding an injected password while type is not
 *   "password" (Show-password toggle, page-swapped element) — found;
 * - (A) password input (type="password") holding the value — NOT found;
 * - (B) visible text node containing an injected password — found;
 * - (B) text under a hidden subtree (inline display:none / visibility:hidden
 *   / hidden attribute) — NOT found;
 * - shadow-root piercing for both (A) and (B);
 * - passwords shorter than 4 chars are not matched (tiny-string false
 *   positives);
 * - fail-closed shape: no document -> throws.
 *
 * The screenshot() orchestration around the op (pre/post scan, fail-closed
 * mapping, mask options) is tested in sessions-open.test.ts.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { revealScanOp } from "./reveal-scan";

// ---------------------------------------------------------------------------
// Minimal fake DOM — exactly the surface the in-page op touches.
// ---------------------------------------------------------------------------

class FakeNode {
  readonly nodeType: number = 0;
  childNodes: FakeNode[] = [];
  parent: FakeNode | null = null;

  append(...nodes: FakeNode[]): void {
    for (const node of nodes) {
      node.parent = this;
      this.childNodes.push(node);
    }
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
  value = "";
  hidden = false;
  style: { display?: string; visibility?: string } | null = null;
  shadowRoot: FakeShadowRoot | null = null;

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
}

class FakeDocument extends FakeNode {
  override readonly nodeType = 9;
}

function inputEl(opts: { type?: string; value?: string; tagName?: string }): FakeEl {
  const el = new FakeEl();
  el.tagName = opts.tagName ?? "input";
  el.type = opts.type ?? "text";
  el.value = opts.value ?? "";
  return el;
}

const PASSWORD = "s3cret-pass";

// ---------------------------------------------------------------------------
// Test harness: install a fake document, run the op, restore.
// ---------------------------------------------------------------------------

const g = globalThis as unknown as Record<string, unknown>;
let previousDocument: unknown;

afterEach(() => {
  if (previousDocument === undefined) delete g.document;
  else g.document = previousDocument;
});

function runScan(doc: FakeDocument, passwords: string[]): { found: boolean } {
  previousDocument = g.document;
  g.document = doc;
  try {
    return revealScanOp({ passwords });
  } finally {
    if (previousDocument === undefined) delete g.document;
    else g.document = previousDocument;
  }
}

// ---------------------------------------------------------------------------
// (A) form controls
// ---------------------------------------------------------------------------

describe("reveal scan (A): form controls", () => {
  test("type=text input holding the password is found", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "text", value: PASSWORD }));
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
  });

  test("type=password input holding the password is NOT found", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "password", value: PASSWORD }));
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("textarea holding the password is found", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ tagName: "textarea", value: PASSWORD }));
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
  });

  test("input whose value CONTAINS the password (not just equals) is found", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "text", value: `prefix ${PASSWORD} suffix` }));
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
  });

  test("input with an unrelated value is NOT found", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "text", value: "ordinary text" }));
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("empty input value is NOT found", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "text", value: "" }));
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("hidden type=text input holding the password is still found (fail-closed)", () => {
    const doc = new FakeDocument();
    const el = inputEl({ type: "text", value: PASSWORD });
    el.style = { display: "none" };
    doc.append(el);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
  });

  test("control inside a shadow root is found", () => {
    const doc = new FakeDocument();
    const host = new FakeEl();
    const shadow = host.attachShadow();
    shadow.append(inputEl({ type: "text", value: PASSWORD }));
    doc.append(host);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
  });

  test("multiple passwords: any one match is found", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "text", value: "second-secret" }));
    expect(runScan(doc, ["first-secret", "second-secret"])).toEqual({ found: true });
  });
});

// ---------------------------------------------------------------------------
// (B) visible text nodes
// ---------------------------------------------------------------------------

describe("reveal scan (B): visible text nodes", () => {
  test("visible text node containing the password is found", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.append(new FakeText(`your password is ${PASSWORD}`));
    doc.append(div);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
  });

  test("ordinary text without the password is NOT found", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.append(new FakeText("welcome back"));
    doc.append(div);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("text under display:none is NOT found", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.style = { display: "none" };
    div.append(new FakeText(PASSWORD));
    doc.append(div);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("text under visibility:hidden is NOT found", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.style = { visibility: "hidden" };
    div.append(new FakeText(PASSWORD));
    doc.append(div);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("text under the hidden attribute is NOT found", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.hidden = true;
    div.append(new FakeText(PASSWORD));
    doc.append(div);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("text inside a nested hidden ancestor is NOT found", () => {
    const doc = new FakeDocument();
    const outer = new FakeEl();
    outer.style = { display: "none" };
    const inner = new FakeEl();
    inner.append(new FakeText(PASSWORD));
    outer.append(inner);
    doc.append(outer);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("text inside a shadow root is found", () => {
    const doc = new FakeDocument();
    const host = new FakeEl();
    const shadow = host.attachShadow();
    const div = new FakeEl();
    div.append(new FakeText(PASSWORD));
    shadow.append(div);
    doc.append(host);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
  });

  test("password shorter than 4 chars is not matched in text (no tiny-string false positives)", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.append(new FakeText("abc is a common substring"));
    doc.append(div);
    expect(runScan(doc, ["abc"])).toEqual({ found: false });
  });

  test("password of exactly 4 chars IS matched in text", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.append(new FakeText("the code is abcd today"));
    doc.append(div);
    expect(runScan(doc, ["abcd"])).toEqual({ found: true });
  });

  test("password shorter than 4 chars is not matched in input values either", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "text", value: "abc" }));
    expect(runScan(doc, ["abc"])).toEqual({ found: false });
  });
});

// ---------------------------------------------------------------------------
// Fail-closed shapes
// ---------------------------------------------------------------------------

describe("reveal scan: fail-closed shapes", () => {
  test("no document throws (caller maps to screenshot_blocked_sensitive)", () => {
    previousDocument = g.document;
    delete g.document;
    try {
      expect(() => revealScanOp({ passwords: [PASSWORD] })).toThrow("reveal scan: no document");
    } finally {
      if (previousDocument === undefined) delete g.document;
      else g.document = previousDocument;
    }
  });

  test("empty password list is NOT found", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "text", value: PASSWORD }));
    expect(runScan(doc, [])).toEqual({ found: false });
  });

  test("empty document is NOT found", () => {
    const doc = new FakeDocument();
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });
});
