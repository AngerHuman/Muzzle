/**
 * Unit tests for the in-page reveal-scan op (navigator/src/reveal-scan.ts).
 *
 * The op is self-contained by contract (Playwright serializes its source into
 * the page), so it is tested here by calling it directly in Bun against a fake
 * globalThis.document — the same code path the browser runs. Covered:
 * - (A) input/textarea holding an injected password while type is not
 *   "password" (Show-password toggle, page-swapped element) — found;
 * - (A) password input (type="password") holding the value — NOT found;
 * - (A) exact value match detected for passwords of ANY length (Antigravity
 *   review fix); substring match requires length >= 4;
 * - (B) rendered text containing an injected password — found, accumulated
 *   bottom-up so passwords split across adjacent text nodes or inline spans
 *   are detected at every ancestor level;
 * - (B) only inline display:none skips a subtree's text; visibility:hidden
 *   and the hidden attribute are NOT honored (descendants can override
 *   them) — scanning those subtrees is fail-closed;
 * - (B) text inside elements that never render (script/style/template/
 *   noscript/head) never contributes — no false positives from inline
 *   JS/CSS that merely mentions a password substring (0.7.14 test finding);
 * - (C) CSS-generated attribute reveal via computed `content: attr(...)` on
 *   ::before/::after/::marker — found (0.7.14 test finding);
 * - closed shadow roots recorded by the init-script registry are scanned;
 *   a tampered registry fails closed (0.7.14 test finding);
 * - shadow-root piercing for both (A) and (B);
 * - includePasswordInputs: password-input values are only checked when the
 *   caller asks (route-change reconciliation);
 * - fail-closed shape: no document -> throws.
 *
 * The screenshot() orchestration around the op (pre/post scan, fail-closed
 * mapping, mask options, cross-origin frame filtering) is tested in
 * sessions-open.test.ts.
 */
import { afterEach, describe, expect, test } from "bun:test";
import vm from "node:vm";
import {
  CLOSED_SHADOW_REGISTRY_KEY,
  installClosedShadowRegistry,
  revealScanOp,
  textContainsInjectedPassword,
} from "./reveal-scan";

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
  attributes: Array<{ name: string; value: string }> = [];

  getAttribute(name: string): string | null {
    for (const attr of this.attributes) {
      if (attr.name === name) return attr.value;
    }
    return null;
  }

  setAttribute(name: string, value: string): void {
    this.attributes.push({ name, value });
  }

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
let previousGetComputedStyle: unknown;
let previousRegistry: unknown;

afterEach(() => {
  if (previousDocument === undefined) delete g.document;
  else g.document = previousDocument;
  if (previousGetComputedStyle === undefined) delete g.getComputedStyle;
  else g.getComputedStyle = previousGetComputedStyle;
  if (previousRegistry === undefined) delete g[CLOSED_SHADOW_REGISTRY_KEY];
  else g[CLOSED_SHADOW_REGISTRY_KEY] = previousRegistry;
});

interface ScanEnv {
  /**
   * Fake getComputedStyle: (el, pseudo) => { content }. When omitted, the
   * ambient global (the repo test preload registers happy-dom's) is left in
   * place — fake elements carry no matching attributes, so it is never
   * consulted.
   */
  getComputedStyle?: (el: unknown, pseudo?: string) => { content?: string };
  /** Fake closed-shadow registry getter (what the init script installs). */
  closedRoots?: unknown[];
  /** Install a tampered registry value (fail-closed tests). */
  registryValue?: unknown;
}

function runScan(
  doc: FakeDocument,
  passwords: string[],
  env: ScanEnv = {},
  request?: { includePasswordInputs?: boolean },
): { found: boolean } {
  previousDocument = g.document;
  previousGetComputedStyle = g.getComputedStyle;
  previousRegistry = g[CLOSED_SHADOW_REGISTRY_KEY];
  g.document = doc;
  if (env.getComputedStyle !== undefined) g.getComputedStyle = env.getComputedStyle;
  if (env.registryValue !== undefined) g[CLOSED_SHADOW_REGISTRY_KEY] = env.registryValue;
  else if (env.closedRoots !== undefined) {
    const roots = env.closedRoots;
    g[CLOSED_SHADOW_REGISTRY_KEY] = Object.freeze(() => roots.slice());
  }
  try {
    return revealScanOp({ passwords, ...(request ?? {}) });
  } finally {
    if (previousDocument === undefined) delete g.document;
    else g.document = previousDocument;
    if (previousGetComputedStyle === undefined) delete g.getComputedStyle;
    else g.getComputedStyle = previousGetComputedStyle;
    if (previousRegistry === undefined) delete g[CLOSED_SHADOW_REGISTRY_KEY];
    else g[CLOSED_SHADOW_REGISTRY_KEY] = previousRegistry;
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

  test("display:none type=text input holding the password is still found (fail-closed)", () => {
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

  test("FIX 2: short password EXACT value match is found regardless of length", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "text", value: "ab" }));
    expect(runScan(doc, ["ab"])).toEqual({ found: true });
  });

  test("FIX 2: short password SUBSTRING match in input value is NOT found (false-positive guard)", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "text", value: "xxabxx" }));
    expect(runScan(doc, ["ab"])).toEqual({ found: false });
  });

  test("FIX 2: single-char password exact value match is found", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "text", value: "x" }));
    expect(runScan(doc, ["x"])).toEqual({ found: true });
  });
});

// ---------------------------------------------------------------------------
// (B) rendered text (element-level textContent)
// ---------------------------------------------------------------------------

describe("reveal scan (B): rendered text", () => {
  test("visible text containing the password is found", () => {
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

  test("text under display:none is NOT found (genuinely unrendered)", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.style = { display: "none" };
    div.append(new FakeText(PASSWORD));
    doc.append(div);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("text inside a nested display:none ancestor is NOT found", () => {
    const doc = new FakeDocument();
    const outer = new FakeEl();
    outer.style = { display: "none" };
    const inner = new FakeEl();
    inner.append(new FakeText(PASSWORD));
    outer.append(inner);
    doc.append(outer);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("FIX 2: text under visibility:hidden IS found (descendant can override with visibility:visible)", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.style = { visibility: "hidden" };
    div.append(new FakeText(PASSWORD));
    doc.append(div);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
  });

  test("FIX 2: text under the hidden attribute IS found (author CSS can override with display:block)", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.hidden = true;
    div.append(new FakeText(PASSWORD));
    doc.append(div);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
  });

  test("FIX 2: visibility:hidden parent with visibility:visible child is found", () => {
    const doc = new FakeDocument();
    const outer = new FakeEl();
    outer.style = { visibility: "hidden" };
    const inner = new FakeEl();
    inner.style = { visibility: "visible" };
    inner.append(new FakeText(PASSWORD));
    outer.append(inner);
    doc.append(outer);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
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

  test("FIX 2: password split across adjacent text nodes is found (element textContent)", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.append(new FakeText("s3cret"));
    div.append(new FakeText("-pass"));
    doc.append(div);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
  });

  test("FIX 2: password split across inline spans is found (pass<span>word</span>)", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.append(new FakeText("s3cret"));
    const span = new FakeEl();
    span.tagName = "span";
    span.append(new FakeText("-pass"));
    div.append(span);
    doc.append(div);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
  });

  test("password shorter than 4 chars SUBSTRING in text is NOT matched (false-positive guard)", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.append(new FakeText("abc is a common substring"));
    doc.append(div);
    expect(runScan(doc, ["abc"])).toEqual({ found: false });
  });

  test("password of exactly 4 chars IS matched as substring in text", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.append(new FakeText("the code is abcd today"));
    doc.append(div);
    expect(runScan(doc, ["abcd"])).toEqual({ found: true });
  });

  test("FIX 2: short password EXACT text match is found regardless of length", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.append(new FakeText("ab"));
    doc.append(div);
    expect(runScan(doc, ["ab"])).toEqual({ found: true });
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

// ---------------------------------------------------------------------------
// (B) non-rendered elements — 0.7.14 test finding: inline script/style text
// that merely mentions a password substring must not block screenshots.
// ---------------------------------------------------------------------------

describe("reveal scan (B): non-rendered elements are skipped", () => {
  const tagged = (tagName: string, text: string): FakeEl => {
    const el = new FakeEl();
    el.tagName = tagName;
    el.append(new FakeText(text));
    return el;
  };

  test("script text containing the password is NOT found", () => {
    const doc = new FakeDocument();
    doc.append(tagged("script", `const version = "${PASSWORD}";`));
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("style text containing the password is NOT found", () => {
    const doc = new FakeDocument();
    doc.append(tagged("style", `.pw-${PASSWORD} { color: red; }`));
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("template/noscript/head text containing the password is NOT found", () => {
    for (const tag of ["template", "noscript", "head"]) {
      const doc = new FakeDocument();
      doc.append(tagged(tag, PASSWORD));
      expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
    }
  });

  test("a visible parent's rendered text EXCLUDES script/style descendants", () => {
    // The old element-textContent check matched the parent's textContent,
    // which includes script text — a false positive. Rendered-text
    // accumulation excludes it.
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.append(new FakeText("ordinary visible text "));
    div.append(tagged("script", `const p = "${PASSWORD}";`));
    doc.append(div);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("visible text next to a script still IS found", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.append(tagged("script", "const x = 1;"));
    div.append(new FakeText(`leaked ${PASSWORD}`));
    doc.append(div);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
  });

  test("a display:none div inside a visible parent contributes no text", () => {
    // Rendered-text semantics: the hidden subtree genuinely does not render.
    const doc = new FakeDocument();
    const outer = new FakeEl();
    const inner = new FakeEl();
    inner.style = { display: "none" };
    inner.append(new FakeText(PASSWORD));
    outer.append(new FakeText("visible "));
    outer.append(inner);
    doc.append(outer);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });
});

// ---------------------------------------------------------------------------
// (C) CSS-generated attribute reveal — 0.7.14 test finding: a span with
// data-pw="..." and ::after { content: attr(data-pw) } renders the password
// while its textContent stays empty.
// ---------------------------------------------------------------------------

describe("reveal scan (C): CSS attr() pseudo-element reveal", () => {
  const attrSpan = (value: string): FakeEl => {
    const span = new FakeEl();
    span.tagName = "span";
    span.setAttribute("data-pw", value);
    return span;
  };

  test("attr() referenced in computed ::after content is found", () => {
    const doc = new FakeDocument();
    doc.append(attrSpan(PASSWORD));
    const env: ScanEnv = {
      getComputedStyle: (_el, pseudo) =>
        pseudo === "::after" ? { content: "attr(data-pw)" } : { content: "none" },
    };
    expect(runScan(doc, [PASSWORD], env)).toEqual({ found: true });
  });

  test("attr() with a different attribute name than the carrier is NOT found", () => {
    const doc = new FakeDocument();
    doc.append(attrSpan(PASSWORD));
    const env: ScanEnv = {
      getComputedStyle: () => ({ content: "attr(data-other)" }),
    };
    expect(runScan(doc, [PASSWORD], env)).toEqual({ found: false });
  });

  test("an attribute carrying the password with no attr() content is NOT found", () => {
    // data-pw present but nothing renders it — precise, not fail-closed noise.
    const doc = new FakeDocument();
    doc.append(attrSpan(PASSWORD));
    const env: ScanEnv = { getComputedStyle: () => ({ content: "none" }) };
    expect(runScan(doc, [PASSWORD], env)).toEqual({ found: false });
  });

  test("browsers that resolve attr() in computed content are caught via the content string", () => {
    const doc = new FakeDocument();
    doc.append(attrSpan(PASSWORD));
    const env: ScanEnv = {
      getComputedStyle: (_el, pseudo) =>
        pseudo === "::before" ? { content: `"${PASSWORD}"` } : { content: "none" },
    };
    expect(runScan(doc, [PASSWORD], env)).toEqual({ found: true });
  });

  test("static CSS content containing the password IS found (it renders)", () => {
    const doc = new FakeDocument();
    const div = new FakeEl();
    doc.append(div);
    const env: ScanEnv = {
      getComputedStyle: (_el, pseudo) =>
        pseudo === "::after" ? { content: `"token ${PASSWORD}"` } : { content: "none" },
    };
    // No attribute matches, so getComputedStyle is never consulted — the
    // static-content case needs an attribute match to reach the style read.
    // Use an attribute that matches to enter the path:
    div.setAttribute("data-x", PASSWORD);
    expect(runScan(doc, [PASSWORD], env)).toEqual({ found: true });
  });

  test("unparseable attr() reference fails closed when an attribute matches", () => {
    const doc = new FakeDocument();
    doc.append(attrSpan(PASSWORD));
    const env: ScanEnv = { getComputedStyle: () => ({ content: "attr()" }) };
    expect(runScan(doc, [PASSWORD], env)).toEqual({ found: true });
  });

  test("without getComputedStyle the attribute path is inert (documented boundary)", () => {
    const doc = new FakeDocument();
    doc.append(attrSpan(PASSWORD));
    // Explicitly remove the ambient (happy-dom) getComputedStyle.
    const previous = g.getComputedStyle;
    delete g.getComputedStyle;
    try {
      expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
    } finally {
      g.getComputedStyle = previous;
    }
  });
});

// ---------------------------------------------------------------------------
// Closed shadow roots — 0.7.14 test finding: content inside a closed shadow
// root is unreachable from page JS, so the init-script registry records the
// roots and the scan walks them.
// ---------------------------------------------------------------------------

describe("reveal scan: closed shadow roots via the registry", () => {
  test("a closed root holding the password in rendered text is found", () => {
    const doc = new FakeDocument();
    const closedRoot = new FakeShadowRoot();
    const div = new FakeEl();
    div.append(new FakeText(PASSWORD));
    closedRoot.append(div);
    expect(runScan(doc, [PASSWORD], { closedRoots: [closedRoot] })).toEqual({ found: true });
  });

  test("a closed root holding the password in a type=text input is found", () => {
    const doc = new FakeDocument();
    const closedRoot = new FakeShadowRoot();
    closedRoot.append(inputEl({ type: "text", value: PASSWORD }));
    expect(runScan(doc, [PASSWORD], { closedRoots: [closedRoot] })).toEqual({ found: true });
  });

  test("an empty registry changes nothing", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "text", value: "ordinary" }));
    expect(runScan(doc, [PASSWORD], { closedRoots: [] })).toEqual({ found: false });
  });

  test("no registry installed — closed roots are a documented boundary", () => {
    const doc = new FakeDocument();
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("a tampered registry (non-function value) fails closed", () => {
    const doc = new FakeDocument();
    expect(runScan(doc, [PASSWORD], { registryValue: "forged" })).toEqual({ found: true });
  });

  test("a registry getter that throws fails closed", () => {
    const doc = new FakeDocument();
    const throwing = () => {
      throw new Error("neutered");
    };
    expect(runScan(doc, [PASSWORD], { registryValue: throwing })).toEqual({ found: true });
  });
});

// ---------------------------------------------------------------------------
// includePasswordInputs — route-change reconciliation must prove a secret is
// gone from EVERY control before dropping it.
// ---------------------------------------------------------------------------

describe("reveal scan: includePasswordInputs", () => {
  test("a password input's value is NOT matched by default", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "password", value: PASSWORD }));
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("a password input's value IS matched when requested", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "password", value: PASSWORD }));
    expect(runScan(doc, [PASSWORD], {}, { includePasswordInputs: true })).toEqual({
      found: true,
    });
  });

  test("with includePasswordInputs, a clean document still passes", () => {
    const doc = new FakeDocument();
    doc.append(inputEl({ type: "password", value: "unrelated" }));
    expect(runScan(doc, [PASSWORD], {}, { includePasswordInputs: true })).toEqual({
      found: false,
    });
  });
});

// ---------------------------------------------------------------------------
// Serialization safety — the in-page functions are serialized by Playwright
// (function source only) and run in a real page with NO module scope. These
// tests evaluate the serialized sources in a fresh node:vm context, which
// has no access to module bindings: any non-inlinable module-scope reference
// (an import, a module-level `let`, a helper call) throws ReferenceError here
// and would fail every post-secret screenshot closed in production.
// ---------------------------------------------------------------------------

describe("serialization safety (fresh vm context, no module scope)", () => {
  const runSerialized = (
    fn: (...args: never[]) => unknown,
    args: unknown[],
    sandbox: Record<string, unknown>,
  ): unknown => {
    const ctx = vm.createContext(sandbox);
    const argStr = args.map((a) => JSON.stringify(a)).join(", ");
    return vm.runInContext(`(${fn.toString()})(${argStr})`, ctx);
  };

  test("revealScanOp serialized source runs standalone and detects a reveal", () => {
    const password = "s3cret-vm-pass";
    const doc = {
      nodeType: 9,
      childNodes: [
        {
          nodeType: 1,
          tagName: "div",
          childNodes: [{ nodeType: 3, textContent: `leaked ${password}` }],
        },
      ],
    };
    expect(runSerialized(revealScanOp, [{ passwords: [password] }], { document: doc })).toEqual({
      found: true,
    });
  });

  test("revealScanOp serialized source returns clean on an ordinary page", () => {
    const doc = {
      nodeType: 9,
      childNodes: [
        {
          nodeType: 1,
          tagName: "div",
          childNodes: [{ nodeType: 3, textContent: "ordinary page text" }],
        },
      ],
    };
    expect(
      runSerialized(revealScanOp, [{ passwords: ["s3cret-vm-pass"] }], { document: doc }),
    ).toEqual({ found: false });
  });

  test("revealScanOp serialized source skips script text (inline literal semantics)", () => {
    const password = "s3cret-vm-pass";
    const doc = {
      nodeType: 9,
      childNodes: [
        {
          nodeType: 1,
          tagName: "script",
          childNodes: [{ nodeType: 3, textContent: `const p = "${password}";` }],
        },
      ],
    };
    expect(runSerialized(revealScanOp, [{ passwords: [password] }], { document: doc })).toEqual({
      found: false,
    });
  });

  test("installClosedShadowRegistry serialized source installs the registry and the scan walks closed roots", () => {
    const password = "s3cret-vm-pass";
    const ctx = vm.createContext({
      document: { nodeType: 9, childNodes: [] },
      Element: function Element() {},
    });
    // A fake attachShadow whose closed roots hold the password as text.
    vm.runInContext(
      "Element.prototype.attachShadow = function (init) { return { nodeType: 11, childNodes: [{ nodeType: 3, textContent: 'leaked s3cret-vm-pass' }] }; };",
      ctx,
    );
    // Run the serialized init script — it must not reference module scope.
    vm.runInContext(`(${installClosedShadowRegistry.toString()})()`, ctx);
    const descriptor = vm.runInContext(
      `Object.getOwnPropertyDescriptor(globalThis, "${CLOSED_SHADOW_REGISTRY_KEY}")`,
      ctx,
    ) as { configurable?: boolean; writable?: boolean } | undefined;
    expect(descriptor).toBeDefined();
    expect(descriptor?.configurable).toBe(false);
    expect(descriptor?.writable).toBe(false);
    // Create a closed root through the wrapped attachShadow, then run the
    // serialized scan in the SAME context: the registry key literal must
    // agree between the two serialized functions.
    vm.runInContext("new Element().attachShadow({ mode: 'closed' });", ctx);
    const found = vm.runInContext(
      `(${revealScanOp.toString()})(${JSON.stringify({ passwords: [password] })})`,
      ctx,
    );
    expect(found).toEqual({ found: true });
  });

  test("the exported registry key matches the inline literal used by the serialized functions", () => {
    // Drift guard: the exported const (used by tests) must appear in both
    // serialized sources. Note the transpiler may rewrite bracket access to
    // dot notation, so match the key substring, not the quoted literal.
    expect(revealScanOp.toString()).toContain(CLOSED_SHADOW_REGISTRY_KEY);
    expect(installClosedShadowRegistry.toString()).toContain(CLOSED_SHADOW_REGISTRY_KEY);
  });
});

describe("textContainsInjectedPassword — snapshot string backstop (round-3 E38)", () => {
  const password = "s3cret-ticket-pass";

  test("a line containing the password as substring is caught (length >= 4)", () => {
    expect(textContainsInjectedPassword(`- text: "${password}"`, [password])).toBe(true);
    expect(textContainsInjectedPassword(`- generic "pw is ${password}" [ref=e2]`, [password])).toBe(
      true,
    );
  });

  test("an exact line match is caught for passwords of ANY length", () => {
    expect(textContainsInjectedPassword("abc", ["abc"])).toBe(true);
    expect(textContainsInjectedPassword("x", ["x"])).toBe(true);
  });

  test("short passwords do NOT substring-match (false-positive guard)", () => {
    expect(textContainsInjectedPassword("the abc and def", ["abc"])).toBe(false);
    expect(textContainsInjectedPassword("a line with x inside", ["x"])).toBe(false);
  });

  test("ordinary lines without the password are clean", () => {
    expect(
      textContainsInjectedPassword('- textbox "Password" [ref=e1]: [REDACTED]', [password]),
    ).toBe(false);
    expect(textContainsInjectedPassword("", [password])).toBe(false);
    expect(textContainsInjectedPassword("anything", [])).toBe(false);
    expect(textContainsInjectedPassword("anything", ["", null as unknown as string])).toBe(false);
  });

  test("semantics mirror the in-page matches() predicate (drift guard)", () => {
    // The in-page predicate and this node-side copy must agree on the
    // boundary cases; pin both sides here.
    const candidates = [
      "s3cret-ticket-pass",
      "prefix s3cret-ticket-pass suffix",
      "s3cret",
      "ordinary text",
      "",
    ];
    const passwords = ["s3cret-ticket-pass", "abc"];
    for (const candidate of candidates) {
      const nodeSide = textContainsInjectedPassword(candidate, passwords);
      // In-page side: run the serialized op against a one-text-node document.
      const ctx = vm.createContext({
        document: {
          childNodes: [{ nodeType: 3, textContent: candidate }],
        },
      });
      const inPage = vm.runInContext(
        `(${revealScanOp.toString()})(${JSON.stringify({ passwords })})`,
        ctx,
      ) as { found: boolean };
      // The in-page scan accumulates rendered text per node; a single text
      // node document makes its match decision on exactly this candidate.
      expect(nodeSide).toBe(inPage.found);
    }
  });
});
