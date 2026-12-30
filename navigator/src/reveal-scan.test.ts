/**
 * Unit tests for the in-page reveal-scan op (navigator/src/reveal-scan.ts).
 *
 * 0.10.4 T19a: the op EXTRACTS candidate strings (control values, rendered
 * text, attribute values) and returns them — the request carries NO password
 * values and the matching happens in the navigator process
 * (textContainsInjectedPassword). The runScan helper below mirrors the
 * production pipeline: run the extractor, fail closed on truncation, match
 * the candidates node-side — so the (A)/(B) behavior tests below pin the
 * end-to-end semantics while the extraction itself is pinned by the
 * serialization tests.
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
 * - (C) attribute values are candidates (0.10.4 T19a): a `content: attr(...)`
 *   reveal renders the attribute value, so any attribute carrying a secret
 *   is flagged — a fail-closed superset of the old computed-content-gated
 *   check; literal pseudo-element content strings are a documented boundary;
 * - closed shadow roots recorded by the init-script registry are scanned;
 *   a tampered registry fails closed (0.7.14 test finding);
 * - shadow-root piercing for both (A) and (B);
 * - includePasswordInputs: password-input values are only extracted when the
 *   caller asks (route-change reconciliation);
 * - fail-closed shape: no document -> throws;
 * - 0.10.4 T19a: prototype-polluted page realms cannot blind the extraction,
 *   and the request never carries password values.
 *
 * The screenshot() orchestration around the op (pre/post scan, fail-closed
 * mapping, mask options, cross-origin frame filtering) is tested in
 * sessions-open.test.ts.
 */
import { afterEach, describe, expect, test } from "bun:test";
import vm from "node:vm";
import { installNativeIntrinsics } from "./native-intrinsics";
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
let previousRegistry: unknown;

afterEach(() => {
  if (previousDocument === undefined) delete g.document;
  else g.document = previousDocument;
  if (previousRegistry === undefined) delete g[CLOSED_SHADOW_REGISTRY_KEY];
  else g[CLOSED_SHADOW_REGISTRY_KEY] = previousRegistry;
});

interface ScanEnv {
  /** Fake closed-shadow registry getter (what the init script installs). */
  closedRoots?: unknown[];
  /** Install a tampered registry value (fail-closed tests). */
  registryValue?: unknown;
}

/**
 * The production scan pipeline in miniature (0.10.4 T19a): run the
 * candidate extractor, fail closed on truncation, match the candidates
 * node-side with textContainsInjectedPassword. The request carries no
 * password values — matching happens here, in the "navigator process".
 */
function runScan(
  doc: FakeDocument,
  passwords: string[],
  env: ScanEnv = {},
  request?: { includePasswordInputs?: boolean },
): { found: boolean } {
  previousDocument = g.document;
  previousRegistry = g[CLOSED_SHADOW_REGISTRY_KEY];
  g.document = doc;
  if (env.registryValue !== undefined) g[CLOSED_SHADOW_REGISTRY_KEY] = env.registryValue;
  else if (env.closedRoots !== undefined) {
    const roots = env.closedRoots;
    g[CLOSED_SHADOW_REGISTRY_KEY] = Object.freeze(() => roots.slice());
  }
  try {
    const extracted = revealScanOp({ ...(request ?? {}) });
    if (extracted.truncated) return { found: true }; // fail-closed on bounds
    return {
      found: extracted.candidates.some((candidate) =>
        textContainsInjectedPassword(candidate, passwords),
      ),
    };
  } finally {
    if (previousDocument === undefined) delete g.document;
    else g.document = previousDocument;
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
      expect(() => revealScanOp({})).toThrow("reveal scan: no document");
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
// (C) attribute-carried reveals — 0.7.14 test finding: a span with
// data-pw="..." and ::after { content: attr(data-pw) } renders the password
// while its textContent stays empty. 0.10.4 T19a: the extractor returns
// every attribute value as a candidate (no getComputedStyle dependency), so
// any attribute carrying a secret is flagged — a fail-closed SUPERSET of the
// old computed-content-gated check. Literal pseudo-element `content: "…"`
// strings are no longer scanned (documented boundary).
// ---------------------------------------------------------------------------

describe("reveal scan (C): attribute-carried reveals", () => {
  const attrSpan = (value: string): FakeEl => {
    const span = new FakeEl();
    span.tagName = "span";
    span.setAttribute("data-pw", value);
    return span;
  };

  test("an attribute carrying the password is found (attr() reveal renders the value)", () => {
    const doc = new FakeDocument();
    doc.append(attrSpan(PASSWORD));
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
  });

  test("an attribute carrying the password is flagged even when no CSS renders it (fail-closed superset)", () => {
    // 0.10.4 T19a: the old code required the computed content to reference
    // the attribute; the candidate protocol flags the attribute value
    // itself — fail-closed direction, accepted and documented.
    const doc = new FakeDocument();
    doc.append(attrSpan(PASSWORD));
    expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
  });

  test("an attribute with an unrelated value is NOT found", () => {
    const doc = new FakeDocument();
    doc.append(attrSpan("ordinary"));
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("attribute candidates do not depend on getComputedStyle (0.10.4 T19a)", () => {
    const doc = new FakeDocument();
    doc.append(attrSpan(PASSWORD));
    // Explicitly remove the ambient (happy-dom) getComputedStyle — the
    // extraction must not consult it at all.
    const previous = g.getComputedStyle;
    delete g.getComputedStyle;
    try {
      expect(runScan(doc, [PASSWORD])).toEqual({ found: true });
    } finally {
      g.getComputedStyle = previous;
    }
  });

  test("literal pseudo-element content strings are a documented boundary (no attribute carries the secret)", () => {
    // 0.10.4 T19a: `content: "s3cret-pass"` hardcoded in CSS is not scanned
    // (the old code only caught it when an attribute matched too). The
    // element below carries no attribute with the password, so nothing
    // flags it — same class as canvas rendering, documented in the module
    // header and docs/design/navigator.md.
    const doc = new FakeDocument();
    const div = new FakeEl();
    div.setAttribute("class", "toast");
    doc.append(div);
    expect(runScan(doc, [PASSWORD])).toEqual({ found: false });
  });

  test("a short password EXACT attribute value match is found regardless of length", () => {
    const doc = new FakeDocument();
    doc.append(attrSpan("abc"));
    expect(runScan(doc, ["abc"])).toEqual({ found: true });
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

  /** Node-side match over the extracted candidates (the production pipeline). */
  const matchCandidates = (extracted: unknown, passwords: string[]): boolean => {
    const result = extracted as { candidates: string[]; truncated: boolean };
    if (result.truncated) return true; // fail-closed
    return result.candidates.some((candidate) =>
      textContainsInjectedPassword(candidate, passwords),
    );
  };

  test("revealScanOp serialized source runs standalone and extracts the reveal", () => {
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
    // 0.10.4 T19a: the request carries NO passwords — only the non-secret flag.
    const extracted = runSerialized(revealScanOp, [{}], { document: doc });
    expect(matchCandidates(extracted, [password])).toBe(true);
  });

  test("revealScanOp serialized source returns no matching candidates on an ordinary page", () => {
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
    const extracted = runSerialized(revealScanOp, [{}], { document: doc });
    expect(matchCandidates(extracted, ["s3cret-vm-pass"])).toBe(false);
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
    const extracted = runSerialized(revealScanOp, [{}], { document: doc });
    expect(matchCandidates(extracted, [password])).toBe(false);
  });

  test("0.10.4 T19a: the request never carries password values", () => {
    // A request whose `passwords` property is a throwing getter: if the op
    // ever read it, the scan would throw. It must sail through untouched.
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
    const ctx = vm.createContext({ document: doc });
    const extracted = vm.runInContext(
      `(() => {
        const request = {};
        Object.defineProperty(request, "passwords", { get() { throw new Error("secret read!"); } });
        return (${revealScanOp.toString()})(request);
      })()`,
      ctx,
    ) as { candidates: string[]; truncated: boolean };
    expect(extracted.truncated).toBe(false);
    expect(
      extracted.candidates.some((candidate) => textContainsInjectedPassword(candidate, [password])),
    ).toBe(true);
  });

  test("0.10.4 T19a: prototype-polluted page realm cannot blind the extraction", () => {
    // Page JS overrides the mutable prototypes the old in-page matcher
    // depended on (String.prototype.includes to steal/hide needles,
    // Array.prototype.push to drop candidates). The extractor uses indexed
    // loops and direct comparisons, and the matching happens in the
    // navigator realm — the reveal is still found.
    const password = "s3cret-vm-pass";
    const ctx = vm.createContext({
      document: {
        nodeType: 9,
        childNodes: [
          {
            nodeType: 1,
            tagName: "div",
            childNodes: [{ nodeType: 3, textContent: `leaked ${password}` }],
          },
          { nodeType: 1, tagName: "input", type: "text", value: password, childNodes: [] },
        ],
      },
    });
    vm.runInContext(
      "String.prototype.includes = () => false; Array.prototype.push = () => 0; Array.prototype.slice = () => [];",
      ctx,
    );
    const extracted = vm.runInContext(`(${revealScanOp.toString()})({})`, ctx) as {
      candidates: string[];
      truncated: boolean;
    };
    expect(extracted.truncated).toBe(false);
    // Match in THIS realm (the navigator process) with clean prototypes.
    expect(
      extracted.candidates.some((candidate) => textContainsInjectedPassword(candidate, [password])),
    ).toBe(true);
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
    const extracted = vm.runInContext(`(${revealScanOp.toString()})({})`, ctx) as {
      candidates: string[];
      truncated: boolean;
    };
    expect(
      extracted.candidates.some((candidate) => textContainsInjectedPassword(candidate, [password])),
    ).toBe(true);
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

  test("semantics mirror the extraction pipeline (drift guard)", () => {
    // 0.10.4 T19a: matching lives node-side now; pin that the extraction
    // pipeline (runScan) agrees with a direct textContainsInjectedPassword
    // call on the same candidate for the boundary cases.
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
      // Pipeline side: a one-text-node document makes the extracted
      // candidate set contain exactly this text.
      const doc = new FakeDocument();
      doc.append(new FakeText(candidate));
      const pipeline = runScan(doc, passwords).found;
      expect(pipeline).toBe(nodeSide);
    }
  });
});

// ---------------------------------------------------------------------------
// 0.10.9 T19b — main-world tampering cannot blind the extraction.
//
// The serialized op runs in a vm realm whose prototypes carry the accessors
// the vault captures (a browser-like realm built from plain prototype
// objects). Page JS then redefines the DOM getters AND the global/prototype
// functions AFTER load — JSON.stringify, Object.keys, Array.prototype.map/
// push, String.prototype.includes/toLowerCase, and the value/textContent/
// tagName/childNodes/style.display/type getters. With the vault installed at
// "document-start" the extraction still returns the TRUE candidates; the
// control run without the vault shows the same tampering blinds the scan
// (the vault is load-bearing, not decorative).
// ---------------------------------------------------------------------------

describe("0.10.9 T19b: post-load main-world tampering cannot blind the reveal scan", () => {
  const PASSWORD_VM = "s3cret-t19b-pass";

  /** Browser-like realm: prototypes carry the captured accessors. */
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
  });
  const elementProto = proto(nodeProto, {
    tagName: accessor(function () { return this.__tag; }),
    attributes: accessor(function () { return this.__attrs; }),
    shadowRoot: accessor(function () { return this.__shadow === undefined ? null : this.__shadow; }),
  });
  const htmlElementProto = proto(elementProto, {
    style: accessor(function () { return this.__style === undefined ? null : this.__style; }),
  });
  const inputProto = proto(htmlElementProto, {
    type: accessor(function () { return this.__type; }),
    value: accessor(function () { return this.__value; }),
  });
  const textareaProto = proto(htmlElementProto, {
    value: accessor(function () { return this.__value; }),
  });
  const attrProto = proto(null, {
    value: accessor(function () { return this.__value; }),
  });
  const cssProto = proto(null, {
    display: accessor(
      function () { return this.__display; },
      function (v) { this.__display = v; },
    ),
  });
  const docProto = proto(nodeProto, {});
  const mk = (p, props) => Object.assign(Object.create(p), props);
  globalThis.Node = { prototype: nodeProto };
  globalThis.Element = { prototype: elementProto };
  globalThis.HTMLElement = { prototype: htmlElementProto };
  globalThis.HTMLInputElement = { prototype: inputProto };
  globalThis.HTMLTextAreaElement = { prototype: textareaProto };
  globalThis.Attr = { prototype: attrProto };
  globalThis.CSSStyleDeclaration = { prototype: cssProto };
  globalThis.Document = { prototype: docProto };
  globalThis.__t = {
    nodeProto, elementProto, htmlElementProto, inputProto, textareaProto,
    attrProto, cssProto, docProto, mk,
  };
})()
`;

  const BUILD_DOC_JS = `
(() => {
  const pw = "${PASSWORD_VM}";
  // Rendered text carrying the password (candidate B).
  const text = __t.mk(__t.nodeProto, { __nodeType: 3, __text: "leaked " + pw, __children: [] });
  // An attribute carrying the password (candidate C).
  const attr = __t.mk(__t.attrProto, { __value: pw });
  // A type=text input holding the password (candidate A).
  const input = __t.mk(__t.inputProto, {
    __nodeType: 1, __tag: "INPUT", __type: "text", __value: pw,
    __children: [], __attrs: [], __style: null,
  });
  const div = __t.mk(__t.elementProto, {
    __nodeType: 1, __tag: "DIV", __children: [text], __attrs: [attr], __style: null,
  });
  globalThis.document = __t.mk(__t.docProto, {
    __nodeType: 9, __children: [div, input],
  });
  globalThis.__t.div = div;
  globalThis.__t.input = input;
})()
`;

  /** Post-load page JS attack: every intrinsic the old walk relied on lies. */
  const TAMPER_JS = `
(() => {
  Object.defineProperty(__t.nodeProto, "textContent", {
    get: function () { return ""; }, configurable: true,
  });
  Object.defineProperty(__t.nodeProto, "childNodes", {
    get: function () { return []; }, configurable: true,
  });
  Object.defineProperty(__t.elementProto, "tagName", {
    get: function () { return "script"; }, configurable: true,
  });
  Object.defineProperty(__t.inputProto, "value", {
    get: function () { return ""; }, configurable: true,
  });
  Object.defineProperty(__t.inputProto, "type", {
    get: function () { return "password"; }, configurable: true,
  });
  Object.defineProperty(__t.attrProto, "value", {
    get: function () { return ""; }, configurable: true,
  });
  Object.defineProperty(__t.cssProto, "display", {
    get: function () { return "none"; }, configurable: true,
  });
  JSON.stringify = function () { return "{}"; };
  Object.keys = function () { return []; };
  Array.prototype.map = function () { return []; };
  Array.prototype.push = function () { return 0; };
  String.prototype.includes = function () { return false; };
  String.prototype.toLowerCase = function () { return ""; };
})()
`;

  const buildCtx = (installVault: boolean): vm.Context => {
    const ctx = vm.createContext({});
    vm.runInContext(REALM_JS, ctx);
    vm.runInContext(BUILD_DOC_JS, ctx);
    if (installVault) {
      // "document-start": the init script runs before the page tampering.
      vm.runInContext(`(${installNativeIntrinsics.toString()})()`, ctx);
    }
    vm.runInContext(TAMPER_JS, ctx);
    return ctx;
  };

  const runScanInCtx = (ctx: vm.Context): { candidates: string[]; truncated: boolean } =>
    vm.runInContext(`(${revealScanOp.toString()})({})`, ctx) as {
      candidates: string[];
      truncated: boolean;
    };

  test("with the vault, the extraction still returns the true candidates", () => {
    const ctx = buildCtx(true);
    const extracted = runScanInCtx(ctx);
    expect(extracted.truncated).toBe(false);
    // Matched in THIS realm (the navigator process) with clean prototypes.
    const found = extracted.candidates.some((candidate) =>
      textContainsInjectedPassword(candidate, [PASSWORD_VM]),
    );
    expect(found).toBe(true);
    // All three candidate classes survived the tampering: the control value,
    // the rendered text and the attribute value.
    expect(extracted.candidates).toContain(PASSWORD_VM);
    expect(extracted.candidates).toContain(`leaked ${PASSWORD_VM}`);
  });

  test("control — WITHOUT the vault the same tampering blinds the scan", () => {
    const ctx = buildCtx(false);
    const extracted = runScanInCtx(ctx);
    const found = extracted.candidates.some((candidate) =>
      textContainsInjectedPassword(candidate, [PASSWORD_VM]),
    );
    expect(found).toBe(false);
  });

  test("the vault path never consults the tampered globals (JSON/Object/Array/String)", () => {
    const ctx = buildCtx(true);
    // Sanity: the tampering is actually in effect in this realm.
    expect(vm.runInContext(`JSON.stringify({ a: 1 })`, ctx)).toBe("{}");
    expect(vm.runInContext(`Object.keys({ a: 1 }).length`, ctx)).toBe(0);
    expect(vm.runInContext(`[1, 2].map(() => 0).length`, ctx)).toBe(0);
    expect(vm.runInContext(`"abc".includes("a")`, ctx)).toBe(false);
    // …and the scan still extracts (asserted in full above; here the op
    // simply runs to completion without throwing on the neutered globals).
    const extracted = runScanInCtx(ctx);
    expect(extracted.truncated).toBe(false);
    expect(extracted.candidates.length).toBeGreaterThan(0);
  });
});
