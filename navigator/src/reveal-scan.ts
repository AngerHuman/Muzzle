/**
 * Reveal scan for screenshot disclosure protection.
 *
 * Ticket: bafyreiatux7irhvxoqaww643lbqd33pxqcjspxkwtej6cuxea5j6bo6gba
 * ("Navigator: block screenshot disclosure of revealed passwords").
 *
 * Problem: aria snapshots redact form-control values, but a screenshot shows
 * the page as RENDERED. After fill_secret injects a password into an
 * <input type="password">, the page can reveal it visually — a "Show
 * password" toggle flips the input to type="text", page JS copies the value
 * into a div/span/toast, or CSS renders it via `content: attr(data-pw)` on a
 * pseudo-element. A screenshot taken in that state discloses the secret to
 * the agent (and to anything the agent's output reaches).
 *
 * Approach (0.10.4 T19a — candidates out, match in the navigator process):
 * the navigator keeps a RAM-only Set of every password value it injected
 * this document (never logged, never in errors or responses). While that
 * set is non-empty, screenshot() and snapshot() run this read-only scan
 * across all same-origin page frames and shadow roots before AND after the
 * capture. The in-page op (revealScanOp) EXTRACTS candidate strings —
 * control values, rendered text, attribute values — and returns them; the
 * MATCHING against the injected passwords happens in the navigator process
 * (textContainsInjectedPassword). Plaintext passwords NEVER cross into the
 * page main world as evaluate arguments: page JS hooks (overridden
 * String.prototype.includes, Array.prototype.push, Function.prototype.call,
 * …) could otherwise observe the secrets passed as arguments. The in-page
 * op therefore also avoids mutable String.prototype/Array.prototype methods
 * and getComputedStyle entirely (indexed loops, direct comparisons), so a
 * page that pollutes prototypes cannot silently blind the extraction.
 *
 * 0.10.9 T19b (ticket 29) — native-intrinsics vault: Juggler exposes no
 * isolated world, so page.evaluate runs in the page MAIN world and page JS
 * can redefine the DOM accessors this walk reads (value, textContent,
 * tagName, style.display, childNodes, …) after load. installNativeIntrinsics
 * (native-intrinsics.ts, context.addInitScript at document-start) therefore
 * captures the native accessor/function references into a frozen,
 * non-configurable vault, and revealScanOp performs every assertion-critical
 * read through the captured natives (invoked via the captured Reflect.apply
 * as a direct call) whenever the vault entry is present, falling back to the
 * direct read — the T19a baseline — when it is absent. Full out-of-realm
 * evaluation is NOT achievable over Juggler; the residual threat model is
 * documented in native-intrinsics.ts and docs/design/navigator.md.
 *
 * What the candidates cover:
 *   A) any input/textarea VALUE (password inputs only when
 *      includePasswordInputs is set — used by the SPA route-change
 *      reconciliation, which must prove a secret is fully gone from every
 *      control before dropping it; the screenshot/snapshot gates leave it
 *      off because a masked password input is not a reveal);
 *   B) RENDERED text, accumulated bottom-up during the walk, so passwords
 *      split across adjacent text nodes or inline spans
 *      (pass<span>word</span>) appear in every ancestor's candidate — while
 *      text inside elements that never render
 *      (script/style/template/noscript/head) and inside inline
 *      `display: none` subtrees never contributes;
 *   C) every element's ATTRIBUTE VALUES — 0.10.4 T19a: this replaces the
 *      old getComputedStyle-gated CSS attr() check. A `content: attr(data-pw)`
 *      reveal renders the attribute value, so the attribute value itself is
 *      the candidate; flagging any attribute that carries a secret is a
 *      fail-closed SUPERSET of the old behavior (the old code additionally
 *      required the computed content to reference the attribute). Literal
 *      pseudo-element `content: "…"` strings are no longer scanned (the old
 *      code only caught those when an attribute matched too) — documented
 *      boundary, same class as canvas rendering.
 *
 * Shadow roots: OPEN shadow roots are pierced directly. CLOSED shadow roots
 * are unreachable from page JS, so the navigator installs a per-frame
 * registry at context creation (installClosedShadowRegistry, via
 * context.addInitScript — it runs before any page script): a wrapped
 * Element.prototype.attachShadow records every closed root under a
 * non-configurable global key, and this scan walks those roots too.
 *
 * Extraction bounds: per frame the op caps the candidate count and the
 * summed candidate characters; exceeding either sets `truncated`, and the
 * caller FAILS CLOSED (a reveal beyond the bound must not pass silently).
 *
 * A match — or a scan that cannot run (evaluation error, detached frame,
 * timeout, truncation) — fails the screenshot closed with
 * screenshot_blocked_sensitive. The scan is read-only: it never mutates the
 * DOM, so page JS cannot observe it and the page state is untouched.
 *
 * Visibility semantics (Antigravity review fix): only inline
 * `display: none` skips a subtree's TEXT — it genuinely prevents rendering
 * and descendants cannot override it. `visibility: hidden` and the `hidden`
 * attribute are NOT treated as hiding: a descendant can override
 * visibility with `visibility: visible`, and author CSS can override the
 * hidden attribute with `display: block`. Scanning those subtrees is
 * fail-closed (a false positive blocks, a false negative would leak).
 * Form-control values (A) are checked regardless of visibility.
 *
 * Threat model (0.10.4 T19a, documented in docs/design/navigator.md): the
 * reveal scan is DEFENSE-IN-DEPTH against benign UI (accidental reveals,
 * show-password toggles, framework re-renders). The HARD boundary is
 * pre-fill: a secret only ever goes to Hub-allowed domains
 * (allowed_domains) and same-origin fill targets. A sufficiently malicious
 * page can still bypass DOM inspection (canvas/WebGL rendering, tampered
 * DOM getters) — accepted and documented.
 *
 * Known boundaries (accepted, documented):
 * - stylesheet-driven `display: none` (CSS classes) is not computed, so a
 *   password in a class-hidden element still blocks (fail-closed direction);
 * - a page that renders the password via canvas/WebGL or an image cannot be
 *   detected by DOM inspection (out of scope);
 * - literal pseudo-element `content: "…"` strings are not scanned (see C);
 * - a page that obtains the NATIVE attachShadow (e.g. from a fresh
 *   same-origin iframe's Element.prototype) can create closed roots the
 *   registry never sees — an advanced bypass beyond this arms race;
 * - cross-origin frames are never scanned (SOP: the injected secret can
 *   only appear in the injection frame or same-origin frames), and no
 *   frame — same-origin or not — ever receives the password values.
 */

/**
 * The in-page extraction request. 0.10.4 T19a: NO password values — the
 * request carries only the non-secret includePasswordInputs flag, so page
 * JS can never observe an injected secret via hooked prototypes during the
 * scan.
 */
export interface RevealScanRequest {
  /**
   * Also extract <input type="password"> VALUES (default false — a password
   * input's value is masked in renders and must not itself trigger a
   * block). Used by the route-change reconciliation, which must prove a
   * secret is gone from EVERY control before dropping it.
   */
  includePasswordInputs?: boolean;
}

export interface RevealScanResult {
  /**
   * Candidate strings extracted from this frame: control values, rendered
   * text (per-node accumulated) and attribute values. The navigator process
   * matches them against the injected passwords
   * (textContainsInjectedPassword) — the page never sees the secrets.
   */
  candidates: string[];
  /**
   * True when the extraction hit its count/character bounds — the caller
   * fails closed (treats the frame as revealing).
   */
  truncated: boolean;
}

/**
 * Node-side mirror of the match predicate, used on the extracted candidates
 * and as a string-level backstop on the captured (and value-redacted)
 * snapshot text: a line that contains an injected password refuses the
 * snapshot even when the DOM walk found nothing (e.g. the page put the
 * password into an aria-label/accessible name, which is attributes rather
 * than rendered text and therefore invisible to the DOM scan but present
 * in the aria capture).
 *
 * Semantics:
 * - exact match (candidate === password) detects any password regardless of
 *   length;
 * - substring match (candidate contains password) requires password length
 *   >= 4 to avoid tiny-string false positives.
 */
export function textContainsInjectedPassword(candidate: string, passwords: string[]): boolean {
  if (candidate === "") return false;
  for (const p of passwords) {
    if (typeof p !== "string" || p.length === 0) continue;
    if (candidate === p) return true; // exact match, any length
    if (p.length >= 4 && candidate.includes(p)) return true;
  }
  return false;
}

/**
 * Global key of the closed-shadow-root registry installed by
 * installClosedShadowRegistry. Fixed (not random) because both the init
 * script and this serialized scan must agree on it; the property is defined
 * non-configurable/non-writable before any page script runs, so page JS
 * cannot delete, replace or squat it.
 *
 * Exported for the unit tests. The serialized in-page functions CANNOT
 * reference this binding (Playwright serializes only the function source),
 * so revealScanOp and installClosedShadowRegistry each carry the key as an
 * inline literal — keep all three in sync (the vm serialization tests in
 * reveal-scan.test.ts catch drift).
 */
export const CLOSED_SHADOW_REGISTRY_KEY = "__muzzle_closed_shadow_roots__";

// Structural DOM interfaces only — the navigator workspace has no DOM lib.
// These describe exactly the surface the in-page function touches.
interface RevealDomNode {
  nodeType?: number;
  childNodes?: ArrayLike<unknown>;
  textContent?: string | null;
}

interface RevealDomEl extends RevealDomNode {
  tagName?: string;
  type?: string;
  value?: string;
  style?: { display?: string } | null;
  shadowRoot?: RevealDomNode | null;
  attributes?: ArrayLike<unknown>;
}

/** Per-frame extraction bounds are INLINE LITERALS inside revealScanOp
 * (serialized-function contract: the in-page function cannot reference
 * module-scope bindings) — 16_384 candidates / 1_048_576 summed chars;
 * exceeding either sets `truncated` and the caller fails closed. */

/**
 * Context init script (ticket
 * bafyreif4qejkavpbzvupazqbztmgwtx42wx7lcqp4422kaqp4tclzcop6e): record every
 * CLOSED shadow root created in this frame so the reveal scan can walk
 * them. Installed via context.addInitScript in openSession, so it runs
 * before any page script in every frame (including iframes).
 *
 * SELF-CONTAINED BY CONTRACT: Playwright serializes this function's source
 * and runs it inside the page, so it may reference ONLY globalThis — no
 * module-scope runtime values, no imports, no closures. (The registry key
 * is duplicated as an inline literal deliberately; keep it in sync with
 * CLOSED_SHADOW_REGISTRY_KEY and revealScanOp — the vm serialization tests
 * in reveal-scan.test.ts catch drift.)
 *
 * Tamper resistance: the registry getter is frozen and defined
 * non-writable/non-configurable, and it returns COPIES of the internal
 * array, so page JS can neither replace the getter nor mute the registry by
 * mutating what it returns. 0.10.4 T19a: the copy is a manual indexed loop
 * (no Array.prototype.slice) and the record is an indexed assignment (no
 * Array.prototype.push) — mutable-prototype overrides cannot blind it.
 */
export function installClosedShadowRegistry(): void {
  const g = globalThis as unknown as Record<string, unknown>;
  const KEY = "__muzzle_closed_shadow_roots__";
  if (g[KEY] !== undefined) return; // already installed in this frame
  const roots: unknown[] = [];
  const read = Object.freeze(() => {
    // Manual copy — no Array.prototype.slice (mutable prototype).
    const out: unknown[] = [];
    for (let i = 0; i < roots.length; i++) out[i] = roots[i];
    return out;
  });
  try {
    Object.defineProperty(g, KEY, {
      value: read,
      writable: false,
      configurable: false,
      enumerable: false,
    });
  } catch {
    return; // defineProperty neutered — no registry in this frame
  }
  const elementCtor = g.Element as { prototype?: { attachShadow?: unknown } } | undefined;
  const proto = elementCtor?.prototype;
  if (proto == null || typeof proto.attachShadow !== "function") return;
  const original = proto.attachShadow as (this: unknown, init: { mode?: string }) => unknown;
  const wrapped = function (this: unknown, init: { mode?: string }): unknown {
    const root = original.call(this, init);
    if (init != null && init.mode === "closed") roots[roots.length] = root;
    return root;
  };
  try {
    proto.attachShadow = wrapped;
  } catch {
    // Frozen prototype — the registry stays empty; closed roots remain a
    // documented boundary for this frame.
  }
}

/**
 * The in-page half of the reveal scan, executed via frame.evaluate in every
 * SAME-ORIGIN frame of the page. 0.10.4 T19a: it EXTRACTS candidates and
 * returns them — the request carries no secrets and the matching happens in
 * the navigator process (see the module header).
 *
 * SELF-CONTAINED BY CONTRACT: Playwright serializes this function's source
 * and runs it inside the page, so it may reference ONLY its parameter and
 * globalThis — no module-scope runtime values, no imports, no closures.
 * (Type-only references are erased at runtime and are safe.) Every constant
 * is an INLINE LITERAL below (the bounds, the registry key) — a module-scope
 * binding would throw ReferenceError in a real page and fail every
 * post-secret screenshot closed. Keep every helper inline below.
 *
 * Mutable-prototype hardening (0.10.4 T19a): the walk uses indexed loops
 * and direct comparisons only — no Array.prototype.push/slice, no
 * String.prototype includes/toLowerCase, no Set, no getComputedStyle — so a
 * page that overrides those prototypes cannot silently blind the extraction
 * (and never observes a secret: none is passed).
 *
 * Main-world tamper hardening (0.10.9 T19b): every assertion-critical READ
 * goes through the native-intrinsics vault when present (vget/vcall below) —
 * the captured native accessors are invoked via the captured Reflect.apply,
 * so a page that redefined the DOM getters after load is never consulted.
 * When the vault or an entry is absent the read falls back to the direct
 * property access (the T19a baseline); a captured native that throws (only
 * possible for receivers that are not genuine instances of the captured
 * interface — SVG/namespaced nodes) also falls back for that node. See
 * native-intrinsics.ts for the full threat model and its honest boundaries.
 *
 * Unit tests call this function directly in Bun against a fake
 * globalThis.document, AND evaluate its serialized source in a fresh
 * node:vm context (no module scope) so serialization breakage is caught
 * (see reveal-scan.test.ts).
 */
export function revealScanOp(request: RevealScanRequest): RevealScanResult {
  const g = globalThis as unknown as Record<string, unknown>;

  // --- 0.10.9 T19b: native-intrinsics vault prelude (inline — serialized-
  // function contract; keep in sync with native-intrinsics.ts, drift-guarded
  // by native-intrinsics.test.ts). When the vault entry is present the read
  // calls the captured native via the captured Reflect.apply (a direct call
  // Function.prototype.call tampering cannot intercept); when absent — or
  // when the captured native throws because the receiver is not a genuine
  // instance of the captured interface — the read falls back to the direct
  // property access (the 0.10.4 T19a baseline).
  const vault = (() => {
    const v = g.__muzzle_native_intrinsics__;
    return v !== null && typeof v === "object" ? (v as Record<string, unknown>) : undefined;
  })();
  const vaultApply = vault?.reflectApply as
    | ((fn: unknown, thisArg: unknown, args: unknown[]) => unknown)
    | undefined;
  const vget = (key: string, obj: unknown, prop: string): unknown => {
    const fn = vault?.[key];
    if (typeof fn === "function" && typeof vaultApply === "function") {
      try {
        return vaultApply(fn, obj, []);
      } catch {
        // Not a genuine instance of the captured interface (SVG/namespaced
        // node) — direct-read baseline for this node kind.
      }
    }
    return (obj as Record<string, unknown> | null | undefined)?.[prop];
  };

  const doc = g.document as RevealDomNode | undefined;
  if (doc === undefined || vget("childNodesGet", doc, "childNodes") === undefined) {
    // Detached frame / no document — the caller maps the throw to
    // screenshot_blocked_sensitive (fail-closed).
    throw new Error("reveal scan: no document");
  }

  const includePasswordInputs = request.includePasswordInputs === true;

  // Candidate collector with hard bounds — indexed assignment only (no
  // Array.prototype.push). Exceeding either bound sets truncated; the
  // caller fails closed.
  const candidates: string[] = [];
  let totalChars = 0;
  let truncated = false;
  const addCandidate = (value: string): void => {
    if (truncated) return;
    if (value === "") return;
    if (candidates.length >= 16_384) {
      truncated = true;
      return;
    }
    totalChars += value.length;
    if (totalChars > 1_048_576) {
      truncated = true;
      return;
    }
    candidates[candidates.length] = value;
  };

  const asArray = (list: ArrayLike<unknown> | undefined): unknown[] => {
    const out: unknown[] = [];
    if (list !== undefined) {
      for (let i = 0; i < list.length; i++) out[i] = list[i];
    }
    return out;
  };

  /**
   * Only inline `display: none` skips a subtree's text: it genuinely
   * prevents rendering and descendants cannot override it. `visibility:
   * hidden` and the `hidden` attribute are deliberately NOT honored — a
   * descendant can override visibility with `visibility: visible`, and
   * author CSS can override the hidden attribute with `display: block`.
   * Scanning those subtrees is fail-closed (Antigravity review fix).
   */
  const isDisplayNone = (el: RevealDomEl): boolean => {
    const style = vget("styleGet", el, "style") as { display?: string } | null | undefined;
    return (
      style != null && (vget("styleDisplayGet", style, "display") as string | undefined) === "none"
    );
  };

  // Elements whose subtree NEVER renders: their textContent is not visible
  // text, so scanning it only produces false positives (an inline script or
  // stylesheet that merely mentions a password substring must not block
  // screenshots). Skipped entirely — no descent, no text, no controls.
  // Direct comparisons (no Set.prototype.has — mutable prototype); HTML
  // tagName is uppercase, XML/SVG preserves the authored case, so both
  // spellings are accepted.
  const isNonRenderedTag = (tag: string): boolean =>
    tag === "script" ||
    tag === "SCRIPT" ||
    tag === "style" ||
    tag === "STYLE" ||
    tag === "template" ||
    tag === "TEMPLATE" ||
    tag === "noscript" ||
    tag === "NOSCRIPT" ||
    tag === "head" ||
    tag === "HEAD";

  const isInputTag = (tag: string): boolean => tag === "input" || tag === "INPUT";
  const isTextareaTag = (tag: string): boolean => tag === "textarea" || tag === "TEXTAREA";

  // ---------------------------------------------------------------------
  // The walk: iterative post-order over one tree. Each node's RENDERED text
  // is the concatenation of its rendered descendants, accumulated on exit
  // and folded into the parent — so passwords split across adjacent text
  // nodes or inline elements appear in every ancestor's candidate, while
  // non-rendered subtrees and inline display:none subtrees contribute
  // nothing. Shadow roots are scanned as separate trees (appended to the
  // caller's worklist).
  // ---------------------------------------------------------------------

  interface WalkItem {
    node: RevealDomNode;
    displayNone: boolean;
    entered: boolean;
    text: string;
    parent: WalkItem | null;
  }

  interface TreeRef {
    root: RevealDomNode;
    displayNone: boolean;
  }

  const scanTree = (tree: TreeRef, trees: TreeRef[]): void => {
    const stack: WalkItem[] = [
      {
        node: tree.root,
        displayNone: tree.displayNone,
        entered: false,
        text: "",
        parent: null,
      },
    ];
    while (stack.length > 0) {
      const item = stack[stack.length - 1] as WalkItem;
      if (!item.entered) {
        item.entered = true;
        const children = asArray(
          vget("childNodesGet", item.node, "childNodes") as ArrayLike<unknown> | undefined,
        );
        // Push in reverse so children process in document order.
        for (let i = children.length - 1; i >= 0; i--) {
          const child = children[i] as RevealDomEl;
          const nodeType = vget("nodeTypeGet", child, "nodeType") as number | undefined;
          if (nodeType === 3) {
            // Text node: contributes its text unless the subtree is
            // display:none. Marked entered so it folds on the next pop.
            stack[stack.length] = {
              node: child,
              displayNone: item.displayNone,
              entered: true,
              text:
                (vget("textContentGet", child, "textContent") as string | null | undefined) ?? "",
              parent: item,
            };
            continue;
          }
          if (nodeType !== 1) continue; // comments etc. contribute nothing
          const tag = (vget("tagNameGet", child, "tagName") as string | undefined) ?? "";
          if (isNonRenderedTag(tag)) continue; // never rendered
          const childDisplayNone = item.displayNone || isDisplayNone(child);
          // (A) form-control value — extracted regardless of visibility (a
          // hidden type=text input holding the password is still a reveal
          // risk). Password inputs only when the caller asked (their value
          // is masked in renders and is not itself a reveal).
          if (isInputTag(tag) || isTextareaTag(tag)) {
            const type = isInputTag(tag)
              ? ((vget("inputTypeGet", child, "type") as string | undefined) ?? "")
              : "";
            const isPasswordInput = isInputTag(tag) && (type === "password" || type === "PASSWORD");
            if (!isPasswordInput || includePasswordInputs) {
              const value = isInputTag(tag)
                ? vget("inputValueGet", child, "value")
                : vget("textareaValueGet", child, "value");
              addCandidate((typeof value === "string" ? value : "") as string);
            }
          }
          // (C) attribute values — 0.10.4 T19a: every attribute value is a
          // candidate, so a `content: attr(data-pw)` reveal (which renders
          // the attribute value) is caught fail-closed even without
          // getComputedStyle. This is a fail-closed superset of the old
          // computed-content-gated check.
          const attrs = asArray(
            vget("attributesGet", child, "attributes") as ArrayLike<unknown> | undefined,
          );
          for (let a = 0; a < attrs.length; a++) {
            const attr = attrs[a] as { value?: unknown };
            const attrValue = vget("attrValueGet", attr, "value");
            if (typeof attrValue === "string") addCandidate(attrValue);
          }
          // Shadow roots are scanned as separate trees.
          const shadowRoot = vget("shadowRootGet", child, "shadowRoot") as
            | RevealDomNode
            | null
            | undefined;
          if (shadowRoot != null) {
            trees[trees.length] = { root: shadowRoot, displayNone: childDisplayNone };
          }
          stack[stack.length] = {
            node: child,
            displayNone: childDisplayNone,
            entered: false,
            text: "",
            parent: item,
          };
        }
        continue;
      }
      // Exit: emit this node's accumulated rendered text as a candidate,
      // then fold it into the parent (unless the subtree is display:none).
      // Length truncation instead of Array.prototype.pop (mutable prototype).
      stack.length -= 1;
      if (!item.displayNone) {
        addCandidate(item.text);
        if (item.parent !== null) item.parent.text += item.text;
      }
    }
  };

  // Tree worklist: the document, plus every shadow root discovered during
  // the walk, plus the closed roots recorded by the init-script registry.
  // The registry key is an INLINE LITERAL (serialized-function contract);
  // keep it in sync with CLOSED_SHADOW_REGISTRY_KEY and the init script.
  const trees: TreeRef[] = [{ root: doc, displayNone: false }];
  const registry = g.__muzzle_closed_shadow_roots__;
  if (registry !== undefined) {
    if (typeof registry !== "function") {
      // The key exists but is not the frozen getter — page JS tampered with
      // the registry. Fail closed.
      return { candidates: [], truncated: true };
    }
    let roots: unknown;
    try {
      roots = (registry as () => unknown)();
    } catch {
      return { candidates: [], truncated: true }; // tampered/neutered — fail closed
    }
    // No Array.isArray (mutable prototype): accept any array-like with a
    // numeric length and iterate it by index.
    if (roots !== null && typeof roots === "object") {
      const list = roots as { length?: unknown };
      if (typeof list.length === "number" && list.length >= 0) {
        for (let i = 0; i < list.length; i++) {
          const root = (roots as ArrayLike<unknown>)[i];
          if (root !== null && typeof root === "object") {
            trees[trees.length] = { root: root as RevealDomNode, displayNone: false };
          }
        }
      }
    }
  }

  for (let i = 0; i < trees.length; i++) {
    scanTree(trees[i] as TreeRef, trees);
  }
  return { candidates, truncated };
}
