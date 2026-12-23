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
 * Approach: the navigator keeps a RAM-only Set of every password value it
 * injected this document (never logged, never in errors or responses). While
 * that set is non-empty, screenshot() runs this read-only scan across all
 * same-origin page frames and shadow roots before AND after the capture:
 *
 *   A) any input/textarea whose value equals or contains an injected
 *      password while its type is NOT "password" (a Show-password toggle or
 *      a page that swapped the element) — checked regardless of visibility.
 *      EXACT matches (value === password) are detected regardless of
 *      password length; substring matches require length >= 4 to avoid
 *      tiny-string false positives. With `includePasswordInputs` (used by
 *      the SPA route-change reconciliation in sessions.ts) password inputs
 *      are checked too, so the caller can prove a secret is fully gone from
 *      the DOM before dropping it.
 *   B) any RENDERED text containing an injected password (page JS copying
 *      the value into a div/span/toast). Rendered text is accumulated
 *      bottom-up during the walk, so passwords split across adjacent text
 *      nodes or inline spans (pass<span>word</span>) are detected at every
 *      ancestor level — while text inside elements that never render
 *      (script/style/template/noscript/head) and inside inline
 *      `display: none` subtrees never contributes (no more false positives
 *      from inline JS/CSS that merely mentions a password substring).
 *   C) any element whose ::before/::after/::marker computed `content`
 *      renders an attribute carrying a password (`content: attr(data-pw)`).
 *      getComputedStyle is only consulted when an attribute value actually
 *      matches a password, so ordinary pages pay nothing.
 *
 * Shadow roots: OPEN shadow roots are pierced directly. CLOSED shadow roots
 * are unreachable from page JS, so the navigator installs a per-frame
 * registry at context creation (installClosedShadowRegistry, via
 * context.addInitScript — it runs before any page script): a wrapped
 * Element.prototype.attachShadow records every closed root under a
 * non-configurable global key, and this scan walks those roots too.
 *
 * A match — or a scan that cannot run (evaluation error, detached frame,
 * timeout) — fails the screenshot closed with screenshot_blocked_sensitive.
 * The scan is read-only: it never mutates the DOM, so page JS cannot observe
 * it and the page state is untouched.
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
 * Known boundaries (accepted, documented):
 * - stylesheet-driven `display: none` (CSS classes) is not computed, so a
 *   password in a class-hidden element still blocks (fail-closed direction);
 * - a page that renders the password via canvas/WebGL or an image cannot be
 *   detected by DOM inspection (out of scope for the MVP);
 * - a page that obtains the NATIVE attachShadow (e.g. from a fresh
 *   same-origin iframe's Element.prototype) can create closed roots the
 *   registry never sees — an advanced bypass beyond this MVP's arms race;
 * - cross-origin frames never receive the password values (see
 *   runRevealScan in sessions.ts), and after the fill_secret cross-origin
 *   fix (ticket bafyreif3wvdw4dfd2lk3cqp3kdzgdwyxb56aafnu4gkscaue6gsa2kydxq)
 *   a secret is never injected into a cross-origin frame in the first place.
 */

export interface RevealScanRequest {
  /**
   * The injected password values to look for. Passed as the evaluate
   * argument to SAME-ORIGIN frames only (see runRevealScan in sessions.ts);
   * never logged, never returned.
   */
  passwords: string[];
  /**
   * Also check <input type="password"> values (default false — a password
   * input's value is masked in renders and must not itself trigger a
   * block). Used by the route-change reconciliation scan, which must prove
   * a secret is gone from EVERY control before dropping it.
   */
  includePasswordInputs?: boolean;
}

export interface RevealScanResult {
  /** Whether any injected password is visibly revealed in this frame. */
  found: boolean;
}

/**
 * Node-side mirror of revealScanOp's in-page `matches()` predicate, used by
 * the snapshot path as a string-level backstop on the captured (and
 * value-redacted) snapshot text: a line that contains an injected password
 * refuses the snapshot even when the DOM walk found nothing (e.g. the page
 * put the password into an aria-label/accessible name, which is attributes
 * rather than rendered text and therefore invisible to the DOM scan but
 * present in the aria capture).
 *
 * Semantics are IDENTICAL to the in-page predicate — keep the two in sync:
 * - exact match (candidate === password) detects any password regardless of
 *   length;
 * - substring match (candidate contains password) requires password length
 *   >= 4 to avoid tiny-string false positives.
 *
 * The minimum length (4) is duplicated as an inline literal inside
 * revealScanOp (serialized-function contract); this node-side copy is a
 * plain module binding. The vm serialization tests in reveal-scan.test.ts
 * pin the in-page literal; the unit tests below pin this one.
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
  getAttribute?: (name: string) => string | null;
}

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
 * mutating what it returns.
 */
export function installClosedShadowRegistry(): void {
  const g = globalThis as unknown as Record<string, unknown>;
  const KEY = "__muzzle_closed_shadow_roots__";
  if (g[KEY] !== undefined) return; // already installed in this frame
  const roots: unknown[] = [];
  const read = Object.freeze(() => roots.slice());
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
    if (init != null && init.mode === "closed") roots.push(root);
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
 * SAME-ORIGIN frame of the page (cross-origin frames never receive the
 * password values — see runRevealScan in sessions.ts).
 *
 * SELF-CONTAINED BY CONTRACT: Playwright serializes this function's source
 * and runs it inside the page, so it may reference ONLY its parameter and
 * globalThis — no module-scope runtime values, no imports, no closures.
 * (Type-only references are erased at runtime and are safe.) Every constant
 * is an INLINE LITERAL below (the minimum match length, the registry key) —
 * a module-scope binding would throw ReferenceError in a real page and fail
 * every post-secret screenshot closed. Keep every helper inline below.
 *
 * Unit tests call this function directly in Bun against a fake
 * globalThis.document, AND evaluate its serialized source in a fresh
 * node:vm context (no module scope) so serialization breakage is caught
 * (see reveal-scan.test.ts).
 */
export function revealScanOp(request: RevealScanRequest): RevealScanResult {
  const g = globalThis as unknown as Record<string, unknown>;
  const doc = g.document as RevealDomNode | undefined;
  if (doc === undefined || doc.childNodes === undefined) {
    // Detached frame / no document — the caller maps the throw to
    // screenshot_blocked_sensitive (fail-closed).
    throw new Error("reveal scan: no document");
  }

  const passwords: string[] = [];
  for (const p of request.passwords) {
    if (typeof p === "string" && p.length > 0) passwords.push(p);
  }
  if (passwords.length === 0) return { found: false };

  const includePasswordInputs = request.includePasswordInputs === true;

  // Substring needles: only passwords long enough to avoid tiny-string
  // false positives. Exact matches are checked separately against ALL
  // passwords regardless of length. The minimum length (4) is an INLINE
  // LITERAL — this function is serialized into the page and cannot
  // reference module-scope bindings.
  const substringNeedles: string[] = [];
  for (const p of passwords) {
    if (p.length >= 4) substringNeedles.push(p);
  }

  const asArray = (list: ArrayLike<unknown> | undefined): unknown[] => {
    const out: unknown[] = [];
    if (list !== undefined) {
      for (let i = 0; i < list.length; i++) out.push(list[i]);
    }
    return out;
  };

  /**
   * Check a candidate string against the injected passwords.
   * Exact match (candidate === password) detects any password regardless of
   * length — a short password appearing verbatim as a complete value/text
   * is a real reveal, not a false positive. Substring match (candidate
   * contains password) requires length >= 4 to avoid tiny-string false
   * positives like "a" or "ab" matching everywhere.
   */
  const matches = (candidate: string): boolean => {
    if (candidate === "") return false;
    for (const p of passwords) {
      if (candidate === p) return true; // exact match, any length
    }
    for (const needle of substringNeedles) {
      if (candidate.includes(needle)) return true;
    }
    return false;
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
    const style = el.style;
    return style != null && style.display === "none";
  };

  // Elements whose subtree NEVER renders: their textContent is not visible
  // text, so scanning it only produces false positives (an inline script or
  // stylesheet that merely mentions a password substring must not block
  // screenshots). Skipped entirely — no descent, no text, no controls.
  const NON_RENDERED_TAGS = new Set(["script", "style", "template", "noscript", "head"]);

  // ---------------------------------------------------------------------
  // (C) CSS-generated attribute reveal: `content: attr(data-pw)` on a
  // pseudo-element renders the attribute's value visibly while the element
  // textContent stays empty.
  // ---------------------------------------------------------------------

  const getComputedStyleFn = g.getComputedStyle as
    | ((el: unknown, pseudo?: string) => { content?: unknown } | null)
    | undefined;

  const attrValue = (el: RevealDomEl, name: string): string | null => {
    if (typeof el.getAttribute !== "function") return null;
    try {
      const value = el.getAttribute(name);
      return typeof value === "string" ? value : null;
    } catch {
      return null;
    }
  };

  /** Whether any attribute value of the element matches a password. */
  const anyAttributeMatches = (el: RevealDomEl): boolean => {
    for (const raw of asArray(el.attributes)) {
      const attr = raw as { value?: unknown };
      if (typeof attr.value === "string" && attr.value !== "" && matches(attr.value)) {
        return true;
      }
    }
    return false;
  };

  /**
   * Attribute names referenced by attr() in a computed `content` string.
   * Returns null when the content references attr() but no name could be
   * parsed — the caller fails closed in that case.
   */
  const extractAttrNames = (content: string): string[] | null => {
    if (!content.toLowerCase().includes("attr(")) return [];
    const names: string[] = [];
    const re = /attr\(\s*([^,)\s]+)/g;
    let m: RegExpExecArray | null = re.exec(content);
    while (m !== null) {
      const name = m[1];
      if (typeof name === "string" && name !== "") names.push(name.toLowerCase());
      m = re.exec(content);
    }
    return names.length > 0 ? names : null;
  };

  /**
   * (C) check for one element. getComputedStyle is only consulted when an
   * attribute value actually matches a password — the common case (no
   * attribute carries a secret) never pays for style computation.
   */
  const checkCssAttributeReveal = (el: RevealDomEl): boolean => {
    if (typeof getComputedStyleFn !== "function") return false;
    if (!anyAttributeMatches(el)) return false;
    for (const pseudo of ["::before", "::after", "::marker"]) {
      let content = "";
      try {
        const style = getComputedStyleFn.call(g, el, pseudo);
        content = String(style?.content ?? "");
      } catch {
        continue;
      }
      if (content === "" || content === "none" || content === "normal") continue;
      // Browsers that resolve attr() in the computed value render the
      // substituted text directly — the content string is rendered text.
      if (matches(content)) return true;
      const names = extractAttrNames(content);
      if (names === null) {
        // attr() referenced but unparseable — fail closed: an attribute
        // already matched a password above.
        return true;
      }
      for (const name of names) {
        const value = attrValue(el, name);
        if (value !== null && matches(value)) return true;
      }
    }
    return false;
  };

  // ---------------------------------------------------------------------
  // The walk: iterative post-order over one tree. Each node's RENDERED text
  // is the concatenation of its rendered descendants, accumulated on exit
  // and folded into the parent — so passwords split across adjacent text
  // nodes or inline elements are detected at every ancestor level, while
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

  const scanTree = (tree: TreeRef, trees: TreeRef[]): boolean => {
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
        const children = asArray(item.node.childNodes);
        // Push in reverse so children process in document order.
        for (let i = children.length - 1; i >= 0; i--) {
          const child = children[i] as RevealDomEl;
          const nodeType = child.nodeType;
          if (nodeType === 3) {
            // Text node: contributes its text unless the subtree is
            // display:none. Marked entered so it folds on the next pop.
            stack.push({
              node: child,
              displayNone: item.displayNone,
              entered: true,
              text: child.textContent ?? "",
              parent: item,
            });
            continue;
          }
          if (nodeType !== 1) continue; // comments etc. contribute nothing
          const tag = (child.tagName ?? "").toLowerCase();
          if (NON_RENDERED_TAGS.has(tag)) continue; // never rendered
          const childDisplayNone = item.displayNone || isDisplayNone(child);
          // (A) form control holding an injected password while NOT a
          // password input — checked regardless of visibility (a hidden
          // type=text input holding the password is still a reveal risk).
          // Exact value match is detected for passwords of ANY length.
          if (tag === "input" || tag === "textarea") {
            const type = tag === "input" ? (child.type ?? "").toLowerCase() : "";
            const value = child.value ?? "";
            const isPasswordInput = tag === "input" && type === "password";
            if ((!isPasswordInput || includePasswordInputs) && value !== "" && matches(value)) {
              return true;
            }
          }
          // (C) CSS-generated attribute reveal.
          if (checkCssAttributeReveal(child)) return true;
          // Shadow roots are scanned as separate trees.
          if (child.shadowRoot != null) {
            trees.push({ root: child.shadowRoot, displayNone: childDisplayNone });
          }
          stack.push({
            node: child,
            displayNone: childDisplayNone,
            entered: false,
            text: "",
            parent: item,
          });
        }
        continue;
      }
      // Exit: match this node's accumulated rendered text, then fold it
      // into the parent (unless the subtree is display:none).
      stack.pop();
      if (!item.displayNone) {
        if (item.text !== "" && matches(item.text)) return true;
        if (item.parent !== null) item.parent.text += item.text;
      }
    }
    return false;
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
      return { found: true };
    }
    let roots: unknown;
    try {
      roots = (registry as () => unknown)();
    } catch {
      return { found: true }; // tampered/neutered — fail closed
    }
    if (Array.isArray(roots)) {
      for (const root of roots) {
        if (root !== null && typeof root === "object") {
          trees.push({ root: root as RevealDomNode, displayNone: false });
        }
      }
    }
  }

  for (let i = 0; i < trees.length; i++) {
    const tree = trees[i] as TreeRef;
    if (scanTree(tree, trees)) return { found: true };
  }
  return { found: false };
}
