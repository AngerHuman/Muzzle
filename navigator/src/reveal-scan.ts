/**
 * Reveal scan for screenshot disclosure protection.
 *
 * Ticket: bafyreiatux7irhvxoqaww643lbqd33pxqcjspxkwtej6cuxea5j6bo6gba
 * ("Navigator: block screenshot disclosure of revealed passwords").
 *
 * Problem: aria snapshots redact form-control values, but a screenshot shows
 * the page as RENDERED. After fill_secret injects a password into an
 * <input type="password">, the page can reveal it visually — a "Show
 * password" toggle flips the input to type="text", or page JS copies the
 * value into a div/span/toast. A screenshot taken in that state discloses
 * the secret to the agent (and to anything the agent's output reaches).
 *
 * Approach: the navigator keeps a RAM-only Set of every password value it
 * injected this document (never logged, never in errors or responses). While
 * that set is non-empty, screenshot() runs this read-only scan across all
 * same-origin page frames and open shadow roots before AND after the capture:
 *
 *   A) any input/textarea whose value equals or contains an injected
 *      password while its type is NOT "password" (a Show-password toggle or
 *      a page that swapped the element). EXACT matches (value === password)
 *      are detected regardless of password length; substring matches require
 *      length >= 4 to avoid tiny-string false positives.
 *   B) any rendered text containing an injected password (page JS copying
 *      the value into a div/span/toast). Text is checked at the ELEMENT
 *      level via textContent, so passwords split across adjacent text nodes
 *      or inline spans (pass<span>word</span>) are detected. EXACT matches
 *      are detected regardless of length; substring matches require
 *      length >= 4.
 *
 * A match — or a scan that cannot run (evaluation error, detached frame,
 * timeout) — fails the screenshot closed with screenshot_blocked_sensitive.
 * The scan is read-only: it never mutates the DOM, so page JS cannot observe
 * it and the page state is untouched.
 *
 * Visibility semantics (Antigravity review fix): only inline
 * `display: none` skips a subtree — it genuinely prevents rendering and
 * descendants cannot override it. `visibility: hidden` and the `hidden`
 * attribute are NOT treated as hiding: a descendant can override
 * visibility with `visibility: visible`, and author CSS can override the
 * hidden attribute with `display: block`. Scanning those subtrees is
 * fail-closed (a false positive blocks, a false negative would leak).
 *
 * Known boundaries (accepted, documented):
 * - stylesheet-driven `display: none` (CSS classes) is not computed, so a
 *   password in a class-hidden element still blocks (fail-closed direction);
 * - a page that renders the password via canvas/WebGL or an image cannot be
 *   detected by DOM inspection (out of scope for the MVP).
 */

export interface RevealScanRequest {
  /**
   * The injected password values to look for. Passed as the evaluate
   * argument to SAME-ORIGIN frames only (see runRevealScan in sessions.ts);
   * never logged, never returned.
   */
  passwords: string[];
}

export interface RevealScanResult {
  /** Whether any injected password is visibly revealed in this frame. */
  found: boolean;
}

/** Minimum password length for SUBSTRING matches (avoids tiny-string false positives). */
const MIN_MATCH_LENGTH = 4;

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
}

/**
 * The in-page half of the reveal scan, executed via frame.evaluate in every
 * SAME-ORIGIN frame of the page (cross-origin frames never receive the
 * password values — see runRevealScan in sessions.ts).
 *
 * SELF-CONTAINED BY CONTRACT: Playwright serializes this function's source
 * and runs it inside the page, so it may reference ONLY its parameter and
 * globalThis — no module-scope runtime values, no imports, no closures.
 * (Type-only references are erased at runtime and are safe.) Keep every
 * helper inline below.
 *
 * Unit tests call this function directly in Bun against a fake
 * globalThis.document (see reveal-scan.test.ts).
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

  // Substring needles: only passwords long enough to avoid tiny-string
  // false positives. Exact matches are checked separately against ALL
  // passwords regardless of length.
  const substringNeedles: string[] = [];
  for (const p of passwords) {
    if (p.length >= MIN_MATCH_LENGTH) substringNeedles.push(p);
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
   * Only inline `display: none` skips a subtree: it genuinely prevents
   * rendering and descendants cannot override it. `visibility: hidden` and
   * the `hidden` attribute are deliberately NOT honored — a descendant can
   * override visibility with `visibility: visible`, and author CSS can
   * override the hidden attribute with `display: block`. Scanning those
   * subtrees is fail-closed (Antigravity review fix).
   */
  const isDisplayNone = (el: RevealDomEl): boolean => {
    const style = el.style;
    return style != null && style.display === "none";
  };

  // Iterative walk (no recursion depth limit), piercing shadow roots — the
  // same traversal style as the editable-content op. Each stack entry carries
  // whether any ancestor has inline display:none, so only genuinely
  // unrendered subtrees are skipped.
  const stack: Array<{ node: RevealDomNode; displayNone: boolean }> = [
    { node: doc, displayNone: false },
  ];
  while (stack.length > 0) {
    const entry = stack.pop() as { node: RevealDomNode; displayNone: boolean };
    const node = entry.node;
    const displayNone = entry.displayNone;
    const children = asArray(node.childNodes);
    for (let i = 0; i < children.length; i++) {
      const child = children[i] as RevealDomEl;
      const nodeType = child.nodeType;
      if (nodeType === 1) {
        const tag = (child.tagName ?? "").toLowerCase();
        // (A) form control holding an injected password while NOT a
        // password input — checked regardless of visibility (a hidden
        // type=text input holding the password is still a reveal risk).
        // Exact value match is detected for passwords of ANY length.
        if (tag === "input" || tag === "textarea") {
          const type = tag === "input" ? (child.type ?? "").toLowerCase() : "";
          const value = child.value ?? "";
          if (type !== "password" && value !== "" && matches(value)) {
            return { found: true };
          }
        }
        const childDisplayNone = displayNone || isDisplayNone(child);
        // (B) rendered text: check the element's concatenated textContent so
        // passwords split across adjacent text nodes or inline spans
        // (pass<span>word</span>) are detected (Antigravity review fix).
        // Skipped only inside a genuine display:none subtree.
        if (!childDisplayNone) {
          const text = child.textContent ?? "";
          if (text !== "" && matches(text)) {
            return { found: true };
          }
        }
        if (child.shadowRoot != null) {
          stack.push({ node: child.shadowRoot, displayNone: childDisplayNone });
        }
        stack.push({ node: child, displayNone: childDisplayNone });
      }
    }
  }
  return { found: false };
}
