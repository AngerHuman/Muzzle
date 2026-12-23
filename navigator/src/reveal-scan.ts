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
 * page frames and open shadow roots before AND after the capture:
 *
 *   A) any input/textarea whose value equals or contains an injected
 *      password while its type is NOT "password" (a Show-password toggle or
 *      a page that swapped the element);
 *   B) any visible text node containing an injected password (page JS
 *      copying the value into rendered text). Only passwords of length >= 4
 *      are matched, to avoid tiny-string false positives.
 *
 * A match — or a scan that cannot run (evaluation error, detached frame,
 * timeout) — fails the screenshot closed with screenshot_blocked_sensitive.
 * The scan is read-only: it never mutates the DOM, so page JS cannot observe
 * it and the page state is untouched.
 *
 * The password values cross into the page as the evaluate argument (the page
 * already knows its own DOM content, so this leaks nothing to the page); only
 * a boolean `found` crosses back — never which password matched or where.
 *
 * Known boundaries (accepted, documented):
 * - visibility is best-effort: inline style display/visibility and the
 *   `hidden` attribute are honored; stylesheet-driven hiding (CSS classes)
 *   is not computed, so a password in a class-hidden element still blocks
 *   (fail-closed direction — a false positive, never a false negative);
 * - a page that renders the password via canvas/WebGL or an image cannot be
 *   detected by DOM inspection (out of scope for the MVP).
 */

export interface RevealScanRequest {
  /**
   * The injected password values to look for. Passed as the evaluate
   * argument; never logged, never returned.
   */
  passwords: string[];
}

export interface RevealScanResult {
  /** Whether any injected password is visibly revealed in this frame. */
  found: boolean;
}

/** Minimum password length matched in text nodes (avoids tiny-string false positives). */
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
  hidden?: boolean;
  style?: { display?: string; visibility?: string } | null;
  shadowRoot?: RevealDomNode | null;
}

/**
 * The in-page half of the reveal scan, executed via frame.evaluate in every
 * frame of the page.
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

  // Only passwords long enough to avoid tiny-string false positives.
  const needles: string[] = [];
  for (const p of request.passwords) {
    if (typeof p === "string" && p.length >= MIN_MATCH_LENGTH) needles.push(p);
  }
  if (needles.length === 0) return { found: false };

  const asArray = (list: ArrayLike<unknown> | undefined): unknown[] => {
    const out: unknown[] = [];
    if (list !== undefined) {
      for (let i = 0; i < list.length; i++) out.push(list[i]);
    }
    return out;
  };

  // Best-effort visibility: inline styles and the hidden attribute only
  // (stylesheet-driven hiding is not computed — see the module header).
  const isHiddenEl = (el: RevealDomEl): boolean => {
    if (el.hidden === true) return true;
    const style = el.style;
    if (style != null) {
      if (style.display === "none") return true;
      if (style.visibility === "hidden" || style.visibility === "collapse") return true;
    }
    return false;
  };

  const matches = (haystack: string): boolean => {
    for (const needle of needles) {
      if (haystack.includes(needle)) return true;
    }
    return false;
  };

  // Iterative walk (no recursion depth limit), piercing shadow roots — the
  // same traversal style as the editable-content op. Each stack entry carries
  // whether any ancestor is hidden, so text under a hidden subtree is skipped.
  const stack: Array<{ node: RevealDomNode; hidden: boolean }> = [{ node: doc, hidden: false }];
  while (stack.length > 0) {
    const entry = stack.pop() as { node: RevealDomNode; hidden: boolean };
    const node = entry.node;
    const hidden = entry.hidden;
    const children = asArray(node.childNodes);
    for (let i = 0; i < children.length; i++) {
      const child = children[i] as RevealDomEl;
      const nodeType = child.nodeType;
      if (nodeType === 1) {
        const tag = (child.tagName ?? "").toLowerCase();
        // (A) form control holding an injected password while NOT a
        // password input — checked regardless of visibility (a hidden
        // type=text input holding the password is still a reveal risk).
        if (tag === "input" || tag === "textarea") {
          const type = tag === "input" ? (child.type ?? "").toLowerCase() : "";
          const value = child.value ?? "";
          if (type !== "password" && value !== "" && matches(value)) {
            return { found: true };
          }
        }
        const childHidden = hidden || isHiddenEl(child);
        if (child.shadowRoot != null) {
          stack.push({ node: child.shadowRoot, hidden: childHidden });
        }
        stack.push({ node: child, hidden: childHidden });
      } else if (nodeType === 3) {
        // (B) visible text node containing an injected password.
        if (hidden) continue;
        const text = child.textContent ?? "";
        if (text !== "" && matches(text)) {
          return { found: true };
        }
      }
    }
  }
  return { found: false };
}
