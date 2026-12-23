/**
 * Contenteditable handling for aria snapshots.
 *
 * Ticket: bafyreiabokvih5pvb2vt5frtejnmedvmfmbzfhmvly2gdcqkt77uvi6wt4
 * ("Navigator: snapshot redaction for multiline and contenteditable values").
 *
 * Problem: text typed into a contenteditable element renders in the Playwright
 * aria snapshot byte-identically to static page text (`- generic [ref=eN]:
 * text` — verified against the pinned Camoucat/Camoufox build: contenteditable
 * keeps its implicit per-tag role, it does NOT become a `textbox`). The
 * string-level redactor in sessions.ts therefore cannot distinguish a secret
 * typed into a rich-text editor from ordinary page text, and the previous
 * behavior was to REFUSE the whole snapshot (snapshot_unredactable) whenever
 * any frame carried non-empty editable content — which also locked the agent
 * out of challenge pages (Cloudflare "Verify you are human") that carry
 * editable regions.
 *
 * Approach: instead of refusing, the snapshot operation briefly clears the
 * editable regions in the page, captures the aria snapshot, verifies that no
 * NEW editable content appeared during the capture window, and restores the
 * original child nodes afterwards:
 *
 * - clear and restore each run as ONE frame.evaluate call per frame, so page
 *   JavaScript cannot observe a half-cleared region (JS is single-threaded
 *   per frame; the whole walk+clear is atomic with respect to page JS);
 * - the walk descends the childNodes tree (light DOM and shadow roots) and
 *   never descends into a region chosen for clearing — nested editables go
 *   away with their outermost editable ancestor and are restored with it, so
 *   no ancestry re-check after mutation is ever needed (contains() stops
 *   working once nodes are detached);
 * - the cleared childNodes are stashed in the page (under a random per-op key
 *   on globalThis) as the ORIGINAL node objects — restore re-appends the same
 *   nodes, so formatting, listeners and selection survive; nothing is
 *   re-parsed from HTML;
 * - restore is guarded: a region is only refilled when its element is still
 *   connected AND still empty — content the page or the user added during the
 *   capture window is never clobbered;
 * - the page already knows its own DOM content, so the transient cleared
 *   state leaks nothing to the page; the direction that matters (page ->
 *   agent snapshot) is closed because the capture runs while the regions are
 *   empty, and the post-capture scan refuses the snapshot if editable content
 *   reappeared in the window;
 * - fail-closed is preserved: a clear or scan that cannot run on an
 *   ATTACHED frame whose content can appear in the capture (evaluation
 *   error on a capturable frame, timeout) refuses the snapshot with
 *   snapshot_unredactable, exactly like the old guard. Frames that are
 *   provably unable to contribute content to the capture — detached frames,
 *   and frames that never committed a document (frame.url() === "", the
 *   wedged Cloudflare Turnstile widget iframe case, ticket
 *   bafyreiftxtlm7en3psbbpumibienw2qmerytrhcya4izaid7pm4s3pid64) — are
 *   skipped by the caller's per-frame classification (see
 *   runEditableContentOp in sessions.ts) instead of refusing the whole
 *   snapshot; a restore failure only logs (no leak is possible — the
 *   content was already captured empty).
 *
 * Form controls (input/textarea/select) are NOT touched here — their values
 * stay covered by the string-level redactor, which never mutates the DOM.
 *
 * Known boundaries (accepted, documented):
 * - a page that deliberately re-renders a secret as static text cannot be
 *   distinguished from ordinary content by any redaction; the guarantee here
 *   is that values the user typed into editable regions do not appear in
 *   snapshots by accident;
 * - text inside a NON-editable shadow tree of an editable host is page
 *   authored (contenteditable does not extend into shadow trees), so it is
 *   treated as static text;
 * - re-inserting an iframe node reloads it in browsers, so an editable region
 *   that contains an iframe sees that iframe reloaded on restore (rich-text
 *   regions do not normally contain iframes);
 * - document.designMode = "on" makes EVERY element report isContentEditable,
 *   and the document root would be chosen as an editable host — emptying it
 *   would detach <head>/<body> before the capture (0.7.14 test finding). Such
 *   documents are REFUSED before any mutation (the caller maps the throw to
 *   snapshot_unredactable) instead of being cleared;
 * - the document element (<html>) and <head> are never clear/scan targets:
 *   the aria capture is body-scoped, so head content cannot leak into it,
 *   and emptying the root would destroy the document structure. The root is
 *   descended into without an editability test, so a body-level editable is
 *   still found.
 *
 * Reactive-editor fallback tier (round-2 finding: CKEditor 5 demo pages,
 * tickets C18/C26/C27): a reactive editor observes the DOM mutations the
 * clear performs and re-renders its content from its internal model within
 * a microtask of the clear returning — before the capture runs — so the
 * post-capture scan correctly refuses every snapshot (fail-closed, but a
 * permanent lockout on mainstream editors). The fallback tier NEVER mutates
 * editable content: "hide" sets inline `display: none` on each non-empty
 * editable region (Playwright's aria capture — verified against the pinned
 * playwright-core injected script — excludes computed-display:none subtrees
 * in every snapshot mode, because they have no rendered box), the capture
 * runs, and "verifyHidden" re-checks with getComputedStyle (mirroring
 * Playwright's own ancestor walk) that every non-empty editable region is
 * STILL display:none — a page that reverted the hiding refuses the snapshot
 * (fail-closed). "restoreHidden" puts the previous inline display back,
 * guarded so page changes made during the window are never clobbered. The
 * returned snapshot omits the editable elements themselves (their content
 * cannot be shown safely); everything else — toolbars, static content — is
 * captured normally. Residual (documented, same class as the clear tier's):
 * the verify checks the state at scan time, not the captured past.
 */

export type EditableContentOp =
  | "clear"
  | "scan"
  | "restore"
  | "hide"
  | "verifyHidden"
  | "restoreHidden";

export interface EditableContentRequest {
  op: EditableContentOp;
  /**
   * Page-global key the clear stash lives under. Random per snapshot
   * operation; required for clear/restore, unused by scan.
   */
  stashKey?: string;
}

export interface EditableContentResult {
  /** clear: how many editable regions were emptied. */
  cleared?: number;
  /** scan: whether any non-empty editable content exists right now. */
  found?: boolean;
  /** restore/restoreHidden: how many regions were refilled / left alone (guard fired). */
  restored?: number;
  skipped?: number;
  /** hide: how many editable regions were hidden from the capture. */
  hidden?: number;
}

// Structural DOM interfaces only — the navigator workspace has no DOM lib.
// These describe exactly the surface the in-page function touches.
interface EditableDomNode {
  /** Node.nodeType — 1 for elements; only elements carry editability. */
  nodeType?: number;
  childNodes?: ArrayLike<unknown>;
  isConnected?: boolean;
  append?: (...nodes: unknown[]) => void;
  replaceChildren?: (...nodes: unknown[]) => void;
}

interface EditableDomEl extends EditableDomNode {
  isContentEditable?: boolean;
  textContent?: string | null;
  tagName?: string;
  shadowRoot?: EditableDomNode | null;
  /** Inline style — the hide tier sets display:none here. */
  style?: { display?: string } | null;
  /** Ancestor walk for the verifyHidden computed-display check. */
  parentElement?: EditableDomEl | null;
  getRootNode?: () => { host?: EditableDomEl | null } | null;
}

/** Document-level shape the op reads (designMode, documentElement). */
interface EditableDomDocument extends EditableDomNode {
  designMode?: string;
  documentElement?: EditableDomNode | null;
}

interface EditableStashEntry {
  target: EditableDomNode;
  /** clear/restore: the original child nodes. */
  nodes?: unknown[];
  /** hide/restoreHidden: the previous inline display value. */
  display?: string;
}

/**
 * The in-page half of the editable-content handling, executed via
 * frame.evaluate in every frame of the page.
 *
 * SELF-CONTAINED BY CONTRACT: Playwright serializes this function's source
 * and runs it inside the page, so it may reference ONLY its parameter and
 * globalThis — no module-scope runtime values, no imports, no closures.
 * (Type-only references are erased at runtime and are safe.) Keep every
 * helper inline below.
 *
 * Unit tests call this function directly in Bun against a fake
 * globalThis.document (see editable-content.test.ts).
 */
export function editableContentOp(request: EditableContentRequest): EditableContentResult {
  const g = globalThis as unknown as Record<string, unknown>;
  const doc = g.document as EditableDomDocument | undefined;
  const op = request.op;

  const asArray = (list: ArrayLike<unknown> | undefined): unknown[] => {
    const out: unknown[] = [];
    if (list !== undefined) {
      for (let i = 0; i < list.length; i++) out.push(list[i]);
    }
    return out;
  };

  if (doc === undefined || doc.childNodes === undefined) {
    // Detached frame / no document. clear, scan, hide and verifyHidden fail
    // closed (the caller maps the throw to snapshot_unredactable); the
    // restores are no-ops — the frame is gone, its stash died with it.
    if (op === "restore" || op === "restoreHidden") return { restored: 0, skipped: 0 };
    throw new Error("editable content op: no document");
  }

  if (op === "restore" || op === "restoreHidden") {
    const stashKey = request.stashKey;
    const stash = (stashKey === undefined ? undefined : g[stashKey]) as
      | { entries: EditableStashEntry[] }
      | undefined;
    if (stash === undefined || stashKey === undefined) return { restored: 0, skipped: 0 };
    delete g[stashKey];
    let restored = 0;
    let skipped = 0;
    // Reverse order: inner regions go back before the outer region that
    // contains them is re-attached.
    for (let i = stash.entries.length - 1; i >= 0; i--) {
      const entry = stash.entries[i] as EditableStashEntry;
      const target = entry.target as EditableDomEl;
      if (op === "restoreHidden") {
        // Guard: only put the previous inline display back while our
        // display:none is still in effect — a page change made during the
        // capture window is never clobbered.
        const style = target.style;
        if (target.isConnected === true && style != null && style.display === "none") {
          style.display = entry.display ?? "";
          restored += 1;
        } else {
          skipped += 1;
        }
        continue;
      }
      // Guard: only refill a region that is still connected AND still empty.
      // Content added during the capture window is never clobbered; a region
      // whose element left the document keeps its stash detached (the nodes
      // are simply dropped with the frame).
      const connected = target.isConnected === true;
      const empty = asArray(target.childNodes).length === 0;
      if (connected && empty && typeof target.append === "function") {
        target.append(...(entry.nodes ?? []));
        restored += 1;
      } else {
        skipped += 1;
      }
    }
    return { restored, skipped };
  }

  // designMode documents (0.7.14 test finding): every element reports
  // isContentEditable, so the walk would choose the document root as an
  // editable host and emptying it would detach <head>/<body> before the
  // capture. Refuse BEFORE mutating anything — the caller maps the throw to
  // snapshot_unredactable (fail-closed, no DOM mutation). Restore above is
  // deliberately exempt: it must always be able to put nodes back.
  if (doc.designMode === "on") {
    throw new Error("editable content op: designMode document");
  }

  // Document structure is never a clear/scan target: the aria capture is
  // body-scoped, so <head> content cannot leak into it, and emptying the
  // root element would detach <body> before the capture. The root element
  // is descended into WITHOUT an editability test so body-level editables
  // are still found; <head> is not descended into at all.
  const rootEl = doc.documentElement ?? null;
  const isHeadEl = (el: EditableDomEl): boolean => (el.tagName ?? "").toLowerCase() === "head";

  // Outermost non-empty editable regions — the choosing walk shared by
  // clear, hide, scan and verifyHidden. The walk never descends into a
  // chosen region: nested editables are covered by their outermost editable
  // ancestor (they leave the rendered tree with it and are restored with
  // it), so each region is chosen exactly once.
  const collectRegions = (): EditableDomEl[] => {
    const chosen: EditableDomEl[] = [];
    const stack: EditableDomNode[] = [doc];
    while (stack.length > 0) {
      const node = stack.pop() as EditableDomNode;
      const children = asArray(node.childNodes);
      for (let i = 0; i < children.length; i++) {
        const child = children[i] as EditableDomEl;
        if (child.nodeType !== 1) continue;
        if (rootEl !== null && child === rootEl) {
          // Document root: descend without an editability test (never a
          // target — emptying it would detach <head>/<body>).
          if (child.shadowRoot != null) stack.push(child.shadowRoot);
          stack.push(child);
          continue;
        }
        if (isHeadEl(child)) continue; // head content is never captured
        if (
          child.isContentEditable === true &&
          ((child.textContent ?? "") as string).trim() !== ""
        ) {
          chosen.push(child);
          continue;
        }
        if (child.shadowRoot != null) stack.push(child.shadowRoot);
        stack.push(child);
      }
    }
    return chosen;
  };

  if (op === "scan") {
    // Read-only: does any non-empty editable content exist right now?
    // Used after the capture to catch content that appeared in the window.
    return { found: collectRegions().length > 0 };
  }

  if (op === "verifyHidden") {
    // Fail-closed mirror of the aria capture's own exclusion walk (verified
    // against the pinned playwright-core injected script): a non-empty
    // editable region cannot appear in the capture only while it — or an
    // ancestor, through shadow hosts — computes to display:none. Any region
    // that is visible right now refuses the snapshot.
    const getComputedStyleFn = g.getComputedStyle as
      | ((el: unknown) => { display?: unknown } | null)
      | undefined;
    const hiddenByDisplayNone = (el: EditableDomEl): boolean => {
      if (typeof getComputedStyleFn !== "function") return false;
      let node: EditableDomEl | null = el;
      while (node !== null) {
        let display = "";
        try {
          const style = getComputedStyleFn.call(g, node);
          display = String(style?.display ?? "");
        } catch {
          return false; // unreadable style — fail closed (treat as visible)
        }
        if (display === "none") return true;
        const parent: EditableDomEl | null = node.parentElement ?? null;
        if (parent !== null) {
          node = parent;
          continue;
        }
        const root: { host?: EditableDomEl | null } | null =
          typeof node.getRootNode === "function" ? node.getRootNode() : null;
        node = root?.host ?? null;
      }
      return false;
    };
    for (const region of collectRegions()) {
      if (!hiddenByDisplayNone(region)) return { found: true };
    }
    return { found: false };
  }

  // op === "clear" or op === "hide"
  const stashKey = request.stashKey;
  if (stashKey === undefined) {
    throw new Error("editable content op: clear/hide requires a stash key");
  }
  // Publish the stash BEFORE mutating anything: the entries array is captured
  // by reference, so even a mid-walk throw leaves a restorable stash behind.
  const stash: { entries: EditableStashEntry[] } = { entries: [] };
  g[stashKey] = stash;

  const chosen = collectRegions();

  if (op === "hide") {
    // Reactive-editor fallback tier: never mutate editable content — remove
    // the regions from the capture by hiding them (computed display:none
    // subtrees are excluded from the aria capture in every mode). verifyHidden
    // re-checks the hiding after the capture; restoreHidden puts the previous
    // inline display back.
    for (let i = 0; i < chosen.length; i++) {
      const el = chosen[i] as EditableDomEl;
      const style = el.style;
      if (style == null) {
        throw new Error("editable content op: style unavailable");
      }
      stash.entries.push({ target: el, display: style.display ?? "" });
      style.display = "none";
    }
    return { hidden: chosen.length };
  }

  // op === "clear" — Phase B: empty the chosen regions, stashing the ORIGINAL
  // child nodes.
  for (let i = 0; i < chosen.length; i++) {
    const el = chosen[i] as EditableDomEl;
    if (typeof el.replaceChildren !== "function") {
      throw new Error("editable content op: replaceChildren unavailable");
    }
    stash.entries.push({ target: el, nodes: asArray(el.childNodes) });
    el.replaceChildren();
    // A shadow root's content is NOT removed by emptying the host's light
    // DOM — empty it too.
    const shadow = el.shadowRoot;
    if (shadow != null) {
      if (typeof shadow.replaceChildren !== "function") {
        throw new Error("editable content op: replaceChildren unavailable");
      }
      stash.entries.push({ target: shadow, nodes: asArray(shadow.childNodes) });
      shadow.replaceChildren();
    }
  }

  return { cleared: chosen.length };
}
