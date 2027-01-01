/**
 * Contenteditable handling for aria snapshots.
 *
 * Problem: text typed into a contenteditable element renders in the Playwright
 * aria snapshot byte-identically to static page text, so the string-level
 * redactor in sessions.ts cannot distinguish a secret typed into a rich-text
 * editor from ordinary page text. The previous behavior refused the whole
 * snapshot (snapshot_unredactable) whenever any frame carried non-empty
 * editable content — which also locked the agent out of challenge pages
 * (Cloudflare "Verify you are human") that carry editable regions.
 *
 * Approach: instead of refusing, the snapshot operation briefly clears (or
 * hides) the editable regions in the page, captures the aria snapshot,
 * verifies that no NEW editable content appeared during the capture window,
 * and restores the original state afterwards:
 *
 * - clear and restore each run as ONE frame.evaluate call per frame, so page
 *   JavaScript cannot observe a half-cleared region (JS is single-threaded
 *   per frame; the whole walk+clear is atomic with respect to page JS);
 * - the walk descends the childNodes tree (light DOM and shadow roots) and
 *   never descends into a region chosen for clearing — nested editables go
 *   away with their outermost editable ancestor and are restored with it, so
 *   no ancestry re-check after mutation is ever needed (contains() stops
 *   working once nodes are detached);
 * - the cleared childNodes are stashed as the ORIGINAL node objects —
 *   restore re-appends the same nodes, so formatting, listeners and
 *   selection survive; nothing is re-parsed from HTML. The stash is held by
 *   the NAVIGATOR process as a driver JSHandle (it rides non-enumerably on
 *   the op result object, which the caller keeps and passes back to the
 *   restore op) — never on the page's globalThis, where page JS could
 *   enumerate the key, read the stash or tamper with it during the capture
 *   window;
 * - restore is guarded: a region is only refilled when its element is still
 *   connected AND still empty — content the page or the user added during
 *   the capture window is never clobbered;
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
 *   wedged Cloudflare Turnstile widget iframe case) — are skipped by the
 *   caller's per-frame classification (see runEditableContentOp in
 *   sessions.ts) instead of refusing the whole snapshot; a restore failure
 *   only logs (no leak is possible — the content was already captured empty).
 *
 * Form controls (input/textarea/select) are NOT touched here — their values
 * stay covered by the string-level redactor, which never mutates the DOM.
 *
 * Reactive-editor fallback tier: a reactive editor observes the DOM mutations
 * the clear performs and re-renders its content from its internal model
 * within a microtask of the clear returning — before the capture runs — so
 * the post-capture scan correctly refuses every snapshot (fail-closed, but a
 * permanent lockout on mainstream editors). The fallback tier NEVER mutates
 * editable content: "hide" sets inline `display: none` on each non-empty
 * editable region (Playwright's aria capture excludes computed-display:none
 * subtrees in every snapshot mode, because they have no rendered box), the
 * capture runs, and "verifyHidden" re-checks with getComputedStyle
 * (mirroring Playwright's own ancestor walk) that every non-empty editable
 * region is STILL display:none — a page that reverted the hiding refuses the
 * snapshot (fail-closed). "restoreHidden" puts the previous inline display
 * back, guarded so page changes made during the window are never clobbered.
 * The returned snapshot omits the editable elements themselves (their content
 * cannot be shown safely); everything else — toolbars, static content — is
 * captured normally. Residual (documented, same class as the clear tier's):
 * the verify checks the state at scan time, not the captured past.
 *
 * All assertion-critical reads/calls/writes go through the native-intrinsics
 * vault prelude (captured document-start natives; direct-access fallback
 * when the vault entry is absent), spliced into both ops from
 * serialized-ops.ts by withSerializedParts — see native-intrinsics.ts for
 * the threat model. The shared mutation helpers (EDITABLE_MUTATION_SOURCE
 * below) are spliced into both ops the same way, so the two serialized
 * bodies cannot drift; each body references them through ambient declares.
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
 *   would detach <head>/<body> before the capture. Such documents are
 *   REFUSED before any mutation (the caller maps the throw to
 *   snapshot_unredactable) instead of being cleared;
 * - the document element (<html>) and <head> are never clear/scan targets:
 *   the aria capture is body-scoped, so head content cannot leak into it,
 *   and emptying the root would destroy the document structure. The root is
 *   descended into without an editability test, so a body-level editable is
 *   still found.
 */

import { CHALLENGE_DETECTOR_SOURCE, withSerializedParts } from "./serialized-ops";

/**
 * Ambient bindings for the shared serialized-op sources (serialized-ops.ts):
 * withSerializedParts splices the vault prelude — and, for snapshotPrepOp,
 * the challenge detector and the shared mutation helpers below — into each
 * op's serialized source, so these names resolve inside the generated
 * function, in the page exactly as in the tests. Declared only (erased at
 * runtime); the raw bodies below are never called, only the generated
 * exports are.
 */
declare const g: Record<string, unknown>;
declare const vault: Record<string, unknown> | undefined;
declare function vget(key: string, obj: unknown, prop: string): unknown;
declare function vcall(
  key: string,
  thisArg: unknown,
  args: unknown[],
  fallback: () => unknown,
): unknown;
declare function vset(key: string, obj: unknown, value: unknown, fallback: () => void): void;
declare function strOf(v: unknown): string;
declare function lower(s: string): string;
declare function trimStr(s: string): string;
declare function detectChallengeKind(): string | null;
declare function asArray(list: ArrayLike<unknown> | undefined): unknown[];
interface EditableWalkResult {
  chosen: EditableDomEl[];
  editableElementsFound: number;
}
declare function walkEditables(doc: EditableDomDocument, countAll: boolean): EditableWalkResult;
declare function createStash(): {
  stash: EditableStash;
  withStash: <R extends object>(result: R) => R;
};
declare function hideRegions(
  chosen: EditableDomEl[],
  stash: EditableStash,
  errPrefix: string,
): void;
declare function clearRegions(
  chosen: EditableDomEl[],
  stash: EditableStash,
  errPrefix: string,
): void;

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
   * The clear/hide/prep RESULT object, passed back by the caller as its
   * driver JSHandle (Playwright resolves the nested handle in the evaluate
   * argument). The restore ops read the stash off it (`result.stash`) — the
   * stash never lived on the page's globalThis, where page JS could have
   * enumerated or tampered with it during the capture window. Unused by
   * scan/verifyHidden.
   */
  result?: { stash?: EditableStash };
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
  /**
   * clear/hide: the stash holding the original nodes / previous inline
   * display — NON-ENUMERABLE (live DOM nodes; read by name). The caller
   * keeps the whole result as a driver JSHandle and passes it back as the
   * restore request's `result`.
   */
  stash?: EditableStash;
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

export interface EditableStashEntry {
  target: EditableDomNode;
  /** clear/restore: the original child nodes. */
  nodes?: unknown[];
  /** hide/restoreHidden: the previous inline display value. */
  display?: string;
}

/**
 * The clear/hide stash. Lives on the op RESULT object, which the caller
 * holds as a driver JSHandle — page JS never sees it.
 */
export interface EditableStash {
  entries: EditableStashEntry[];
}

/**
 * The fused pre-capture op. Merges what used to be three separate IPC rounds
 * into ONE self-contained frame.evaluate per frame:
 * - challenge detection (the shared detector from serialized-ops.ts, spliced
 *   into this op by withSerializedParts — the same source
 *   detectChallengeInPage in challenge.ts runs; editable-content.test.ts runs
 *   BOTH ops over the same fixture matrix and asserts identical kinds);
 * - the main-frame aria-capture root selector ("body" / ":root", the
 *   snapshotRootSelector logic from sessions.ts);
 * - the phase-1 editable-content op (clear / hide) with one addition: it
 *   counts EVERY isContentEditable element (even currently empty ones) in
 *   editableElementsFound, so the caller can prove the post-capture scan
 *   fast-path is safe (an empty editor hydrated mid-capture would otherwise
 *   evade a cleared===0-only gate).
 *
 * Execution order inside the single atomic JS turn per frame:
 * 1. challenge detection FIRST, on the real innerText — running it after the
 *   clear/hide mutation would read the mutated text;
 * 2. root selector (main frame only);
 * 3. designMode refusal (fail-closed, before any mutation);
 * 4. the editable walk + phase-1 mutation. When no non-empty editable region
 *   exists, NO stash is allocated (stashed: false) and the caller skips the
 *   phase-4 restore entirely (0 IPC).
 *
 * SELF-CONTAINED BY CONTRACT — same rule as editableContentOp: only the
 * parameter and globalThis may be referenced. The vault prelude, the
 * challenge detector and the shared mutation helpers are spliced in from
 * serialized-ops.ts / EDITABLE_MUTATION_SOURCE; the body below references
 * them through ambient declares.
 */
export interface SnapshotPrepRequest {
  /** Discriminator (always "prep") — distinguishes this request from an EditableContentRequest in per-frame hooks and tests. */
  op: "prep";
  tier: "clear" | "hide";
  /** True only for page.mainFrame() — computes rootSelector. */
  isMainFrame: boolean;
}

export interface SnapshotPrepResult {
  /** clear tier: how many editable regions were emptied. */
  cleared: number;
  /** hide tier: how many editable regions were hidden from the capture. */
  hidden: number;
  /** Total elements with isContentEditable === true (even if empty). */
  editableElementsFound: number;
  /** True only when a stash was actually created (ride on `stash`). */
  stashed: boolean;
  /**
   * The clear/hide stash — present only when stashed is true. The caller
   * holds the whole result as a driver JSHandle and passes the stash back to
   * the restore op; it never touches the page's globalThis.
   */
  stash?: EditableStash;
  /** Challenge kind detected in THIS frame ("cloudflare" | "anubis" | "generic" | null). */
  challengeKind: string | null;
  /** Populated when isMainFrame === true: "body" | ":root". */
  rootSelector?: "body" | ":root";
}

/** Document-level shape the fused prep op reads (walk + challenge scan). */
interface PrepDomDocument extends EditableDomDocument {
  title?: string;
  body?: { innerText?: string } | null;
  querySelector?: (selector: string) => unknown;
  querySelectorAll?: (selector: string) => ArrayLike<unknown>;
}

/**
 * The mutation helpers shared by both serialized ops, as source text spliced
 * into each op by withSerializedParts (extraSources) right after the vault
 * prelude — one definition, so the two generated bodies cannot drift. The
 * helpers reference only the spliced vault prelude bindings (vget/vcall/
 * vset/strOf/lower/trimStr, vault) and their parameters; the op bodies call
 * them through the ambient declares above.
 *
 * Parameterized differences between the two ops (preserved exactly):
 * - walkEditables countAll: snapshotPrepOp counts EVERY isContentEditable
 *   element (even empty ones) in editableElementsFound; the classic op
 *   selects only non-empty regions;
 * - errPrefix: the ops' error strings keep their distinct prefixes
 *   ("snapshot prep op: ..." vs "editable content op: ...");
 * - result assembly stays in each body (prep returns the base + stashed
 *   fields; the classic op returns its own result fields).
 */
const EDITABLE_MUTATION_SOURCE = `
const asArray = (list) => {
  const out = [];
  if (list !== undefined) {
    // Indexed assignment only (no Array.prototype.push — mutable prototype).
    for (let i = 0; i < list.length; i++) out[out.length] = list[i];
  }
  return out;
};
// The choosing walk. It never descends into a chosen region: nested
// editables are covered by their outermost editable ancestor (they leave the
// rendered tree with it and are restored with it), so each region is chosen
// exactly once. The document root is descended into WITHOUT an editability
// test (never a target — emptying it would detach <head>/<body>); <head> is
// not descended into at all (the aria capture is body-scoped, so head
// content cannot leak into it).
const walkEditables = (doc, countAll) => {
  const rootEl = vget("documentElementGet", doc, "documentElement");
  const tagOf = (el) => lower(strOf(vget("tagNameGet", el, "tagName")));
  const chosen = [];
  let editableElementsFound = 0;
  const stack = [doc];
  while (stack.length > 0) {
    // Length truncation instead of Array.prototype.pop (mutable prototype).
    const node = stack[stack.length - 1];
    stack.length -= 1;
    const children = asArray(vget("childNodesGet", node, "childNodes"));
    for (let i = 0; i < children.length; i++) {
      const child = children[i];
      if (vget("nodeTypeGet", child, "nodeType") !== 1) continue;
      if (rootEl != null && child === rootEl) {
        const rootShadow = vget("shadowRootGet", child, "shadowRoot");
        if (rootShadow != null) stack[stack.length] = rootShadow;
        stack[stack.length] = child;
        continue;
      }
      if (tagOf(child) === "head") continue;
      if (vget("isContentEditableGet", child, "isContentEditable") === true) {
        if (countAll) editableElementsFound += 1;
        if (trimStr(strOf(vget("textContentGet", child, "textContent"))) !== "") {
          chosen[chosen.length] = child;
          continue;
        }
      }
      const shadowRoot = vget("shadowRootGet", child, "shadowRoot");
      if (shadowRoot != null) stack[stack.length] = shadowRoot;
      stack[stack.length] = child;
    }
  }
  return { chosen, editableElementsFound };
};
// The clear/hide stash, created BEFORE mutating anything: the entries array
// is captured by reference, so even a mid-mutation throw leaves a restorable
// stash. It rides NON-ENUMERABLY on the op result object, which the caller
// holds as a driver JSHandle and passes back to the restore op — never on
// globalThis, where page JS could enumerate or tamper with it during the
// capture window. Non-enumerable because it holds live DOM nodes: it must
// not participate in result-shape equality or any serialization of the
// primitive fields; it is read by name (result.stash). The defineProperty
// call goes through the vault when present — a page-neutered defineProperty
// cannot silently drop the stash binding (which would leave regions cleared
// with no restore).
const createStash = () => {
  const stash = { entries: [] };
  const withStash = (result) => {
    vcall(
      "defineProperty",
      undefined,
      [result, "stash", { value: stash, enumerable: false, configurable: true, writable: true }],
      () =>
        Object.defineProperty(result, "stash", {
          value: stash,
          enumerable: false,
          configurable: true,
          writable: true,
        }),
    );
    return result;
  };
  return { stash, withStash };
};
// Hide tier (reactive-editor fallback): never mutate editable content —
// remove the regions from the capture via inline display:none
// (computed-display:none subtrees are excluded from the aria capture in
// every mode). errPrefix keeps the two ops' error strings distinct.
const hideRegions = (chosen, stash, errPrefix) => {
  for (let i = 0; i < chosen.length; i++) {
    const el = chosen[i];
    const style = vget("styleGet", el, "style");
    if (style == null) {
      throw new Error(errPrefix + ": style unavailable");
    }
    stash.entries[stash.entries.length] = {
      target: el,
      display: strOf(vget("styleDisplayGet", style, "display")),
    };
    vset("styleDisplaySet", style, "none", () => {
      style.display = "none";
    });
  }
};
// Clear tier: empty the chosen regions, stashing the ORIGINAL child nodes.
// The replaceChildren guard accepts the captured native when the vault
// carries it — a page that deleted the element's own replaceChildren cannot
// blind the clear (and cannot fake it either: the captured native is the real
// one). A shadow root's content is NOT removed by emptying the host's light
// DOM — empty it too. (The captured Element.prototype.replaceChildren throws
// on a ShadowRoot — not an Element instance — so vcall falls back to the
// direct call for shadow roots by design.)
const clearRegions = (chosen, stash, errPrefix) => {
  for (let i = 0; i < chosen.length; i++) {
    const el = chosen[i];
    if (
      typeof el.replaceChildren !== "function" &&
      typeof vault?.elReplaceChildren !== "function"
    ) {
      throw new Error(errPrefix + ": replaceChildren unavailable");
    }
    stash.entries[stash.entries.length] = {
      target: el,
      nodes: asArray(vget("childNodesGet", el, "childNodes")),
    };
    vcall("elReplaceChildren", el, [], () => el.replaceChildren?.());
    const shadow = vget("shadowRootGet", el, "shadowRoot");
    if (shadow != null) {
      if (
        typeof shadow.replaceChildren !== "function" &&
        typeof vault?.elReplaceChildren !== "function"
      ) {
        throw new Error(errPrefix + ": replaceChildren unavailable");
      }
      stash.entries[stash.entries.length] = {
        target: shadow,
        nodes: asArray(vget("childNodesGet", shadow, "childNodes")),
      };
      vcall("elReplaceChildren", shadow, [], () => shadow.replaceChildren?.());
    }
  }
};
`;

const snapshotPrepOpBody = (request: SnapshotPrepRequest): SnapshotPrepResult => {
  const doc = g.document as PrepDomDocument | undefined;
  if (doc === undefined || vget("childNodesGet", doc, "childNodes") === undefined) {
    // Detached frame / no document — fail closed like the phase-1 op; the
    // caller's per-frame classification decides skip vs refuse.
    throw new Error("snapshot prep op: no document");
  }

  // Challenge detection FIRST (real innerText, before any mutation) — running
  // it after the clear/hide mutation would read the mutated text. The shared
  // detector (spliced in from serialized-ops.ts) owns the title markers,
  // wall-shape heuristic, vendor signals and marker table — the same source
  // detectChallengeInPage (challenge.ts) runs, so the two cannot drift; the
  // parity matrix in editable-content.test.ts keeps proving they agree.
  // Only the matched kind crosses into the navigator process, never page text.
  const challengeKind = detectChallengeKind();

  // Root selector (main frame only): "body" for HTML documents with a body,
  // ":root" for non-HTML/bodiless documents (raw SVG/XML) — the
  // snapshotRootSelector logic from sessions.ts.
  let rootSelector: "body" | ":root" | undefined;
  if (request.isMainFrame === true) {
    const rootEl = vget("documentElementGet", doc, "documentElement") as
      | EditableDomEl
      | null
      | undefined;
    const tag = lower(strOf(rootEl != null ? vget("tagNameGet", rootEl, "tagName") : ""));
    rootSelector = tag === "html" && vget("bodyGet", doc, "body") != null ? "body" : ":root";
  }

  // designMode documents: every element reports isContentEditable, so the
  // walk would choose the document root as an editable host. Refuse BEFORE
  // mutating anything (fail-closed; the caller maps the throw to
  // snapshot_unredactable).
  if (vget("designModeGet", doc, "designMode") === "on") {
    throw new Error("snapshot prep op: designMode document");
  }

  // The editable walk plus the editableElementsFound count (countAll): every
  // isContentEditable element counts, even one whose textContent is currently
  // empty — the caller needs the count to prove the post-capture scan
  // fast-path is safe.
  const walk = walkEditables(doc, true);
  const chosen = walk.chosen;

  const base: SnapshotPrepResult = {
    cleared: 0,
    hidden: 0,
    editableElementsFound: walk.editableElementsFound,
    stashed: false,
    challengeKind,
    ...(rootSelector !== undefined ? { rootSelector } : {}),
  };

  // No non-empty editable region: do NOT allocate the stash — the caller
  // skips the phase-4 restore entirely (0 IPC) on stashed === false.
  if (chosen.length === 0) return base;

  const binding = createStash();

  if (request.tier === "hide") {
    hideRegions(chosen, binding.stash, "snapshot prep op");
    return binding.withStash({ ...base, hidden: chosen.length, stashed: true });
  }

  clearRegions(chosen, binding.stash, "snapshot prep op");
  return binding.withStash({ ...base, cleared: chosen.length, stashed: true });
};

/**
 * The generated fused pre-capture op: the body above plus the shared vault
 * prelude, challenge detector and mutation helpers spliced in from
 * serialized-ops.ts / EDITABLE_MUTATION_SOURCE. Playwright serializes this
 * function's source, so the generated source carries everything inline; the
 * raw body is never called.
 */
export const snapshotPrepOp = withSerializedParts(snapshotPrepOpBody, "snapshotPrepOp", [
  CHALLENGE_DETECTOR_SOURCE,
  EDITABLE_MUTATION_SOURCE,
]) as (request: SnapshotPrepRequest) => SnapshotPrepResult;

/**
 * The in-page half of the editable-content handling, executed via
 * frame.evaluate in every frame of the page.
 *
 * SELF-CONTAINED BY CONTRACT: Playwright serializes this function's source
 * and runs it inside the page, so it may reference ONLY its parameter and
 * globalThis — no module-scope runtime values, no imports, no closures.
 * (Type-only references are erased at runtime and are safe.) The vault
 * prelude and the shared mutation helpers are spliced in by
 * withSerializedParts; the body references them through ambient declares.
 *
 * Unit tests call this function directly in Bun against a fake
 * globalThis.document (see editable-content.test.ts).
 */
const editableContentOpBody = (request: EditableContentRequest): EditableContentResult => {
  const doc = g.document as EditableDomDocument | undefined;
  const op = request.op;

  if (doc === undefined || vget("childNodesGet", doc, "childNodes") === undefined) {
    // Detached frame / no document. clear, scan, hide and verifyHidden fail
    // closed (the caller maps the throw to snapshot_unredactable); the
    // restores are no-ops — the frame is gone, its stash died with it.
    if (op === "restore" || op === "restoreHidden") return { restored: 0, skipped: 0 };
    throw new Error("editable content op: no document");
  }

  if (op === "restore" || op === "restoreHidden") {
    // The clear/hide result object arrives on the request (the caller passes
    // its driver JSHandle) — the stash is read off it, never from globalThis,
    // where page JS could have enumerated or tampered with it during the
    // capture window.
    const stash = request.result?.stash;
    if (stash === undefined) return { restored: 0, skipped: 0 };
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
        const style = vget("styleGet", target, "style") as { display?: string } | null | undefined;
        if (
          vget("isConnectedGet", target, "isConnected") === true &&
          style != null &&
          vget("styleDisplayGet", style, "display") === "none"
        ) {
          vset("styleDisplaySet", style, entry.display ?? "", () => {
            style.display = entry.display ?? "";
          });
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
      const connected = vget("isConnectedGet", target, "isConnected") === true;
      const empty =
        asArray(vget("childNodesGet", target, "childNodes") as ArrayLike<unknown> | undefined)
          .length === 0;
      // The append guard accepts the captured native when the vault carries
      // it — a page that deleted the element's own append cannot blind the
      // restore. (The captured Element.prototype.append throws on a
      // ShadowRoot — not an Element instance — so vcall falls back to the
      // direct call for shadow-root targets by design.)
      const canAppend =
        typeof target.append === "function" || typeof vault?.elAppend === "function";
      if (connected && empty && canAppend) {
        const nodes = entry.nodes ?? [];
        vcall("elAppend", target, nodes, () => target.append?.(...nodes));
        restored += 1;
      } else {
        skipped += 1;
      }
    }
    return { restored, skipped };
  }

  // designMode documents: every element reports isContentEditable, so the
  // walk would choose the document root as an editable host and emptying it
  // would detach <head>/<body> before the capture. Refuse BEFORE mutating
  // anything — the caller maps the throw to snapshot_unredactable
  // (fail-closed, no DOM mutation). Restore above is deliberately exempt: it
  // must always be able to put nodes back.
  if (vget("designModeGet", doc, "designMode") === "on") {
    throw new Error("editable content op: designMode document");
  }

  // Outermost non-empty editable regions — the choosing walk shared by
  // clear, hide, scan and verifyHidden (countAll = false: only non-empty
  // regions are selected here, unlike the fused prep op, which also counts
  // empty editables).
  const collectRegions = (): EditableDomEl[] => walkEditables(doc, false).chosen;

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
    // that is visible right now refuses the snapshot. getComputedStyle, the
    // computed display, parentElement, getRootNode and the shadow host all
    // read through the vault — a page that replaced getComputedStyle with an
    // always-"none" lie cannot make a visible region pass the check.
    const hiddenByDisplayNone = (el: EditableDomEl): boolean => {
      let node: EditableDomEl | null = el;
      while (node !== null) {
        let display = "";
        try {
          const style = vcall("getComputedStyle", g, [node], () => {
            const fn = g.getComputedStyle;
            return typeof fn === "function" ? fn.call(g, node) : null;
          }) as { display?: unknown } | null;
          const d = style != null ? vget("styleDisplayGet", style, "display") : "";
          display = typeof d === "string" ? d : "";
        } catch {
          return false; // unreadable style — fail closed (treat as visible)
        }
        if (display === "none") return true;
        const parent = vget("parentElementGet", node, "parentElement") as
          | EditableDomEl
          | null
          | undefined;
        if (parent != null) {
          node = parent;
          continue;
        }
        const root = vcall("getRootNode", node, [], () => {
          // Inside the while (node !== null) loop; the closure cannot see
          // the narrowing, hence the cast.
          const current = node as EditableDomEl;
          return typeof current.getRootNode === "function" ? current.getRootNode() : null;
        }) as { host?: EditableDomEl | null } | null;
        const host =
          root != null ? (vget("hostGet", root, "host") as EditableDomEl | null | undefined) : null;
        node = host ?? null;
      }
      return false;
    };
    // Indexed loop — for..of uses the Array iterator protocol (mutable).
    const regions = collectRegions();
    for (let r = 0; r < regions.length; r++) {
      if (!hiddenByDisplayNone(regions[r] as EditableDomEl)) return { found: true };
    }
    return { found: false };
  }

  // op === "clear" or op === "hide"
  const chosen = collectRegions();

  // No non-empty editable region: nothing is mutated, so NO stash is
  // allocated — the caller skips the phase-4 restore for this frame
  // entirely (0 IPC), exactly like the fused snapshotPrepOp.
  if (chosen.length === 0) {
    return op === "hide" ? { hidden: 0 } : { cleared: 0 };
  }

  const binding = createStash();

  if (op === "hide") {
    hideRegions(chosen, binding.stash, "editable content op");
    return binding.withStash({ hidden: chosen.length });
  }

  clearRegions(chosen, binding.stash, "editable content op");
  return binding.withStash({ cleared: chosen.length });
};

/**
 * The generated editable-content op: the body above plus the shared vault
 * prelude and mutation helpers spliced in from serialized-ops.ts /
 * EDITABLE_MUTATION_SOURCE. Playwright serializes this function's source, so
 * the generated source carries everything inline; the raw body is never
 * called.
 */
export const editableContentOp = withSerializedParts(editableContentOpBody, "editableContentOp", [
  EDITABLE_MUTATION_SOURCE,
]) as (request: EditableContentRequest) => EditableContentResult;
