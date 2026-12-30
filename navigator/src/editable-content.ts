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
 * - the cleared childNodes are stashed as the ORIGINAL node objects —
 *   restore re-appends the same nodes, so formatting, listeners and
 *   selection survive; nothing is re-parsed from HTML. 0.10.4 T19a: the
 *   stash is held by the NAVIGATOR process as a driver JSHandle (the
 *   clear/hide op returns it on its result object, the caller keeps the
 *   handle and passes it back to the restore op) — never on the page's
 *   globalThis, where page JS could enumerate the key, read the stash or
 *   tamper with it during the capture window;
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
 *
 * 0.10.9 T19b (ticket 29) — native-intrinsics vault: Juggler exposes no
 * isolated world, so these ops run in the page MAIN world and page JS can
 * redefine the accessors they rely on after load (isContentEditable,
 * textContent, style.display, getComputedStyle, Document.querySelector,
 * String.prototype methods, Object.defineProperty, …). installNativeIntrinsics
 * (native-intrinsics.ts, context.addInitScript at document-start) captures
 * the native references into a frozen, non-configurable vault, and both ops
 * below perform every assertion-critical read/call/write through the
 * captured natives whenever the vault entry is present, falling back to the
 * direct access — the previous baseline — when it is absent. Full
 * out-of-realm evaluation is NOT achievable over Juggler; the residual
 * threat model is documented in native-intrinsics.ts and
 * docs/design/navigator.md.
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
   * 0.10.4 T19a: the clear/hide/prep RESULT object, passed back by the
   * caller as its driver JSHandle (Playwright resolves the nested handle in
   * the evaluate argument). The restore ops read the stash off it
   * (`result.stash`) — the stash never lived on the page's globalThis,
   * where page JS could have enumerated or tampered with it during the
   * capture window. Unused by scan/verifyHidden.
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
   * display (0.10.4 T19a) — NON-ENUMERABLE (live DOM nodes; read by name).
   * The caller keeps the whole result as a driver JSHandle and passes it
   * back as the restore request's `result`.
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
 * The clear/hide stash (0.10.4 T19a). Lives on the op RESULT object, which
 * the caller holds as a driver JSHandle — page JS never sees it.
 */
export interface EditableStash {
  entries: EditableStashEntry[];
}

/**
 * 0.9.21: the fused pre-capture op. Merges what used to be three separate
 * IPC rounds into ONE self-contained frame.evaluate per frame:
 * - challenge detection (the detectChallengeInPage logic from challenge.ts,
 *   duplicated inline because Playwright serializes this function standalone
 *   — editable-content.test.ts runs BOTH functions over the same fixture
 *   matrix and asserts identical kinds, keeping the copies in sync);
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
 * parameter and globalThis may be referenced. Keep every helper inline.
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
   * The clear/hide stash (0.10.4 T19a) — present only when stashed is true.
   * The caller holds the whole result as a driver JSHandle and passes the
   * stash back to the restore op; it never touches the page's globalThis.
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

export function snapshotPrepOp(request: SnapshotPrepRequest): SnapshotPrepResult {
  const g = globalThis as unknown as Record<string, unknown>;

  // --- 0.10.9 T19b: native-intrinsics vault prelude (inline — serialized-
  // function contract; keep in sync with native-intrinsics.ts, drift-guarded
  // by native-intrinsics.test.ts). Vault entries are captured at
  // document-start, before any page script; reads and calls go through the
  // captured natives via the captured Reflect.apply (a direct call that
  // Function.prototype.call tampering cannot intercept). Absent entries — or
  // captured natives that throw because the receiver is not a genuine
  // instance of the captured interface (SVG/namespaced nodes, shadow roots
  // for Element-captured methods) — fall back to the direct access, the
  // 0.10.4 T19a baseline. See native-intrinsics.ts for the threat model.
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
        // Not a genuine instance of the captured interface — baseline read.
      }
    }
    return (obj as Record<string, unknown> | null | undefined)?.[prop];
  };
  const vcall = (
    key: string,
    thisArg: unknown,
    args: unknown[],
    fallback: () => unknown,
  ): unknown => {
    const fn = vault?.[key];
    if (typeof fn === "function" && typeof vaultApply === "function") {
      try {
        return vaultApply(fn, thisArg, args);
      } catch {
        // Not a genuine instance of the captured interface — baseline call.
      }
    }
    return fallback();
  };
  const vset = (key: string, obj: unknown, value: unknown, fallback: () => void): void => {
    const fn = vault?.[key];
    if (typeof fn === "function" && typeof vaultApply === "function") {
      try {
        vaultApply(fn, obj, [value]);
        return;
      } catch {
        // Not a genuine instance of the captured interface — baseline write.
      }
    }
    fallback();
  };
  // String helpers over the captured String.prototype methods — page JS can
  // replace those prototypes after load; the vault path cannot be blinded.
  const strOf = (v: unknown): string => (typeof v === "string" ? v : "");
  const lower = (s: string): string =>
    vcall("strToLowerCase", s, [], () => s.toLowerCase()) as string;
  const includesStr = (haystack: string, needle: string): boolean =>
    vcall("strIncludes", haystack, [needle], () => haystack.includes(needle)) as boolean;
  const sliceStr = (s: string, start: number, end: number): string =>
    vcall("strSlice", s, [start, end], () => s.slice(start, end)) as string;
  const trimStr = (s: string): string => vcall("strTrim", s, [], () => s.trim()) as string;

  const doc = g.document as PrepDomDocument | undefined;
  if (doc === undefined || vget("childNodesGet", doc, "childNodes") === undefined) {
    // Detached frame / no document — fail closed like the phase-1 op; the
    // caller's per-frame classification decides skip vs refuse.
    throw new Error("snapshot prep op: no document");
  }

  const asArray = (list: ArrayLike<unknown> | undefined): unknown[] => {
    const out: unknown[] = [];
    if (list !== undefined) {
      // Indexed assignment only (no Array.prototype.push — mutable prototype).
      for (let i = 0; i < list.length; i++) out[out.length] = list[i];
    }
    return out;
  };

  // --- 1. Challenge detection FIRST (real innerText, before any mutation).
  // Mirror of detectChallengeInPage (challenge.ts) — see the parity test in
  // editable-content.test.ts that keeps the two copies in sync. Only the
  // matched kind crosses into the navigator process, never page text.
  // 0.10.9 T19b: every read below goes through the vault prelude, so page JS
  // that tampered with String.prototype, the Document methods or the title /
  // body / innerText getters after load cannot blind the detection.
  let challengeKind: string | null = null;
  {
    const title = lower(strOf(vget("titleGet", doc, "title")));
    let fullText = "";
    try {
      // innerText (rendered, visible text) is deliberate: challenge markers
      // must match what the user sees, not hidden DOM text. (The read goes
      // through the vault prelude, so no useDomNodeTextContent suppression
      // is needed on this line.)
      const body = vget("bodyGet", doc, "body") as { innerText?: string } | null | undefined;
      fullText = body != null ? strOf(vget("innerTextGet", body, "innerText")) : "";
    } catch {
      fullText = "";
    }
    const text = lower(sliceStr(fullText, 0, 4096));

    if (includesStr(title, "just a moment") || includesStr(title, "attention required")) {
      challengeKind = "cloudflare";
    } else {
      const WALL_TEXT_MAX_CHARS = 2000;
      let interactive = false;
      try {
        const found = vcall(
          "docQuerySelector",
          doc,
          ["input, button, select, textarea, form, [role=checkbox], [role=button]"],
          () =>
            typeof doc.querySelector === "function"
              ? doc.querySelector(
                  "input, button, select, textarea, form, [role=checkbox], [role=button]",
                )
              : null,
        );
        interactive = found != null;
      } catch {
        interactive = false;
      }
      const wallShaped = fullText.length <= WALL_TEXT_MAX_CHARS && interactive;

      if (wallShaped) {
        const vendorNeedles: Array<[string, string]> = [
          ["cloudflare", "challenges.cloudflare.com"],
          ["cloudflare", "turnstile/v0"],
          ["generic", "hcaptcha.com"],
          ["generic", "recaptcha/api.js"],
          ["generic", "google.com/recaptcha"],
          ["generic", "captcha-delivery.com"],
          ["generic", "datadome"],
        ];
        let nodes: ArrayLike<unknown>;
        try {
          nodes = vcall("docQuerySelectorAll", doc, ["script[src], link[href]"], () =>
            typeof doc.querySelectorAll === "function"
              ? doc.querySelectorAll("script[src], link[href]")
              : [],
          ) as ArrayLike<unknown>;
        } catch {
          nodes = [];
        }
        // Indexed loops only — for..of and array destructuring use the Array
        // iterator protocol, which page JS can override after load.
        for (let i = 0; i < nodes.length && challengeKind === null; i++) {
          const node = nodes[i] as { src?: unknown; href?: unknown };
          // Captured IDL getters; a captured getter throws for the wrong
          // interface (a link has no script src), which vget maps to the
          // direct-read baseline for that node.
          const url = lower(
            `${strOf(vget("scriptSrcGet", node, "src"))} ${strOf(vget("linkHrefGet", node, "href"))}`,
          );
          for (let n = 0; n < vendorNeedles.length; n++) {
            const pair = vendorNeedles[n] as [string, string];
            if (includesStr(url, pair[1])) {
              challengeKind = pair[0];
              break;
            }
          }
        }
      }

      if (challengeKind === null && wallShaped) {
        // Marker table: [kind, needle], lowercase needles over lowercased
        // haystacks; first match wins within a frame. The Anubis
        // Russian-locale markers stay \u escapes (Latin-only repo text).
        const markers: Array<[string, string]> = [
          ["cloudflare", "verify you are human"],
          ["cloudflare", "verify that you are human"],
          ["anubis", "making sure you're not a bot"],
          [
            "anubis",
            "\u043f\u0440\u043e\u0432\u0435\u0440\u044f\u0435\u043c, \u0447\u0442\u043e \u0432\u044b \u043d\u0435 \u0431\u043e\u0442",
          ],
          [
            "anubis",
            "\u0434\u043e\u0441\u0442\u0443\u043f \u0437\u0430\u043f\u0440\u0435\u0449\u0451\u043d",
          ],
          ["generic", "checking your browser"],
          ["generic", "confirm you are human"],
          ["generic", "are you a robot"],
          ["generic", "complete the security check"],
        ];
        for (let m = 0; m < markers.length; m++) {
          const pair = markers[m] as [string, string];
          if (includesStr(title, pair[1]) || includesStr(text, pair[1])) {
            challengeKind = pair[0];
            break;
          }
        }
      }
    }
  }

  // --- 2. Root selector (main frame only): "body" for HTML documents with a
  // body, ":root" for non-HTML/bodiless documents (raw SVG/XML) — the
  // snapshotRootSelector logic (ticket T19).
  let rootSelector: "body" | ":root" | undefined;
  if (request.isMainFrame === true) {
    const rootEl = vget("documentElementGet", doc, "documentElement") as
      | EditableDomEl
      | null
      | undefined;
    const tag = lower(strOf(rootEl != null ? vget("tagNameGet", rootEl, "tagName") : ""));
    rootSelector = tag === "html" && vget("bodyGet", doc, "body") != null ? "body" : ":root";
  }

  // --- 3. designMode documents: every element reports isContentEditable, so
  // the walk would choose the document root as an editable host. Refuse
  // BEFORE mutating anything (fail-closed; the caller maps the throw to
  // snapshot_unredactable).
  if (vget("designModeGet", doc, "designMode") === "on") {
    throw new Error("snapshot prep op: designMode document");
  }

  // --- 4. The editable walk (same choosing walk as editableContentOp) plus
  // the editableElementsFound count: every isContentEditable element counts,
  // even one whose textContent is currently empty — the caller needs the
  // count to prove the post-capture scan fast-path is safe.
  const rootEl = vget("documentElementGet", doc, "documentElement") as
    | EditableDomNode
    | null
    | undefined;
  const tagOf = (el: EditableDomEl): string => lower(strOf(vget("tagNameGet", el, "tagName")));
  const isHeadEl = (el: EditableDomEl): boolean => tagOf(el) === "head";
  const chosen: EditableDomEl[] = [];
  let editableElementsFound = 0;
  {
    const stack: EditableDomNode[] = [doc];
    while (stack.length > 0) {
      // Length truncation instead of Array.prototype.pop (mutable prototype).
      const node = stack[stack.length - 1] as EditableDomNode;
      stack.length -= 1;
      const children = asArray(
        vget("childNodesGet", node, "childNodes") as ArrayLike<unknown> | undefined,
      );
      for (let i = 0; i < children.length; i++) {
        const child = children[i] as EditableDomEl;
        if ((vget("nodeTypeGet", child, "nodeType") as number | undefined) !== 1) continue;
        if (rootEl != null && child === rootEl) {
          // Document root: descend without an editability test (never a
          // target — emptying it would detach <head>/<body>).
          const rootShadow = vget("shadowRootGet", child, "shadowRoot");
          if (rootShadow != null) stack[stack.length] = rootShadow as EditableDomNode;
          stack[stack.length] = child;
          continue;
        }
        if (isHeadEl(child)) continue; // head content is never captured
        if (vget("isContentEditableGet", child, "isContentEditable") === true) {
          editableElementsFound += 1;
          if (trimStr(strOf(vget("textContentGet", child, "textContent"))) !== "") {
            // Outermost non-empty editable region: chosen exactly once, never
            // descended into (nested editables go away with it).
            chosen[chosen.length] = child;
            continue;
          }
        }
        const shadowRoot = vget("shadowRootGet", child, "shadowRoot");
        if (shadowRoot != null) stack[stack.length] = shadowRoot as EditableDomNode;
        stack[stack.length] = child;
      }
    }
  }

  const base: SnapshotPrepResult = {
    cleared: 0,
    hidden: 0,
    editableElementsFound,
    stashed: false,
    challengeKind,
    ...(rootSelector !== undefined ? { rootSelector } : {}),
  };

  // No non-empty editable region: do NOT allocate the stash — the caller
  // skips the phase-4 restore entirely (0 IPC) on stashed === false.
  if (chosen.length === 0) return base;

  // Create the stash BEFORE mutating anything: the entries array is captured
  // by reference, so even a mid-mutation throw leaves a restorable stash.
  // 0.10.4 T19a: the stash rides on the RETURNED result object — the caller
  // holds the result as a driver JSHandle (evaluateHandle) and passes the
  // stash back to the restore op. It is never written to globalThis, where
  // page JS could enumerate or tamper with it during the capture window.
  // The property is NON-ENUMERABLE: the stash holds live DOM nodes, must not
  // participate in result-shape equality or any serialization of the
  // primitive fields, and is read by name (`result.stash`).
  const stash: EditableStash = { entries: [] };
  const withStash = <R extends object>(result: R): R => {
    // 0.10.9 T19b: the captured Object.defineProperty when the vault is
    // present — a page-neutered defineProperty cannot silently drop the
    // stash binding (which would leave regions cleared with no restore).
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

  if (request.tier === "hide") {
    // Reactive-editor fallback tier: never mutate editable content — remove
    // the regions from the capture via display:none (computed-display:none
    // subtrees are excluded from the aria capture in every mode).
    for (let i = 0; i < chosen.length; i++) {
      const el = chosen[i] as EditableDomEl;
      const style = vget("styleGet", el, "style") as { display?: string } | null | undefined;
      if (style == null) {
        throw new Error("snapshot prep op: style unavailable");
      }
      stash.entries[stash.entries.length] = {
        target: el,
        display: strOf(vget("styleDisplayGet", style, "display")),
      };
      vset("styleDisplaySet", style, "none", () => {
        style.display = "none";
      });
    }
    return withStash({ ...base, hidden: chosen.length, stashed: true });
  }

  // clear tier: empty the chosen regions, stashing the ORIGINAL child nodes.
  for (let i = 0; i < chosen.length; i++) {
    const el = chosen[i] as EditableDomEl;
    // The guard accepts the captured native when the vault carries it — a
    // page that deleted the element's own replaceChildren cannot blind the
    // clear (and cannot fake it either: the captured native is the real one).
    if (
      typeof el.replaceChildren !== "function" &&
      typeof vault?.elReplaceChildren !== "function"
    ) {
      throw new Error("snapshot prep op: replaceChildren unavailable");
    }
    stash.entries[stash.entries.length] = {
      target: el,
      nodes: asArray(vget("childNodesGet", el, "childNodes") as ArrayLike<unknown> | undefined),
    };
    vcall("elReplaceChildren", el, [], () => el.replaceChildren?.());
    // A shadow root's content is NOT removed by emptying the host's light
    // DOM — empty it too. (The captured Element.prototype.replaceChildren
    // throws on a ShadowRoot — not an Element instance — so vcall falls back
    // to the direct call for shadow roots by design.)
    const shadow = vget("shadowRootGet", el, "shadowRoot") as EditableDomNode | null | undefined;
    if (shadow != null) {
      if (
        typeof shadow.replaceChildren !== "function" &&
        typeof vault?.elReplaceChildren !== "function"
      ) {
        throw new Error("snapshot prep op: replaceChildren unavailable");
      }
      stash.entries[stash.entries.length] = {
        target: shadow,
        nodes: asArray(
          vget("childNodesGet", shadow, "childNodes") as ArrayLike<unknown> | undefined,
        ),
      };
      vcall("elReplaceChildren", shadow, [], () => shadow.replaceChildren?.());
    }
  }
  return withStash({ ...base, cleared: chosen.length, stashed: true });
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
 * 0.10.9 T19b: all assertion-critical reads go through the native-intrinsics
 * vault prelude below (captured document-start natives; direct-read
 * fallback when absent) — see native-intrinsics.ts for the threat model.
 *
 * Unit tests call this function directly in Bun against a fake
 * globalThis.document (see editable-content.test.ts).
 */
export function editableContentOp(request: EditableContentRequest): EditableContentResult {
  const g = globalThis as unknown as Record<string, unknown>;

  // --- 0.10.9 T19b: native-intrinsics vault prelude (inline — serialized-
  // function contract; keep in sync with native-intrinsics.ts and the
  // snapshotPrepOp copy, drift-guarded by native-intrinsics.test.ts).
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
        // Not a genuine instance of the captured interface — baseline read.
      }
    }
    return (obj as Record<string, unknown> | null | undefined)?.[prop];
  };
  const vcall = (
    key: string,
    thisArg: unknown,
    args: unknown[],
    fallback: () => unknown,
  ): unknown => {
    const fn = vault?.[key];
    if (typeof fn === "function" && typeof vaultApply === "function") {
      try {
        return vaultApply(fn, thisArg, args);
      } catch {
        // Not a genuine instance of the captured interface — baseline call.
      }
    }
    return fallback();
  };
  const vset = (key: string, obj: unknown, value: unknown, fallback: () => void): void => {
    const fn = vault?.[key];
    if (typeof fn === "function" && typeof vaultApply === "function") {
      try {
        vaultApply(fn, obj, [value]);
        return;
      } catch {
        // Not a genuine instance of the captured interface — baseline write.
      }
    }
    fallback();
  };
  const strOf = (v: unknown): string => (typeof v === "string" ? v : "");
  const lower = (s: string): string =>
    vcall("strToLowerCase", s, [], () => s.toLowerCase()) as string;
  const trimStr = (s: string): string => vcall("strTrim", s, [], () => s.trim()) as string;

  const doc = g.document as EditableDomDocument | undefined;
  const op = request.op;

  const asArray = (list: ArrayLike<unknown> | undefined): unknown[] => {
    const out: unknown[] = [];
    if (list !== undefined) {
      // Indexed assignment only (no Array.prototype.push — mutable prototype).
      for (let i = 0; i < list.length; i++) out[out.length] = list[i];
    }
    return out;
  };

  if (doc === undefined || vget("childNodesGet", doc, "childNodes") === undefined) {
    // Detached frame / no document. clear, scan, hide and verifyHidden fail
    // closed (the caller maps the throw to snapshot_unredactable); the
    // restores are no-ops — the frame is gone, its stash died with it.
    if (op === "restore" || op === "restoreHidden") return { restored: 0, skipped: 0 };
    throw new Error("editable content op: no document");
  }

  if (op === "restore" || op === "restoreHidden") {
    // 0.10.4 T19a: the clear/hide result object arrives on the request (the
    // caller passes its driver JSHandle) — the stash is read off it, never
    // from globalThis, where page JS could have enumerated or tampered with
    // it during the capture window.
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

  // designMode documents (0.7.14 test finding): every element reports
  // isContentEditable, so the walk would choose the document root as an
  // editable host and emptying it would detach <head>/<body> before the
  // capture. Refuse BEFORE mutating anything — the caller maps the throw to
  // snapshot_unredactable (fail-closed, no DOM mutation). Restore above is
  // deliberately exempt: it must always be able to put nodes back.
  if (vget("designModeGet", doc, "designMode") === "on") {
    throw new Error("editable content op: designMode document");
  }

  // Document structure is never a clear/scan target: the aria capture is
  // body-scoped, so <head> content cannot leak into it, and emptying the
  // root element would detach <body> before the capture. The root element
  // is descended into WITHOUT an editability test so body-level editables
  // are still found; <head> is not descended into at all.
  const rootEl = vget("documentElementGet", doc, "documentElement") as
    | EditableDomNode
    | null
    | undefined;
  const tagOf = (el: EditableDomEl): string => lower(strOf(vget("tagNameGet", el, "tagName")));
  const isHeadEl = (el: EditableDomEl): boolean => tagOf(el) === "head";

  // Outermost non-empty editable regions — the choosing walk shared by
  // clear, hide, scan and verifyHidden. The walk never descends into a
  // chosen region: nested editables are covered by their outermost editable
  // ancestor (they leave the rendered tree with it and are restored with
  // it), so each region is chosen exactly once.
  const collectRegions = (): EditableDomEl[] => {
    const chosen: EditableDomEl[] = [];
    const stack: EditableDomNode[] = [doc];
    while (stack.length > 0) {
      // Length truncation instead of Array.prototype.pop (mutable prototype).
      const node = stack[stack.length - 1] as EditableDomNode;
      stack.length -= 1;
      const children = asArray(
        vget("childNodesGet", node, "childNodes") as ArrayLike<unknown> | undefined,
      );
      for (let i = 0; i < children.length; i++) {
        const child = children[i] as EditableDomEl;
        if ((vget("nodeTypeGet", child, "nodeType") as number | undefined) !== 1) continue;
        if (rootEl != null && child === rootEl) {
          // Document root: descend without an editability test (never a
          // target — emptying it would detach <head>/<body>).
          const rootShadow = vget("shadowRootGet", child, "shadowRoot");
          if (rootShadow != null) stack[stack.length] = rootShadow as EditableDomNode;
          stack[stack.length] = child;
          continue;
        }
        if (isHeadEl(child)) continue; // head content is never captured
        if (
          vget("isContentEditableGet", child, "isContentEditable") === true &&
          trimStr(strOf(vget("textContentGet", child, "textContent"))) !== ""
        ) {
          chosen[chosen.length] = child;
          continue;
        }
        const shadowRoot = vget("shadowRootGet", child, "shadowRoot");
        if (shadowRoot != null) stack[stack.length] = shadowRoot as EditableDomNode;
        stack[stack.length] = child;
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
    // 0.10.9 T19b: getComputedStyle, the computed display, parentElement,
    // getRootNode and the shadow host all read through the vault — a page
    // that replaced getComputedStyle with a always-"none" lie cannot make a
    // visible region pass the check.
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

  // Create the stash BEFORE mutating anything: the entries array is captured
  // by reference, so even a mid-walk throw leaves a restorable stash behind.
  // 0.10.4 T19a: the stash is returned on the result object (the caller
  // holds it as a driver JSHandle) — never written to globalThis. The
  // property is NON-ENUMERABLE (live DOM nodes; read by name as
  // `result.stash`; kept out of result-shape equality and serialization).
  const stash: EditableStash = { entries: [] };
  const withStash = <R extends object>(result: R): R => {
    // 0.10.9 T19b: the captured Object.defineProperty when the vault is
    // present — a page-neutered defineProperty cannot silently drop the
    // stash binding (which would leave regions cleared with no restore).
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

  if (op === "hide") {
    // Reactive-editor fallback tier: never mutate editable content — remove
    // the regions from the capture by hiding them (computed display:none
    // subtrees are excluded from the aria capture in every mode). verifyHidden
    // re-checks the hiding after the capture; restoreHidden puts the previous
    // inline display back.
    for (let i = 0; i < chosen.length; i++) {
      const el = chosen[i] as EditableDomEl;
      const style = vget("styleGet", el, "style") as { display?: string } | null | undefined;
      if (style == null) {
        throw new Error("editable content op: style unavailable");
      }
      stash.entries[stash.entries.length] = {
        target: el,
        display: strOf(vget("styleDisplayGet", style, "display")),
      };
      vset("styleDisplaySet", style, "none", () => {
        style.display = "none";
      });
    }
    return withStash({ hidden: chosen.length });
  }

  // op === "clear" — Phase B: empty the chosen regions, stashing the ORIGINAL
  // child nodes.
  for (let i = 0; i < chosen.length; i++) {
    const el = chosen[i] as EditableDomEl;
    if (
      typeof el.replaceChildren !== "function" &&
      typeof vault?.elReplaceChildren !== "function"
    ) {
      throw new Error("editable content op: replaceChildren unavailable");
    }
    stash.entries[stash.entries.length] = {
      target: el,
      nodes: asArray(vget("childNodesGet", el, "childNodes") as ArrayLike<unknown> | undefined),
    };
    vcall("elReplaceChildren", el, [], () => el.replaceChildren?.());
    // A shadow root's content is NOT removed by emptying the host's light
    // DOM — empty it too. (The captured Element.prototype.replaceChildren
    // throws on a ShadowRoot — not an Element instance — so vcall falls back
    // to the direct call for shadow roots by design.)
    const shadow = vget("shadowRootGet", el, "shadowRoot") as EditableDomNode | null | undefined;
    if (shadow != null) {
      if (
        typeof shadow.replaceChildren !== "function" &&
        typeof vault?.elReplaceChildren !== "function"
      ) {
        throw new Error("editable content op: replaceChildren unavailable");
      }
      stash.entries[stash.entries.length] = {
        target: shadow,
        nodes: asArray(
          vget("childNodesGet", shadow, "childNodes") as ArrayLike<unknown> | undefined,
        ),
      };
      vcall("elReplaceChildren", shadow, [], () => shadow.replaceChildren?.());
    }
  }

  return withStash({ cleared: chosen.length });
}
