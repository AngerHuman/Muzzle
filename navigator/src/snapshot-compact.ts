/**
 * Pure navigator-side compaction of a REDACTED aria snapshot (0.9.2
 * "SpeedUp: compact interactive-only snapshot mode").
 *
 * The input is the output of `redactSnapshotValues()` - every security gate
 * (editable-content clear/scan, reveal scan, value redaction, the
 * string-level injected-password backstop) has already run on the FULL tree
 * before this module is invoked (see sessions.ts snapshotCycle). Compaction
 * is a pure in-memory tree transform over that redacted text:
 *
 * - it never sees the DOM, never runs page-side evaluation and never sees
 *   unredacted values, so it cannot open a new data channel;
 * - it preserves every `eN` / `fNeN` ref token verbatim (refs are registered
 *   by Playwright's capture, not by this text), so every kept control stays
 *   actionable through browser_act / browser_fill_secret;
 * - it is total and fail-safe: lines it cannot parse are preserved verbatim
 *   (never truncated, never echoed into errors), and pruning can only remove
 *   already-redacted content, never reveal anything.
 *
 * Modes (default "full" - byte-identical passthrough, backward-compatible):
 * - "full":        no transform (unless maxDepth is set - depth pruning only).
 * - "compact":     modal scoping, empty structural-wrapper pruning,
 *                  single-child chain collapsing, long static-text truncation.
 * - "interactive": modal scoping, keeps actionable controls plus minimal
 *                  NAMED ancestor context (dialog/form/region/row/listitem/
 *                  navigation/main/iframe) that disambiguates duplicate
 *                  controls; drops static text, decorative images and unnamed
 *                  wrappers (children are flattened). A page with zero
 *                  interactive elements compacts to "" (callers fall back to
 *                  compact/full to read non-interactive content).
 *
 * Challenge safety: an `iframe` subtree that contains any ref is emitted
 * VERBATIM in compact and interactive mode (Cloudflare Turnstile and similar
 * widgets live in iframes and must stay addressable) - including under modal
 * scoping, where ref-carrying iframes outside the dialog are kept at the top
 * level. Modal scoping only
 * applies when a dialog/alertdialog explicitly carries [modal] - non-modal
 * dialogs stay in-tree (a cookie banner must not hide the page).
 *
 * Budget-aware fitting (0.9.15): an optional `maxBytes` (the UTF-8 byte
 * length of `JSON.stringify(output)`, the measure the wire codec enforces)
 * makes "compact"/"interactive" fit the output to the budget instead of
 * failing wholesale:
 * - pass 1: the normal transform; if it fits, it is returned as-is;
 * - pass 2 (only when over): a tighter transform - static text shortens
 *   200 -> 80 chars and huge listbox/combobox option lists collapse to the
 *   first 20 options plus an explicit marker;
 * - pass 3 (only when still over): top-down line truncation with a footer
 *   marker `- ... [truncated: N lines omitted to fit budget; use
 *   browser_snapshot(mode="interactive") or maxDepth to narrow]` (0.9.16:
 *   the marker carries a short actionable hint). Ref-carrying
 *   iframe subtrees and [modal] dialog subtrees are ALWAYS kept (even at the
 *   bottom of the page); lines are only ever dropped whole, so a ref token
 *   is never cut in half.
 * "full" ignores `maxBytes` (verbatim passthrough) - the caller enforces the
 * budget strictly and answers snapshot_too_large when the output exceeds it.
 */
import type { BrowserSnapshotMode } from "@muzzle/protocol/browser-dto";

export interface CompactSnapshotOptions {
  /** Default "full". */
  mode?: BrowserSnapshotMode;
  /** Optional depth cap (top-level nodes are depth 1); clipped children are
   *  replaced by a `- ... [truncated]` marker line. */
  maxDepth?: number;
  /**
   * Optional output budget: the UTF-8 byte length of `JSON.stringify(output)`
   * must stay within it. Ignored in "full" mode (the caller enforces the
   * budget strictly there); "compact"/"interactive" fit the output with the
   * pass-2/pass-3 ladder described in the module doc.
   */
  maxBytes?: number;
  /** Filled with the budget-fitting report when `maxBytes` is set. */
  report?: CompactBudgetReport;
}

/** The budget-fitting report `compactSnapshot` fills via `options.report`. */
export interface CompactBudgetReport {
  /** UTF-8 bytes of `JSON.stringify()` of the pass-1 (normal) output. */
  compactBytes: number;
  /** UTF-8 bytes of `JSON.stringify()` of the final (fitted) output. */
  finalBytes: number;
  /** Lines omitted by the pass-3 truncation (0 when truncation did not run). */
  omittedLines: number;
  /** True when the pass-1 output exceeded maxBytes and fitting ran. */
  fitted: boolean;
}

/** Roles that make a node actionable on its own (the plan's interactive set). */
const INTERACTIVE_ROLES = new Set([
  "button",
  "link",
  "textbox",
  "searchbox",
  "combobox",
  "listbox",
  "option",
  "checkbox",
  "radio",
  "switch",
  "slider",
  "spinbutton",
  "menuitem",
  "menuitemcheckbox",
  "menuitemradio",
  "tab",
  "treeitem",
  "gridcell",
]);

/**
 * Context-preserving container roles in "compact" mode: kept when named or
 * when they have kept descendants, so structure that explains controls
 * survives.
 */
const COMPACT_CONTEXT_ROLES = new Set([
  "dialog",
  "alertdialog",
  "iframe",
  "form",
  "navigation",
  "main",
  "region",
  "row",
  "listitem",
  "table",
  "list",
  "tablist",
  "menu",
  "menubar",
  "toolbar",
  "alert",
  "status",
]);

/**
 * Context roles kept in "interactive" mode - only NAMED ones with at least
 * one kept actionable descendant (the zero-DOM-scraping disambiguation
 * context for duplicate/unnamed controls).
 */
const INTERACTIVE_CONTEXT_ROLES = new Set([
  "dialog",
  "alertdialog",
  "iframe",
  "form",
  "region",
  "row",
  "listitem",
  "navigation",
  "main",
]);

/** Structural wrappers pruned when empty / collapsed when trivially chained. */
const STRUCTURAL_WRAPPER_ROLES = new Set(["generic", "none", "presentation", "group", "section"]);

/** Static-text roles whose long lines are truncated in "compact" mode. */
const STATIC_TEXT_ROLES = new Set(["text", "statictext", "paragraph"]);

/** Ancestor roles whose subtree is never truncated (headings, alerts/status). */
const NO_TRUNCATE_ANCESTOR_ROLES = new Set(["heading", "alert", "status"]);

/** Static-text lines longer than this are truncated in "compact" mode. */
const MAX_STATIC_TEXT_CHARS = 200;
/** The pass-2 (tight) static-text limit, used only when fitting to maxBytes. */
const TIGHT_MAX_STATIC_TEXT_CHARS = 80;
/** ASCII truncation marker (the repo bans non-Latin characters). */
const TRUNCATED_SUFFIX = "...";
/** Marker line emitted when maxDepth clips a node's children. */
const DEPTH_CLIPPED_MARKER = "- ... [truncated]";
/**
 * Pass-2 option-list collapsing: a listbox/combobox with more option
 * children than this keeps the first OPTION_LIST_KEEP and replaces the rest
 * with an explicit marker line.
 */
const OPTION_LIST_KEEP = 20;
/**
 * The pass-3 footer marker template (N = omitted line count). 0.9.16: the
 * marker carries a short actionable hint so the agent knows how to recover
 * the omitted tail instead of guessing. The worst-case reserve in
 * truncateToBudget derives from this same template (worst-case digit count),
 * so the UTF-8 budget reservation stays exact when the wording changes.
 */
const budgetTruncatedMarker = (omitted: number | string): string =>
  `- ... [truncated: ${omitted} lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]`;
/** The pass-2 option-collapse marker template (N = omitted option count). */
const optionsOmittedMarker = (omitted: number): string =>
  `- ... [${omitted} options omitted to fit budget]`;

/** UTF-8 byte length of a string — the measure the wire codec enforces. */
function utf8Bytes(s: string): number {
  return Buffer.byteLength(s, "utf8");
}

interface SnapshotNode {
  /** Leading spaces of the original line. */
  indent: number;
  /**
   * The RAW original line (indent included) - a shared reference, never
   * copied during parsing. The indent-stripped content is materialized
   * lazily via nodeContent() only for nodes that are actually emitted.
   */
  line: string;
  /** null when the line does not parse as `- <role> ...` (fail-safe raw). */
  role: string | null;
  /** Raw inner content of the quoted accessible name, when present. */
  name: string | null;
  /** Raw metadata marker contents, e.g. "ref=e5", "cursor=pointer". */
  markers: string[];
  hasRef: boolean;
  /** True when the line carries a [cursor=pointer] marker. */
  hasCursorPointer: boolean;
  isModal: boolean;
  /** "colon" = bare trailing ':' (children follow); "value" = ': value'. */
  suffix: "none" | "colon" | "value";
  children: SnapshotNode[];
}

/** An output node; `actionable` = the subtree contains an actionable node. */
interface OutNode {
  indent: number;
  content: string;
  children: OutNode[];
  actionable: boolean;
  /**
   * Budget-truncation protection (0.9.15): ref-carrying iframe subtrees and
   * [modal] dialog subtrees are always kept by the pass-3 truncation, even
   * past the budget. Optional so the many plain constructions stay terse.
   */
  protected?: boolean;
}

function leadingSpaces(line: string): number {
  let n = 0;
  while (n < line.length && line[n] === " ") n++;
  return n;
}

/** The indent-stripped line content, materialized on demand (emission only). */
function nodeContent(node: SnapshotNode): string {
  return node.indent === 0 ? node.line : node.line.slice(node.indent);
}

function skipWhitespace(s: string, pos: number): number {
  while (pos < s.length && (s[pos] === " " || s[pos] === "\t")) pos++;
  return pos;
}

/**
 * Parse a double-quoted string starting at `pos` (the opening '"'). Handles
 * \\" and \\\\ escapes. Returns the position just past the closing quote, or
 * -1 if unterminated.
 */
function parseQuotedString(s: string, pos: number): number {
  pos++;
  while (pos < s.length) {
    const ch = s[pos];
    if (ch === "\\") {
      pos += 2;
      continue;
    }
    if (ch === '"') return pos + 1;
    pos++;
  }
  return -1;
}

/** Shared immutable empty markers list (nodes without markers share it). */
const NO_MARKERS: string[] = Object.freeze([]) as unknown as string[];
/** Shared immutable empty children list (allocated on first child push). */
const NO_CHILDREN: SnapshotNode[] = Object.freeze([]) as unknown as SnapshotNode[];
/** No role needs its accessible-name content materialized. */
const NO_NAME_CONTENT_ROLES: ReadonlySet<string> = new Set();

/** A raw (unparseable) node: preserved verbatim, never truncated. */
function rawNode(indent: number, line: string): SnapshotNode {
  return {
    indent,
    line,
    role: null,
    name: null,
    markers: NO_MARKERS,
    hasRef: false,
    hasCursorPointer: false,
    isModal: false,
    suffix: "none",
    children: NO_CHILDREN,
  };
}

/**
 * Parse one snapshot line into a node. Exact and allocation-light: native
 * startsWith/indexOf/charCodeAt scanning instead of regex or per-char loops
 * (both measured several times slower on 1 MiB snapshots), and no eager
 * substring copies (the raw line reference is stored; content is materialized
 * lazily via nodeContent() only for emitted nodes). The accessible-name
 * CONTENT is sliced only for roles in `nameContentRoles` (the modes that
 * reconstruct truncated lines); other roles keep presence only ("" when a
 * quoted name exists, null when absent) - presence is all the keep/collapse
 * rules read. Fail-safe: a line that does not match the
 * `- <role> ["name"] [marker]* [: value|:]` grammar (unterminated quote or
 * bracket, unknown shape) becomes a raw node (role null) that is preserved
 * verbatim and never truncated.
 */
function parseLine(
  indent: number,
  line: string,
  nameContentRoles: ReadonlySet<string>,
): SnapshotNode {
  // Role: "- " followed by lowercase letters (the aria snapshot grammar).
  if (!line.startsWith("- ", indent)) return rawNode(indent, line);
  let pos = indent + 2;
  const roleStart = pos;
  while (pos < line.length) {
    const code = line.charCodeAt(pos);
    if (code < 97 || code > 122) break;
    pos++;
  }
  if (pos === roleStart) return rawNode(indent, line);
  const role = line.slice(roleStart, pos);
  pos = skipWhitespace(line, pos);

  // Optional quoted accessible name. The closing quote is the first quote
  // preceded by an EVEN backslash run (odd = escaped quote, name continues).
  let name: string | null = null;
  if (line[pos] === '"') {
    let q = line.indexOf('"', pos + 1);
    while (q !== -1) {
      let backslashes = 0;
      for (let i = q - 1; i > pos && line[i] === "\\"; i--) backslashes++;
      if (backslashes % 2 === 0) break;
      q = line.indexOf('"', q + 1);
    }
    if (q === -1) return rawNode(indent, line); // unterminated quote
    name = nameContentRoles.has(role) ? line.slice(pos + 1, q) : "";
    pos = skipWhitespace(line, q + 1);
  }

  // Metadata markers, e.g. [ref=e5] [cursor=pointer].
  let markers: string[] = NO_MARKERS;
  let hasRef = false;
  let hasCursorPointer = false;
  let isModal = false;
  while (pos < line.length && line[pos] === "[") {
    const markerEnd = line.indexOf("]", pos);
    if (markerEnd === -1) return rawNode(indent, line); // unterminated marker
    if (markers === NO_MARKERS) markers = [];
    const marker = line.slice(pos + 1, markerEnd);
    markers.push(marker);
    if (marker.startsWith("ref=")) hasRef = true;
    else if (marker === "cursor=pointer") hasCursorPointer = true;
    else if (marker === "modal" || marker.startsWith("modal=")) isModal = true;
    pos = skipWhitespace(line, markerEnd + 1);
  }

  // Suffix: bare trailing ':' (children follow) or ': value'.
  let suffix: "none" | "colon" | "value" = "none";
  if (line[pos] === ":") {
    if (pos + 1 >= line.length) suffix = "colon";
    else if (line[pos + 1] === " ") suffix = "value";
  }

  return {
    indent,
    line,
    role,
    name,
    markers,
    hasRef,
    hasCursorPointer,
    isModal,
    suffix,
    children: NO_CHILDREN,
  };
}

/**
 * Parse the 2-space-indented aria snapshot into a forest of nodes.
 * `nameContentRoles` lists the roles whose accessible-name CONTENT is
 * materialized (only the modes that reconstruct truncated static-text lines
 * need it); every other role keeps name presence only.
 */
function parseSnapshot(snapshot: string, nameContentRoles: ReadonlySet<string>): SnapshotNode[] {
  const roots: SnapshotNode[] = [];
  const stack: SnapshotNode[] = [];
  for (const rawLine of snapshot.split("\n")) {
    const indent = leadingSpaces(rawLine);
    if (indent === rawLine.length) continue; // blank or whitespace-only line
    const node = parseLine(indent, rawLine, nameContentRoles);
    while (stack.length > 0 && (stack[stack.length - 1]?.indent ?? 0) >= indent) stack.pop();
    const parent = stack[stack.length - 1];
    if (parent === undefined) roots.push(node);
    else {
      if (parent.children === NO_CHILDREN) parent.children = [];
      parent.children.push(node);
    }
    stack.push(node);
  }
  return roots;
}

/** A node is actionable when it has an interactive role, or carries
 *  [cursor=pointer] TOGETHER WITH [ref] (Playwright ai-mode clickable custom
 *  controls). A bare [ref] does NOT make a node actionable: captures mark
 *  every node with a ref, so ref-carrying static text and wrappers must still
 *  be droppable in "interactive" mode. */
function isActionable(node: SnapshotNode): boolean {
  if (node.role !== null && INTERACTIVE_ROLES.has(node.role)) return true;
  return node.hasCursorPointer && node.hasRef;
}

function subtreeHasActionable(node: SnapshotNode): boolean {
  if (isActionable(node)) return true;
  return node.children.some(subtreeHasActionable);
}

function subtreeHasRef(node: SnapshotNode): boolean {
  if (node.hasRef) return true;
  return node.children.some(subtreeHasRef);
}

/**
 * Shift a privately-owned output subtree in place (the tree is built fresh
 * per compactSnapshot call, so mutation is safe and allocation-free).
 */
function shiftSubtree(node: OutNode, delta: number): OutNode {
  node.indent += delta;
  for (const child of node.children) shiftSubtree(child, delta);
  return node;
}

function shiftAll(nodes: OutNode[], delta: number): OutNode[] {
  for (const node of nodes) shiftSubtree(node, delta);
  return nodes;
}

/**
 * Emit a subtree VERBATIM (original relative indents, delta-shifted so the
 * root sits at emitIndent). Used for ref-carrying iframe subtrees - challenge
 * widgets must stay byte-stable in compact and interactive mode.
 */
function verbatimSubtree(node: SnapshotNode, emitIndent: number): OutNode {
  const delta = emitIndent - node.indent;
  const build = (n: SnapshotNode): OutNode => ({
    indent: n.indent + delta,
    content: nodeContent(n),
    children: n.children.map(build),
    actionable: subtreeHasActionable(n),
    // Challenge safety extends to budget truncation: the whole verbatim
    // iframe subtree is always kept by the pass-3 truncation.
    protected: true,
  });
  return build(node);
}

/** Mark a subtree as budget-truncation protected (the [modal] scope root). */
function markProtected(node: OutNode): void {
  node.protected = true;
  for (const child of node.children) markProtected(child);
}

/**
 * The topmost [modal] dialog/alertdialog: the LAST one in document order
 * (pre-order), matching DOM paint order for stacked overlays. Only an
 * explicitly reflected [modal] marker scopes - non-modal dialogs never hide
 * the rest of the page.
 */
function findModalScope(roots: SnapshotNode[]): SnapshotNode | null {
  let found: SnapshotNode | null = null;
  const walk = (node: SnapshotNode): void => {
    if ((node.role === "dialog" || node.role === "alertdialog") && node.isModal) found = node;
    for (const child of node.children) walk(child);
  };
  for (const root of roots) walk(root);
  return found;
}

/**
 * Truncate a long static-text line in "compact" mode, reconstructing the line
 * from its parsed parts so the output stays well-formed. Best-effort and
 * fail-safe: lines without a truncatable part, unparseable lines, and lines
 * inside heading/alert/status subtrees are returned unchanged. Metadata
 * markers (including [ref=eN]) are re-emitted verbatim, so a truncated line
 * keeps its ref exactly. The cut never splits a backslash escape in half.
 */
function truncateStaticText(node: SnapshotNode, noTruncate: boolean, limit: number): string {
  const content = nodeContent(node);
  if (noTruncate || content.length <= limit) return content;
  if (node.role === null || !STATIC_TEXT_ROLES.has(node.role)) return content;

  const markersText = node.markers.map((m) => ` [${m}]`).join("");
  // The value portion: everything after the ': ' delimiter that follows the
  // metadata portion (recomputed robustly from the raw line).
  let value: string | null = null;
  if (node.suffix === "value") {
    const colonPos = findValueColon(content);
    if (colonPos !== -1) value = content.slice(colonPos + 2);
  }

  const excess = content.length - limit + TRUNCATED_SUFFIX.length;
  const nameLen = node.name?.length ?? 0;
  const valueLen = value?.length ?? 0;

  if (node.name !== null && nameLen >= valueLen && nameLen > 0) {
    const keep = Math.max(0, nameLen - excess);
    let cut = keep;
    if (cut > 0 && node.name[cut - 1] === "\\") cut--; // never split an escape
    const truncated = node.name.slice(0, cut) + TRUNCATED_SUFFIX;
    const head = `- ${node.role} "`;
    const tail = `"${markersText}${node.suffix === "colon" ? ":" : ""}`;
    return head + truncated + tail + (value !== null ? `: ${value}` : "");
  }
  if (value !== null && valueLen > 0) {
    const keep = Math.max(0, valueLen - excess);
    const head = content.slice(0, content.length - valueLen);
    return head + value.slice(0, keep) + TRUNCATED_SUFFIX;
  }
  return content;
}

/** Position of the ': ' value delimiter (after name and markers), or -1. */
function findValueColon(content: string): number {
  const roleMatch = /^- ([a-z]+)/.exec(content);
  if (roleMatch === null) return -1;
  let pos = skipWhitespace(content, roleMatch[0].length);
  if (content[pos] === '"') {
    const afterQuote = parseQuotedString(content, pos);
    if (afterQuote === -1) return -1;
    pos = skipWhitespace(content, afterQuote);
  }
  while (pos < content.length && content[pos] === "[") {
    const markerEnd = content.indexOf("]", pos);
    if (markerEnd === -1) return -1;
    pos = skipWhitespace(content, markerEnd + 1);
  }
  return content[pos] === ":" && content[pos + 1] === " " ? pos : -1;
}

interface CompactCtx {
  /** Inside a heading/alert/status subtree - never truncate. */
  noTruncate: boolean;
  /** Pass-2 (tight) fitting: shorter static text, collapsed option lists. */
  tight: boolean;
}

/**
 * Pass-2 option-list collapsing state for one listbox/combobox node: keeps
 * the first OPTION_LIST_KEEP option children, drops the rest and emits an
 * explicit marker so the agent knows the list was shortened.
 */
interface OptionCollapse {
  active: boolean;
  kept: number;
  omitted: number;
}

function optionCollapseFor(node: SnapshotNode, tight: boolean): OptionCollapse {
  const active =
    tight &&
    (node.role === "listbox" || node.role === "combobox") &&
    node.children.filter((c) => c.role === "option").length > OPTION_LIST_KEEP;
  return { active, kept: 0, omitted: 0 };
}

/** The marker OutNode replacing collapsed option children. */
function optionsOmittedNode(emitIndent: number, omitted: number): OutNode {
  return {
    indent: emitIndent,
    content: optionsOmittedMarker(omitted),
    children: [],
    actionable: false,
  };
}

/**
 * "compact" transform. Returns the output nodes replacing `node` (usually one;
 * a collapsed wrapper returns its promoted child). Empty structural wrappers
 * are pruned; unnamed wrappers with exactly one kept child collapse into that
 * child when they carry no state markers (a bare [ref=eN] rides along and
 * drops with the wrapper line, exactly like the plan's chain example - real
 * captures mark every node with a ref, so a ref carve-out would make chain
 * collapsing inert on live pages). */
function processCompact(
  node: SnapshotNode,
  emitIndent: number,
  ctx: CompactCtx,
  forceKeep = false,
): OutNode[] {
  // Challenge safety: ref-carrying iframe subtrees stay verbatim.
  if (node.role === "iframe" && subtreeHasRef(node)) {
    return [verbatimSubtree(node, emitIndent)];
  }
  const childCtx: CompactCtx = {
    noTruncate: ctx.noTruncate || (node.role !== null && NO_TRUNCATE_ANCESTOR_ROLES.has(node.role)),
    tight: ctx.tight,
  };
  const collapse = optionCollapseFor(node, ctx.tight);
  const keptChildren: OutNode[] = [];
  let anyChildActionable = false;
  for (const child of node.children) {
    if (collapse.active && child.role === "option") {
      collapse.kept++;
      if (collapse.kept > OPTION_LIST_KEEP) {
        collapse.omitted++;
        continue;
      }
    }
    for (const e of processCompact(child, emitIndent + 2, childCtx)) {
      keptChildren.push(e);
      if (e.actionable) anyChildActionable = true;
    }
  }
  if (collapse.omitted > 0) {
    keptChildren.push(optionsOmittedNode(emitIndent + 2, collapse.omitted));
  }
  const selfActionable = isActionable(node);

  let keep: boolean;
  if (forceKeep || selfActionable) keep = true;
  else if (node.role !== null && COMPACT_CONTEXT_ROLES.has(node.role)) {
    keep = node.name !== null || keptChildren.length > 0;
  } else if (node.role !== null && STRUCTURAL_WRAPPER_ROLES.has(node.role)) {
    // "unnamed section" per the plan: a NAMED empty section is content and stays.
    keep = keptChildren.length > 0 || (node.role === "section" && node.name !== null);
  } else {
    // Static text, headings, images, raw lines: compact preserves content.
    keep = true;
  }
  if (!keep) return [];

  // Single-child chain collapsing: generic > generic > button "Save" [ref=e5]
  // collapses to button "Save" [ref=e5]. A wrapper may carry ref markers
  // (real captures mark every node); any OTHER marker ([expanded], [active],
  // [cursor=pointer], ...) is state and blocks collapsing.
  if (
    node.role !== null &&
    STRUCTURAL_WRAPPER_ROLES.has(node.role) &&
    node.name === null &&
    node.markers.every((m) => m.startsWith("ref=")) &&
    node.suffix !== "value" &&
    keptChildren.length === 1
  ) {
    return shiftAll(keptChildren, -2);
  }

  return [
    {
      indent: emitIndent,
      content: truncateStaticText(
        node,
        ctx.noTruncate,
        ctx.tight ? TIGHT_MAX_STATIC_TEXT_CHARS : MAX_STATIC_TEXT_CHARS,
      ),
      children: keptChildren,
      actionable: selfActionable || anyChildActionable,
    },
  ];
}

/**
 * "interactive" transform. Keeps actionable nodes, NAMED context containers
 * with a kept actionable descendant, and (fail-safe) raw lines whose parent is
 * kept. Everything else is dropped and its kept children are PROMOTED
 * (flattened indentation). Returns the output nodes replacing `node`.
 */
function processInteractive(
  node: SnapshotNode,
  emitIndent: number,
  parentKept: boolean,
  tight: boolean,
  forceKeep = false,
): OutNode[] {
  if (node.role === "iframe" && subtreeHasRef(node)) {
    return [verbatimSubtree(node, emitIndent)];
  }
  const collapse = optionCollapseFor(node, tight);
  const keptChildren: OutNode[] = [];
  const rawChildren: SnapshotNode[] = [];
  let childActionable = false;
  for (const child of node.children) {
    if (child.role === null) {
      rawChildren.push(child);
      continue;
    }
    if (collapse.active && child.role === "option") {
      collapse.kept++;
      if (collapse.kept > OPTION_LIST_KEEP) {
        collapse.omitted++;
        continue;
      }
    }
    const emitted = processInteractive(child, emitIndent + 2, false, tight);
    for (const e of emitted) {
      keptChildren.push(e);
      if (e.actionable) childActionable = true;
    }
  }
  if (collapse.omitted > 0) {
    keptChildren.push(optionsOmittedNode(emitIndent + 2, collapse.omitted));
  }
  // Raw lines can hide actionable descendants - count them for the container
  // rule; they surface through promotion when this node is dropped.
  for (const raw of rawChildren) {
    if (subtreeHasActionable(raw)) childActionable = true;
  }

  const selfActionable = isActionable(node);
  const namedContext =
    node.role !== null &&
    INTERACTIVE_CONTEXT_ROLES.has(node.role) &&
    node.name !== null &&
    childActionable;
  const keep = forceKeep || selfActionable || namedContext || (node.role === null && parentKept);

  if (keep) {
    const children = keptChildren;
    let anyActionable = childActionable;
    for (const raw of rawChildren) {
      for (const e of processInteractive(raw, emitIndent + 2, true, tight)) {
        children.push(e);
        if (e.actionable) anyActionable = true;
      }
    }
    return [
      {
        indent: emitIndent,
        content: nodeContent(node),
        children,
        actionable: selfActionable || anyActionable,
      },
    ];
  }
  // Dropped: promote the kept children (flatten indentation). Raw children are
  // dropped unless they carry actionable descendants, which surface here.
  const promoted = keptChildren;
  for (const raw of rawChildren) {
    for (const e of processInteractive(raw, emitIndent + 2, false, tight)) promoted.push(e);
  }
  return shiftAll(promoted, -2);
}

/** Verbatim output nodes for "full" mode (original indents preserved). */
function toOutVerbatim(node: SnapshotNode): OutNode {
  return {
    indent: node.indent,
    content: nodeContent(node),
    children: node.children.map(toOutVerbatim),
    actionable: subtreeHasActionable(node),
  };
}

/** Depth pruning post-pass: clip children at maxDepth, emit a marker line. */
function applyMaxDepth(nodes: OutNode[], maxDepth: number): OutNode[] {
  const walk = (node: OutNode, depth: number): OutNode => {
    if (depth >= maxDepth && node.children.length > 0) {
      return {
        indent: node.indent,
        content: node.content,
        children: [
          {
            indent: node.indent + 2,
            content: DEPTH_CLIPPED_MARKER,
            children: [],
            actionable: false,
          },
        ],
        actionable: node.actionable,
        protected: node.protected,
      };
    }
    return {
      indent: node.indent,
      content: node.content,
      children: node.children.map((c) => walk(c, depth + 1)),
      actionable: node.actionable,
      protected: node.protected,
    };
  };
  return nodes.map((n) => walk(n, 1));
}

function serialize(nodes: OutNode[]): string {
  const lines: string[] = [];
  const walk = (node: OutNode): void => {
    lines.push(" ".repeat(node.indent) + node.content);
    for (const child of node.children) walk(child);
  };
  for (const node of nodes) walk(node);
  return lines.join("\n");
}

/** One flattened output line with its JSON-escaped byte cost. */
interface BudgetLine {
  /** The full line text (indent included). */
  text: string;
  /**
   * UTF-8 bytes of the line's JSON-escaped content (without the surrounding
   * quotes). JSON string escaping is character-by-character, so the escaped
   * length of a joined output is the sum of the per-line costs plus 2 bytes
   * per `\n` separator plus the 2 surrounding quotes — exact, no re-measure.
   */
  cost: number;
  /** Inside a ref-carrying iframe or [modal] subtree — always kept. */
  protected: boolean;
}

/** Flatten an output forest to document-order lines with protection flags. */
function flattenLines(nodes: OutNode[]): BudgetLine[] {
  const lines: BudgetLine[] = [];
  const walk = (node: OutNode, inherited: boolean): void => {
    const prot = inherited || node.protected === true;
    const text = " ".repeat(node.indent) + node.content;
    lines.push({ text, cost: utf8Bytes(JSON.stringify(text)) - 2, protected: prot });
    for (const child of node.children) walk(child, prot);
  };
  for (const node of nodes) walk(node, false);
  return lines;
}

/**
 * Pass-3 budget truncation (0.9.15): keep the output top-down while it fits
 * the JSON byte budget; once a non-protected line no longer fits, the tail
 * is omitted (counted) but ref-carrying iframe and [modal] subtrees are
 * STILL kept wherever they sit (a Turnstile widget at the bottom of the page
 * survives). Lines are dropped whole — a ref token is never cut. When
 * anything was omitted, a footer marker `- ... [truncated: N lines omitted
 * to fit budget; use browser_snapshot(mode="interactive") or maxDepth to
 * narrow]` is appended (0.9.16: the actionable hint tells the agent how to
 * recover the omitted tail). If the protected lines alone exceed the
 * budget the result still exceeds it — the caller's hard guard then refuses
 * with snapshot_too_large (fail-safe, never a silent overflow).
 */
function truncateToBudget(nodes: OutNode[], maxBytes: number): { text: string; omitted: number } {
  const lines = flattenLines(nodes);
  const budget = Math.max(0, maxBytes);
  // Reserve the footer marker up front, sized with the worst-case digit
  // count (omitted <= lines.length), plus its newline separator. The reserve
  // derives from the same template as the emitted marker, so the actual
  // marker is never larger than the reserve and the output stays in budget.
  const worstDigits = String(lines.length).length;
  const worstMarker = budgetTruncatedMarker("9".repeat(worstDigits));
  const markerReserve = utf8Bytes(JSON.stringify(worstMarker)) - 2 + 2;
  // Suffix reserve of protected-line costs (each with a conservative +2
  // separator): protected lines are ALWAYS kept, so the non-protected prefix
  // must leave room for them wherever they sit in the document — a
  // Turnstile iframe at the very bottom still survives inside the budget.
  const protectedSuffix = new Array<number>(lines.length + 1).fill(0);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i];
    if (line === undefined) continue;
    protectedSuffix[i] = (protectedSuffix[i + 1] ?? 0) + (line.protected ? line.cost + 2 : 0);
  }

  const kept: string[] = [];
  let omitted = 0;
  let total = 2; // the JSON surrounding quotes
  let tailMode = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line === undefined) continue;
    const sep = kept.length > 0 ? 2 : 0;
    if (line.protected) {
      kept.push(line.text);
      total += sep + line.cost;
      continue;
    }
    const fits =
      !tailMode &&
      total + sep + line.cost + markerReserve + (protectedSuffix[i + 1] ?? 0) <= budget;
    if (fits) {
      kept.push(line.text);
      total += sep + line.cost;
    } else {
      tailMode = true;
      omitted++;
    }
  }
  if (omitted === 0) {
    // Everything was protected (e.g. one giant challenge iframe): return it
    // whole and let the caller's hard guard refuse if it exceeds the budget.
    return { text: lines.map((l) => l.text).join("\n"), omitted: 0 };
  }
  kept.push(budgetTruncatedMarker(omitted));
  return { text: kept.join("\n"), omitted };
}

/**
 * Compact a REDACTED aria snapshot per the requested mode. Pure and total:
 * malformed input is preserved fail-safe, never echoed into errors.
 *
 * - mode "full" without maxDepth returns the input byte-identical.
 * - mode "interactive" on a page with zero interactive elements returns "".
 * - with `maxBytes` set, "compact"/"interactive" fit the output to the budget
 *   (pass 2 tighter, pass 3 top-down truncation with a footer marker);
 *   "full" ignores maxBytes and stays verbatim.
 */
export function compactSnapshot(snapshot: string, options: CompactSnapshotOptions = {}): string {
  // 0.9.21: "diff" is resolved by the caller (session-service snapshotCycle)
  // against the per-session baseline BEFORE compaction — compactSnapshot
  // never receives it on the real path. Defense in depth: a direct "diff"
  // degenerates to "compact" (the diff mode's own fallback) rather than
  // falling into the interactive transform.
  const mode = options.mode === "diff" ? "compact" : (options.mode ?? "full");
  const maxDepth = options.maxDepth;
  if (mode === "full" && maxDepth === undefined) return snapshot;

  // Name CONTENT is only read when reconstructing truncated static-text
  // lines (compact mode); full and interactive read presence at most.
  const nameContentRoles: ReadonlySet<string> =
    mode === "compact" ? STATIC_TEXT_ROLES : NO_NAME_CONTENT_ROLES;
  const roots = parseSnapshot(snapshot, nameContentRoles);
  let scoped = roots;
  let scopeRoot: SnapshotNode | null = null;
  /** Ref-carrying iframes OUTSIDE the modal scope (challenge safety). */
  const scopedIframes: SnapshotNode[] = [];
  if (mode !== "full") {
    const modal = findModalScope(roots);
    if (modal !== null) {
      // Challenge safety (plan section 3.5): iframe subtrees carrying refs
      // are NEVER pruned in compact/interactive mode - even under modal
      // scoping, a Turnstile-style widget outside the dialog stays
      // addressable. They are emitted verbatim at the top level after the
      // modal subtree.
      const collect = (node: SnapshotNode, insideModal: boolean): void => {
        const inModal = insideModal || node === modal;
        if (!inModal && node.role === "iframe" && subtreeHasRef(node)) {
          scopedIframes.push(node);
          return; // emitted verbatim - no need to descend
        }
        for (const child of node.children) collect(child, inModal);
      };
      for (const root of roots) collect(root, false);
      scoped = [modal, ...scopedIframes];
      scopeRoot = modal;
    }
  }

  const emitIndentOf = (node: SnapshotNode): number =>
    node === scopeRoot || scopedIframes.includes(node) ? 0 : node.indent;

  // "interactive": a settled page with zero interactive elements compacts
  // to "" - callers fall back to compact/full to read static content.
  if (mode === "interactive" && !roots.some(subtreeHasActionable)) return "";

  /** One transform pass; `tight` selects the pass-2 (budget fitting) rules. */
  const transform = (tight: boolean): OutNode[] => {
    let out: OutNode[];
    if (mode === "full") {
      out = scoped.map(toOutVerbatim);
    } else if (mode === "compact") {
      out = scoped.flatMap((node) => {
        const emitted = processCompact(
          node,
          emitIndentOf(node),
          { noTruncate: false, tight },
          node === scopeRoot,
        );
        // The [modal] scope root subtree is always kept by pass 3.
        if (node === scopeRoot) for (const e of emitted) markProtected(e);
        return emitted;
      });
    } else {
      out = scoped.flatMap((node) => {
        const emitted = processInteractive(
          node,
          emitIndentOf(node),
          false,
          tight,
          node === scopeRoot,
        );
        if (node === scopeRoot) for (const e of emitted) markProtected(e);
        return emitted;
      });
    }
    if (maxDepth !== undefined) out = applyMaxDepth(out, maxDepth);
    return out;
  };

  const maxBytes = options.maxBytes;
  if (maxBytes === undefined || mode === "full") {
    // "full" stays strict/verbatim: the caller enforces the budget and
    // answers snapshot_too_large when the output exceeds it.
    return serialize(transform(false));
  }

  // Budget-aware fitting (0.9.15): pass 1 normal, pass 2 tighter, pass 3
  // top-down truncation with a footer marker.
  const measure = (nodes: OutNode[]): number => utf8Bytes(JSON.stringify(serialize(nodes)));
  let out = transform(false);
  const compactBytes = measure(out);
  let omittedLines = 0;
  let finalText: string | null = null;
  if (compactBytes > maxBytes) {
    const tight = transform(true);
    if (measure(tight) <= maxBytes) {
      out = tight;
    } else {
      const truncated = truncateToBudget(tight, maxBytes);
      finalText = truncated.text;
      omittedLines = truncated.omitted;
    }
  }
  if (options.report !== undefined) {
    options.report.compactBytes = compactBytes;
    options.report.finalBytes =
      finalText !== null ? utf8Bytes(JSON.stringify(finalText)) : measure(out);
    options.report.omittedLines = omittedLines;
    options.report.fitted = compactBytes > maxBytes;
  }
  return finalText ?? serialize(out);
}
