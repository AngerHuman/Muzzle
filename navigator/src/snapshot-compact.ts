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
 */
import type { BrowserSnapshotMode } from "@muzzle/protocol/browser-dto";

export interface CompactSnapshotOptions {
  /** Default "full". */
  mode?: BrowserSnapshotMode;
  /** Optional depth cap (top-level nodes are depth 1); clipped children are
   *  replaced by a `- ... [truncated]` marker line. */
  maxDepth?: number;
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
/** ASCII truncation marker (the repo bans non-Latin characters). */
const TRUNCATED_SUFFIX = "...";
/** Marker line emitted when maxDepth clips a node's children. */
const DEPTH_CLIPPED_MARKER = "- ... [truncated]";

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
  });
  return build(node);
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
function truncateStaticText(node: SnapshotNode, noTruncate: boolean): string {
  const content = nodeContent(node);
  if (noTruncate || content.length <= MAX_STATIC_TEXT_CHARS) return content;
  if (node.role === null || !STATIC_TEXT_ROLES.has(node.role)) return content;

  const markersText = node.markers.map((m) => ` [${m}]`).join("");
  // The value portion: everything after the ': ' delimiter that follows the
  // metadata portion (recomputed robustly from the raw line).
  let value: string | null = null;
  if (node.suffix === "value") {
    const colonPos = findValueColon(content);
    if (colonPos !== -1) value = content.slice(colonPos + 2);
  }

  const excess = content.length - MAX_STATIC_TEXT_CHARS + TRUNCATED_SUFFIX.length;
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
  };
  const keptChildren: OutNode[] = [];
  let anyChildActionable = false;
  for (const child of node.children) {
    for (const e of processCompact(child, emitIndent + 2, childCtx)) {
      keptChildren.push(e);
      if (e.actionable) anyChildActionable = true;
    }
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
      content: truncateStaticText(node, ctx.noTruncate),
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
  forceKeep = false,
): OutNode[] {
  if (node.role === "iframe" && subtreeHasRef(node)) {
    return [verbatimSubtree(node, emitIndent)];
  }
  const keptChildren: OutNode[] = [];
  const rawChildren: SnapshotNode[] = [];
  let childActionable = false;
  for (const child of node.children) {
    if (child.role === null) {
      rawChildren.push(child);
      continue;
    }
    const emitted = processInteractive(child, emitIndent + 2, false);
    for (const e of emitted) {
      keptChildren.push(e);
      if (e.actionable) childActionable = true;
    }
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
      for (const e of processInteractive(raw, emitIndent + 2, true)) {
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
    for (const e of processInteractive(raw, emitIndent + 2, false)) promoted.push(e);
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
      };
    }
    return {
      indent: node.indent,
      content: node.content,
      children: node.children.map((c) => walk(c, depth + 1)),
      actionable: node.actionable,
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

/**
 * Compact a REDACTED aria snapshot per the requested mode. Pure and total:
 * malformed input is preserved fail-safe, never echoed into errors.
 *
 * - mode "full" without maxDepth returns the input byte-identical.
 * - mode "interactive" on a page with zero interactive elements returns "".
 */
export function compactSnapshot(snapshot: string, options: CompactSnapshotOptions = {}): string {
  const mode = options.mode ?? "full";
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

  let out: OutNode[];
  if (mode === "full") {
    out = scoped.map(toOutVerbatim);
  } else if (mode === "compact") {
    out = scoped.flatMap((node) =>
      processCompact(node, emitIndentOf(node), { noTruncate: false }, node === scopeRoot),
    );
  } else {
    // "interactive": a settled page with zero interactive elements compacts
    // to "" - callers fall back to compact/full to read static content.
    if (!roots.some(subtreeHasActionable)) return "";
    out = scoped.flatMap((node) =>
      processInteractive(node, emitIndentOf(node), false, node === scopeRoot),
    );
  }

  if (maxDepth !== undefined) out = applyMaxDepth(out, maxDepth);
  return serialize(out);
}
