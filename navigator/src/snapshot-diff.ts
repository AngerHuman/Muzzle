/**
 * Pure line-oriented diff between two REDACTED aria snapshots (0.9.21
 * "snapshot diff" mode), used to answer "what changed since the previous
 * snapshot" without resending the whole tree.
 *
 * The inputs come from the same redaction pipeline that feeds
 * `compactSnapshot()` - every security gate (editable-content clear/scan,
 * reveal scan, value redaction, the string-level injected-password
 * backstop) has already run on the FULL tree before this module is invoked.
 * The module is dependency-free (no imports at all) and purely in-memory:
 *
 * - it compares the EXACT lines, [ref=eN] markers included - refs are never
 *   stripped or normalized, so a line whose ref changed is a remove+add
 *   pair and the NEW ref is always emitted verbatim (added lines carry the
 *   current refs, so every emitted ref stays actionable through
 *   browser_act / browser_fill_secret);
 * - removed lines are NEVER emitted verbatim - a removed run collapses to a
 *   single `- ... [N lines removed]` marker that carries no ref, so an
 *   agent can never act on a stale ref from the baseline;
 * - unchanged runs of 3+ lines collapse to `- ... [N unchanged lines]`;
 *   runs of 1-2 lines stay verbatim as local context;
 * - it is total and CPU-bounded: the Myers O(ND) search aborts into
 *   { kind: "too_different" } (no text) when it would exceed the work
 *   budget (MAX_D search depth or MAX_VISITS cell visits), and the caller
 *   falls back to the compact snapshot in that case.
 *
 * Output format for kind "changed" (lines joined with "\n", no trailing
 * newline added):
 *   line 1:  # snapshot diff (vs previous; unchanged sections collapsed)
 *   then the diff hunks in document order (markers and verbatim lines as
 *   described above). Byte-identical inputs short-circuit to kind
 *   "identical" with the no-changes header and never reach the diff engine.
 */

export type SnapshotDiffKind = "identical" | "changed" | "too_different";

export interface SnapshotDiffResult {
  kind: SnapshotDiffKind;
  /** Present for "identical" and "changed"; absent for "too_different". */
  text?: string;
}

/** The kind-"identical" body: byte-identical inputs, no diff engine run. */
const IDENTICAL_TEXT = "# snapshot diff: no changes since previous snapshot";
/** First line of every kind-"changed" diff text. */
const CHANGED_HEADER = "# snapshot diff (vs previous; unchanged sections collapsed)";

/** Myers search-depth cap: a diff needing more edit steps than this aborts. */
const MAX_D = 2000;
/**
 * Total cell-visit budget for the Myers search (one visit per k iteration
 * and per snake step). Counting snake steps keeps the CPU bound meaningful
 * on large inputs, where snake following dominates the k iterations.
 */
const MAX_VISITS = 8_000_000;
/** Unchanged runs of at least this many lines collapse to one marker line. */
const COLLAPSE_THRESHOLD = 3;

/** One maximal same-kind run of the line diff. */
type RunKind = "equal" | "remove" | "add";

interface DiffRun {
  kind: RunKind;
  lines: string[];
}

/** One backtracking step, held in REVERSE document order (see myersMiddle). */
interface RevStep {
  kind: RunKind;
  /** The array the line is read from ("equal"/"remove" read a, "add" reads b). */
  source: string[];
  /** Absolute index of the line inside `source`. */
  index: number;
}

/**
 * Split a snapshot text into lines. "" maps to ZERO lines (not one empty
 * line) so an empty baseline produces a pure added run and an empty current
 * a pure removed run, per the module contract. splitLines is injective
 * (join("\\n") inverts it), so distinct texts never diff to all-equal runs.
 */
function splitLines(text: string): string[] {
  return text === "" ? [] : text.split("\n");
}

/**
 * Turn the reverse-order backtracking steps into maximal document-order
 * runs. Adjacent same-kind steps always carry consecutive source indices
 * (a snake or an edit run advances the index by exactly one per step), so
 * they merge into one run whose lines are materialized with a single slice.
 */
function materializeRuns(rev: RevStep[]): DiffRun[] {
  const runs: DiffRun[] = [];
  let i = rev.length - 1;
  while (i >= 0) {
    const head = rev[i];
    if (head === undefined) break;
    let low = i;
    while (low > 0) {
      const prev = rev[low - 1];
      const cur = rev[low];
      if (prev === undefined || cur === undefined) break;
      if (prev.kind !== cur.kind || prev.source !== cur.source || prev.index !== cur.index + 1) {
        break;
      }
      low--;
    }
    const count = i - low + 1;
    runs.push({ kind: head.kind, lines: head.source.slice(head.index, head.index + count) });
    i = low - 1;
  }
  return runs;
}

/**
 * Myers O(ND) greedy diff over the exact line strings of
 * a[aStart..aEnd) vs b[bStart..bEnd). Returns the middle diff as maximal
 * runs, or null when the search exceeds the work budget (MAX_D / MAX_VISITS).
 *
 * Invariants the indexing relies on (noUncheckedIndexedAccess is on):
 * - at depth d the forward pass only reads V entries on diagonals
 *   [-(d-1), d-1], all written at depth d-1 (v[offset + 1] = 0 seeds d = 0);
 * - backtracking at depth d only reads the stored V_{d-1} window on
 *   [-(d-1), d-1]. The `?? 0` fallbacks therefore never fire; they only
 *   satisfy the compiler.
 */
function myersMiddle(
  a: string[],
  aStart: number,
  aEnd: number,
  b: string[],
  bStart: number,
  bEnd: number,
): DiffRun[] | null {
  const n = aEnd - aStart;
  const m = bEnd - bStart;
  if (n === 0 && m === 0) return [];
  if (n === 0) return [{ kind: "add", lines: b.slice(bStart, bEnd) }];
  if (m === 0) return [{ kind: "remove", lines: a.slice(aStart, aEnd) }];

  const offset = MAX_D + 1;
  const v = new Int32Array(2 * MAX_D + 3);
  v[offset + 1] = 0;
  /** trace[d] = V_{d-1} restricted to diagonals [-d, d] (window index = k + d). */
  const trace: Int32Array[] = [];
  let visits = 0;
  let finalD = -1;

  search: for (let d = 0; d <= MAX_D; d++) {
    trace.push(v.slice(offset - d, offset + d + 1));
    for (let k = -d; k <= d; k += 2) {
      if (++visits > MAX_VISITS) return null;
      const ki = k + offset;
      let x: number;
      if (k === -d || (k !== d && (v[ki - 1] ?? 0) < (v[ki + 1] ?? 0))) {
        x = v[ki + 1] ?? 0; // down move: an added b line
      } else {
        x = (v[ki - 1] ?? 0) + 1; // right move: a removed a line
      }
      let y = x - k;
      while (x < n && y < m && a[aStart + x] === b[bStart + y]) {
        x++;
        y++;
        if (++visits > MAX_VISITS) return null;
      }
      v[ki] = x;
      if (x >= n && y >= m) {
        finalD = d;
        break search;
      }
    }
  }
  if (finalD < 0) return null; // depth cap exceeded

  // Backtrack from (n, m): each depth-d step undoes one edit move plus the
  // snake that followed it, emitting steps in reverse document order.
  const rev: RevStep[] = [];
  let x = n;
  let y = m;
  for (let d = finalD; d >= 1; d--) {
    const window = trace[d];
    if (window === undefined) return null; // invariant: always present
    const k = x - y;
    let prevK: number;
    if (k === -d || (k !== d && (window[k - 1 + d] ?? 0) < (window[k + 1 + d] ?? 0))) {
      prevK = k + 1;
    } else {
      prevK = k - 1;
    }
    const prevX = window[prevK + d] ?? 0;
    const prevY = prevX - prevK;
    while (x > prevX && y > prevY) {
      rev.push({ kind: "equal", source: a, index: aStart + x - 1 });
      x--;
      y--;
    }
    if (x === prevX) {
      // Down move: the b line at prevY was added.
      rev.push({ kind: "add", source: b, index: bStart + prevY });
      y = prevY;
    } else {
      // Right move: the a line at prevX was removed.
      rev.push({ kind: "remove", source: a, index: aStart + prevX });
      x = prevX;
    }
  }
  // The remaining head is the depth-0 snake from (0, 0).
  while (x > 0 && y > 0) {
    rev.push({ kind: "equal", source: a, index: aStart + x - 1 });
    x--;
    y--;
  }
  return materializeRuns(rev);
}

/** Merge adjacent same-kind runs (prefix/middle/suffix boundaries). */
function mergeRuns(runs: DiffRun[]): DiffRun[] {
  const merged: DiffRun[] = [];
  for (const run of runs) {
    if (run.lines.length === 0) continue;
    const last = merged[merged.length - 1];
    if (last !== undefined && last.kind === run.kind) {
      for (const line of run.lines) last.lines.push(line);
    } else {
      merged.push({ kind: run.kind, lines: [...run.lines] });
    }
  }
  return merged;
}

/**
 * Full line diff of a vs b as maximal runs, or null when over the work
 * budget. Common prefix/suffix lines are trimmed before the Myers search
 * (they are re-attached as equal runs afterwards) - standard practice that
 * keeps localized edits on large snapshots far inside the budget.
 */
function diffLineRuns(a: string[], b: string[]): DiffRun[] | null {
  const n = a.length;
  const m = b.length;
  let start = 0;
  while (start < n && start < m && a[start] === b[start]) start++;
  let endA = n;
  let endB = m;
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) {
    endA--;
    endB--;
  }
  const middle = myersMiddle(a, start, endA, b, start, endB);
  if (middle === null) return null;
  const runs: DiffRun[] = [];
  if (start > 0) runs.push({ kind: "equal", lines: a.slice(0, start) });
  for (const run of middle) runs.push(run);
  if (endA < n) runs.push({ kind: "equal", lines: a.slice(endA, n) });
  return mergeRuns(runs);
}

/**
 * Render the runs as the kind-"changed" text: header first, then the hunks
 * in document order. Removed runs collapse to a ref-less marker (never
 * verbatim, so a stale baseline ref can never leak into the output); added
 * runs and short unchanged runs stay verbatim; unchanged runs of
 * COLLAPSE_THRESHOLD or more lines collapse to one marker.
 */
function buildChangedText(runs: DiffRun[]): string {
  const out: string[] = [CHANGED_HEADER];
  for (const run of runs) {
    if (run.kind === "add") {
      for (const line of run.lines) out.push(line);
    } else if (run.kind === "remove") {
      const count = run.lines.length;
      out.push(count === 1 ? "- ... [1 line removed]" : `- ... [${count} lines removed]`);
    } else if (run.lines.length >= COLLAPSE_THRESHOLD) {
      out.push(`- ... [${run.lines.length} unchanged lines]`);
    } else {
      for (const line of run.lines) out.push(line);
    }
  }
  return out.join("\n");
}

/**
 * Diff two redacted aria snapshot texts line by line.
 *
 * - Byte-identical inputs -> { kind: "identical" } with the no-changes header.
 * - Otherwise a Myers line diff (exact lines, refs included) rendered per
 *   the module doc -> { kind: "changed", text }.
 * - When the search would exceed the CPU work budget -> { kind:
 *   "too_different" } with NO text; the caller falls back to the compact
 *   snapshot.
 */
export function diffSnapshotLines(baselineText: string, currentText: string): SnapshotDiffResult {
  if (baselineText === currentText) {
    return { kind: "identical", text: IDENTICAL_TEXT };
  }
  const runs = diffLineRuns(splitLines(baselineText), splitLines(currentText));
  if (runs === null) return { kind: "too_different" };
  // Defensive: distinct texts always yield a non-equal run (splitLines is
  // injective), but never emit a header-only "changed" diff.
  if (runs.every((run) => run.kind === "equal")) {
    return { kind: "identical", text: IDENTICAL_TEXT };
  }
  return { kind: "changed", text: buildChangedText(runs) };
}
