#!/usr/bin/env bun
/**
 * Deterministic benchmark for the 0.9.2 snapshot compaction engine
 * (navigator/src/snapshot-compact.ts) and the 0.9.21 snapshot diff
 * (navigator/src/snapshot-diff.ts). Runs the PURE transforms over
 * synthetic representative aria snapshots - no browser, no network, no
 * randomness - and prints the metrics recorded in
 * docs/benchmarks/compact-snapshot-0.9.2.md:
 *
 * - UTF-8 bytes and estimated tokens (ceil(chars / 4)) per mode
 * - byte/token reduction vs the "full" baseline
 * - compaction CPU time (p50/p95 over repeated runs)
 * - wire-cap pass against OP_RESULT_MAX_BYTES (256 KiB, the OpResult cap in
 *   packages/wire/src/messages/ops.ts - mirrored here because the navigator
 *   does not depend on @muzzle/wire)
 * - ref preservation: every [ref=...] of the full output must appear in the
 *   compacted outputs (0 ref-resolution regressions)
 * - snapshot diff (0.9.21): diff-vs-compact byte reduction on small-change
 *   steps, the identical-step short-circuit, diff CPU p95 on a ~256 KiB
 *   pair, ref safety (0 fabricated/stale refs in the diff text) and the
 *   >60%-change fallback ratio
 *
 * Usage: bun scripts/bench-compact-snapshot.ts
 *
 * Acceptance thresholds (plan section 4 + the 0.9.21 diff plan):
 * - compact:    >= 40% byte reduction on the content-heavy article
 * - interactive: >= 75% on the article, >= 50% on the table/dashboard
 * - CPU:        < 5 ms p95 on a 1 MiB snapshot
 * - refs:       0 regressions
 * - diff:       >= 60% byte reduction vs the compact output on small-change
 *               steps; the identical step returns kind "identical" with the
 *               no-changes header
 * - diff CPU:   < 5 ms p95 on a ~256 KiB pair
 * - diff refs:  0 fabricated/stale refs in the diff text
 * - diff fallback: a >60%-change pair measures diffBytes > 0.6 x compactBytes
 */
import { compactSnapshot } from "../navigator/src/snapshot-compact";
import { diffSnapshotLines } from "../navigator/src/snapshot-diff";

/** The OpResult wire cap (packages/wire/src/messages/ops.ts OP_RESULT_MAX_BYTES). */
const OP_RESULT_MAX_BYTES = 256 * 1024;

const utf8Bytes = (s: string): number => Buffer.byteLength(s, "utf8");
const estTokens = (s: string): number => Math.ceil(s.length / 4);

// ---------------------------------------------------------------------------
// Fixtures (deterministic synthetic aria snapshots)
// ---------------------------------------------------------------------------

/** 1. Login page (small baseline): heading, form, two inputs, submit. */
function loginFixture(): string {
  return [
    '- heading "POC login" [level=1]',
    "- form:",
    '  - textbox "Username" [ref=e1]',
    '  - textbox "Password" [ref=e2]',
    '  - button "Log in" [ref=e3]',
    '- link "Forgot password" [ref=e4]',
    "- contentinfo:",
    '  - text "(c) 2026 Example Corp"',
  ].join("\n");
}

/** 2. Content-heavy article (~500 nodes): headings, long paragraphs, nav. */
function articleFixture(): string {
  const lines: string[] = ['- heading "Understanding compact snapshots" [level=1]'];
  lines.push('- navigation "Docs":');
  for (let i = 1; i <= 12; i++) {
    lines.push(`  - link "Section ${i}" [ref=e${i}]`);
  }
  lines.push("- main:");
  let ref = 100;
  for (let section = 1; section <= 10; section++) {
    lines.push(`  - heading "Section ${section}" [level=2]`);
    lines.push("  - generic:");
    for (let p = 1; p <= 4; p++) {
      // Long static paragraphs (320-560 chars) - the truncation target.
      const sentence =
        `Paragraph ${section}.${p} explains how the aria tree is compacted ` +
        "while every interactive ref stays actionable and every security gate " +
        "keeps running on the full redacted tree before any node is pruned. ";
      const text = sentence.repeat(3).slice(0, 320 + ((section * 7 + p * 13) % 240));
      lines.push(`    - text "${text}"`);
    }
    lines.push("    - generic:");
    lines.push(`      - button "Action ${section}" [ref=e${ref++}]`);
    lines.push(`      - link "Read more ${section}" [ref=e${ref++}]`);
  }
  lines.push("- contentinfo:");
  for (let i = 1; i <= 8; i++) {
    lines.push(`  - link "Footer ${i}" [ref=e${ref++}]`);
  }
  return lines.join("\n");
}

/** 3. SaaS table/dashboard: filters, 50 rows x 3 duplicate actions, paging.
 *  Each row carries realistic static cell text (the interactive-mode drop
 *  target) plus the duplicate action buttons (the named-row context keeps
 *  them disambiguated). */
function dashboardFixture(): string {
  const lines: string[] = ['- heading "Users" [level=1]'];
  lines.push('- form "Filters":');
  lines.push('  - combobox "Status" [ref=e1]:');
  lines.push('    - option "Active"');
  lines.push('    - option "Invited"');
  lines.push('    - option "Suspended"');
  lines.push('  - textbox "Search" [ref=e2]');
  lines.push('  - button "Apply" [ref=e3]');
  lines.push('- table "Users":');
  let ref = 10;
  for (let row = 1; row <= 50; row++) {
    lines.push(`  - row "User ${row}":`);
    lines.push(`    - cell "user${row}@example.com"`);
    lines.push(`    - cell "User Number ${row}"`);
    lines.push(
      `    - cell "Role: ${row % 3 === 0 ? "Administrator" : row % 3 === 1 ? "Editor" : "Viewer"}"`,
    );
    lines.push(`    - cell "Status: ${row % 4 === 0 ? "Invited" : "Active"}"`);
    lines.push(`    - cell "Last active: 2026-01-${(row % 28) + 1} 09:30 UTC"`);
    lines.push(`    - button "Edit" [ref=e${ref++}]`);
    lines.push(`    - button "Delete" [ref=e${ref++}]`);
    lines.push(`    - button "View" [ref=e${ref++}]`);
  }
  lines.push('- navigation "Pagination":');
  for (let page = 1; page <= 5; page++) {
    lines.push(`  - link "Page ${page}" [ref=e${ref++}]`);
  }
  return lines.join("\n");
}

/** 4. Modal dialog + Turnstile-like iframe (challenge safety). */
function modalIframeFixture(): string {
  return [
    '- heading "Account" [level=1]',
    '- button "Open settings" [ref=e1]',
    '- text "Background page content that a modal must hide"',
    '- dialog "Confirm deletion" [modal]:',
    '  - text "This action cannot be undone."',
    '  - button "Delete" [ref=e2]',
    '  - button "Cancel" [ref=e3]',
    '- iframe "Turnstile widget":',
    "  - generic:",
    '    - checkbox "Verify you are human" [ref=f1e2]',
    '    - text "Protected by Cloudflare"',
    '- link "Status page" [ref=e4]',
  ].join("\n");
}

/**
 * 5. REAL capture shape: live camoucat captures mark EVERY node with a ref
 *  (verified against e2e captures - headings, generics and static text all
 *  carry [ref=eN]). Compaction must still fire on ref-carrying static nodes:
 *  wrappers carry ref-only markers (collapsible in compact), text lines are
 *  long (truncation targets that keep their refs), controls keep theirs.
 *  Returns the snapshot plus the refs each mode is expected to drop.
 */
function realCaptureFixture(): {
  snapshot: string;
  expectedMissing: { compact: string[]; interactive: string[] };
} {
  const lines: string[] = ["- generic [active] [ref=e1]:"];
  lines.push('  - heading "Real page" [level=1] [ref=e2]');
  const wrapperRefs: string[] = [];
  const textRefs: string[] = [];
  let ref = 10;
  for (let i = 1; i <= 10; i++) {
    const w = `e${ref++}`;
    const t = `e${ref++}`;
    const b = `e${ref++}`;
    wrapperRefs.push(w);
    textRefs.push(t);
    // Single-child wrapper with ref-only markers: collapses in compact.
    lines.push(`  - generic [ref=${w}]:`);
    const sentence =
      `Section ${i} explains how the aria tree is compacted while every ` +
      "interactive ref stays actionable and every security gate keeps running. ";
    lines.push(`    - text "${sentence.repeat(4).slice(0, 320)}" [ref=${t}]`);
    lines.push(`  - button "Action ${i}" [ref=${b}]`);
  }
  return {
    snapshot: lines.join("\n"),
    expectedMissing: {
      // compact drops only the collapsed wrapper lines (their refs ride
      // along); truncated text keeps its ref verbatim.
      compact: wrapperRefs,
      // interactive drops every non-actionable node: the root generic, the
      // heading, all wrappers and all static text.
      interactive: ["e1", "e2", ...wrapperRefs, ...textRefs],
    },
  };
}

// ---------------------------------------------------------------------------
// 0.9.21 snapshot-diff fixtures (multi-step pages derived from the generators
// above: step B mutates exactly one region of step A)
// ---------------------------------------------------------------------------

/**
 * Dashboard step pair: step B mutates EXACTLY 1 row (row 25) - the status
 * cell text changes and the Edit button carries a NEW ref (e999), so the
 * row's original Edit ref (e82) is REMOVED between the two steps (this is
 * what exercises the stale-ref safety check below).
 */
function dashboardStepPair(): { stepA: string; stepB: string } {
  const stepA = dashboardFixture();
  const lines = stepA.split("\n");
  const rowStart = lines.findIndex((l) => l === '  - row "User 25":');
  if (rowStart < 0) throw new Error("dashboardStepPair: row 25 not found");
  // Row layout in dashboardFixture: row, email, name, role, status,
  // last-active, Edit, Delete, View.
  const statusLine = lines[rowStart + 4];
  const editLine = lines[rowStart + 6];
  if (statusLine === undefined || !statusLine.includes("Status:")) {
    throw new Error("dashboardStepPair: status cell not where expected");
  }
  if (editLine === undefined || !editLine.includes('"Edit"')) {
    throw new Error("dashboardStepPair: Edit button not where expected");
  }
  lines[rowStart + 4] = statusLine.replace(/Status: [^"]*/, "Status: Suspended");
  lines[rowStart + 6] = editLine.replace(/\[ref=[^\]]*\]/, "[ref=e999]");
  return { stepA, stepB: lines.join("\n") };
}

/**
 * Article step pair: step B toggles EXACTLY 1 section off - section 5's
 * whole block (heading, paragraphs, action buttons) is removed, so the
 * section's button refs are REMOVED between the two steps.
 */
function articleStepPair(): { stepA: string; stepB: string } {
  const stepA = articleFixture();
  const lines = stepA.split("\n");
  const start = lines.findIndex((l) => l === '  - heading "Section 5" [level=2]');
  const end = lines.findIndex((l) => l === '  - heading "Section 6" [level=2]');
  if (start < 0 || end <= start) {
    throw new Error("articleStepPair: section markers not found");
  }
  return { stepA, stepB: [...lines.slice(0, start), ...lines.slice(end)].join("\n") };
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

interface FixtureResult {
  name: string;
  fullBytes: number;
  modes: Record<
    string,
    {
      bytes: number;
      tokens: number;
      reductionPct: number;
      wireCapPass: boolean;
      refsKept: number;
      refsTotal: number;
      refsFabricated: number;
      cpuP50Ms: number;
      cpuP95Ms: number;
    }
  >;
}

const REF_RE = /\[ref=((?:f\d+)?e\d+)\]/g;

function refsOf(s: string): string[] {
  return [...s.matchAll(REF_RE)].map((m) => m[1] as string);
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx] ?? 0;
}

function benchFixture(
  name: string,
  snapshot: string,
  iterations: number,
  /** Refs each mode is expected to drop (modal scoping, collapsed wrapper
   *  lines, pruned static nodes). Challenge iframes outside a dialog are
   *  NEVER dropped - plan section 3.5. Defaults to "drops nothing". */
  expectedMissing: { compact: string[]; interactive: string[] } = {
    compact: [],
    interactive: [],
  },
): FixtureResult {
  const full = compactSnapshot(snapshot, { mode: "full" });
  const fullRefs = refsOf(full);
  const result: FixtureResult = { name, fullBytes: utf8Bytes(full), modes: {} };
  for (const mode of ["compact", "interactive"] as const) {
    const out = compactSnapshot(snapshot, { mode });
    const outRefs = refsOf(out);
    const kept = outRefs.filter((r) => fullRefs.includes(r)).length;
    const fabricated = outRefs.filter((r) => !fullRefs.includes(r)).length;
    // CPU: repeated pure runs, p50/p95.
    const times: number[] = [];
    for (let i = 0; i < iterations; i++) {
      const start = performance.now();
      compactSnapshot(snapshot, { mode });
      times.push(performance.now() - start);
    }
    times.sort((a, b) => a - b);
    const bytes = utf8Bytes(out);
    result.modes[mode] = {
      bytes,
      tokens: estTokens(out),
      reductionPct: full.length === 0 ? 0 : (1 - bytes / utf8Bytes(full)) * 100,
      wireCapPass: utf8Bytes(JSON.stringify(out)) <= OP_RESULT_MAX_BYTES,
      refsKept: kept,
      refsTotal: fullRefs.length,
      refsFabricated: fabricated,
      cpuP50Ms: percentile(times, 50),
      cpuP95Ms: percentile(times, 95),
    };
    // Ref contract: no fabricated/altered refs, and exactly the expected
    // dropped set is missing (modal scoping, collapsed wrappers, pruned
    // static nodes - never challenge iframes).
    const missing = fullRefs.filter((r) => !outRefs.includes(r)).sort();
    const expected = [...(expectedMissing[mode] ?? [])].sort();
    if (JSON.stringify(missing) !== JSON.stringify(expected)) {
      console.log(
        `REF CONTRACT FAIL [${name} / ${mode}]: missing=${JSON.stringify(missing)} expected=${JSON.stringify(expected)}`,
      );
      result.modes[mode].refsFabricated = Number.POSITIVE_INFINITY;
    }
  }
  return result;
}

// ---------------------------------------------------------------------------
// Run
// ---------------------------------------------------------------------------

const ITERATIONS = 200;
const realCapture = realCaptureFixture();
const fixtures: Array<[string, string, { compact: string[]; interactive: string[] }?]> = [
  ["login (small baseline)", loginFixture(), undefined],
  ["article (content-heavy, ~500 nodes)", articleFixture(), undefined],
  ["dashboard (50 rows x 3 duplicate actions)", dashboardFixture(), undefined],
  // [modal] scoping intentionally hides the page controls outside the
  // dialog (e1, e4); the Turnstile iframe ref f1e2 is NEVER pruned.
  [
    "modal + iframe (Turnstile-like f1e2)",
    modalIframeFixture(),
    { compact: ["e1", "e4"], interactive: ["e1", "e4"] },
  ],
  [
    "real capture shape (every node ref-carrying)",
    realCapture.snapshot,
    realCapture.expectedMissing,
  ],
];

console.log(
  "# 0.9.2 compact snapshot + 0.9.21 snapshot diff benchmark (deterministic, pure transforms)",
);
console.log("");
console.log(`Iterations per CPU measurement: ${ITERATIONS}`);
console.log("");

const results: FixtureResult[] = [];
for (const [name, snapshot, expectedMissing] of fixtures) {
  results.push(benchFixture(name, snapshot, ITERATIONS, expectedMissing));
}

console.log(
  "| fixture | full bytes | mode | bytes | est tokens | reduction | wire cap (256 KiB) | refs kept | cpu p50 | cpu p95 |",
);
console.log("|---|---|---|---|---|---|---|---|---|---|");
for (const r of results) {
  console.log(
    `| ${r.name} | ${r.fullBytes} | full | ${r.fullBytes} | ${estTokens("x".repeat(r.fullBytes))} | - | - | - | - | - |`,
  );
  for (const mode of ["compact", "interactive"]) {
    const m = r.modes[mode];
    if (m === undefined) continue;
    console.log(
      `| ${r.name} | ${r.fullBytes} | ${mode} | ${m.bytes} | ${m.tokens} | ${m.reductionPct.toFixed(1)}% | ${m.wireCapPass ? "pass" : "FAIL"} | ${m.refsKept}/${m.refsTotal} | ${m.cpuP50Ms.toFixed(3)} ms | ${m.cpuP95Ms.toFixed(3)} ms |`,
    );
  }
}

// 1 MiB CPU bound: repeat the article fixture to ~1 MiB and measure.
// Two methodologies, both reported:
// - tight loop: 200 back-to-back parses, GC pauses included (conservative;
//   the loop's own allocation debt inflates the tail);
// - clean heap: Bun.gc(true) before each timed run (standard per-operation
//   latency methodology - one op's measurement excludes the previous op's
//   garbage collection).
const article = articleFixture();
const bigSnapshot = `${article}\n${article.repeat(Math.ceil((1024 * 1024) / article.length))}`;
const bigBytes = utf8Bytes(bigSnapshot);

function measureBig(label: string, withGc: boolean): { p50: number; p95: number } {
  const times: number[] = [];
  const gcfn = (Bun as unknown as { gc?: (sync?: boolean) => void }).gc;
  for (let i = 0; i < 200; i++) {
    if (withGc && gcfn !== undefined) gcfn(true);
    const start = performance.now();
    compactSnapshot(bigSnapshot, { mode: "interactive" });
    times.push(performance.now() - start);
  }
  times.sort((a, b) => a - b);
  const p50 = times[100] ?? 0;
  const p95 = times[190] ?? 0;
  console.log(
    `1 MiB snapshot (${bigBytes} bytes) interactive compaction CPU [${label}]: p50 ${p50.toFixed(3)} ms, p95 ${p95.toFixed(3)} ms`,
  );
  return { p50, p95 };
}

measureBig("tight loop, GC included", false);
const bigClean = measureBig("clean heap per run", true);

// ---------------------------------------------------------------------------
// Snapshot diff (0.9.21) - diffSnapshotLines over compact outputs
// ---------------------------------------------------------------------------

console.log("");
console.log("## Snapshot diff (0.9.21) - diffSnapshotLines over compact outputs");
console.log("");

/** The kind-"identical" body (mirrors IDENTICAL_TEXT in snapshot-diff.ts). */
const DIFF_IDENTICAL_HEADER = "# snapshot diff: no changes since previous snapshot";

interface DiffScenarioResult {
  name: string;
  kind: string;
  compactBytes: number;
  diffBytes: number;
  reductionPct: number;
  refsInDiff: number;
  refsFabricated: number;
  refsStale: number;
  removedRefs: number;
  identicalHeaderOk: boolean;
}

const dashboardSteps = dashboardStepPair();
const articleSteps = articleStepPair();
const diffScenarios: Array<{ name: string; stepA: string; stepB: string }> = [
  {
    name: "dashboard: 1 row mutated (status cell + new Edit ref)",
    stepA: dashboardSteps.stepA,
    stepB: dashboardSteps.stepB,
  },
  {
    name: "article: 1 section toggled off",
    stepA: articleSteps.stepA,
    stepB: articleSteps.stepB,
  },
  {
    name: "dashboard: identical re-snapshot (nothing changed)",
    stepA: dashboardSteps.stepA,
    stepB: dashboardSteps.stepA,
  },
];

const diffResults: DiffScenarioResult[] = [];
for (const s of diffScenarios) {
  const compactA = compactSnapshot(s.stepA, { mode: "compact" });
  const compactB = compactSnapshot(s.stepB, { mode: "compact" });
  const diff = diffSnapshotLines(compactA, compactB);
  const diffText = diff.text ?? "";
  const compactBRefs = new Set(refsOf(compactB));
  const removedRefs = [...new Set(refsOf(compactA))].filter((r) => !compactBRefs.has(r));
  const diffRefs = refsOf(diffText);
  const compactBytes = utf8Bytes(compactB);
  const diffBytes = utf8Bytes(diffText);
  diffResults.push({
    name: s.name,
    kind: diff.kind,
    compactBytes,
    diffBytes,
    reductionPct: compactBytes === 0 ? 0 : (1 - diffBytes / compactBytes) * 100,
    refsInDiff: diffRefs.length,
    // Ref safety: every ref in the diff text must appear in compactB (0
    // fabricated), and no ref REMOVED between compactA and compactB may
    // appear in the diff text (0 stale).
    refsFabricated: diffRefs.filter((r) => !compactBRefs.has(r)).length,
    refsStale: diffRefs.filter((r) => removedRefs.includes(r)).length,
    removedRefs: removedRefs.length,
    identicalHeaderOk: diff.kind !== "identical" || diffText === DIFF_IDENTICAL_HEADER,
  });
}

console.log(
  "| scenario | kind | compact bytes | diff bytes | reduction vs compact | refs in diff | fabricated | stale | removed refs |",
);
console.log("|---|---|---|---|---|---|---|---|---|");
for (const r of diffResults) {
  console.log(
    `| ${r.name} | ${r.kind} | ${r.compactBytes} | ${r.diffBytes} | ${r.reductionPct.toFixed(1)}% | ${r.refsInDiff} | ${r.refsFabricated} | ${r.refsStale} | ${r.removedRefs} |`,
  );
}

// CPU bound: a ~256 KiB pair built by cycling the compact outputs of the
// four fixtures (varied deterministic lines) with three spread-out mutated
// lines in step B - localized edits on a large page, the workload the diff
// mode is designed for (byte-identical inputs would short-circuit to
// "identical" and measure nothing).
const diffCycle = [
  compactSnapshot(dashboardFixture(), { mode: "compact" }),
  compactSnapshot(articleFixture(), { mode: "compact" }),
  compactSnapshot(loginFixture(), { mode: "compact" }),
  compactSnapshot(modalIframeFixture(), { mode: "compact" }),
].join("\n");
const DIFF_PAIR_TARGET_BYTES = 256 * 1024;
const diffCycles = Math.ceil(DIFF_PAIR_TARGET_BYTES / utf8Bytes(diffCycle));
const bigDiffA = Array.from({ length: diffCycles }, () => diffCycle).join("\n");
const bigDiffLines = bigDiffA.split("\n");
for (const fraction of [0.25, 0.5, 0.75]) {
  const idx = Math.floor(bigDiffLines.length * fraction);
  const line = bigDiffLines[idx];
  if (line === undefined) throw new Error("diff CPU pair: mutation index out of range");
  bigDiffLines[idx] = `${line} [bench-mutation]`;
}
const bigDiffB = bigDiffLines.join("\n");
const bigDiffKind = diffSnapshotLines(bigDiffA, bigDiffB).kind;
const DIFF_CPU_ITERATIONS = 100;
const diffTimes: number[] = [];
for (let i = 0; i < DIFF_CPU_ITERATIONS; i++) {
  const start = performance.now();
  diffSnapshotLines(bigDiffA, bigDiffB);
  diffTimes.push(performance.now() - start);
}
diffTimes.sort((a, b) => a - b);
const diffCpuP50 = percentile(diffTimes, 50);
const diffCpuP95 = percentile(diffTimes, 95);
console.log(
  `~256 KiB diff pair (${utf8Bytes(bigDiffA)} bytes per side, 3 mutated lines, kind ${bigDiffKind}) diff CPU: p50 ${diffCpuP50.toFixed(3)} ms, p95 ${diffCpuP95.toFixed(3)} ms (${DIFF_CPU_ITERATIONS} iterations)`,
);

// >60%-change fallback: two very different pages (login vs dashboard). The
// caller falls back to the compact snapshot when the diff would not save
// bytes; the bench only measures the ratio.
const fallbackCompactA = compactSnapshot(loginFixture(), { mode: "compact" });
const fallbackCompactB = compactSnapshot(dashboardFixture(), { mode: "compact" });
const fallbackDiff = diffSnapshotLines(fallbackCompactA, fallbackCompactB);
const fallbackCompactBytes = utf8Bytes(fallbackCompactB);
const fallbackDiffBytes = utf8Bytes(fallbackDiff.text ?? "");
const fallbackRatio = fallbackCompactBytes === 0 ? 0 : fallbackDiffBytes / fallbackCompactBytes;
console.log(
  `>60%-change pair (login vs dashboard): kind ${fallbackDiff.kind}, diff/compact byte ratio ${fallbackRatio.toFixed(3)} (caller falls back to compact above 0.6)`,
);

// Threshold verdicts.
console.log("");
console.log("## Threshold verdicts");
console.log("");
const article_ = results[1];
const dashboard = results[2];
const realShape = results[4];
const checks: Array<[string, boolean]> = [
  [
    "compact >= 40% reduction on the content-heavy article",
    (article_?.modes.compact?.reductionPct ?? 0) >= 40,
  ],
  [
    "interactive >= 75% reduction on the content-heavy article",
    (article_?.modes.interactive?.reductionPct ?? 0) >= 75,
  ],
  [
    "interactive >= 50% reduction on the table/dashboard",
    (dashboard?.modes.interactive?.reductionPct ?? 0) >= 50,
  ],
  [
    "compact reduces the real capture shape (ref-carrying wrappers collapse, long text truncates)",
    (realShape?.modes.compact?.reductionPct ?? 0) >= 20,
  ],
  [
    "interactive >= 75% reduction on the real capture shape",
    (realShape?.modes.interactive?.reductionPct ?? 0) >= 75,
  ],
  [
    "compaction CPU < 5 ms p95 on a 1 MiB snapshot (clean-heap methodology; tight-loop p95 also reported above)",
    bigClean.p95 < 5,
  ],
  [
    "0 ref regressions (no fabricated refs; drops limited to the declared per-mode sets)",
    results.every((r) =>
      ["compact", "interactive"].every((mode) => {
        const m = r.modes[mode];
        return m !== undefined && m.refsFabricated === 0;
      }),
    ),
  ],
  [
    "wire cap (256 KiB) pass on every fixture/mode output",
    results.every((r) =>
      ["compact", "interactive"].every((mode) => r.modes[mode]?.wireCapPass === true),
    ),
  ],
  [
    "diff: >= 60% byte reduction vs compact on the dashboard 1-row-mutation step",
    diffResults[0]?.kind === "changed" && (diffResults[0]?.reductionPct ?? 0) >= 60,
  ],
  [
    "diff: >= 60% byte reduction vs compact on the article 1-section-toggle step",
    diffResults[1]?.kind === "changed" && (diffResults[1]?.reductionPct ?? 0) >= 60,
  ],
  [
    'diff: identical step returns kind "identical" with the no-changes header',
    diffResults[2]?.kind === "identical" && diffResults[2]?.identicalHeaderOk === true,
  ],
  [
    'diff CPU < 5 ms p95 on a ~256 KiB pair (kind must be "changed" so the engine actually ran)',
    bigDiffKind === "changed" && diffCpuP95 < 5,
  ],
  [
    "diff ref safety: 0 fabricated refs (every diff ref appears in the current compact output) and 0 stale refs (no ref removed between the steps appears in the diff text)",
    diffResults.every((r) => r.refsFabricated === 0 && r.refsStale === 0),
  ],
  [
    "diff ref safety is non-vacuous: the mutating steps actually removed refs between compactA and compactB",
    (diffResults[0]?.removedRefs ?? 0) > 0 && (diffResults[1]?.removedRefs ?? 0) > 0,
  ],
  [
    "diff fallback: the >60%-change pair measures diffBytes > 0.6 x compactBytes (or aborts into the fallback)",
    fallbackDiff.kind === "too_different" ||
      (fallbackDiff.kind === "changed" && fallbackRatio > 0.6),
  ],
];
let failed = 0;
for (const [label, ok] of checks) {
  if (!ok) failed++;
  console.log(`- ${ok ? "PASS" : "FAIL"}: ${label}`);
}
console.log("");
console.log(failed === 0 ? "ALL THRESHOLDS PASS" : `${failed} THRESHOLD(S) FAILED`);
if (failed > 0) process.exit(1);
