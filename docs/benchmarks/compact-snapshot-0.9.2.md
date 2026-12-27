# Benchmark: 0.9.2 compact interactive-only snapshot mode

Deterministic benchmark of the navigator-side snapshot compaction engine
(`navigator/src/snapshot-compact.ts`). Run it with:

```sh
bun scripts/bench-compact-snapshot.ts
```

The benchmark runs the PURE transform over synthetic representative aria
snapshots - no browser, no network, no randomness - so results are
reproducible run to run (CPU numbers vary with machine load).

## Methodology

- **Fixtures** (synthetic aria snapshots, deterministic):
  1. `login` - small baseline: heading, form, two inputs, submit, footer.
  2. `article` - content-heavy page (~500 nodes): nav links, 10 sections of
     long static paragraphs (320-560 chars), per-section controls, footer.
  3. `dashboard` - SaaS table: filter form with combobox options, 50 named
     rows x 5 static cells + 3 duplicate action buttons ("Edit"/"Delete"/
     "View"), pagination.
  4. `modal + iframe` - page controls, a `[modal]` dialog, and a
     Turnstile-like iframe carrying `f1e2`.
  5. `real capture shape` - mirrors LIVE camoucat captures, which mark
     EVERY node with a `[ref=eN]` (verified against e2e captures: headings,
     generics and static text all carry refs). Single-child wrappers carry
     ref-only markers (chain-collapse targets in compact), text lines are
     320 chars (truncation targets that keep their refs), controls keep
     theirs. This fixture pins the rule that a bare `[ref]` does not make a
     node actionable and does not block compact transforms.
- **Metrics**: UTF-8 bytes, estimated tokens (`ceil(chars / 4)`), byte
  reduction vs the `full` baseline, wire-cap pass against
  `OP_RESULT_MAX_BYTES` (256 KiB since 0.9.15; 128 KiB `OP_FRAME_MAX_BYTES`
  at 0.9.2, `packages/wire/src/messages/ops.ts`), ref preservation, and
  compaction CPU (p50/p95 over 200 runs).
- **Ref contract**: no ref in a compacted output may be absent from the full
  output (no fabricated/altered refs), and the missing set must equal the
  fixture's declared per-mode expectation exactly (modal-scoped refs,
  collapsed wrapper refs, pruned static-node refs). Ref-carrying iframe
  subtrees are never pruned (plan section 3.5), including under modal
  scoping - in fixture 4 the iframe ref `f1e2` survives while the
  out-of-scope page refs `e1`/`e4` are intentionally hidden by the modal.
- **CPU methodologies** (both reported): a tight loop of 200 back-to-back
  1 MiB parses (GC pauses included - conservative, the loop's own allocation
  debt inflates the tail) and a clean heap per run (`Bun.gc(true)` between
  timed runs - standard per-operation latency methodology). The plan
  threshold is evaluated on the clean-heap methodology.

## Results

Representative run (byte/token/reduction numbers are deterministic; CPU
varies with machine load - observed clean-heap p95 range across runs:
3.7-4.7 ms, tight-loop p95: 5.8-8.9 ms under load):

| fixture                                      | full bytes | mode        | bytes | est tokens | reduction | wire cap (128 KiB) | refs kept | cpu p50  | cpu p95  |
| -------------------------------------------- | ---------- | ----------- | ----- | ---------- | --------- | ------------------ | --------- | -------- | -------- |
| login (small baseline)                       | 214        | full        | 214   | 54         | -         | -                  | -         | -        | -        |
| login (small baseline)                       | 214        | compact     | 214   | 54         | 0.0%      | pass               | 4/4       | 0.032 ms | 0.113 ms |
| login (small baseline)                       | 214        | interactive | 120   | 30         | 43.9%     | pass               | 4/4       | 0.019 ms | 0.049 ms |
| article (content-heavy, ~500 nodes)          | 18284      | full        | 18284 | 4571       | -         | -                  | -         | -        | -        |
| article (content-heavy, ~500 nodes)          | 18284      | compact     | 10284 | 2571       | 43.8%     | pass               | 40/40     | 0.111 ms | 0.221 ms |
| article (content-heavy, ~500 nodes)          | 18284      | interactive | 1250  | 313        | 93.2%     | pass               | 40/40     | 0.063 ms | 0.139 ms |
| dashboard (50 rows x 3 duplicate actions)    | 14134      | full        | 14134 | 3534       | -         | -                  | -         | -        | -        |
| dashboard (50 rows x 3 duplicate actions)    | 14134      | compact     | 14134 | 3534       | 0.0%      | pass               | 158/158   | 0.266 ms | 0.530 ms |
| dashboard (50 rows x 3 duplicate actions)    | 14134      | interactive | 5550  | 1388       | 60.7%     | pass               | 158/158   | 0.251 ms | 0.386 ms |
| modal + iframe (Turnstile-like f1e2)         | 413        | full        | 413   | 104        | -         | -                  | -         | -        | -        |
| modal + iframe (Turnstile-like f1e2)         | 413        | compact     | 263   | 66         | 36.3%     | pass               | 3/5       | 0.015 ms | 0.047 ms |
| modal + iframe (Turnstile-like f1e2)         | 413        | interactive | 222   | 56         | 46.2%     | pass               | 3/5       | 0.011 ms | 0.031 ms |
| real capture shape (every node ref-carrying) | 4062       | full        | 4062  | 1016       | -         | -                  | -         | -        | -        |
| real capture shape (every node ref-carrying) | 4062       | compact     | 2422  | 606        | 40.4%     | pass               | 22/32     | 0.033 ms | 0.068 ms |
| real capture shape (every node ref-carrying) | 4062       | interactive | 300   | 75         | 92.6%     | pass               | 10/32     | 0.027 ms | 0.063 ms |

1 MiB snapshot (1,078,757 bytes, ~6.7k lines) interactive compaction CPU
(representative run):

- tight loop, GC included: p50 5.5 ms, p95 8.9 ms
- clean heap per run: p50 3.1 ms, p95 4.2 ms

Notes on the numbers:

- `compact` on the dashboard fixture shows 0.0% reduction: the fixture's
  rows are all named context with short cells, so there is nothing to prune
  or truncate - compact is a light transform by design (empty-wrapper
  pruning, chain collapsing, long-text truncation). The interactive mode is
  the one that drops static cell text (60.7%).
- The real-capture-shape fixture is the one that matches live pages: every
  node carries a ref, so `compact` still fires (40.4% - wrapper chains
  collapse, long ref-carrying text truncates with its `[ref=eN]` re-emitted
  verbatim) and `interactive` drops all ref-carrying static nodes (92.6%,
  keeping only the 10 action buttons). A bare `[ref]` neither makes a node
  actionable nor blocks a compact transform.
- The modal fixture keeps 3/5 refs in both modes: `e2`/`e3` (inside the
  `[modal]` dialog) and `f1e2` (the challenge iframe, never pruned). `e1`
  and `e4` are page controls outside the modal and are intentionally scoped
  away while the modal is open.
- The 1 MiB CPU tail in the tight loop is GC pauses from the harness's own
  allocation debt (200 back-to-back 1 MiB parses in one process), not
  per-operation compute: with a clean heap per run the p95 stays under
  5 ms across runs. The engine was optimized for this benchmark
  (indexOf-based parsing instead of regex/char-loop scanning, lazy content
  materialization, shared empty marker/children lists, in-place subtree
  shifts), taking the 1 MiB p50 from ~13.5 ms (naive implementation) to
  ~3-5 ms depending on methodology and machine load.

## Threshold verdicts (plan section 4)

- PASS: compact >= 40% byte reduction on the content-heavy article (43.8%).
- PASS: interactive >= 75% on the article (93.2%).
- PASS: interactive >= 50% on the table/dashboard (60.7%).
- PASS: compact reduces the real capture shape (40.4%) and interactive
  > = 75% on it (92.6%) - compaction fires on live capture shapes where
  every node carries a ref.
- PASS: compaction CPU < 5 ms p95 on a 1 MiB snapshot (clean-heap p95
  4.2 ms in the representative run, 3.7-4.7 ms observed range; tight-loop
  p95 reported above for transparency).
- PASS: 0 ref regressions (no fabricated refs; drops limited to the
  declared per-mode sets; challenge iframes always kept).
- PASS: wire cap (128 KiB) pass on every fixture/mode output.
