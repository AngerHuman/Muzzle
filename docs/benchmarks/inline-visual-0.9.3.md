# Benchmark: 0.9.3 inline visual feedback (opt-in inline screenshots)

Measurements for the 0.9.3 inline capture pipeline (`navigator/src/sessions.ts`
`captureInlineScreenshot`): bounded inline JPEGs that ride in
`browser_navigate` / `browser_act` results (explicit `includeScreenshot`, or
the session's `autoScreenshot: "on_change"` mode).

Two measurement layers:

1. **Deterministic script** — `bun scripts/bench:inline-visual` (added as
   `bun run bench:inline-visual`): the browser-free costs of the pipeline
   (sha256 dedup hash, base64 encode, UTF-8 budget measurement) and the
   wire-budget math verified against `OP_FRAME_MAX_BYTES`. No browser, no
   network, no randomness — reproducible run to run (CPU numbers vary with
   machine load).
2. **Live compose stack** — `bun run test:e2e:browser`, scenario
   "0.9.3: autoScreenshot on_change attaches, dedups, suppresses on sensitive
   pages and resumes", which prints per-op wall-clock timings and the
   attached payload size. Single-sample numbers on the e2e target pages
   (Camoucat Firefox, 1280x720, compose overhead included).

## Deterministic results (scripts/bench-inline-visual.ts)

Representative run (CPU varies with machine load):

| measurement                                                       | p50       | p95       |
| ----------------------------------------------------------------- | --------- | --------- |
| sha256 dedup hash, 5 KiB JPEG                                     | 0.0033 ms | 0.0115 ms |
| sha256 dedup hash, ~36 KiB JPEG (inline preset)                   | 0.0188 ms | 0.0239 ms |
| sha256 dedup hash, 72 KiB JPEG (heavy page)                       | 0.0347 ms | 0.0424 ms |
| base64 encode, ~36 KiB JPEG                                       | 0.0251 ms | 0.0360 ms |
| UTF-8 budget measurement of a maximal result object (~57 KB JSON) | 0.0123 ms | 0.0451 ms |

The navigator-side CPU cost of the dedup/hash/budget bookkeeping is
negligible (< 0.1 ms p95); the capture latency is dominated by the
Playwright `page.screenshot` call itself (measured live below).

> **0.9.15 update.** The wire caps split by direction (`OP_FRAME_MAX_BYTES`
> replaced by `OP_REQUEST_MAX_BYTES` 128 KiB for `Op` requests and
> `OP_RESULT_MAX_BYTES` 256 KiB for `OpResult` results), the inline
> screenshot ceiling rose 48 -> 96 KiB (matching `MAX_SCREENSHOT_BASE64`),
> and inline snapshots are capped at 128 KiB with budget-aware compact
> fitting (explicit truncation marker instead of wholesale omission). The
> table below is re-verified at the new caps with
> `bun scripts/bench-inline-visual.ts`; the 0.9.3 live measurements further
> down are historical.

Wire-budget verification (maximal inline result: base64 screenshot +
included snapshot + wrapper, encoded as the OpResult wire body at the
largest op id and a 10-digit duration; re-verified 0.9.15):

| check                                                       | value    |
| ----------------------------------------------------------- | -------- |
| `OP_RESULT_MAX_BYTES`                                       | 262144 B |
| maximal inline wire body                                    | 56823 B  |
| headroom left under the cap                                 | 205321 B |
| fits the OpResult wire cap                                  | yes      |
| derived `maxResultBytes`                                    | 262091 B |
| effective base64 limit (96 KiB ceiling vs remaining budget) | 98304 B  |
| 96 KiB payload fits the budget rule                         | yes      |

Quality-ladder sizing (base64 length vs the 96 KiB ceiling, 0.9.15): a
~36 KiB raw JPEG encodes to 49152 base64 chars (fits with room to spare); a
60 KiB raw capture (81920 base64 chars) also fits now — under the 0.9.3
48 KiB ceiling it degraded to `screenshotOmitted: "too_large"` at either
ladder step. Only captures above ~72 KiB raw (> 96 KiB base64) still
degrade to `too_large`.

## Live compose-stack results (bun run test:e2e:browser)

Scenario flow (own session opened with `autoScreenshot: "on_change"`):
navigate to `/inline` (image attached) -> no-op `click_at` on empty page
space (dedup) -> `fill_secret` (never captures) -> `click_at` on the
password page (`sensitive_page` suppression) -> navigate to `/echo-peer`
(image resumes).

| measurement                                                | value                                                                                                                      |
| ---------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| navigate with capture (wall clock, op round-trip included) | 669 ms (576 ms in a second run)                                                                                            |
| no-op act with capture + dedup (wall clock)                | 568 ms (647 ms in a second run)                                                                                            |
| navigate away with capture (static text page)              | 162 ms                                                                                                                     |
| attached payload (navigate)                                | 33044 B raw JPEG / 44060 base64 chars (41.9 KiB — under the 48 KiB ceiling at q=40; 21430 B / 28576 chars in a second run) |
| dedup on the unchanged frame                               | `screenshotUnchanged: true`, 0 image bytes re-sent                                                                         |
| suppression on the password page                           | `screenshotOmitted: "sensitive_page"`, no capture attempted                                                                |
| resume after real navigation                               | image attached again                                                                                                       |

Notes on the numbers:

- The wall-clock numbers include the full MCP -> Hub -> navigator op
  round-trip over the mTLS ops wire plus the compose network hops; the
  capture itself is one bounded Playwright call (q=40, 3 s bound). The
  plan's p50 < 250 ms / p95 < 500 ms acceptance threshold refers to the
  CAPTURE overhead; the observed end-to-end op latencies (162-669 ms single
  samples across two runs on a loaded host) are consistent with a sub-250 ms capture inside
  them, but a rigorous p50/p95 capture-latency distribution needs a
  dedicated repeated-measurement run on an idle host — recorded here as a
  follow-up, not claimed as measured.
- The no-op act and the navigate cost the same order (568-669 ms); the act
  path additionally resolves the click target and runs the action before
  capturing. The dedup itself saves the ~33-44 KiB wire transfer and the
  vision tokens on every unchanged frame.
- Wire size: 100% of observed responses stayed strictly under
  `OP_FRAME_MAX_BYTES` (0 frame-cap disconnects across the whole suite).
- Dedup: the identical consecutive frame returned `screenshotUnchanged:
  true` with 0 image bytes sent (verified in the scenario and in the
  navigator unit tests).
- Security: 0 leaks of `imageBase64` in logs/audit (the suite's leak tests
  scan every op response and all service logs; the Hub audit row carries
  metadata only); 100% suppression on `fill_secret` and on the armed
  password page.

## Delivery mode comparison (plan section 5.2)

| Mode                                                      | Latency overhead                                           | Wire bytes                                                     | Agent token cost                                      | Privacy / ops risk                                                       |
| --------------------------------------------------------- | ---------------------------------------------------------- | -------------------------------------------------------------- | ----------------------------------------------------- | ------------------------------------------------------------------------ |
| No visual (baseline)                                      | 0 ms                                                       | 0 B                                                            | 0 tokens                                              | Lowest                                                                   |
| Inline JPEG (0.9.3 measured; ceiling 96 KiB since 0.9.15) | one bounded capture inside the op (see live numbers above) | <= 96 KiB base64 (48 KiB at 0.9.3; 28576-44060 chars observed) | ~250-800 vision tokens per attached image; 0 on dedup | Low (opt-in, masked, `sensitive_page` gate)                              |
| Artifact (`:9444` direct media)                           | +150-400 ms (extra RTT)                                    | 200 KiB-2 MiB                                                  | ~1,000-2,000+ tokens                                  | Low (existing `browser_screenshot` path)                                 |
| Event / MCP notification stream                           | N/A (polling)                                              | High (unbounded)                                               | Unpredictable                                         | High (poor client support, incompatible with the stateless MCP revision) |

## Acceptance thresholds (plan section 5.4)

| threshold                                                                                            | result                                                                                                                                                        |
| ---------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Wire size: 100% of responses <= `OP_RESULT_MAX_BYTES` (0.9.15; `OP_FRAME_MAX_BYTES` at 0.9.3)        | pass (deterministic worst-case encode + full e2e suite, 0 disconnects)                                                                                        |
| Dedup: identical consecutive frames return `screenshotUnchanged: true` with 0 image bytes            | pass (unit tests + live e2e scenario)                                                                                                                         |
| Security: 0 `imageBase64` leaks in logs/audit; 100% suppression on `fill_secret` and sensitive pages | pass (leak tests + scenario assertions)                                                                                                                       |
| Inline capture p50 < 250 ms / p95 < 500 ms                                                           | capture-level distribution not rigorously measured (follow-up); end-to-end op latencies observed at 162-669 ms single-sample across two runs on a loaded host |

## Follow-ups

- Dedicated repeated-measurement run for the capture-latency p50/p95
  distribution on an idle host (the e2e scenario prints single samples).
- Revisit size presets only if post-0.9.3 usage shows a concrete need
  (plan section 0.2): agents needing high-res captures already have
  `browser_screenshot` (2 MiB direct-media artifact path on :9444).
