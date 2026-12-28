# Browser tool-usage analytics (ops_log)

0.9.13 records **metadata-only** browser result telemetry in `ops_log.params`
(JSON text, capped at `OPS_PARAMS_BYTES = 4096`; `params_truncated` must stay
0 for browser rows). The new telemetry fields never add snapshot text,
image/base64, URLs, action strings, refs, coordinates, keys, cookies or
secrets — only attached flags, byte counts, structured omission reasons,
effective modes and delivery paths. Pre-existing row content is unchanged:
`browser.navigate` ordinary rows have always carried the raw request params
(including `params.url`), while `browser.act` / `browser.snapshot` rows are
sanitized whitelists. 0.9.19: `browser.reload` rows are sanitized whitelists
like `browser.act` — `sessionId` plus safe option flags only
(`waitUntil`/`includeSnapshot`/`snapshotMode`/`includeScreenshot`), never
snapshot text, image base64, refs, endpoint coordinates or drag `steps`
(the server implements the sanitizer; the rule is stated here as the
contract). Likewise 0.9.19 drag rows on `browser.act` record the action name
alone — the nested `from`/`to` refs, coordinates and `steps` never reach
`params`. Producers: `server/src/features/browser/ops-audit.ts`
(`BrowserResultObservation`, `BrowserAuditPolicy`) and `ops.ts`.

0.9.16 additions: the MCP `browser_snapshot` tool now defaults an omitted
`mode` to `"compact"` at the client layer (the Hub/Navigator wire default
stays `"full"`), so `modeEffective` on default MCP calls reads `"compact"`;
and the navigator emits a `snapshot.compacted_to_budget` stdout log line with
the effective `mode` and `delivery` whenever a capture had to be fitted to
its byte budget (see the dedicated section below).

## Audit params JSON shape (exact SQL paths)

| Op                                                                  | Path                                                                             | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ------------------------------------------------------------------- | -------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `browser.navigate`, `browser.act`, `browser.reload`                 | `$.snapshot`                                                                     | `{attached, bytes?, omitted?, modeEffective?, delivery: "inline"}` — present when a snapshot capture was requested or rode the result. `bytes` is the UTF-8 byte length of the snapshot text; `omitted` is the structured reason (`snapshot_too_large`, …); `modeEffective` is `"full"\|"compact"\|"interactive"` (the requested mode).                                                                                 |
| `browser.navigate`, `browser.act`, `browser.reload`                 | `$.screenshot`                                                                   | `{screenshotAttached, screenshotBytes?, screenshotOmitted?, screenshotUnchanged?, delivery: "inline"}` — 0.9.3 key names kept for compatibility; `delivery` added in 0.9.13. `screenshotOmitted: "screenshot_failed"` marks the fail-closed post-action URL-policy strip.                                                                                                                                               |
| `browser.act`                                                       | `$.isBatched`, `$.batchLen`                                                      | Top-level batch telemetry on every act row: `isBatched` = whether `actions[]` was used; `batchLen` = item count capped at the protocol limit (`MAX_BATCH_ACTIONS = 16`). `$.actionCount` keeps the raw item count of rejected oversized batches.                                                                                                                                                                        |
| `browser.act` (0.9.19 `drag`)                                       | — (sanitized whitelist)                                                          | Drag rows record the action name and safe option flags only — the nested `from`/`to` endpoint refs, endpoint coordinates and `steps` NEVER reach `params` (same rule as `text`/`key`/`ref`/`x`/`y` on other actions).                                                                                                                                                                                                   |
| `browser.snapshot`                                                  | `$.snapshot`                                                                     | `{attached, bytes?, omitted?, modeEffective, delivery: "standalone"}`. Success rows: `attached: true` with `bytes`. Error rows: `attached: false` plus `modeEffective` when derivable from the raw params (the `error_code` column carries the reason). `modeEffective` is the requested mode; the wire default is `"full"`, but the 0.9.16 MCP `browser_snapshot` client sends `"compact"` when the caller omits mode. |
| `browser.screenshot`                                                | `$.artifact`                                                                     | Direct-media descriptor metadata (`artifactId`, `mimeType`, `byteLength`, `sha256`, `expiresAt`) — unchanged by 0.9.13.                                                                                                                                                                                                                                                                                                 |
| `browser.navigate`, `browser.act`, `browser.reload`, `browser.open` | `$.includeSnapshot`, `$.snapshotMode`, `$.includeScreenshot`, `$.autoScreenshot` | Request flags (raw params on navigate; sanitized whitelist on act and 0.9.19 reload; raw on open) for inline-adoption queries.                                                                                                                                                                                                                                                                                          |

## Harness filter (planned `ops_log.traffic_tag`)

A companion change adds the `ops_log.traffic_tag` column. Real-agent rows are
`traffic_tag IS NULL`; harness/test traffic carries one of the tags
`harness`, `regression`, `latency`, `soak`, `e2e`, `test`. **Every query below
includes `AND traffic_tag IS NULL`** so automated scripts never pollute
product metrics. Until that column lands, restrict by `exclave_id` to known
real-agent exclaves as a stopgap.

```sql
-- Sanity: no browser row may ever be truncated (telemetry must fit 4096 bytes).
SELECT method, COUNT(*) AS truncated_rows
FROM ops_log
WHERE params_truncated = 1 AND method LIKE 'browser.%'
GROUP BY method;
-- expected: no rows
```

All queries below assume SQLite with JSON1 (`json_extract`); `ts` is an ISO
8601 text timestamp, so time windows use `julianday`.

## Two-step waste rate (navigate -> standalone screenshot)

Share of standalone `browser.screenshot` ops that follow a `browser.navigate`
(or a 0.9.19 `browser.reload`) in the same browser session within 60 seconds
— the round-trip the inline `includeScreenshot` exists to eliminate. The browser session id rides in
`params.sessionId` (`ops_log.session_id` is the Hub tunnel session).

```sql
WITH nav AS (
  SELECT exclave_id, json_extract(params, '$.sessionId') AS browser_session, ts
  FROM ops_log
  -- 0.9.19: a browser.reload followed by a standalone screenshot is the same
  -- waste pattern as navigate -> screenshot, so reload counts as a "nav".
  WHERE method IN ('browser.navigate', 'browser.reload') AND status = 'ok' AND traffic_tag IS NULL
),
shot AS (
  SELECT exclave_id, json_extract(params, '$.sessionId') AS browser_session, ts
  FROM ops_log
  WHERE method = 'browser.screenshot' AND status = 'ok' AND traffic_tag IS NULL
),
paired AS (
  SELECT s.*, EXISTS (
    SELECT 1 FROM nav n
    WHERE n.exclave_id = s.exclave_id
      AND n.browser_session = s.browser_session
      AND julianday(n.ts) <= julianday(s.ts)
      AND (julianday(s.ts) - julianday(n.ts)) * 86400.0 <= 60.0
  ) AS follows_navigate
  FROM shot s
)
SELECT
  COUNT(*) AS total_standalone_screenshots,
  SUM(follows_navigate) AS navigate_then_standalone,
  ROUND(100.0 * SUM(follows_navigate) / COUNT(*), 1) AS waste_rate_pct
FROM paired;
```

## Inline adoption

Inline captures (rode a navigate/act result) vs standalone screenshot
round-trips, plus `autoScreenshot: "on_change"` opt-ins on open (an explicit
`"off"` is not an opt-in, so the filter matches the value, not mere
presence).

```sql
SELECT
  SUM(CASE WHEN method IN ('browser.navigate', 'browser.act', 'browser.reload')
            AND json_extract(params, '$.screenshot.screenshotAttached') = 1
           THEN 1 ELSE 0 END) AS inline_screenshots_attached,
  SUM(CASE WHEN method IN ('browser.navigate', 'browser.act', 'browser.reload')
            AND json_extract(params, '$.includeScreenshot') = 1
           THEN 1 ELSE 0 END) AS inline_screenshot_requested,
  SUM(CASE WHEN method = 'browser.screenshot' THEN 1 ELSE 0 END) AS standalone_screenshots,
  SUM(CASE WHEN method = 'browser.open'
            AND json_extract(params, '$.autoScreenshot') = 'on_change'
           THEN 1 ELSE 0 END) AS auto_screenshot_opens
FROM ops_log
WHERE method LIKE 'browser.%' AND traffic_tag IS NULL;
```

## Snapshot / screenshot ratio

```sql
SELECT
  SUM(CASE WHEN method = 'browser.snapshot'
             OR json_extract(params, '$.snapshot.attached') = 1
            THEN 1 ELSE 0 END) AS snapshot_bearing_ops,
  SUM(CASE WHEN method = 'browser.screenshot'
             OR json_extract(params, '$.screenshot.screenshotAttached') = 1
            THEN 1 ELSE 0 END) AS screenshot_bearing_ops
FROM ops_log
WHERE method LIKE 'browser.%' AND status = 'ok' AND traffic_tag IS NULL;
```

## Omitted reasons

```sql
-- Snapshot omission reasons (inline) and standalone snapshot error codes.
SELECT json_extract(params, '$.snapshot.omitted') AS reason, COUNT(*) AS ops
FROM ops_log
WHERE json_extract(params, '$.snapshot.omitted') IS NOT NULL
  AND traffic_tag IS NULL
GROUP BY reason
ORDER BY ops DESC;

SELECT error_code, COUNT(*) AS ops
FROM ops_log
WHERE method = 'browser.snapshot' AND status = 'err' AND traffic_tag IS NULL
GROUP BY error_code
ORDER BY ops DESC;

-- Screenshot omission reasons (inline, incl. the fail-closed strip).
SELECT json_extract(params, '$.screenshot.screenshotOmitted') AS reason, COUNT(*) AS ops
FROM ops_log
WHERE json_extract(params, '$.screenshot.screenshotOmitted') IS NOT NULL
  AND traffic_tag IS NULL
GROUP BY reason
ORDER BY ops DESC;
```

## Snapshot bytes / mode stats

```sql
SELECT
  json_extract(params, '$.snapshot.modeEffective') AS mode,
  json_extract(params, '$.snapshot.delivery') AS delivery,
  COUNT(*) AS ops,
  ROUND(AVG(json_extract(params, '$.snapshot.bytes')), 0) AS avg_bytes,
  MAX(json_extract(params, '$.snapshot.bytes')) AS max_bytes
FROM ops_log
WHERE json_extract(params, '$.snapshot') IS NOT NULL
  AND traffic_tag IS NULL
GROUP BY mode, delivery
ORDER BY ops DESC;
```

## Navigator snapshot fitting log (stdout, 0.9.15/0.9.16)

When a compact/interactive capture had to FIT the output to its byte budget
(pass 2 and/or pass 3 of the compaction ladder ran), the navigator emits one
JSON log line on stdout — the navigator host journal, NOT `ops_log`:

```json
{
  "ts": "...",
  "event": "snapshot.compacted_to_budget",
  "sessionId": "...",
  "mode": "compact",
  "delivery": "standalone",
  "rawBytes": 210000,
  "compactBytes": 180000,
  "finalBytes": 149800,
  "omittedLines": 137,
  "limitBytes": 150000
}
```

- `mode` (0.9.16): the effective capture mode (`"compact"` / `"interactive"`).
- `delivery` (0.9.16): `"inline"` when the snapshot rode a navigate/act
  result, `"standalone"` for a direct `browser.snapshot` call.
- `rawBytes` / `compactBytes` / `finalBytes` / `omittedLines` / `limitBytes`
  (0.9.15): the raw capture size, the pass-1 compacted size, the final fitted
  size, the pass-3 omitted line count and the effective budget.

Metadata only — never page content, refs, URLs or secrets. Read it together
with the `ops_log` `$.snapshot.modeEffective` / `$.snapshot.delivery` queries
above to measure the share of organic calls (`traffic_tag IS NULL`) that
needed budget fitting — the input for the rootRef/paged-snapshot decision.
The pass-3 footer marker the agent sees in a fitted snapshot is
`- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]`
(0.9.16 actionable hint).

## Act batching stats

```sql
SELECT
  json_extract(params, '$.isBatched') AS is_batched,
  COUNT(*) AS ops,
  ROUND(AVG(json_extract(params, '$.batchLen')), 2) AS avg_batch_len,
  MAX(json_extract(params, '$.batchLen')) AS max_batch_len
FROM ops_log
WHERE method = 'browser.act' AND traffic_tag IS NULL
GROUP BY is_batched;
```

## Baseline and keep/revert criteria

Baseline (0.9.12 production `ops_log`, real-agent-like traffic): 118
`navigate -> standalone screenshot` pairs (51 of 69 standalone screenshots on
`ex_9dd8947f`, 67 of 105 on `ex_3e189fb7` >=3s); `includeScreenshot` ≈ 0 and
`autoScreenshot: "on_change"` ≈ 0 on navigate/act/open; real-agent
`snapshot_too_large` = 0.

Measure over 1–2 weeks of real-agent traffic (`traffic_tag IS NULL`) after
the 0.9.13 rollout (telemetry + tool-description/inline-default changes):

- **Keep** if the real-agent two-step waste rate (navigate -> standalone
  screenshot / total standalone screenshots) drops **>= 30%** vs baseline and
  the `snapshot_too_large` share of snapshot attempts stays **< 5%**:

```sql
-- snapshot_too_large share of all snapshot attempts (inline + standalone).
SELECT
  SUM(CASE WHEN error_code = 'snapshot_too_large'
             OR json_extract(params, '$.snapshot.omitted') = 'snapshot_too_large'
            THEN 1 ELSE 0 END) AS too_large_ops,
  COUNT(*) AS snapshot_attempts,
  ROUND(100.0 * SUM(CASE WHEN error_code = 'snapshot_too_large'
             OR json_extract(params, '$.snapshot.omitted') = 'snapshot_too_large'
            THEN 1 ELSE 0 END) / COUNT(*), 2) AS too_large_pct
FROM ops_log
WHERE (method = 'browser.snapshot' OR json_extract(params, '$.snapshot') IS NOT NULL)
  AND traffic_tag IS NULL;
```

- **Revert to debate** if the waste-rate drop is **< 15%** (the standalone
  screenshots were deliberately visual, not habit).
