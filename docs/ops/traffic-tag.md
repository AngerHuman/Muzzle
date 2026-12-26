# Traffic tagging (`ops_log.traffic_tag`) — operator runbook

**`traffic_tag`** (0.9.13) is a nullable `ops_log` column that marks which
traffic an audit row came from, so harness/regression/latency/soak/e2e/test
runs can be filtered out of product metrics without overloading
`ops_log.source_id`. `source_id` stays reserved for external `secret_sources`
provenance (an op that touched an external secret, e.g. `browser.fill_secret`
resolving a provider-bound secret); `traffic_tag` answers a different question
— _who generated this traffic_ — and the two ride the same row independently.

## How a row gets tagged

1. The exclave client reads the optional env `MUZZLE_TRAFFIC_TAG` at startup
   (a plain runtime read, not a build-time `MUZZLE_EMBED_*` variable, so a
   harness sets it at launch). The value is validated against a closed
   whitelist — `harness`, `regression`, `latency`, `soak`, `e2e`, `test` — via
   a `@muzzle/validator` DTO. Blank or absent means **untagged (a real
   agent)**; an unknown value is **ignored and never emitted**, so a typo
   cannot smuggle arbitrary text onto the wire.
2. A valid value is advertised as a HELLO capability token
   `traffic_tag:<value>`, riding the same capabilities list as
   `browser_direct_media_v1`.
3. The Hub parses the token once per exclave connection (strict allowlist;
   unknown values become `null`) and threads it into every audit row that
   connection's ops produce — ordinary rows and feature audit-policy rows
   (the browser ops recorder path) alike.

Wire compatibility: older clients omit the token (the Hub reads `null`);
older Hubs ignore the unknown capability token. No protocol version bump.

## Filtering: real agent vs harness/test

```sql
-- Real-agent traffic only (untagged):
SELECT * FROM ops_log WHERE traffic_tag IS NULL;

-- Harness/test traffic only:
SELECT * FROM ops_log WHERE traffic_tag IS NOT NULL;

-- Per-kind breakdown:
SELECT traffic_tag, method, COUNT(*)
FROM ops_log
GROUP BY traffic_tag, method
ORDER BY 3 DESC;
```

Example: run a regression harness with `MUZZLE_TRAFFIC_TAG=regression` in the
exclave's environment; its rows then carry `traffic_tag = 'regression'` and
never pollute the real-agent metrics above.

## Invariants

- `traffic_tag` is only ever one of the six whitelisted values or `NULL` —
  the client whitelist and the Hub allowlist share one constant
  (`TRAFFIC_TAG_VALUES` in `@muzzle/protocol/admin`).
- `source_id` semantics are unchanged: it is set only from op outcome
  provenance (external secret sources), never from the traffic tag.
- The migration is in-place and idempotent (`ALTER TABLE ops_log ADD COLUMN
  traffic_tag TEXT` for pre-0.9.13 databases); existing rows are preserved
  and read back as `NULL` (untagged).
- Ephemeral pre-HELLO ops (no capabilities advertised) stay untagged, as do
  session-teardown synthetic rows emitted outside an op call.
