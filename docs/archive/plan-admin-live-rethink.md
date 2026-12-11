# Admin-live rethink — REST for pages, socket for the tail

> **Revision of `plan-admin-live.md`.** Same milestone (M2.5), same invariants,
> smaller protocol. Written after the review of `feat/exclave-ui` @ `17e353f`.
> Target branch: `feat/exclave-ui-rethink`.

## 1. Why

M2.5 shipped a request/response layer over the admin socket: `sessions.get` →
`sessions.snapshot`, `logs.subscribe`/`logs.more` → `logs.page`. It worked, but
one user-visible page grew a protocol of its own:

- page size, a cursor and `hasMore` on the wire (`logs.page.oldestId/hasMore`);
- the filter and the request cursor echoed back as correlation identity
  (`logs.page.filter`, `logs.page.before: null` = "replace", number = "merge");
- a per-channel sliding rate window for five request types;
- re-arm semantics for an evicted channel, per request type.

None of that is needed to show a log page. The review's conclusion: REST already
1.1 does paging, validation and limits, and it works while the socket is down.
The socket should carry only what a live feed actually needs.

## 2. What changed

| Before (17e353f)                                        | After (this branch)                                        |
| ------------------------------------------------------- | ---------------------------------------------------------- |
| `logs.subscribe {filter, limit}` → `logs.page` baseline | `GET /api/logs?…&before=` first page                       |
| `logs.more {before}` → `logs.page` merge page           | `GET /api/logs?before=<oldest>`                            |
| `logs.page.filter` / `before` echo as identity          | client-side generation counter (it knows its own requests) |
| `sessions.get` → `sessions.snapshot`                    | `GET /api/exclaves/:id/sessions`                           |
| `admin.error {for, exclaveId}` routing by payload echo  | `admin.error {for, reqId}`                                 |
| rate window 20 req / 10 s over five verbs               | one floor: `resync` ≤ 1 / s per channel                    |
| one socket per page                                     | one app-level socket (`AdminLiveProvider`)                 |
| `hasMore` from a server page                            | client asks `limit + 1`                                    |

Removed outright: `ADMIN_LOG_PAGE_*`, `ADMIN_SESSIONS_LIMIT`, the sliding-window
helpers, `listOpLogsPage`, `sessions.snapshot`, `logs.page`, `logs.subscribe`,
`logs.more`, `logs.unsubscribe`, the page-level `filterRef`/echo guards, the
dialog's `request` prop.

Kept unchanged: the snapshot + presence events, every phase rule, hard-delete
semantics, the 64 KiB inbound cap, honest channel eviction
(`1001 send_failed`), all runtime shape guards.

## 3. Wire contract

```json
C→S { "type": "ping", "ts": 1 }
C→S { "type": "resync", "reqId": "refresh-1" }
C→S { "type": "logs.watch", "exclaveId": "ex_…|null", "status": "ok|err|null", "reqId": 7 }
C→S { "type": "logs.unwatch" }
S→C { "type": "snapshot", …, "reqId": "refresh-1" }   // echo on a resync
S→C { "type": "logs.entry", "entry": { … } }
S→C { "type": "admin.error", "for": "…", "code": "bad_request|rate_limited", "message": "…", "reqId": 7 }
```

`reqId`: string 1..64 chars or a non-negative safe integer, optional. A malformed
one is `bad_request` answered without an echo. `logs.watch` is fire-and-forget;
`logs.unwatch` is silent. Unknown `type` is ignored and never re-arms a channel.

REST: `GET /api/logs` gained the exclusive `before` cursor. The response stays a
plain `OpLogRecord[]`; "there is more" is `limit + 1`, so no protocol field and
no COUNT query.

## 4. Client shape

`AdminLiveProvider` (`web/src/shared/admin-live.tsx`) owns the only socket:

- fleet state (`exclaves`), phase, `isLive()` (sync, ref-based), `send`,
  `resync` (increments `reqId`), `subscribe`, `seed` (cold start, applies only
  before the first snapshot), `upsert`/`remove`/`bumpDownloads` for local
  actions;
- pages no longer open sockets, so navigating Exclaves ↔ Logs no longer
  reconnects or re-snapshots;
- `onReconnectAttempt` every third failure runs `probeSession()`: a WS upgrade
  refused with 401 is indistinguishable from a network error in the browser,
  but a REST 401 dispatches `UNAUTHORIZED_EVENT` and the app leaves for /login.
  This closes the gap created when the Logs page stopped being the app's only
  periodic REST call.

`LogsPage`:

- first page on mount, on filter change and on the transition back to live;
- `logs.watch` is sent before the first read, so an op inserted between the
  watch and the read is in the page, and one inserted after is in the tail;
- merge by id; `baseline` reads keep only tail rows newer than the page and
  drop older history (a reconnect gap must not become invisible), while the
  operator's Refresh merges and keeps loaded history;
- pagination is `GET /api/logs?before=<oldest rendered id>`, generation-guarded
  against a first-page read racing it;
- `logs.unwatch` on unmount (the socket outlives the page).

`ExclaveDetailDialog`: history is `GET /api/exclaves/:id/sessions`; it re-reads
when the dialog opens, when the tail first proves itself, and when the feed
returns. Live `exclave.connected/disconnected` frames are still merged by
`session.id`.

## 5. Compatibility

- **Old bundle, new server**: the old client polls REST every 5 s and sends
  `logs.subscribe`/`sessions.get`, which are now unknown types — ignored
  silently. The page keeps working through REST, just without a live tail; the
  dialog's sessions request never arrives, which is the pre-M2.5 behaviour.
- **New bundle, old server** (17e353f): `logs.watch` is unknown and ignored, so
  the Logs page has no live tail; REST paging still works. `resync` still
  answers a snapshot, but without `reqId` — the client's spinner is also cleared
  by any snapshot. Session history reads REST, which exists on both versions.
- **Hard delete** is unchanged: `exclave.deleted` only, no fake `revoked`.

## 6. Tests

Server: `admin-requests.test.ts` (frames, reqId bounds, retired frames are
unknown), `hub-admin-channel.test.ts` (watch is silent, resync echo, floor,
bad filter keeps the old tail, re-arm carries `reqId`, eviction algebra),
`ws.test.ts` (REST `before` paging over HTTP, tail/watch/unwatch, retired frames
ignored, oversize 1009), `logs.test.ts` (`before` cursor + 400 on garbage).

Web: `admin-live.test.tsx` (one socket, snapshot/seed rules, local actions,
resync ids, degrade keeps the fleet, subscriber fan-out), `LogsPage.test.tsx`
(REST page without a socket, no polling, watch/unwatch, tail merge, paging
cursor, filter race by generation, reconnect baseline, REST paging while dead,
malformed bodies, refresh error keeps the last read), `ExclavesPage.test.tsx`
(dialog history over REST, reconnect re-read, offline dialog, malformed/error
bodies, live upserts), `admin-events.test.ts` (reconnect attempt callback).

## 7. Gates

`bun test` (489 pass), `bun run typecheck` 6/6, `bunx biome check` 0 errors and
the pre-existing 16 CSS warnings, no new dependencies, no CSS changes.

## 8. Accepted limits

- A watch/read cross-transport race exists in theory (WS registration vs HTTP
  read); the page sends the watch first and re-reads on reconnect. At the ops
  rate limit this is not observable.
- The first live transition re-reads the page even though the mount read just
  happened (two cheap GETs on first paint).
- A reconnect rebuilds the table from one page: history loaded with "Load
  older" is dropped on an outage. Honest (no assembly of a page across a gap)
  and one click away from being reloaded.
- `MAX_ROWS = 2000` still truncates silently; `hasMore` keeps offering older
  pages. Unchanged from 17e353f.
