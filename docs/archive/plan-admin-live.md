# Admin-live (M2.5) — WebSocket-driven reads for the operator console

> **Superseded in part by `plan-admin-live-rethink.md`.** The log tail and the
> admin request surface were simplified after review: log history is paged over
> REST and only the live tail rides the socket; session history is a REST read;
> requests correlate by `reqId` instead of echoed payload identity. Sections
> 4.4–4.7, 6.1, 6.3, 6.5 and the test matrix below describe the _original_
> shipped design and are kept as the record of that iteration. Everything about
> the socket lifecycle, phases, presence and hard delete is unchanged.

> **Implementation plan.** Target: `feat/exclave-ui` @ `742ab02`. Owner-approved
> direction: the Exclaves page reads exclusively from the admin hub once a
> snapshot has landed; REST stays for commands (`POST /api/exclaves/build`,
> `DELETE /api/exclaves/:id`, `POST .../revoke`), artifacts (`.../download`) and
> external consumers (CLI, `e2e/`, `scripts/contract-bench.ts`).
>
> Gates for every step: `bun test`, `bun run typecheck` (6 workspaces),
> `bunx biome check web` with **exactly 16** pre-existing CSS warnings and zero
> new ones. No new CSS classes, no runtime dependencies, no git push.
>
> **Status: shipped on `feat/exclave-ui`** — `74d56fb` (socket watchdog),
> `ed84c21` (server events + request surface), `2418c48` (ExclavesPage phase
> model), `9a1bd6c` (dialog over the hub), `c1e4dbd` (server log tail),
> `7ef7272` (LogsPage tail), then docs/final gates. Final: full suite green,
> typecheck 6/6, biome at the 16-CSS budget, coverage manifest complete.
> Where the shipped code deviates from this text (e.g. the Logs page merges
> pages by id instead of replacing, so a page can never erase streamed rows),
> the commit message says so.

---

## 1. Overview

Today the console is a dual-writer: REST paints the exclave list and session
history, the admin socket patches presence on top, and a `wsBaseline` ref
arbitrates. The arbitration is correct but fragile — every new read surface
needs its own guard, and the Refresh button is a second writer by definition.

M2.5 removes the ambiguity by making the admin socket the only read transport:

- one baseline frame (`snapshot`) that both the subscribe path and the explicit
  `resync` request produce;
- full-fidelity events for the two mutations that REST owned (`exclave.created`,
  `exclave.deleted`);
- request/response reads for session history (`sessions.get` →
  `sessions.snapshot`) with live merges from the existing connection events;
- a live ops-log tail (`logs.subscribe` / `logs.page` / `logs.entry` /
  `logs.more`) with cursor pagination;
- a client that can tell a half-open socket from a healthy one, and labels the
  three honest states (`connecting`, `live`, `degraded`).

The result: **one writer per phase, by construction** — not by comparing
timestamps.

## 2. Non-goals

- No WS RPC for commands. `build`/`delete`/`revoke` stay REST and repaint via
  events. Command acknowledgement, retries and idempotency keys are out of
  scope.
- No `epoch`/`seq` on frames. Lost events inside a reconnect window are
  explicitly accepted and healed by the next snapshot; ordering per socket is
  total (see §4.4), so a global sequence number buys nothing until a second
  server or a resumable stream exists.
- No log-stream resume cursor (`after`) — see §10, deviation 1.
- No new REST endpoints, no changes to `/ws/admin` auth, paths or close codes.
- No protocol changes to the exclave TCP channel.
- No CSS additions (the 16-warning budget is a hard gate); the new UI states
  reuse `status-pill`, `mono-muted`, `count-pill` and `InlineError`.

## 3. Current state (verified in this tree)

| Fact                                                                                                                                                                                            | Where                                                                                        |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Admin inbound frames reach **only** `AdminWsTransport.message`, which calls `heartbeat()` and answers `ping`; every other type is silently dropped and never reaches `Hub.message()`.           | `server/src/features/hub/transport-ws-admin.ts:83-96`                                        |
| The hub pings admin sockets every `heartbeatIntervalMs` (30 s) and sweeps a silent channel after `sessionTimeoutMs` (90 s) with close `4408`.                                                   | `server/src/features/hub/service.ts:336-360`, `server/src/core/config.ts:115-118`            |
| The client pings every 30 s and has no pong timeout; a half-open TCP socket is only noticed when the browser eventually fires `onclose`.                                                        | `web/src/shared/admin-events.ts:66-95`                                                       |
| `ops_log.id` is `INTEGER PRIMARY KEY AUTOINCREMENT` — monotonic and safe as a pagination cursor.                                                                                                | `server/src/core/db.ts:18-30`                                                                |
| `GET /api/logs` returns newest-first, default 200, max 1000; `status`/`limit` are validated, not guessed.                                                                                       | `server/src/features/logs/service.ts:15-45`                                                  |
| Hard delete calls `runtime.revokeExclave(id)`, which broadcasts `exclave.revoked` **with a record whose `status` is still `"active"`** (the row is deleted, not revoked), then deletes the row. | `server/src/features/exclaves/routes.ts:196-205`, `server/src/features/hub/service.ts:82-91` |
| Build does not broadcast anything; other tabs learn about a new exclave only via REST Refresh.                                                                                                  | `server/src/features/exclaves/routes.ts:99-154`                                              |
| `web/src/shared/types.ts` already carries the frozen admin union and the full-shape `isExclaveRecord` guard.                                                                                    | `web/src/shared/types.ts:53-87`                                                              |

The hard-delete event is not just imprecise — it is a lie the client cannot
detect (`type: "exclave.revoked"` with `status: "active"`). M2.5 replaces it
with `exclave.deleted` and keeps `exclave.revoked` for the soft-revoke path
only.

## 4. Protocol additions

All additions are additive to the frozen v1 admin contract: existing frames keep
their shape, existing clients keep working (they ignore unknown `type`s), and no
close code changes.

### 4.1 Admin → hub request frames

Sent as text JSON over the existing `GET /ws/admin` socket, authenticated by the
same cookie/Bearer/Basic identity as the subscribe.

```json
{ "type": "resync" }
```

```json
{ "type": "sessions.get", "exclaveId": "ex_1a2b3c4d" }
```

```json
{ "type": "logs.subscribe", "exclaveId": "ex_1a2b3c4d", "status": "err", "limit": 200 }
```

```json
{ "type": "logs.more", "before": 4211, "limit": 200 }
```

```json
{ "type": "logs.unsubscribe" }
```

`{ "type": "ping", "ts": 1 }` is unchanged.

### 4.2 Hub → admin frames

```json
{
  "type": "snapshot",
  "stats": {
    "exclaves": { "total": 4, "active": 3, "revoked": 1, "connected": 1 },
    "secrets": { "total": 6 },
    "sessions": { "active": 1, "total": 3 }
  },
  "exclaves": [],
  "sessions": []
}
```

Reused verbatim for both the subscribe and the `resync` reply: one frame type,
one client guard, one baseline code path.

```json
{ "type": "exclave.created", "exclave": { "id": "ex_…", "name": "…", "status": "active", "connected": false, "…": "…" } }
{ "type": "exclave.deleted", "exclaveId": "ex_1a2b3c4d" }
```

```json
{ "type": "sessions.snapshot", "exclaveId": "ex_1a2b3c4d", "sessions": [] }
```

```json
{ "type": "logs.page", "entries": [], "oldestId": 4211, "hasMore": true }
{ "type": "logs.entry", "entry": { "id": 4212, "ts": "…", "exclaveId": "ex_…", "…": "…" } }
```

```json
{
  "type": "admin.error",
  "for": "sessions.get",
  "code": "not_found",
  "message": "Exclave not found.",
  "exclaveId": "ex_1a2b3c4d"
}
```

- `exclave` is the same full `ExclaveRecord` the REST list returns (masked
  token, presence fields). The page's `isExclaveRecord` guard applies unchanged.
- `exclave.deleted` carries only the id: after the row is gone there is nothing
  trustworthy to send, and the page already knows the name for its toast.
- `sessions` is `SessionRecord[]`, the same shape as
  `GET /api/exclaves/:id/sessions` (newest first, limit 100 — the REST limit is
  kept so both transports agree).
- `entries` are `OpLogRecord`s (the `GET /api/logs` shape). `oldestId` is the
  smallest `id` in the page, or `null` for an empty page. `hasMore` means older
  rows exist beyond `oldestId`.
- `admin.error.code` is one of `bad_request`, `not_found`, `rate_limited`.
  `for` echoes the request type; `exclaveId` is echoed when the request carried
  one. Errors never close the socket.

### 4.3 Validation rules (deny-by-default)

Parsing lives in a pure module (`server/src/features/hub/admin-requests.ts`) so
it is unit-testable without a server. A frame is only acted on when every field
it uses is valid; nothing is coerced.

| Frame                       | Accepted                                                                                                                                | Rejected → `admin.error`                                                 |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| `resync`                    | any extra fields ignored                                                                                                                | —                                                                        |
| `sessions.get`              | `exclaveId`: string, 1..128 chars                                                                                                       | `bad_request`                                                            |
| `logs.subscribe`            | `exclaveId`: absent, `null`, `""` or string 1..128; `status`: absent or `"ok"`/`"err"`; `limit`: absent or integer 1..500 (default 200) | `bad_request`                                                            |
| `logs.more`                 | `before`: integer ≥ 1; `limit`: absent or integer 1..500 (default = the channel's subscribed limit)                                     | `bad_request`; `bad_request` when the channel has no active subscription |
| `logs.unsubscribe`          | —                                                                                                                                       | —                                                                        |
| unknown `type`              | ignored silently, no reply                                                                                                              | —                                                                        |
| non-JSON / non-object frame | ignored silently                                                                                                                        | —                                                                        |

An unknown `exclaveId` in `sessions.get` answers `admin.error` with
`code: "not_found"` — the WS equivalent of the REST `404`, so the dialog can say
"this exclave no longer exists" instead of "no sessions recorded".

A per-channel sliding window of **20 request frames per 10 s** (the ops window,
mirrored) answers `admin.error` with `code: "rate_limited"` and drops the frame.
`ping` and unknown types do not consume the window; every recognized request
does, valid or not.

### 4.4 Ordering and race analysis

**Per-socket FIFO.** Every frame a channel emits — snapshot replies, event
broadcasts, pongs — goes through `AdminChannel.send` in the same event-loop turn
as the state change that caused it. Bun delivers frames of one socket in order.
Therefore, for a single admin socket, the frame sequence is a total order that
matches the server's mutation order.

**Snapshot is atomic with respect to events.** `resync` (and `subscribe`) does
`listExclaves()` + `listSessions()` synchronously and sends the frame in the same
turn. No event broadcast can interleave between the read and the send, because
broadcasts also run on that event loop and nothing awaits. Consequence: a
snapshot is a point-in-time baseline, and every event that follows it happened
after it. A client never needs to compare timestamps; it applies events on top
of the last snapshot.

**Resync vs concurrent events.** Two cases, both benign:

1. event → snapshot: the snapshot already contains the event's effect (it was
   written to SQLite before the broadcast), so applying the event first and then
   replacing the list with the snapshot converges.
2. snapshot → event: the event is newer than the baseline and is applied on top.

**Reconnect window.** Events emitted while the socket is down are lost. This is
accepted by the owner: the next subscribe snapshot heals them. Nothing in the
UI pretends otherwise — the page is in `degraded` and labelled "Reconnecting…",
and the first frame after reconnect is a full snapshot.

**Build POST vs `exclave.created`.** The event can land before the HTTP 201
(compile takes seconds; the row is inserted at the end either way). The page
upserts by `id`, so both orders converge and no duplicate row renders. The
existing upsert in `onBuilt` stays.

**DELETE vs `exclave.deleted`.** The route removes the row, then broadcasts. The
page filters by `id` (idempotent) and also closes the detail dialog if it is
open for that id. The optimistic local removal after the 204 is idempotent with
the event.

**Sessions.** `sessions.snapshot` is a synchronous DB read; `exclave.connected`
/ `exclave.disconnected` carry the same `SessionRecord` written before the
broadcast. A reply to `sessions.get` and an event for the same session cannot
contradict each other: the reply reflects the DB at read time, and the event is
either already included (if written before the read) or newer (if after).
Replies to successive `sessions.get` frames for the same exclave arrive in
request order because the handler is synchronous — the client may therefore keep
"last reply wins" per `exclaveId` without a request id. If the handler ever
becomes async, a request id must be added first (documented invariant).

**Logs.** `logs.subscribe` registers the filter and _then_ reads the page in the
same turn, and sends the page last. No insert can interleave, so the page is a
seamless baseline for the tail. When the filter changes, the new page replaces
the list; any `logs.entry` that was already queued belongs to the old filter and
is ordered **before** the new page, so the replacement discards it. The client
still dedupes by `id`, because `logs.more` pages and the live tail can overlap
by construction.

## 5. Server changes

### 5.1 `server/src/features/hub/ports.ts`

```ts
export interface AdminNotifications {
  subscribe(channel: AdminChannel): void;
  unsubscribe(channel: AdminChannel): void;
  heartbeat(channel: AdminChannel): void;
  /** A parsed admin request frame. Deny-by-default lives in the hub. */
  request(channel: AdminChannel, payload: Record<string, unknown>): void;
  broadcast(payload: unknown): void;
  shutdown(): void;
}
```

`AdminChannel` itself is unchanged (`send`/`close`/`ping`): the hub addresses
subscription state by the channel object, so no identity field is needed.

### 5.2 `server/src/features/hub/admin-requests.ts` (new)

```ts
export const ADMIN_LOG_PAGE_DEFAULT = 200;
export const ADMIN_LOG_PAGE_MAX = 500;
export const ADMIN_REQUEST_WINDOW_MS = 10_000;
export const ADMIN_REQUESTS_PER_WINDOW = 20;

export type AdminRequest =
  | { kind: "resync" }
  | { kind: "sessions.get"; exclaveId: string }
  | { kind: "logs.subscribe"; filter: OpLogFilter; limit: number }
  | { kind: "logs.more"; before: number; limit: number }
  | { kind: "logs.unsubscribe" };

export type ParsedAdminRequest =
  | { ok: true; request: AdminRequest }
  | { ok: false; for: string; code: "bad_request" };

/** `null` = unknown type: ignore (deny-by-default, never an error frame). */
export function parseAdminRequest(payload: Record<string, unknown>): ParsedAdminRequest | null;
```

Validation helpers are local and explicit (`isId`, `isLimit`, `isStatus`,
`isCursor`) — no `Number()` coercion of strings, no clamping of out-of-range
values (reject, like `GET /api/logs` rejects `limit=0`).

### 5.3 `server/src/features/hub/service.ts`

State:

```ts
interface LogSubscription { exclaveId: string | null; status: OpLogStatus | null; limit: number; }
interface AdminState { lastActivity: number; requests: number[]; logs: LogSubscription | null; }

private readonly adminChannels = new Map<AdminChannel, AdminState>();
```

Touched methods: `subscribe` (insert state), `unsubscribe`, `heartbeat`
(`state.lastActivity = now`), `broadcast` (iterate entries, delete on failed
send), `sweep` (read `state.lastActivity`), `shutdown` (unchanged semantics).

New / changed public methods:

```ts
/** Soft revoke: broadcast, then kick. Unchanged. */
revokeExclave(exclaveId: string): void;

/** Hard delete: kick the live socket without broadcasting a fake `revoked`. */
evictExclave(exclaveId: string): void;

/** Build: announce the new row to every admin channel. */
exclaveCreated(record: ExclaveRecord): void;   // broadcast { type: "exclave.created", exclave: record }

/** Hard delete completed: the row is gone. */
exclaveDeleted(exclaveId: string): void;        // broadcast { type: "exclave.deleted", exclaveId }

/** Request frames from the admin transport. */
request(channel: AdminChannel, payload: Record<string, unknown>): void;
```

`request` shape:

```
state = adminChannels.get(channel); if (!state) return;
parsed = parseAdminRequest(payload); if (!parsed) return;      // unknown type
if (!allowRequest(state, now)) { send admin.error rate_limited; return; }
if (!parsed.ok) { send admin.error bad_request; return; }
switch (parsed.request.kind) {
  resync            -> this.sendSnapshot(channel)
  sessions.get      -> getExclaveRow(db, id) ? listSessions(db, { exclaveId: id, limit: 100 })
                                              : admin.error not_found
                    -> send { type: "sessions.snapshot", exclaveId, sessions }
  logs.subscribe    -> state.logs = { ... }; page = listOpLogsPage(db, filter, { limit })
                    -> send { type: "logs.page", entries, oldestId, hasMore }
  logs.more         -> state.logs ?? bad_request; page = listOpLogsPage(db, filter, { before, limit })
                    -> send logs.page
  logs.unsubscribe  -> state.logs = null   (no reply)
}
```

`sendSnapshot` is unchanged and now serves three callers (subscribe, resync).
`message()` (exclave path) changes one line: `insertOpLog` returns the stored
record, and the hub calls `broadcastLogEntry(record)` after a successful insert.

```ts
private broadcastLogEntry(entry: OpLogRecord): void {
  for (const [channel, state] of Array.from(this.adminChannels)) {
    if (!state.logs || !matchesLogFilter(state.logs, entry)) continue;
    if (!channel.send({ type: "logs.entry", entry })) this.adminChannels.delete(channel);
  }
}
```

`evictExclave` is the current body of `revokeExclave` minus the broadcast:
look up the connection, set `closeReason = "revoked"`, `close("revoked")`. The
subsequent `closed()` → `finishDisconnection()` finds no exclave row (already
deleted) and broadcasts nothing — verified by test.

### 5.4 `server/src/features/hub/transport-ws-admin.ts`

```ts
message(ws, message) {
  const channel = this.channels.get(ws);
  if (!channel) return;
  const payload = parseWsPayload(message);
  if (!payload) return;                       // deny-by-default, socket stays open
  this.deps.notifications.heartbeat(channel); // any frame is a sign of life
  if (payload.type === "ping") { ...pong...; return; }
  this.deps.notifications.request(channel, payload);
}
```

Class comment updated: the socket is no longer one-way; it carries a small,
validated request surface (`resync`, `sessions.get`, `logs.*`).

### 5.5 `server/src/features/exclaves/routes.ts`

```ts
export interface ExclaveRuntime extends PresenceSource {
  revokeExclave(exclaveId: string): void; // soft revoke (unchanged)
  evictExclave(exclaveId: string): void; // hard delete: kick only
  exclaveCreated(record: ExclaveRecord): void;
  exclaveDeleted(exclaveId: string): void;
}
```

- `buildExclave`: after `insertExclave` succeeds and the record is built,
  `deps.runtime.exclaveCreated(body.exclave)` before `return json(body, 201)`.
  If the insert throws (409/unique), nothing is broadcast.
- `deleteExclave`: `deps.runtime.evictExclave(id)` → `deleteExclaveRow` →
  `deps.runtime.exclaveDeleted(id)` → artifact removal. `exclave.revoked` is
  **not** emitted on this path any more.
- `revokeExclave` route: unchanged.

### 5.6 `server/src/features/logs/repository.ts` + `index.ts`

```ts
/** Inserts one record and returns the stored shape (join included). */
export function insertOpLog(db: Database, entry: NewOpLog): OpLogRecord;

export function getOpLog(db: Database, id: number): OpLogRecord | undefined;

/** Newest-first page, optionally older than `before`; `hasMore` = older rows exist. */
export function listOpLogsPage(
  db: Database,
  filter: OpLogFilter,
  opts: { before?: number; limit: number },
): { entries: OpLogRecord[]; hasMore: boolean };

/** The single filter predicate shared by the page query and the live tail. */
export function matchesLogFilter(filter: OpLogFilter, entry: OpLogRecord): boolean;
```

`listOpLogsPage` uses `LIMIT limit + 1` and slices, so `hasMore` costs no extra
count. `insertOpLog` keeps its existing insert, then selects the row by
`lastInsertRowid` through `OPS_LOG_SELECT` (one indexed read per op; ops are
rate-limited to 20/10 s per exclave).

`matchesLogFilter` is exported from `features/logs/index.ts` together with
`getOpLog` and `listOpLogsPage`; the hub imports them from `../logs` exactly as
it already imports `insertOpLog`.

### 5.7 `server/src/app.ts`

No change expected: `runtime: hub` already passes the hub, which now satisfies
the widened `ExclaveRuntime`; `registerLogRoutes` is untouched. Typecheck is the
verification.

### 5.8 `docs/archive/protocol-v1.md`

Append to the **Admin** section (do not touch the frozen header, paths, auth or
close-code table):

- the two new event frames in the event list;
- a subsection "Admin requests (additive)" with the five request frames, the
  response frames, the validation table and the rate window;
- one paragraph on ordering: per-socket FIFO, snapshot read+send atomic with
  respect to broadcasts, lost events healed by the next snapshot, no
  epoch/seq.

## 6. Web changes

### 6.1 `web/src/shared/admin-events.ts`

```ts
export interface AdminEventsOptions {
  pingIntervalMs?: number; // 30_000
  pongTimeoutMs?: number; // 2 × pingIntervalMs (60_000)
  reconnectDelayMs?: (attempt: number) => number; // test seam; default capped jitter
}

export interface AdminEventsHandle {
  close(): void;
  /** false when the socket is not OPEN — the caller keeps its intent. */
  send(payload: unknown): boolean;
}

export function openAdminEvents(
  handlers: AdminEventsHandlers,
  options?: AdminEventsOptions,
): AdminEventsHandle;
```

Behaviour:

- `lastInboundAt` is refreshed at the top of `onmessage` — **any** frame (event,
  pong, malformed JSON that still arrived) proves the transport is alive.
- The ping interval doubles as the watchdog: before sending a ping, if
  `Date.now() - lastInboundAt >= pongTimeoutMs`, abandon the socket instead of
  pinging. Worst-case detection is `pongTimeoutMs + pingIntervalMs`.
- `abandon(ws)`: only if `socket === ws`; set `socket = null`, stop the ping
  timer, detach all four handlers, `ws.close()` best-effort, `onStatus(false)`,
  `scheduleReconnect()`. It does **not** wait for `onclose` — a half-open
  browser socket may never fire it.
- Every handler starts with `if (socket !== ws) return;` so a late `onclose`
  from an abandoned socket cannot schedule a second reconnect or flip status.
- `document.visibilitychange`: while hidden, the watchdog is skipped (background
  tabs clamp `setInterval` to ≥ 1 min, so a healthy socket would look dead). On
  becoming visible: `lastInboundAt = now`, send an immediate ping if OPEN,
  and if `socket === null` cancel the pending backoff timer and connect now.
- `send(payload)` returns `false` unless `readyState === OPEN`; never throws.
- Reconnect backoff, jitter and URL derivation are unchanged.

### 6.2 `web/src/shared/types.ts`

`AdminEvent` gains:

```ts
| { type: "exclave.created"; exclave: ExclaveRecord }
| { type: "exclave.deleted"; exclaveId: string }
| { type: "sessions.snapshot"; exclaveId: string; sessions: ExclaveSession[] }
| { type: "logs.page"; entries: OpLogEntry[]; oldestId: number | null; hasMore: boolean }
| { type: "logs.entry"; entry: OpLogEntry }
| { type: "admin.error"; for: string; code: "bad_request" | "not_found" | "rate_limited";
    message: string; exclaveId?: string }
```

New guards, same full-shape philosophy as `isExclaveRecord` (every field the UI
dereferences):

```ts
export function isExclaveSession(value: unknown): value is ExclaveSession;
export function isOpLogEntry(value: unknown): value is OpLogEntry;
```

`isExclaveSession` checks `id`/`exclaveId`/`exclaveName`/`connectedAt`/
`lastHeartbeatAt` strings, `remoteAddr`/`userAgent`/`closeReason` string-or-null,
`disconnectedAt` string-or-null, `durationSeconds` number-or-null.
`isOpLogEntry` checks `id`/`durationMs` numbers, `ts`/`exclaveId`/`status`
strings (status narrowed to `ok|err`), `params`/`method`/`errorCode`/
`exclaveName`/`sessionId` string-or-null, `opId` number-or-null,
`paramsTruncated` boolean.

### 6.3 `web/src/pages/ExclavesPage.tsx`

State model (replaces `wsBaseline`):

```ts
type Phase = "connecting" | "live" | "degraded";
const [phase, setPhase] = useState<Phase>("connecting");
const phaseRef = useRef<Phase>("connecting"); // read at apply time, written with setPhase
const eventsRef = useRef<AdminEventsHandle | null>(null);
const sessionListeners = useRef(new Set<(event: AdminEvent) => void>());
const [resyncing, setResyncing] = useState(false);
```

Writers per phase — no overlap possible:

| Phase                                                | Who may write `exclaves`                                                                                                             |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `connecting` (no snapshot yet on this mount)         | one REST cold-start `GET /api/exclaves`, applied only if `phaseRef.current === "connecting"`                                         |
| `live` (snapshot received on the current connection) | `snapshot`, `exclave.created`, `exclave.deleted`, `exclave.connected`, `exclave.disconnected`, `exclave.revoked`, `session.conflict` |
| `degraded` (had a baseline, socket down)             | only an explicit Refresh → REST `GET`, which keeps the phase `degraded`                                                              |

Transitions: `connecting --snapshot--> live`; `live --onStatus(false)--> degraded`;
`degraded --snapshot--> live`. `onStatus(true)` alone never sets `live` — only a
snapshot does, so "open but not yet subscribed" stays honest.

Event handling:

- `snapshot`: same guards as today (`exclaves` must be an array; drop malformed
  rows; all-malformed snapshot keeps the previous list). On success:
  `phaseRef.current = "live"; setPhase("live"); setExclaves(rows); setError(null); setResyncing(false)`.
- `exclave.created`: `isExclaveRecord` guard, then upsert by id (prepend when
  absent) — same rule as `onBuilt`.
- `exclave.deleted`: remove by id; `if (detailId === event.exclaveId) setDetailId(null)`.
- `exclave.connected|disconnected|revoked|session.conflict`: unchanged merge
  (including the `Math.max` downloads tally).
- Forward `exclave.connected` / `exclave.disconnected` to every
  `sessionListeners` entry after the list update (the dialog merges them).
- `admin.error`: ignored here (the dialog and the Logs page own theirs).

Refresh:

```ts
async function refresh() {
  if (eventsRef.current?.send({ type: "resync" })) { setResyncing(true); return; }
  // degraded / never connected: an explicit operator read, still labelled
  setLoading(true); ...GET /api/exclaves, apply unconditionally...
}
```

The `InlineError` retry calls the same `refresh()`. The button is disabled while
`loading || resyncing`.

UI: a live-state chip in `panel__head` next to the title, reusing existing
classes — `live` → nothing (or `status-pill status-pill--connected` with "Live"),
`connecting` → `status-pill status-pill--offline` with "Connecting…",
`degraded` → `status-pill status-pill--offline` with "Reconnecting…" and a
`title` explaining that the table shows the last hub state. No CSS edits.

`openAdminEvents` is stored in `eventsRef`; the effect cleanup calls
`handle.close()`.

Dialog props: `live={phase === "live"}`, `request={(payload) =>
eventsRef.current?.send(payload) ?? false}`, `subscribe={(fn) => { sessionListeners.current.add(fn); return () => sessionListeners.current.delete(fn); }}`
(both wrapped in `useCallback`).

### 6.4 `web/src/components/ExclaveDetailDialog.tsx`

REST is removed from this component.

```ts
interface Props {
  exclave: ExclaveRecord | null;
  live: boolean;                                  // phase === "live"
  request: (payload: unknown) => boolean;
  subscribe: (listener: (event: AdminEvent) => void) => () => void;
  onClose / onDownload / downloading / onDelete;   // unchanged
}
```

Effect (`[exclaveId, live]`):

1. On `exclaveId` change: `setSessions(null)`, `setSessionsError(null)`.
2. Subscribe to the page feed.
3. If `live`, `request({ type: "sessions.get", exclaveId })`; otherwise leave the
   current list and show "Live session history unavailable — reconnecting…".

Listener rules:

- `sessions.snapshot` with `exclaveId !== current` → ignore (this replaces the
  REST seq-guard; it is the mutation-proof check for "a reply for another
  exclave cannot leak into this dialog").
- `sessions.snapshot` with a matching id → filter rows through
  `isExclaveSession`; if the array was non-empty and every row was malformed,
  show an error instead of an empty history (same anomaly rule as the page
  snapshot).
- `exclave.connected` / `exclave.disconnected` with a matching `exclaveId` and a
  valid `session` → upsert by `session.id`, sorted newest-first, cap 100.
- `admin.error` with `for === "sessions.get"` and a matching `exclaveId` →
  `setSessionsError(message)`.

Pill: `disconnectedAt !== null` → `closeReason ?? "closed"`; otherwise
`live ? "live" : "stale"` with a title that says the list is the last live read.
The old `exclave.connected` condition is dropped: the session row, not presence,
is authoritative for "is this session open", and both now come from the same
server turn.

### 6.5 `web/src/pages/LogsPage.tsx`

Pure WS; the polling timer and every REST read go away.

- Opens its own `openAdminEvents` (the app mounts one page at a time, so this is
  never a second socket next to the Exclaves page).
- Dropdown: `snapshot.exclaves` from the subscribe (re-validated with
  `isExclaveRecord`). No `listExclaves()`.
- Rows: on `live`, send `logs.subscribe { exclaveId?, status?, limit: 200 }`
  (effect deps `[live, exclaveFilter, statusFilter]`). A filter change while
  offline stores the intent and sends it when the socket opens.
- `logs.page` → replace `entries`, `oldestId`, `hasMore`, clear `error`.
- `logs.entry` → prepend unless the id is already present; cap the in-memory list
  at 2000 rows (drop the tail).
- "Load more" → `logs.more { before: oldestId, limit: 200 }`, append older rows,
  update `oldestId`/`hasMore`, dedupe by id.
- `admin.error` with `for: "logs.subscribe" | "logs.more"` → inline error; rows
  stay on screen (`InlineError` already supports "showing the last successful
  read").
- Refresh button → `logs.subscribe` again (full reset); disabled while
  `resyncing`.
- States: `live` + empty → "No ops logged yet"; `connecting` → "Connecting to
  the live log…"; `degraded` → rows stay, banner "Live log paused —
  reconnecting…". The count pill reads from `entries`.

No REST fallback here: a static REST page cannot be merged into a tail without
pretending it is live, and the honest representation of a dead socket is a
paused tail. `GET /api/logs` stays for CLI/e2e/curl.

### 6.6 `web/src/api.ts`

Delete `listLogs`, `LogsQuery` and `listExclaveSessions` (now unused; the server
endpoints stay). `listExclaves` stays for the Exclaves cold start.

### 6.7 `web/test/stub-websocket.ts` (new) + test files

Extract the existing `StubWebSocket`/`lastSocket`/`tick` harness out of
`ExclavesPage.test.tsx` into a shared module so `LogsPage.test.tsx` and
`admin-events.test.ts` reuse it. Add `sent: string[]` (record every `send`) and
`firePong()` (`fireMessage({ type: "pong", ts: 0, serverTime: "…" })`). Keep
`fireOpen`/`fireMessage`/`fireRaw`/`fireClose` and the static `instances` reset.

## 7. Rollout order

Each step is independently shippable and leaves all gates green. Steps 2, 3, 5
and 7 are server-only and safe to land before their client half (the current
client ignores unknown event types).

1. **Client half-open detection.** `admin-events.ts` options/handle/watchdog +
   `admin-events.test.ts`. No protocol change; no page change (callers adapt to
   the object return in the same step).
2. **Server: `exclave.created` / `exclave.deleted`.** Split `evictExclave`,
   extend `ExclaveRuntime`, hook build/delete, docs, `ws.test.ts` +
   `exclaves.test.ts` coverage.
3. **Server: admin request surface.** `admin-requests.ts`, hub state map,
   `request()`, rate window, transport forwarding, `admin.error`, `resync`,
   docs, unit + integration tests.
4. **Client: phase model + resync + created/deleted.** `types.ts` union,
   `ExclavesPage.tsx`, rewritten page tests (Refresh = resync, degraded = REST).
5. **Server: `sessions.get` / `sessions.snapshot`.** Hub handler + tests.
6. **Client: dialog over WS.** `ExclaveDetailDialog.tsx`, page plumbing, rewritten
   dialog tests, `api.ts` trim (`listExclaveSessions`).
7. **Server: logs frames.** Repository page/insert/get/filter helpers, hub
   `logs.*` handlers, `logs.entry` broadcast, unit + integration tests.
8. **Client: Logs page live tail.** `LogsPage.tsx`, rewritten `LogsPage.test.tsx`,
   `api.ts` trim (`listLogs`).
9. **Final pass.** Docs read-through, full `verify`-level gate run, CSS warning
   count check (must stay 16).

## 8. Test matrix

Every new behaviour has a named test; a removed guard must fail a named test.

### 8.1 Server unit — `server/src/features/hub/admin-requests.test.ts` (new)

| Test                                                            | Guards                                   | Fails if                                              |
| --------------------------------------------------------------- | ---------------------------------------- | ----------------------------------------------------- |
| `resync is accepted with any extra fields`                      | lenient on unknown fields                | the parser starts rejecting forward-compatible frames |
| `unknown request types are ignored, not answered`               | deny-by-default (`null`, no error frame) | a typo in the client turns into an error storm        |
| `sessions.get requires a bounded string id`                     | id type/length validation                | `exclaveId: 42` or a 10 KB id reaches SQL             |
| `logs.subscribe rejects unknown status and out-of-range limits` | status enum, 1..500, integer-only        | `limit: "10"`, `0`, `501`, `1.5` are coerced/clamped  |
| `logs.subscribe treats null/empty exclaveId as "all exclaves"`  | filter normalisation                     | `""` becomes a filter that matches nothing            |
| `logs.more requires a positive integer cursor`                  | `before ≥ 1`                             | `before: 0` silently pages from the top               |
| `logs.more defaults its limit to the subscribed limit`          | limit inheritance                        | `more` suddenly returns 200 while the page was 50     |

### 8.2 Server unit — `server/src/features/logs/logs.test.ts` (extend)

| Test                                                         | Guards                            | Fails if                                                    |
| ------------------------------------------------------------ | --------------------------------- | ----------------------------------------------------------- |
| `insertOpLog returns the stored record with the joined name` | live-entry shape parity with REST | `logs.entry` loses `exclaveName` or `paramsTruncated`       |
| `listOpLogsPage is newest-first and honours before`          | cursor pagination                 | `before` is applied as `<=` and duplicates the boundary row |
| `listOpLogsPage reports hasMore with limit+1`                | honest truncation                 | the last page shows "Load more" forever                     |
| `matchesLogFilter mirrors the SQL filter`                    | one predicate for page and tail   | the tail delivers entries the page would have filtered out  |

### 8.3 Server integration — `server/test/ws.test.ts` (extend `admin WebSocket`)

| Test                                                            | Guards                       | Fails if                                               |
| --------------------------------------------------------------- | ---------------------------- | ------------------------------------------------------ |
| `resync re-reads the fleet, not the subscribe snapshot`         | resync is a fresh read       | the hub caches or replays the old snapshot             |
| `exclave.created is broadcast on build`                         | build hook                   | another tab never sees a new exclave                   |
| `hard delete broadcasts exclave.deleted and no revoked`         | delete sequence              | the fake `revoked`(status `active`) event returns      |
| `soft revoke still broadcasts exclave.revoked`                  | revoke path untouched        | the split breaks the existing contract                 |
| `delete kicks the live socket and broadcasts no disconnected`   | evict-before-delete ordering | a deleted row is resurrected in the UI by a late event |
| `sessions.get answers only the requested exclave`               | per-id query                 | sessions of another exclave leak into the dialog       |
| `sessions.get on an unknown exclave is admin.error/not_found`   | not-found path               | an empty list masquerades as "no sessions yet"         |
| `malformed admin requests are rejected and the socket survives` | validation + no close        | a bad frame kills the feed                             |
| `unknown admin frames are ignored and ping still answers`       | deny-by-default              | unknown types are answered or close the socket         |
| `the admin request window rate-limits a flood`                  | 20/10 s window               | a UI loop can hammer SQLite                            |
| `logs.subscribe pages, then tails new entries`                  | subscribe atomicity + tail   | the first entry after subscribe is lost                |
| `logs.subscribe filters by exclave and status`                  | live filter                  | another exclave's ops appear in a filtered tab         |
| `logs.more pages backwards with an honest hasMore`              | pagination                   | the client can never reach older rows                  |
| `logs.more without a subscription is bad_request`               | state precondition           | a stray `more` queries the whole table                 |
| `logs.unsubscribe stops the tail`                               | unsubscribe                  | frames keep arriving after leaving the tab             |
| `a live log entry carries the stored params text`               | record parity                | the tail re-serialises or un-truncates params          |

### 8.4 Web — `web/src/shared/admin-events.test.ts` (new)

| Test                                                                         | Guards                             | Fails if                                         |
| ---------------------------------------------------------------------------- | ---------------------------------- | ------------------------------------------------ |
| `a socket that stops answering pings is abandoned and reconnected`           | pong watchdog                      | a half-open socket stays "live" forever          |
| `any inbound frame counts as liveness`                                       | liveness definition                | a busy event stream is killed for a missing pong |
| `a late close from an abandoned socket does not schedule a second reconnect` | generation guard (`socket !== ws`) | duplicate sockets multiply after a force close   |
| `send returns false while the socket is not open`                            | handle contract                    | callers believe a resync was delivered           |
| `a hidden tab does not abandon a healthy socket`                             | visibility guard                   | backgrounded tabs reconnect in a loop            |
| `malformed frames are dropped without changing status`                       | frame guard                        | a bad frame tears the feed down                  |

### 8.5 Web — `web/src/pages/ExclavesPage.test.tsx` (rewrite + extend)

| Test                                                                     | Guards                             | Fails if                                     |
| ------------------------------------------------------------------------ | ---------------------------------- | -------------------------------------------- |
| `cold start paints from REST while the socket is connecting`             | `connecting` writer                | the table is blank for the whole first paint |
| `the first snapshot replaces the REST paint and marks the view live`     | phase transition                   | the chip says "Reconnecting" while live      |
| `a late REST response cannot overwrite a live snapshot`                  | apply-time phase guard             | the old dual-writer rollback returns         |
| `Refresh sends resync and repaints from the snapshot`                    | resync path                        | Refresh falls back to REST while live        |
| `Refresh while the socket is down falls back to REST and stays degraded` | degraded writer                    | the operator has no escape hatch             |
| `exclave.created adds a row REST never mentioned`                        | created event                      | a build in another tab is invisible          |
| `exclave.deleted removes the row and closes its dialog`                  | deleted event                      | a deleted exclave stays clickable            |
| `a malformed exclave.created is dropped`                                 | `isExclaveRecord` on the new event | a partial record poisons the row             |
| `events lost during a reconnect are healed by the next snapshot`         | resubscribe baseline               | stale presence survives a reconnect          |
| `exclave.connected merges into the REST-painted list`                    | existing merge                     | presence regresses                           |
| `exclave.disconnected paints the row offline`                            | existing merge                     | presence regresses                           |
| `exclave.revoked outranks a live connection in the same event`           | precedence                         | revoked rows show "Connected"                |
| `session.conflict surfaces the conflict badge`                           | conflict merge                     | conflicts become invisible                   |
| `a partial event record cannot poison good state via spread`             | full-shape guard                   | `undefined` overwrites live fields           |
| `a hub event read before a download cannot roll back the local tally`    | `Math.max` tally                   | the download counter flickers down           |
| `an all-malformed snapshot keeps the previous list`                      | anomaly rule                       | a protocol bug empties the fleet             |
| `a snapshot without an exclaves array is ignored`                        | frame guard                        | a renamed key blanks the table               |

### 8.6 Web — dialog tests (inside `ExclavesPage.test.tsx`)

| Test                                                                  | Guards                          | Fails if                                               |
| --------------------------------------------------------------------- | ------------------------------- | ------------------------------------------------------ |
| `opening the dialog sends sessions.get over the socket`               | no REST session read            | the dialog silently keeps polling REST                 |
| `sessions.snapshot renders the history`                               | response handling               | the dialog stays on "Loading sessions…"                |
| `a sessions.snapshot for another exclave is ignored`                  | id-keyed guard (replaces seq)   | history of the previous row leaks                      |
| `exclave.disconnected while the dialog is open closes the live row`   | live merge                      | the dialog shows "live" for a closed session           |
| `exclave.connected while the dialog is open adds a row`               | live merge                      | new sessions need a reopen                             |
| `the dialog re-requests sessions after a reconnect`                   | `live` dependency               | the dialog shows pre-outage history forever            |
| `a malformed sessions.snapshot is not rendered as an empty history`   | full-shape guard + anomaly rule | a protocol bug looks like "no sessions"                |
| `offline dialog marks open rows stale`                                | honest pill                     | a stale row claims to be live                          |
| `opening the dialog while offline sends nothing and loads on connect` | queued intent                   | the dialog is stuck on "unavailable" after a reconnect |

### 8.7 Web — `web/src/pages/LogsPage.test.tsx` (rewrite)

| Test                                                              | Guards          | Fails if                               |
| ----------------------------------------------------------------- | --------------- | -------------------------------------- |
| `renders logs.page rows with exclave, method, params and outcome` | page frame      | the tab regresses to a blank table     |
| `a live logs.entry prepends a row without a refetch`              | tail            | the tail is really polling             |
| `duplicate ids from a page overlap are merged`                    | id dedupe       | reloading duplicates rows              |
| `a filter change resubscribes and replaces the page`              | subscribe reset | rows of the old filter linger          |
| `load more requests logs.more before the oldest id`               | cursor          | pagination skips or repeats rows       |
| `the exclave dropdown comes from the snapshot, not REST`          | no REST read    | a hidden `/api/exclaves` call survives |
| `no /api/logs request is made`                                    | polling removal | the 5 s poll returns                   |
| `a malformed logs.entry is dropped`                               | `isOpLogEntry`  | a partial entry crashes the render     |
| `a degraded socket keeps the rows and shows the paused banner`    | honest state    | rows vanish on a blip                  |
| `admin.error for logs.subscribe surfaces inline`                  | error frame     | a rejected subscription looks empty    |

## 9. Risks and mitigations

| Risk                                                          | Mitigation                                                                                                                                                                                                                                         |
| ------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Half-open socket not detected** (NAT drop, sleeping laptop) | app-level pong watchdog at 2 × 30 s; any inbound frame counts; force-abandon does not wait for `onclose`; server sweep (90 s) is the second line.                                                                                                  |
| **False positive on a throttled background tab**              | watchdog skipped while `document.visibilityState === "hidden"`; on visible, `lastInboundAt` is reset and a ping is sent immediately.                                                                                                               |
| **Proxy kills idle WS**                                       | app ping every 30 s (well under common 60 s idle caps); reconnect with capped jittered backoff.                                                                                                                                                    |
| **First paint**                                               | one REST cold start on the Exclaves page, applied only while `connecting`; the Logs tab shows "Connecting…" instead of inventing a static page.                                                                                                    |
| **Log volume**                                                | ops are rate-limited to 20/10 s per exclave; page capped at 200/500; in-memory tail capped at 2000 rows; only the Logs tab subscribes; a failed `send` drops the channel (it reconnects and resubscribes).                                         |
| **Multi-tab**                                                 | each tab owns a socket and its own phase; REST commands broadcast to all tabs; per-tab `exclave.created`/`deleted` keep every tab honest.                                                                                                          |
| **Snapshot size**                                             | unchanged from today's subscribe snapshot (full fleet + 100 sessions). Resync frequency is bounded by the 20/10 s window.                                                                                                                          |
| **Rate limit hits a real operator**                           | 20 requests/10 s is far above human use; the Refresh button disables itself while a resync is in flight.                                                                                                                                           |
| **Old client bundles**                                        | `exclave.created`/`deleted` are additive and ignored by old bundles; old tabs keep working and still see `exclave.revoked` on soft revoke. Hard-delete visibility for an old bundle regresses — accepted (the SPA ships with the server), see §10. |

## 10. Deviations from the agreed scope (flagged)

1. **`logs.subscribe` has no `after` cursor.** With the subscribe page and the
   tail registration performed in the same synchronous turn, there is no gap to
   close; a cursor would only help resuming a stream, and the owner already
   accepted lost events healed by a full page. Rejected for the same reason as
   `epoch`/`seq`: no consumer needs it yet.
2. **Hard delete no longer emits `exclave.revoked`.** The current event is
   factually wrong (type says revoked, payload says `status: "active"`).
   `exclave.deleted` replaces it; soft revoke is unchanged. A pre-M2.5 client
   bundle loses delete visibility until it refreshes — accepted because the SPA
   is served by the server.
3. **Cold start keeps one REST `GET /api/exclaves`.** The owner allowed this;
   it is the only honest answer for a WS-blocked environment on the fleet view,
   and the phase guard makes it provably non-overlapping with the hub. The Logs
   tab is pure WS.
4. **New `admin.error` frame** (not requested). Without it, `not_found`,
   `bad_request` and `rate_limited` are indistinguishable from a dropped frame
   and the dialog cannot tell "no sessions" from "gone".
5. **Per-channel admin request window** (20/10 s, mirroring ops). Cheap, and it
   keeps a buggy client from turning a UI loop into a SQLite loop.
6. **Session live updates use the existing event stream** (`exclave.connected` /
   `exclave.disconnected` are already full session records) plus a page-level
   listener set — no per-topic subscription frame, no second socket.
7. **Baseline log pages replace; older pages merge.** After the Argon review
   this is no longer a plain "refresh is a merge": `logs.page` echoes `before`
   (null = fresh subscription baseline → the client replaces its table;
   a number = an older `logs.more` page → merged by id). Merging a baseline
   over retained rows left a silent middle gap after a disconnect — retained
   tail rows sat below the new page where the server's page no longer
   reaches, and pagination could not fill it. `oldestId`/`hasMore` still
   describe the page that carries them.
8. **Downloads tally has one over-count window (pre-existing).** If a hub event
   carrying the already-incremented count lands between the server's
   `incrementDownloads` and the local `+1`, the row double-counts once;
   `Math.max` covers the rollback direction only. Single operator tab, cosmetic
   counter — noted, not fixed.

## 11. Open questions for the owner

1. **`exclave.deleted` payload**: id only (chosen) or the last known record for a
   richer toast? Id-only is smaller and cannot go stale, but a toast cannot name
   an exclave the page never saw.
2. **Hard-delete compatibility**: is dropping `exclave.revoked` before
   `exclave.deleted` acceptable (chosen), or should one release emit both so an
   older cached bundle still reacts?
3. **Log tail across a disconnect**: confirm that losing entries produced while
   offline is acceptable (chosen: full page reset on reconnect), rather than
   adding a resume cursor later.
4. **Admin request rate limit**: are 20 requests / 10 s per socket right, or
   should resync be exempt from the window (Refresh spam is the realistic
   offender)?
5. **Dialog while the socket has never connected**: confirm "session history
   unavailable — reconnecting" is acceptable (chosen) instead of a one-off REST
   fallback for that single read.
