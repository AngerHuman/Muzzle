# Muzzle Server — Hono

Muzzle server on Bun 1.4 + [Hono](https://hono.dev). Replaces the previous
minimal `Bun.serve` (client build + `/_temp/secret`) with a UI API and
WebSocket hub. The old MCP endpoints `/build` and `/_temp/secret*` were
intentionally removed: the client contract will be redesigned separately.

Stack: `hono` is the only runtime dependency; everything else is built into
Bun (`bun:sqlite`, `Bun.serve`, `Bun.spawn`, `node:crypto`, `node:fs`).

---

## 1. Structure

```
server/
  src/
    index.ts          # bootstrap: config → db → reconcile → hub → app → Bun.serve
    app.ts            # Hono application: middleware, REST, SPA, CORS, errors
    config.ts         # env reading, banner, demo/generated password
    db.ts             # bun:sqlite, schema, PRAGMA, reconcile
    auth.ts           # cookie sessions, Basic, rate limit, SHA-256
    ws.ts             # Hub: clients/admins, heartbeat, snapshot, broadcast
    ws-adapter.ts     # createBunWebSocket() from hono/bun
    seed.ts           # demo data and VAULT_SEED_FILE_PATH import
    http.ts           # ApiError, JSON helpers, clientIp
    types.ts          # UI contract (ClientRecord, SecretRecord, SessionRecord…)
    services/
      build.ts        # validation, token, mock/real build, queue of 2
      clients.ts      # read/write clients + session aggregates
      secrets.ts      # secrets CRUD, masking, modes/scopes
      sessions.ts     # session history, closing, durationSeconds
      stats.ts        # GET /api/stats
    utils/
      crypto.ts       # SHA-256, random, constant-time compare
      mask.ts         # masking values and tokens
      validation.ts   # manual input validation
  test/               # bun:test: API, WS, restart, SPA, real build
  README.md
```

Request flow:

```
┌────────────┐   HTTP + cookie   ┌──────────────────────────────┐
│  React UI  │ ────────────────▶ │ Hono app (app.ts)            │
│ web/dist   │                   │  CORS → no-store → auth      │
└────────────┘                   │  → route → service           │
      │                          └──────────────┬───────────────┘
      │ WebSocket /ws                           │ SQL
      ▼                                         ▼
┌──────────────────────────────┐        ┌──────────────────────┐
│ Hono Bun WS adapter (ws.ts)  │        │ bun:sqlite           │
│ client/admin, heartbeat,     │◀──────▶│ secrets/clients/     │
│ snapshot, broadcasts         │        │ sessions/admin_      │
└──────────────────────────────┘        │ sessions             │
                                        └──────────────────────┘
```

`index.ts` wires everything in `startServer(config)`: opens the DB, runs
reconciliation, imports the seed, creates `Hub`, `createApp()`, and `Bun.serve`.
Tests call the same `startServer()` with a temporary DB and `port: 0`, so
the real runtime is tested, not just `app.request()`.

---

## 2. Authentication

### Administrator Password

Order:

1. `MUZZLE_WEB_PASSWORD` (alias `MUZZLE_SERVER_PASSWORD`);
2. if `NODE_ENV !== "production"` — demo password `muzzle`;
3. otherwise — a random password (generated on startup and printed in the banner).

The password is not compared directly: both strings are hashed with SHA-256, then
the bytes are compared with an XOR loop (constant-time). The password is never
logged, except for the generated password in the startup banner — otherwise it
would be impossible to sign in.

### Cookie Session

`POST /api/auth/login` creates an opaque token (32 random bytes, base64url) and
stores **only** `sha256(token)` in `admin_sessions`. Cookie:

```
muzzle_session=<token>; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200
```

`Secure` is added if the request arrived over HTTPS or with
`x-forwarded-proto: https`. TTL is 12 hours. Sessions survive restarts because
the DB stores the hash rather than an in-memory map.

`GET /api/auth/session` returns `{ authenticated: true, user, expiresAt }`
or `401 { error: "Not authenticated." }`. `POST /api/auth/logout` deletes
the session row and sets `Max-Age=0`.

### Basic for CLI

All API routes accept
`Authorization: Basic base64("<username>:<password>")`.
This is convenient for curl and tests; no cookie is required. Username is
`MUZZLE_WEB_USERNAME` (defaults to `operator`). Basic over HTTP transmits the
password in plaintext — use TLS/reverse proxy.

### Rate Limit

At most 8 failed sign-in attempts per IP in 60 seconds. The 9th attempt gets:

```json
{ "error": "Too many sign-in attempts. Try again in a minute." }
```

with status `429` and a `Retry-After` header (seconds). A successful sign-in
clears the counter. The IP is taken from the first value of `x-forwarded-for`,
otherwise from Bun's `server.requestIP()`. `x-forwarded-for` can only be trusted
behind a controlled proxy — this is a known limitation.

### WebSocket Auth

- Client: `GET /ws?role=client&token=<raw>` or
  `Authorization: Bearer <token>`. Checks `sha256(token)` against
  `clients.token_hash` and `revoked_at IS NULL`. Invalid/revoked token:
  upgrade succeeds, then closes with `4401 invalid_token`.
- Admin: `GET /ws?role=admin` + cookie `muzzle_session`, or
  `?auth_token=base64("<username>:<password>")`, or Basic. Invalid
  credentials — HTTP `401` **before** upgrade.

---

## 3. SQLite

Uses `bun:sqlite` without an ORM. On open:

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

The schema is created idempotently:

```sql
CREATE TABLE IF NOT EXISTS secrets (
  id TEXT PRIMARY KEY,
  key TEXT NOT NULL UNIQUE,
  value TEXT NOT NULL,
  plain INTEGER NOT NULL DEFAULT 0 CHECK (plain IN (0,1)),
  inject INTEGER NOT NULL DEFAULT 1 CHECK (inject IN (0,1)),
  rest INTEGER NOT NULL DEFAULT 1 CHECK (rest IN (0,1)),
  allowed_domains TEXT NOT NULL DEFAULT '[]',
  allowed_bins TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS clients (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  token_hash TEXT NOT NULL UNIQUE,
  token_prefix TEXT NOT NULL,
  base_url TEXT NOT NULL,
  target TEXT NOT NULL,
  artifact_path TEXT,
  artifact_size INTEGER NOT NULL DEFAULT 0,
  downloads INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  connected_at TEXT NOT NULL,
  disconnected_at TEXT,
  last_heartbeat_at TEXT NOT NULL,
  remote_addr TEXT,
  user_agent TEXT,
  close_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_client ON sessions(client_id, connected_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_open ON sessions(disconnected_at)
  WHERE disconnected_at IS NULL;

CREATE TABLE IF NOT EXISTS admin_sessions (
  token_hash TEXT PRIMARY KEY,
  user_name TEXT NOT NULL,
  role TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expiry ON admin_sessions(expires_at);
```

Only SHA-256 hashes of client tokens and admin sessions are stored in the DB.
The raw client token exists only in the build artifact and in the env of the
build child process.

### Reconciliation After Restart

Before accepting traffic:

```sql
UPDATE sessions
SET disconnected_at = ?, close_reason = 'server_restart'
WHERE disconnected_at IS NULL;
```

This way history survives crashes/restarts: old open sessions are closed with
reason `server_restart`, and a new connection always creates a new row.
On graceful shutdown (`SIGINT`/`SIGTERM`), the hub closes sockets with code
`1001 server_shutdown` and marks sessions with `server_shutdown`.

---

## 4. REST API

All responses are JSON, errors are always `{ "error": "<string>" }`, and API
responses have `cache-control: no-store`. `GET /api/clients` and
`GET /api/secrets` return arrays, not wrappers.

| Method | Path                                  | Auth         | Response                                   |
| ------ | ------------------------------------- | ------------ | ------------------------------------------ |
| GET    | `/api/health`                         | —            | `{ "ok": true, "mock": false }`            |
| POST   | `/api/auth/login`                     | —            | `{ user, expiresAt }` + `Set-Cookie`       |
| GET    | `/api/auth/session`                   | cookie/Basic | `{ authenticated: true, user, expiresAt }` |
| POST   | `/api/auth/logout`                    | cookie       | `{ "ok": true }`                           |
| GET    | `/api/clients`                        | admin        | `ClientRecord[]`                           |
| POST   | `/api/clients/build`                  | admin        | `201 { client, fileName }`                 |
| GET    | `/api/clients/:id/download`           | admin        | file + `Content-Disposition`               |
| DELETE | `/api/clients/:id`                    | admin        | `204`, revoke                              |
| POST   | `/api/clients/:id/revoke`             | admin        | `200 ClientRecord`                         |
| GET    | `/api/clients/:id/sessions`           | admin        | `SessionRecord[]`                          |
| GET    | `/api/sessions?clientId=&active=true` | admin        | `SessionRecord[]`, limit 100               |
| GET    | `/api/secrets`                        | admin        | `SecretRecord[]`                           |
| POST   | `/api/secrets`                        | admin        | `201 SecretRecord`                         |
| PATCH  | `/api/secrets/:id`                    | admin        | `200 SecretRecord`                         |
| DELETE | `/api/secrets/:id`                    | admin        | `204`                                      |
| GET    | `/api/stats`                          | admin        | `{ clients, secrets, sessions }`           |
| GET    | `/ws?role=client\|admin`              | see below    | WebSocket                                  |

### Examples

Login:

```bash
curl -i -c cookie.txt -H 'content-type: application/json' \
  -d '{"password":"muzzle"}' http://localhost:8081/api/auth/login
```

```json
{
  "user": { "name": "operator", "role": "Administrator" },
  "expiresAt": "2026-11-24T07:31:00.000Z"
}
```

Build (mock):

```bash
curl -b cookie.txt -H 'content-type: application/json' \
  -d '{"name":"demo-media","baseUrl":"http://192.0.2.100","port":8081,"target":"bun-linux-x64"}' \
  http://localhost:8081/api/clients/build
```

```json
{
  "client": {
    "id": "cl_9f8a7b6c41d2e5a0",
    "name": "demo-media",
    "token": "••••••••41d2e5a0",
    "baseUrl": "http://192.0.2.100:8081",
    "target": "bun-linux-x64",
    "createdAt": "2026-11-23T19:31:00.000Z",
    "status": "active",
    "sizeBytes": 1048576,
    "downloads": 0,
    "connected": false,
    "activeSessions": 0,
    "lastSeenAt": null
  },
  "fileName": "muzzle-demo-media-41d2e5a0"
}
```

`token` is always masked (`••••••••` + last 8 characters). The raw token is
returned only inside the downloaded artifact, where it is embedded in the client.

Secret:

```bash
curl -b cookie.txt -H 'content-type: application/json' \
  -d '{"key":"openai_api_key","value":"sk-proj-abcdef","modes":{"plain":true,"inject":false,"rest":false}}' \
  http://localhost:8081/api/secrets
```

```json
{
  "id": "sec_4f2a91c2d7e8b3a1",
  "key": "openai_api_key",
  "maskedValue": "sk-proj-••••••••",
  "modes": { "plain": true, "inject": false, "rest": false },
  "allowedDomains": [],
  "allowedBins": [],
  "updatedAt": "2026-11-23T19:31:00.000Z"
}
```

Masking:

- contains `=` → everything after `=` is replaced: `bb_session=••••••••`;
- known prefix (`sk-`, `sk-proj-`, `ghp_`, `xoxb-`, `eyJ`) is preserved:
  `sk-proj-••••••••`;
- otherwise `••••••••` + last 4 characters; short values (≤ 8) are masked
  completely so the last 4 characters do not reveal the entire secret.

### Validation

- `name`: `/^[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}$/`, case-insensitively unique;
- `baseUrl`: `http`/`https` only, no path/query/hash; combined with `port`
  (1–65535) and normalized to an origin;
- `target`: `bun-linux-x64`, `bun-linux-arm64`, `bun-darwin-arm64`,
  `bun-darwin-x64`, `bun-windows-x64`;
- `key`: `/^[A-Za-z0-9_.-]{1,128}$/`, unique;
- `value`: non-empty string ≤ 64 KiB;
- `allowedDomains`, `allowedBins`: arrays of non-empty strings, ≤ 32 items,
  each ≤ 255 characters;
- invalid input — `422`, malformed JSON — `400`, duplicate name/key — `409`.

### Build

- Mock (`MUZZLE_BUILD_MOCK=1`): writes a JSON manifest with `mock: true`,
  `runtime.baseUrl`, `runtime.token`, `tokenEmbedded: true`. The token is still
  hashed and saved in `clients`, so a mock client can connect to WS.
- Real: `sh <MUZZLE_BUILD_SCRIPT>` with env `BUN_BIN`, `BASE_URL`, `TOKEN`,
  `OUTFILE`, `BUILD_TARGET`. stderr is captured; on non-zero exit code —
  `502` with the tail of stderr (token redacted), the partial file is deleted,
  and no row is created in `clients`.
- At most 2 builds run concurrently; others wait in a FIFO queue.
  The HTTP response arrives after the build finishes — no 202/polling.
- File name: `muzzle-<name>-<tokenPrefix>` (+ `.exe` for Windows).

### Static Files and CORS

If `MUZZLE_STATIC_DIR` exists, the server serves files from it; unknown
non-API paths receive `index.html` (SPA fallback). `/api/*` and `/ws` never
receive index.html.

CORS is enabled for origins in `MUZZLE_CORS_ORIGIN` (default
`http://localhost:3000,http://localhost:5173`): echoes origin,
`Access-Control-Allow-Credentials: true`, allows `Authorization`,
`Content-Type`, `x-request-id`, exposes `Content-Disposition`, and handles
OPTIONS. The UI uses `credentials: "same-origin"`, so the primary setup is
serving `web/dist` from the same server or dev-proxying `/api` to the server.

---

## 5. WebSocket Protocol

Single endpoint: `/ws?role=client|admin`.

### Client

Connection:

```
ws://localhost:8081/ws?role=client&token=ag_live_...
```

1. Token is verified by hash. Error → close `4401 invalid_token`.
2. A `sessions` row is created (a new one per connection).
3. Server sends:

```json
{
  "type": "welcome",
  "sessionId": "5f1c2a90-4b7e-4d38-9a61-2c8f0e7b1d44",
  "clientId": "cl_9f8a7b6c41d2e5a0",
  "serverTime": "2026-11-23T19:31:00.000Z",
  "heartbeatIntervalMs": 30000
}
```

4. Application ping:

```json
{ "type": "ping", "ts": 123 }
```

response:

```json
{ "type": "pong", "ts": 123, "serverTime": "2026-11-23T19:31:01.000Z" }
```

5. Every `heartbeatIntervalMs`, the server sends a WS ping frame; pong or any
   message updates `last_heartbeat_at`. If there is no activity longer than
   `MUZZLE_SESSION_TIMEOUT_MS` — close `4408 heartbeat_timeout`.
6. On close/error, `disconnected_at` and `close_reason` are written:
   `client_closed`, `error`, `heartbeat_timeout`, `revoked`, `server_shutdown`.
   Admins receive `client.disconnected`.
7. Multiple sessions per client are allowed. `ClientRecord.connected` = at least
   one open session exists, `activeSessions` = their count, `lastSeenAt` =
   latest heartbeat.

### Admin

```
ws://localhost:8081/ws?role=admin&auth_token=<base64(operator:muzzle)>
```

Immediately after connecting:

```json
{
  "type": "snapshot",
  "stats": { "clients": { "total": 4, "active": 3, "revoked": 1, "connected": 1 },
             "secrets": { "total": 6 },
             "sessions": { "active": 1, "total": 5 } },
  "clients": [ ...ClientRecord ],
  "sessions": [ ...SessionRecord ]
}
```

Events:

```json
{ "type": "client.connected", "client": { ... }, "session": { ... } }
{ "type": "client.disconnected", "client": { ... }, "session": { ... } }
{ "type": "client.revoked", "client": { ... } }
{ "type": "secret.created", "secret": { ... } }
{ "type": "secret.updated", "secret": { ... } }
{ "type": "secret.deleted", "secret": { ... } }
```

Admins also receive WS pings every 30 s; if there is no activity for 90 s,
the connection is closed with code `4408`.

### Close Codes

| Code | Reason              | When                                  |
| ---- | ------------------- | ------------------------------------- |
| 4401 | `invalid_token`     | invalid/revoked client token          |
| 4403 | `revoked`           | client revoked via API                |
| 4408 | `heartbeat_timeout` | no pong/messages longer than timeout  |
| 1001 | `server_shutdown`   | graceful server shutdown              |

---

## 6. Environment Variables

| Variable                      | Default                                       | Description                                                 |
| ----------------------------- | --------------------------------------------- | ----------------------------------------------------------- |
| `API_PORT`                    | `8081`                                        | HTTP port                                                   |
| `API_HOST`                    | `0.0.0.0`                                     | bind address                                                |
| `MUZZLE_WEB_PASSWORD`         | demo/generated                                | administrator password                                      |
| `MUZZLE_SERVER_PASSWORD`      | —                                             | alias for the above                                         |
| `MUZZLE_WEB_USERNAME`         | `operator`                                    | username                                                    |
| `NODE_ENV`                    | `development`                                 | outside production, demo password is allowed                |
| `MUZZLE_DB_PATH`              | `./data/muzzle.db`                            | SQLite file, `:memory:` is supported                        |
| `MUZZLE_ARTIFACT_DIR`         | `./data/artifacts`                            | build artifacts                                             |
| `MUZZLE_BUILD_SCRIPT`         | `<repo>/clients/basic/build.sh`               | build script                                                |
| `MUZZLE_BUILD_MOCK`           | `0`                                           | `1` — JSON manifest instead of compilation                  |
| `MUZZLE_STATIC_DIR`           | `web/dist`                                    | UI static files; if missing — SPA is disabled               |
| `MUZZLE_CORS_ORIGIN`          | `http://localhost:3000,http://localhost:5173` | comma-separated allowed origins                             |
| `MUZZLE_SESSION_HEARTBEAT_MS` | `30000`                                       | WS ping interval                                            |
| `MUZZLE_SESSION_TIMEOUT_MS`   | `90000`                                       | idle timeout                                                |
| `VAULT_SEED_FILE_PATH`        | —                                             | flat JSON `{ "key": "value" }` for empty secrets table      |
| `MUZZLE_SEED_DEMO`            | `0`                                           | `1` — auto-seed empty DB outside production                 |

---

## 7. Running, Seed, Tests

```bash
# dependencies (workspace: server + clients/basic)
bun install

# server (demo password muzzle)
bun server/src/index.ts

# or with mock build and temporary DB
API_PORT=18102 MUZZLE_DB_PATH=/tmp/muzzle-hono.db MUZZLE_BUILD_MOCK=1 \
  MUZZLE_WEB_PASSWORD=test bun server/src/index.ts

# demo data (6 secrets, 4 clients, 4 sessions)
bun server/src/seed.ts            # refuses if DB is not empty
bun server/src/seed.ts --force    # replace demo data
bun run seed                      # same from repo root

# tests, types, linter/format
bun test
bun run typecheck
bun run check
```

UI build (in a separate worktree/directory `web/`):

```bash
bun --cwd web install
bun --cwd web run build
# server serves web/dist by default
```

If the UI is run separately (`bun --cwd web dev`), configure dev-proxy `/api` and
`/ws` to the server and add the UI origin to `MUZZLE_CORS_ORIGIN`.

Tests (`server/test/`):

- `auth.test.ts` — health, login/session/logout, Basic, rate limit, CORS;
- `secrets.test.ts` — CRUD, masking, validation, no value leak;
- `clients.test.ts` — mock build, list, download, counter, revoke/410, stats;
- `build.test.ts` — real build script, 502 + redaction, limit of 2 builds;
- `ws.test.ts` — welcome/ping/pong, 4401, multiple sessions, admin snapshot and
  events, revoke-close;
- `restart.test.ts` — `server_restart` reconciliation (DB and server startup);
- `static.test.ts` — SPA fallback, assets, JSON 404 for `/api/*`.

All tests spin up a real `Bun.serve` on `port: 0` with a temporary DB,
stop the server, and remove the directory.

---

## 8. Hono: What Was Easy, What Was Hard

**Easy**

- Routing and middleware: `app.get/post/delete`, `requireAdmin`, CORS, and
  `no-store` take just a few lines. `app.request()` is convenient for unit tests,
  but we use a real server to cover cookies/WS.
- `hono/cookie` (`getCookie`/`setCookie`/`deleteCookie`) eliminates manual
  `Set-Cookie` serialization and properly sets `Max-Age=0` on logout.
- `ApiError` + `app.onError` provide a unified JSON error format without
  try/catch in every handler.
- `c.json`/`c.body(null, 204)`/`Response` with `Bun.file` integrate well with
  the Web APIs Bun already supports.

**Hard / Friction**

- `hono/bun` is marked deprecated in Hono 4.13: in v5 it will be replaced by
  `@hono/bun`. The spec requires only `hono`, so the built-in adapter is used;
  when upgrading to Hono 5 the import will need to be changed.
- `upgradeWebSocket` creates a new `WSContext` on every event, so socket
  identity cannot be keyed by `WSContext`. The hub keys connections by
  `ws.raw` (Bun `ServerWebSocket`).
- The built-in `websocket` object from `createBunWebSocket()` does not include
  `pong`. We had to extend it with Bun's `pong` handler, otherwise
  protocol-level pong would not update `last_heartbeat_at`.
- `upgradeWebSocket(c, events)` in its second form throws an exception if the
  upgrade fails; for a plain HTTP GET to `/ws` we return a clear JSON `400`
  instead of 500.
- `c.json` in Hono types the status as `ContentfulStatusCode`; a dynamic status
  from `ApiError` requires a cast.
- Validation is manual: Zod was not added to keep a single dependency. This is a
  plus for message control, a minus for code volume.

**Bun 1.4.4**

- `Bun.serve({ fetch, websocket })` accepts Hono's `app.fetch` as-is; Hono
  forwards the second fetch argument (Bun server) into `c.env`, so
  `getConnInfo(c)` and `server.upgrade` work.
- `Bun.serve` supports `websocket.pong`, `ws.ping()`, `ws.remoteAddress`;
  that is enough for heartbeat and `remote_addr`.
- `bun:sqlite` without an ORM: `db.query(...).get/all/run`, `db.transaction()`,
  `PRAGMA` — all synchronous and predictable.
- `Bun.spawn` + `proc.stderr` lets us collect stderr without Node streams.
- `Bun.file(path).exists()/type` and `Response(Bun.file(...))` serve artifacts
  and static files without `node:http`.
- No compatibility issues found; the only external dependency is
  `hono@4.13.21`.

---

## 9. Known Limitations

- No encryption of secrets in the DB: `secrets.value` is stored in plaintext.
  This is intentionally deferred; in the next iteration — encryption with a key
  from env/KMS.
- The build script receives the server's environment (including
  `MUZZLE_WEB_PASSWORD`), like any child process. Trust `MUZZLE_BUILD_SCRIPT`
  and do not replace it with untrusted code.
- Demo tokens from `seed.ts` are fixed and known; seed is intended only for
  local development. Do not run seed against a running server: it deletes
  session rows while the hub holds sockets in memory.
- No client protocol: the hub only tracks connections, heartbeat, and history.
  The MCP/WebSocket client protocol will be a separate task.
- Single process: hub, rate limit, and build queue are in-memory. Multiple
  instances do not share WS connections or counters; the SQLite file is designed
  for a single writer.
- Rate limit is only on login; other APIs have no rate limits. The attempt
  counter is stored in memory and does not survive restarts; the
  `x-forwarded-for` key can be spoofed without a trusted proxy.
- No CSRF token: protection relies on `SameSite=Strict` cookies and CORS.
  Basic authentication over HTTP sends the password in plaintext.
- Artifacts and session rows are not cleaned up automatically; there is no
  retention policy.
- Builds cannot be cancelled: a client revoked during a build will still get an
  artifact if the build has already started.
- `MUZZLE_STATIC_DIR` is checked at startup; to pick up a new UI build, the
  server must be restarted (files are served from disk, but the presence of
  index.html is cached).
- Demo data from `seed.ts` includes an open session for illustration; on the
  next server start it will be closed as `server_restart`.
- A password generated in production is printed to stdout on startup. If stdout
  is collected into a shared log, that is a trade-off; set
  `MUZZLE_WEB_PASSWORD`.
