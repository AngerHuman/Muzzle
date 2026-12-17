# Muzzle Server — Pure Bun, Zero Runtime Dependencies

Muzzle Web UI and WebSocket hub server implemented using only built-in Bun
capabilities: `Bun.serve`, `Bun.file`, `Bun.write`, `bun:sqlite`, Web Crypto,
and standard JavaScript. There is not a single runtime dependency in `server/package.json`.
Verified on Bun 1.4.4.

This is the baseline variant for comparison with NestJS and Hono: all routing, cookie parsing,
validation, CORS, static serving, and the WebSocket protocol are handwritten.

> The old MCP contract (`POST /build`, `GET /_temp/secret*`) has been removed. The client
> protocol will be designed separately; currently the hub only tracks
> connections, heartbeats, and session history.

---

## 1. Architecture

The server is organized as a **kernel + module registry**. The kernel knows how to
accept HTTP/WS, but does not know domain routes; modules know their domain, but
do not know about each other.

```text
┌──────────────────────────────┐
│ React UI (web/dist)          │
│ fetch('/api/*', credentials) │
└──────────────┬───────────────┘
               │ HTTP + cookie muzzle_session
               ▼
┌─────────────────────────────────────────────────────────────┐
│ kernel/                                                      │
│  HttpDispatcher                                              │
│    ├─ OPTIONS ──────────────► CORS preflight                 │
│    ├─ /api/* ───────────────► RouteTable (module routes)     │
│    │                           ├─ 404 / 405 + Allow          │
│    │                           └─ module handler             │
│    ├─ /ws ──────────────────► WsDispatcher ──► socket roles  │
│    └─ rest ─────────────────► fallback (static/SPA module)   │
│                                                              │
│  ModuleRegistry · EventBus · PortRegistry · migrations       │
│  Auth primitives · config · SQLite connection                │
└───────────────┬─────────────────────────────────────────────┘
                │ register(ctx): routes, WS roles, ports, events
                ▼
┌─────────────────────────────────────────────────────────────┐
│ modules/                                                     │
│  auth · clients · secrets · sessions · stats · hub ·         │
│  health · static                                             │
└───────────────┬─────────────────────────────────────────────┘
                ▼
        bun:sqlite (WAL, foreign_keys, busy_timeout)
        secrets, clients, sessions, admin_sessions
```

### HTTP Request Flow

1. `kernel/dispatcher.ts` parses the `URL`, handles `OPTIONS`, and selects a
   branch: `/ws`, `/api/*`, or fallback.
2. `/api/*` is looked up in `kernel/route-table.ts`: first the most
   specific path template is selected, then the method. Unknown path — JSON `404`,
   known path with another method — `405` with an `Allow` header.
3. Protected handlers call the kernel helper `requireAdmin()`; it checks the
   `muzzle_session` cookie or HTTP Basic.
4. Validation, SQL, and business rules live inside the module; the kernel does not import
   modules and contains no domain queries.
5. Modules publish domain events (`secret.*`, `client.revoked`) to
   `EventBus`; the hub subscribes and broadcasts them to admins.
6. The response is serialized to JSON; errors always have the shape `{ "error": "..." }`.
7. All API responses receive `cache-control: no-store`; for an allowed Origin,
   CORS headers with `Access-Control-Allow-Credentials: true` are added.

### WebSocket Flow

1. `GET /ws?role=...` arrives at `HttpDispatcher` and is forwarded to
   `kernel/ws.ts` — the only place that calls `server.upgrade()`.
2. The hub module registers the `client`, `admin`, and dispatch-only
   `invalid-client` roles. For client, the token's SHA-256 is verified against
   `clients.token_hash` and `revoked_at IS NULL` (via the `clients` port).
   An invalid token is still upgraded, after which the socket is closed with
   code `4401`.
3. For admin, the cookie, `?auth_token=<base64(user:password)>`, or
   HTTP Basic is checked. An invalid admin receives HTTP `401` before upgrade.
4. The hub creates a row in `sessions` via the `sessions` port, sends
   `welcome`/`snapshot`, and broadcasts events to admins.
5. Heartbeat: the server sends WS ping frames every
   `MUZZLE_SESSION_HEARTBEAT_MS`; the client replies with pong. A sweeper every
   `min(15 s, timeout / 3)` closes silent sockets with code `4408`.

---

## 2. Structure

```text
server/
├── package.json              # dependencies: {}
├── tsconfig.json
├── README.md
├── src/
│   ├── index.ts              # public entry: re-export + run main
│   ├── main.ts               # composition root: MODULES, kernel, seed, signals
│   ├── server.ts             # app helpers: openMuzzleDatabase + banner
│   ├── modules.ts            # module manifest (registration order)
│   ├── seed.ts               # demo seed + CLI
│   ├── kernel/
│   │   ├── index.ts          # public contract (modules import only this)
│   │   ├── module.ts         # Module, Migration, lifecycle hooks
│   │   ├── context.ts        # KernelContext
│   │   ├── registry.ts       # ModuleRegistry: duplicates, order, ports
│   │   ├── server.ts         # createKernelRuntime/startKernel, Bun.serve
│   │   ├── dispatcher.ts     # HTTP entry: CORS, /ws, API, fallback
│   │   ├── route-table.ts    # method+path, 404/405, parameters
│   │   ├── ws.ts             # role registry + Bun websocket dispatch
│   │   ├── events.ts         # in-process EventBus
│   │   ├── ports.ts          # port interfaces + PortRegistry
│   │   ├── migrations.ts     # kernel migrations + runner
│   │   ├── auth.ts           # cookie/Basic, admin_sessions, requireAdmin
│   │   ├── config.ts         # env -> ServerConfig
│   │   ├── db.ts             # SQLite + PRAGMA
│   │   ├── crypto.ts         # SHA-256, random, constant time
│   │   ├── errors.ts         # HttpError
│   │   ├── types.ts          # UI contract
│   │   └── http/
│   │       ├── body.ts       # JSON body, IP, isApiPath
│   │       └── response.ts   # json/error/CORS/preflight
│   └── modules/
│       ├── auth/index.ts     # login/session/logout + rate limit
│       ├── clients/
│       │   ├── index.ts      # routes + ClientsPort
│       │   ├── repository.ts # SQL, records, tokens, artifacts
│       │   ├── build.ts      # mock/real build + queue of 2
│       │   └── validation.ts # build input validation
│       ├── secrets/
│       │   ├── index.ts      # routes + SecretsPort + seed file import
│       │   ├── repository.ts # SQL, masking, flat import
│       │   └── validation.ts # secret validation
│       ├── sessions/
│       │   ├── index.ts      # route + SessionsPort + reconcile
│       │   └── repository.ts # session history, heartbeat SQL
│       ├── stats/index.ts    # aggregates + StatsPort
│       ├── hub/
│       │   ├── index.ts      # module wiring/lifecycle
│       │   └── hub.ts        # sockets, heartbeat, snapshot, broadcast
│       ├── health/index.ts   # GET /api/health
│       └── static/
│           ├── index.ts      # SPA fallback
│           └── files.ts      # safe file resolution
└── test/
    ├── helpers.ts
    ├── architecture.test.ts
    ├── seed.test.ts
    ├── kernel/
    │   ├── auth.test.ts
    │   ├── config.test.ts
    │   ├── registry.test.ts
    │   └── route-table.test.ts
    └── modules/
        ├── auth.test.ts
        ├── clients.test.ts
        ├── secrets.test.ts
        ├── secrets-unit.test.ts
        ├── static.test.ts
        └── ws.test.ts
```

---

## 3. Code Organization

### Dependency Rule

```text
modules/<name> ──► kernel/index.ts   (public contract only)
modules/<name> ──✗── modules/<other>
kernel          ──✗── modules
modules/<name> ──► its own files (repository / build / validation)
```

- A module may import `bun:*`, `node:*`, the standard library, files in
  its own directory, and `kernel/index.ts`. Deep imports
  (`kernel/route-table.ts`) are forbidden.
- Modules do not import each other. All inter-module communication goes through
  `ctx.ports` (synchronous calls) or `ctx.events` (domain events).
- The kernel does not import `modules/*`: it does not know domain names.
- `src/main.ts` is the composition root: it imports the `MODULES` manifest, calls
  `startKernel()`, and attaches signal handlers. `src/index.ts` remains the
  public entry point (`bun server/src/index.ts`).

### Module Contract

```ts
export interface Module {
  id: string;
  register(ctx: KernelContext): void | Promise<void>;
  migrations?: readonly Migration[];
  events?: readonly string[];
  requires?: readonly string[];
  start?(ctx: KernelContext): void | Promise<void>;
  stop?(ctx: KernelContext): void | Promise<void>;
}
```

`register()` is the only phase where routes, WS roles, ports,
and subscriptions can be added. After it, `RouteTable` and `WsDispatcher` are "sealed".
State (build queue, rate limiter, sockets) is created inside `register()`,
so `Module` remains a declarative object with no side effects on
import.

### Where to Change What

| Task                  | Where to go                                                                                                                                                         |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| New HTTP endpoint     | `modules/<domain>/index.ts`: `ctx.routes.route({ method, path, handler })`; test in `test/modules/`.                                                                |
| New WS message        | `modules/hub/hub.ts`, `message()` branch; new outgoing events — `broadcast()` / `EventBus`.                                                                         |
| New WS role           | `modules/hub/index.ts` + `registerWs()`; the kernel itself dispatches upgrade and frames by `socket.data.role`.                                                     |
| New secret policy     | `modules/secrets/validation.ts` (input), `repository.ts` (masking/storage), `index.ts` (route).                                                                     |
| New storage adapter   | replace SQL in `modules/<domain>/repository.ts`; the port and kernel do not change. Full SQLite replacement also affects `kernel/db.ts` and `kernel/auth.ts` (admin_sessions). |
| New module            | create `modules/<name>/index.ts`, add to `src/modules.ts`; declare `migrations`, `events`, `requires` if needed.                                                    |

### What Is Easy and What Is Expensive

Easy:

- add an endpoint or WS message to an existing domain — one module;
- replace/test domain logic without starting a server (ports and
  repositories are plain functions);
- enable/disable a module with a single line in the manifest;
- see domain dependencies: `requires` and ports are listed explicitly.

Expensive:

- every inter-module call is another layer (port + implementation + entry in
  `KernelContext`); for a simple server this is noticeable boilerplate;
- the kernel becomes a "god object": route table, WS dispatcher, events, ports,
  migrations, auth, config, db. The more infrastructure there is, the higher the risk that
  the kernel starts knowing about the domain;
- debugging spans multiple files: route → handler → port → module;
- lifecycle and registration order must be kept in mind; errors in `requires`
  are only visible at startup;
- domain events are synchronous and in-process: they do not replace a queue and do not
  survive a restart.

### Architectural Test

`server/test/architecture.test.ts` scans all `.ts` files in `src/modules` and
`src/kernel`, parses static and dynamic imports, and fails if:

- a module imports another module;
- a module imports an internal kernel file instead of `kernel/index.ts`;
- the kernel imports `modules/*`;
- a module imports something outside its own directory and the public contract.

Additionally, the test verifies that each `modules/*` directory exports a
`Module` with a unique `id`. Duplicate routes, WS roles, events, migrations, and
ports are verified by kernel runtime tests (`test/kernel/registry.test.ts`,
`route-table.test.ts`) and fail at startup.

### When This Style Is a Bad Fit

- A small server with 2–3 domains (like Muzzle right now): the cost of ports, events, and
  lifecycle outweighs the benefit; a flat `services/` structure is shorter and clearer.
- No multiple teams/domain owners: nobody protects module boundaries,
  and they quickly turn into a formality.
- Maximum simplicity of debugging/onboarding is needed: a newcomer has to learn
  kernel + contract + module instead of a single file.
- Domains are tightly coupled and constantly call each other: ports and events
  add noise, and cyclic `requires` become the norm.

This style scales well when domains are truly independent, when
modules can be toggled on/off, and when an explicit extension point matters.

---

## 4. Configuration

All variables are read once at startup. Default values are shown in
parentheses.

| Variable                                                             | Purpose                                                                                       |
| -------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `API_PORT` (`8081`)                                                  | HTTP port.                                                                                    |
| `MUZZLE_WEB_PASSWORD`                                                | Admin password. Alias: `MUZZLE_SERVER_PASSWORD`.                                              |
| `MUZZLE_WEB_USERNAME` (`operator`)                                   | Username in the session.                                                                      |
| `NODE_ENV`                                                           | If not `production` and no password is set — demo password `muzzle`.                          |
| `MUZZLE_DB_PATH` (`./data/muzzle.db`)                                | SQLite file. `:memory:` is supported.                                                         |
| `MUZZLE_ARTIFACT_DIR` (`./data/artifacts`)                           | Built client artifacts.                                                                       |
| `MUZZLE_BUILD_SCRIPT` (`<repo>/clients/basic/build.sh`)              | Real build script.                                                                            |
| `MUZZLE_BUILD_MOCK` (`0`)                                            | `1`/`true`/`yes` — write a JSON manifest instead of compiling.                                |
| `MUZZLE_STATIC_DIR` (`web/dist`)                                     | If the directory exists, the SPA is served.                                                   |
| `MUZZLE_CORS_ORIGIN` (`http://localhost:3000,http://localhost:5173`) | Comma-separated list of Origins.                                                              |
| `MUZZLE_SESSION_HEARTBEAT_MS` (`30000`)                              | WS ping interval.                                                                             |
| `MUZZLE_SESSION_TIMEOUT_MS` (`90000`)                                | Socket silence timeout.                                                                       |
| `VAULT_SEED_FILE_PATH`                                               | Optional flat JSON `{ "key": "value" }`; imported only if `secrets` is empty.                 |
| `MUZZLE_SEED_DEMO` (`0`)                                             | `1` — automatically seed an empty DB with demo data.                                          |

Example startup output:

```text
┌────────────────────────────────────────────────┐
│ Muzzle Server  http://localhost:8081           │
│ User:          operator                        │
│ Password:      muzzle (demo mode — set MUZZLE_WEB_PASSWORD) │
│ Database:      ./data/muzzle.db                │
│ Artifacts:     ./data/artifacts                │
│ Static:        web/dist                        │
│ Builds:        real                            │
└────────────────────────────────────────────────┘
```

Tokens and secret values are never logged. If a password is generated in
production, it is printed once at startup — save it.

---

## 5. Authentication

### Admin Session

- `POST /api/auth/login` with `{ "password": "..." }`.
- On success, an opaque token is created (32 random bytes, base64url); only its
  SHA-256 is written to `admin_sessions`.
- Cookie: `muzzle_session=<token>; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200`.
  `Secure` is added if the request arrived over HTTPS or with
  `x-forwarded-proto: https`.
- TTL — 12 hours. Sessions survive server restarts.
- Wrong password — `401 {"error":"Incorrect password."}`.
- Empty/missing password — `400`.
- Malformed JSON — `400 {"error":"Expected a JSON request body."}`.
- More than 8 failed attempts from a single IP within 60 seconds — `429` with `Retry-After`.
- Password comparison is constant-time: both strings are hashed with SHA-256, then
  byte-by-byte XOR with no early exit.

Demo mode:

- `NODE_ENV !== "production"` and no `MUZZLE_WEB_PASSWORD` → password `muzzle`.
- `NODE_ENV=production` and no password → a random password is generated and
  printed in the startup box.

HTTP Basic (`Authorization: Basic base64("<username>:<password>")`) is accepted
on all API routes and on the admin WebSocket. Basic does not create a row in
`admin_sessions`; `GET /api/auth/session` in this case returns
`expiresAt = now + 12 h`.

`POST /api/auth/logout` deletes the session hash from the DB and sets a cookie with `Max-Age=0`.

### Client Tokens

- Generated during build: `ag_live_` + 24 random bytes in hex.
- Only `token_hash` (SHA-256 hex) and `token_prefix` (last 8 characters) are stored
  in the DB.
- The API returns the mask `"••••••••" + token_prefix`; the raw token never appears
  in responses or logs.
- The raw token is passed only to the build script via the `TOKEN` env var (or written
  into the mock artifact manifest).

### WebSocket Auth

- Client: `GET /ws?role=client&token=<raw>` or
  `Authorization: Bearer <raw>`.
- Admin: `muzzle_session` cookie, `?auth_token=<base64("user:password")>`, or
  HTTP Basic.
- Invalid/revoked client → close `4401`, reason `invalid_token`.
- Invalid admin → HTTP `401` before upgrade.

---

## 6. SQLite

When opening the DB, the following is executed:

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

The schema is created by idempotent migrations (`CREATE TABLE IF NOT EXISTS`).
`kernel/migrations.ts` first applies kernel migrations (`admin_sessions`), then
module migrations in the order of the `src/modules.ts` manifest. There is no separate
migration tracking table — idempotency is ensured by the SQL itself, so the schema remains
exactly as described below.

- `secrets` — `id`, `key` (UNIQUE), `value`, `plain`, `inject`, `rest`,
  `allowed_domains` (JSON array), `allowed_bins` (JSON array), timestamps.
- `clients` — `id`, `name` (UNIQUE COLLATE NOCASE), `token_hash` (UNIQUE),
  `token_prefix`, `base_url`, `target`, `artifact_path`, `artifact_size`,
  `downloads`, `created_at`, `revoked_at`.
- `sessions` — connection history: `client_id` (FK → clients, ON DELETE
  CASCADE), `connected_at`, `disconnected_at`, `last_heartbeat_at`,
  `remote_addr`, `user_agent`, `close_reason`.
- `admin_sessions` — only `token_hash`, name, role, `created_at`, `expires_at`.
  This is a kernel auth primitive, so its table is created by a kernel migration rather than
  the `auth` module.

Indexes: `idx_sessions_client`, partial `idx_sessions_open`,
`idx_admin_sessions_expiry`.

### Reconciliation After Restart

Before accepting traffic, in `start()` of the `sessions` module:

```sql
UPDATE sessions
SET disconnected_at = ?, close_reason = 'server_restart'
WHERE disconnected_at IS NULL;
```

Therefore history is not lost: after a crash/restart, "dangling" sessions are
closed with reason `server_restart`. A new connection always creates a new
row; old rows are not reused.

On graceful shutdown (`SIGINT`/`SIGTERM`), all open sessions receive
`close_reason = 'server_shutdown'`, and sockets are closed with code `1001`.

### Seed

```bash
bun run seed          # demo data, only if DB is empty
bun run seed -- --force  # clear secrets/clients/sessions and re-seed
```

Demo dataset: 6 secrets, 4 clients (one revoked), 3 sessions (one open).
Re-running without `--force` fails with an error and changes nothing.
`MUZZLE_SEED_DEMO=1` automatically seeds an empty DB on startup.

`VAULT_SEED_FILE_PATH` imports the old flat format `{ "key": "value" }`,
only if the `secrets` table is empty. Imported secrets receive
`plain=0, inject=1, rest=1`.

---

## 7. REST API

All responses are JSON, except file downloads and static assets. Errors are always
`{ "error": "<string>" }`. API responses have `cache-control: no-store`.

| Method | Path                                         | Auth          | Response / behavior                       |
| ------ | -------------------------------------------- | ------------- | ----------------------------------------- |
| GET    | `/api/health`                                | public        | `{ "ok": true, "mock": false }`           |
| POST   | `/api/auth/login`                            | public        | `{ user, expiresAt }` + cookie            |
| GET    | `/api/auth/session`                          | session/Basic | `{ authenticated, user, expiresAt }`      |
| POST   | `/api/auth/logout`                           | session/Basic | `{ "ok": true }`, cookie cleared          |
| GET    | `/api/clients`                               | admin         | `ClientRecord[]`                          |
| GET    | `/api/clients/:id`                           | admin         | `ClientRecord`, 404 if client not found   |
| POST   | `/api/clients/build`                         | admin         | `201 { client, fileName }`                |
| GET    | `/api/clients/:id/download`                  | admin         | file, `Content-Disposition: attachment`   |
| DELETE | `/api/clients/:id`                           | admin         | `204`, client revoked                     |
| POST   | `/api/clients/:id/revoke`                    | admin         | `200 ClientRecord`                        |
| GET    | `/api/clients/:id/sessions`                  | admin         | `SessionRecord[]`, newest first           |
| GET    | `/api/sessions?clientId=&active=true&limit=` | admin         | `SessionRecord[]`, default 100            |
| GET    | `/api/secrets`                               | admin         | `SecretRecord[]`                          |
| POST   | `/api/secrets`                               | admin         | `201 SecretRecord`, duplicate → `409`     |
| PATCH  | `/api/secrets/:id`                           | admin         | partial update, `200 SecretRecord`        |
| DELETE | `/api/secrets/:id`                           | admin         | `204`                                     |
| GET    | `/api/stats`                                 | admin         | aggregates                                |
| GET    | `/`, static                                  | public        | `MUZZLE_STATIC_DIR` + SPA fallback        |

`ClientRecord` contains additional fields `connected`, `activeSessions`,
`lastSeenAt`; they are computed from live sockets and heartbeat history.

### Examples

```bash
# health
curl -s http://localhost:8081/api/health

# login
curl -s -c cookies.txt -H 'content-type: application/json' \
  -d '{"password":"muzzle"}' http://localhost:8081/api/auth/login

# session
curl -s -b cookies.txt http://localhost:8081/api/auth/session

# build (mock)
curl -s -b cookies.txt -H 'content-type: application/json' \
  -d '{"name":"demo-media","baseUrl":"http://192.0.2.100","port":8081,"target":"bun-linux-x64"}' \
  http://localhost:8081/api/clients/build

# download
curl -s -b cookies.txt -OJ http://localhost:8081/api/clients/cl_xxx/download

# secrets
curl -s -b cookies.txt http://localhost:8081/api/secrets
curl -s -b cookies.txt -H 'content-type: application/json' \
  -d '{"key":"media_key","value":"secret","modes":{"plain":false,"inject":false,"rest":true},"allowedDomains":["192.0.2.50:8096"]}' \
  http://localhost:8081/api/secrets

# stats
curl -s -b cookies.txt http://localhost:8081/api/stats
```

### Validation

- `name`: `/^[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}$/`, unique case-insensitively.
- `baseUrl`: `http`/`https`, without path/query/hash/credentials; port is taken from
  the `port` field (1–65535), and the result is normalized to an origin.
- `target`: `bun-linux-x64`, `bun-linux-arm64`, `bun-darwin-arm64`,
  `bun-darwin-x64`, `bun-windows-x64`.
- `key`: `/^[A-Za-z0-9_.-]{1,128}$/`, unique.
- `value`: non-empty string, maximum 64 KiB.
- `allowedDomains`/`allowedBins`: arrays of non-empty strings, maximum 32 elements
  of 255 characters each.
- Validation errors — `422` with a specific message; duplicates — `409`.

### Masking

`maskedValue` is constructed as follows:

- contains `=` → the part before `=` is preserved, the rest is masked
  (`bb_session=••••••••`);
- known prefix (`sk-proj-`, `sk-`, `ghp_`, `xoxb-`, `eyJ...`) is preserved,
  the rest is masked;
- otherwise `••••••••` + last 4 characters.

The full value is never returned from `GET /api/secrets`.

---

## 8. WebSocket Protocol

Single endpoint: `GET /ws?role=client|admin`.

### Client

After successful authentication, a `sessions` row is created and the following is sent:

```json
{
  "type": "welcome",
  "sessionId": "uuid",
  "clientId": "cl_...",
  "serverTime": "2026-11-23T19:00:00.000Z",
  "heartbeatIntervalMs": 30000
}
```

The client can send:

```json
{ "type": "ping", "ts": 1730000000000 }
```

Response:

```json
{ "type": "pong", "ts": 1730000000000, "serverTime": "2026-11-23T19:00:01.000Z" }
```

Any message/pong updates `last_heartbeat_at`. Multiple sessions for a single
client are allowed: `connected=true` if there is at least one, `activeSessions` is
their count, `lastSeenAt` is the latest heartbeat.

The server also sends WS ping frames. If there has been neither a pong nor a message for
`MUZZLE_SESSION_TIMEOUT_MS` — close `4408 heartbeat_timeout`.

### Admin

Immediately after connecting, a snapshot arrives:

```json
{
  "type": "snapshot",
  "stats": {
    "clients": { "total": 4, "active": 3, "revoked": 1, "connected": 1 },
    "secrets": { "total": 6 },
    "sessions": { "active": 1, "total": 3 }
  },
  "clients": [],
  "sessions": []
}
```

Events:

```json
{ "type": "client.connected", "client": {}, "session": {} }
{ "type": "client.disconnected", "client": {}, "session": {} }
{ "type": "client.revoked", "client": {} }
{ "type": "secret.created", "secret": {} }
{ "type": "secret.updated", "secret": {} }
{ "type": "secret.deleted", "secret": {} }
```

Admin can also send `{ "type": "ping", "ts": 1 }` and receive `pong`.

### Close codes

| Code   | Reason                            | When                                     |
| ------ | --------------------------------- | ---------------------------------------- |
| `4401` | `invalid_token`                   | Invalid/revoked client token.            |
| `4403` | `revoked`                         | Client revoked via API.                  |
| `4408` | `heartbeat_timeout`               | No pong/messages longer than timeout.    |
| `1001` | `server_shutdown`                 | Graceful server shutdown.                |
| `1011` | `session_failed`/`client_missing` | Internal error creating session.         |

When a client socket closes, `disconnected_at` and `close_reason` are written
(`client_closed`, `error`, `heartbeat_timeout`, `revoked`, `server_shutdown`).
On an unexpected restart — `server_restart`.

---

## 9. Client Builds

- Artifact: `muzzle-<name>-<tokenPrefix>`; for `bun-windows-x64`, `.exe` is
  appended.
- Real mode (default) runs `sh <MUZZLE_BUILD_SCRIPT>` with env:
  `BUN_BIN`, `BASE_URL`, `TOKEN`, `OUTFILE`, `BUILD_TARGET`.
- `MUZZLE_BUILD_MOCK=1` writes a JSON manifest with `mock: true`, `client`,
  `runtime.baseUrl`, `runtime.token`, `runtime.tokenEmbedded`.
- At most 2 builds run concurrently; others wait in a queue.
- On build error: `502`, stderr tail (token and password stripped), partial
  file deleted, client row not created.
- The raw token never appears in `ClientRecord`, API responses, or logs.

---

## 10. Static Files and CORS

- If `MUZZLE_STATIC_DIR` exists, files are served from it.
- Unknown non-API and non-`/ws` GET/HEAD requests return `index.html` (SPA routing).
- `/api/*` never falls through to SPA fallback: an unknown API path returns JSON `404`.
- Path traversal protection: decode path, forbid `..`, verify that the
  resolved file lies inside the root.
- CORS: if `Origin` is in `MUZZLE_CORS_ORIGIN`, echo Origin,
  `Access-Control-Allow-Credentials: true`, allow
  `Authorization`, `Content-Type`, `x-request-id`, expose
  `Content-Disposition`, and handle OPTIONS before auth.
- The UI uses `credentials: "same-origin"`, so the primary deployment option is
  having the server serve `web/dist` from the same origin. In dev mode,
  the Vite proxy should forward `/api` and `/ws` to the server.

---

## 11. Running

```bash
# from repository root
bun install
bun run start                 # bun server/src/index.ts
bun run dev:server            # with --watch

# demo data
bun run seed
bun run seed -- --force

# tests and checks
bun test
bun run typecheck
bun run check
```

Variables for local execution:

```bash
API_PORT=8081 \
MUZZLE_DB_PATH=./data/muzzle.db \
MUZZLE_ARTIFACT_DIR=./data/artifacts \
MUZZLE_WEB_PASSWORD=change-me \
bun server/src/index.ts
```

Building the UI (in a separate worktree/directory `web/`):

```bash
cd web
bun install
bun run build        # output usually in web/dist
```

Then the server will serve `web/dist` (or specify `MUZZLE_STATIC_DIR`).

### Compiling to a Single Binary

```bash
bun build --compile server/src/index.ts --outfile /tmp/muzzle-server
/tmp/muzzle-server
```

`bun:sqlite`, `Bun.serve`, `Bun.file`, and Web Crypto are built into the Bun runtime, so
there are no separate dependencies. To run the binary outside the repository, set
`MUZZLE_BUILD_SCRIPT`, `MUZZLE_STATIC_DIR`, `MUZZLE_DB_PATH`, and
`MUZZLE_ARTIFACT_DIR` to absolute paths.

### Docker

```bash
docker compose up --build
```

`docker-compose.yml` mounts `./data` for DB/artifacts and an optional
`secrets.json` for `VAULT_SEED_FILE_PATH`.

---

## 12. Tests

`bun test` runs both the server tests and the existing `clients/basic` tests.
Server scenarios (`server/test`):

1. Public `/api/health`.
2. Login: wrong password, cookie, session, logout, Basic, malformed JSON.
3. Rate limit: 8 failures → 401, 9th → 429 + `Retry-After`.
4. Secrets: array, create/list/patch/delete, 409, 422, no value leak;
   unit tests for masking and validation without a server.
5. Clients: mock build, array, download + `Content-Disposition`, downloads,
   revoke → 410, DELETE, validation, stats; `GET /api/clients/:id` (canary):
   200 with full `ClientRecord`, 404 for unknown id, 401 without auth.
6. Client WS: welcome, ping/pong, multiple sessions, 4401, Bearer, history,
   `active=true`, idle → 4408 `heartbeat_timeout`, revoke → 4403.
7. Admin WS: snapshot, ping/pong, `client.connected`, `client.disconnected`,
   `client.revoked`, `secret.created`, cookie auth, 401 before upgrade.
8. Restart: open session → `server_restart`; graceful shutdown → `server_shutdown`; admin session survives restart.
9. Static/SPA, path traversal, JSON 404 for `/api/nope`, CORS preflight.
10. Configuration (demo/env/alias/generated/overrides) and demo-seed
    (idempotency, `--force`, token hashes).
11. Kernel: duplicate routes/roles/events/migrations/ports, lifecycle
    order, registry "sealing", route table (static > param,
    404/405, `Allow`, parameter decoding), event bus.
12. Architectural test: forbidding module→module, deep kernel imports, and
    kernel→module; verifying `Module` shape and `id` uniqueness.

Tests use a temporary DB/directory and a random port (`port: 0`), servers are
stopped via `stop(true)`, and the DB is closed. Kernel tests spin up
`createKernelRuntime()` on `:memory:` without a network server.

---

## 13. Tradeoffs of This Variant

### What Was Easy

- `Bun.serve` provides HTTP and WebSocket in a single object; `server.upgrade()` and
  the `websocket` handler cover the entire hub without `ws`.
- `bun:sqlite` is synchronous: services end up as simple functions, without
  a connection pool or async wrappers.
- `Bun.file`/`Bun.write` cover static serving, artifact downloads, and mock builds.
- Web Crypto (`crypto.subtle.digest`, `getRandomValues`) is sufficient for
  SHA-256, tokens, and constant-time comparison.
- `bun build --compile` compiles the server into a single binary without node_modules.

### What Was Harder

- Manual routing: need to carefully parse segments, methods, query, and
  return `405`/`404` without bypassing auth.
- Cookie/Basic/CORS/static — all manual; easy to make mistakes in `Secure`,
  `SameSite`, `Max-Age`, `Vary: Origin`, path traversal.
- WebSocket state machine: multiple sessions per client, presence, heartbeat,
  close reasons, reconciliation on restart, graceful shutdown.
- Validation and secret masking without a schema/ORM: every field is checked
  manually.
- SQLite errors (UNIQUE) have to be recognized by message text.

### Bun compatibility notes

- `Bun.serve` accepts `fetch(req, server)` and `websocket`; `server.upgrade`
  must be called before returning from `fetch`.
- `server.requestIP(req)` returns an IPv6-mapped address (`::ffff:127.0.0.1`).
- `bun:sqlite` `Database` is synchronous; `db.transaction(fn)` rolls back changes
  on exception.
- `Bun.file(path).exists()` and `.size` are async/sync respectively; `statSync` is
  used to check directories/files in static serving.
- `import.meta.main` works both in source and in `bun build --compile`.
- `server.stop(true)` closes active connections; after it, the DB is closed.

---

## 14. Known Limitations

- No encryption of secrets at rest: values are stored in SQLite in plaintext.
- The client protocol (MCP/JSON-RPC over WS) is not implemented yet; the hub only
  tracks connections and heartbeats.
- Rate limiting exists only on login. Other API routes are not rate-limited.
- Presence and admin sockets are stored in process memory. History is in SQLite, but
  live connections do not survive a restart (this is expected).
- Single process per DB. WAL is enabled, but multiple server instances are not
  supported: reconciliation at startup will close another instance's open sessions.
- No CSRF token; protection relies on `SameSite=Strict` and same-origin
  deployment. Basic password is sent over the network — use HTTPS/reverse
  proxy.
- No TLS inside `Bun.serve`; a reverse proxy is assumed.
- No periodic cleanup of expired `admin_sessions` — only at startup and
  login.
- No audit log for secret reads (that is the next stage).
- Demo seed creates one open session for nicer stats; there is no real
  socket behind it, and after a restart it becomes `server_restart`.
- Artifact download is full-file only, without Range/resume.
- The build script is treated as trusted and is not isolated (no sandbox).
- Symlinks inside `MUZZLE_STATIC_DIR` are not checked for escaping the root.
- `API_PORT=0` via env is treated as invalid and replaced with 8081; tests
  use the programmatic override `port: 0`.

---

## 15. Differences from the General Specification

The API/WS/schema contract is adhered to. Minor clarifications:

- `GET /api/auth/session` with Basic authentication returns a computed
  `expiresAt` (now + 12 h), because Basic does not create a session row.
- Added `active=false` and `limit` to `GET /api/sessions` (beyond the requirement).
- `DELETE /api/clients/:id` is idempotent: a repeat call for an already revoked
  client returns `204`.
- `POST /api/clients/:id/revoke` returns `ClientRecord`; `DELETE` returns `204`.
- `close_reason` can take the value `server_shutdown` (graceful
  shutdown) in addition to those listed in the specification.
- The mock artifact contains the raw token in `runtime.token` — this is a requirement of
  the mock build; the token is not present in API responses.
- JSON body limit — 1 MiB (protection against garbage), secret values — 64 KiB.
- `MUZZLE_BUILD_MOCK` accepts `1`, `true`, `yes` (case-insensitive).
