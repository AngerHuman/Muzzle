# Muzzle Server — pure Bun, zero runtime dependencies

Muzzle Web UI and WebSocket hub server implemented exclusively using built-in
Bun capabilities: `Bun.serve`, `Bun.file`, `Bun.write`, `bun:sqlite`, Web Crypto,
and standard JavaScript. There is not a single runtime dependency in `server/package.json`.
Verified on Bun 1.4.4.

This is the baseline variant for comparison with NestJS and Hono: all routing, cookie parsing,
validation, CORS, static serving, and the WebSocket protocol are handwritten.

> The legacy MCP contract (`POST /build`, `GET /_temp/secret*`) has been removed. The client
> protocol will be designed separately; currently the hub only tracks
> connections, heartbeat, and session history.

---

## 1. Architecture

```text
┌──────────────────────────────┐
│ React UI (web/dist)          │
│ fetch('/api/*', credentials) │
└──────────────┬───────────────┘
               │ HTTP + cookie muzzle_session
               ▼
┌─────────────────────────────────────────────────────────────┐
│ composition/server.ts — the single composition root          │
│                                                              │
│  Bun.serve ── fetch ─────► presentation/http/router          │
│             websocket ───► presentation/ws/hub               │
│                                                              │
│  presentation ──► application/use-cases ──► domain           │
│       │                    │                                 │
│       │                    └─ ports ◄── infrastructure       │
│       └─ DTO / CORS / static      (SQLite, crypto, build)    │
│                                                              │
│  bun:sqlite (WAL, foreign_keys, busy_timeout)                │
│    secrets, clients, sessions, admin_sessions                │
└─────────────────────────────────────────────────────────────┘
               ▲
               │ WebSocket /ws?role=client|admin
               │
┌──────────────┴───────────────┐
│ Muzzle client / admin UI     │
└──────────────────────────────┘
```

### HTTP request flow

1. `presentation/http/router.ts` parses `URL` and method, checks the
   `Content-Type`-agnostic JSON body, and applies auth middleware.
2. Controllers validate input via pure functions in `domain/validation.ts` and
   invoke a use case from `application/use-cases`.
3. The use case orchestrates domain rules and ports; it knows nothing about Bun,
   SQLite, or HTTP.
4. `infrastructure` implements the ports: SQLite repositories, SHA-256/tokens,
   artifact building, and the queue.
5. `presentation/http/dto.ts` turns domain entities into public
   `ClientRecord`/`SecretRecord`/`SessionRecord`; `DomainError` is mapped to an
   HTTP status.
6. All API responses receive `cache-control: no-store`; for an allowed Origin,
   CORS headers with `Access-Control-Allow-Credentials: true` are added.

### WebSocket flow

1. `GET /ws?role=...` arrives in regular `fetch`; `presentation/ws/gateway.ts`
   validates the role and upgrades the connection.
2. For client, the token's SHA-256 is checked against `clients.token_hash` and
   `revoked_at IS NULL`. An invalid token is still upgraded, after which the
   socket is closed with code `4401`.
3. For admin, the cookie, `?auth_token=<base64(user:password)>`, or
   HTTP Basic is checked. An invalid admin receives HTTP `401` before upgrade.
4. `Hub` creates a session via `application/use-cases/sessions.ts`, sends
   `welcome`/`snapshot`, and broadcasts events to admins.
5. The use case publishes `client.revoked` and `secret.*` to the in-process `EventBus`;
   `Hub` is subscribed to it and turns events into WS messages. Application does not
   know about sockets.
6. Heartbeat: the server sends WS ping frames every
   `MUZZLE_SESSION_HEARTBEAT_MS`; the client replies with pong. A sweeper every
   `min(15 s, timeout / 3)` closes silent sockets with code `4408`.

---

## 2. Code organization

**Layered / hexagonal (ports & adapters)** variant. Dependencies point
inward only; outer layers know about inner layers, but not vice versa.

```text
                    composition/
                  (wires everything)
                         │
          ┌──────────────┼──────────────┐
          ▼              ▼              ▼
   presentation    infrastructure   (entry points)
          │              │
          └──────► application ──────► domain
                         │
                    ports (interfaces)
```

- `domain` — entities, value objects, policies, and pure functions. No
  `bun:`, `node:`, SQLite, HTTP, or WebSocket.
- `application` — use cases and ports (repositories, clock, tokens, events,
  presence, build). Knows `domain`, but not concrete infrastructure.
- `infrastructure` — SQLite repositories, Web Crypto, Bun build runner,
  configuration, seed. Implements `application` ports.
- `presentation` — HTTP router/controllers, auth middleware, DTO mapping,
  WS gateway/hub, static files, CORS, banner. Depends on `application` and `domain`,
  but not on SQL.
- `composition` — the single place where concrete adapters are wired into use
  cases and `Bun.serve`.
- `index.ts` and `seed.ts` — thin entry points.

### Structure

```text
server/src/
├── domain/
│   ├── admin.ts              # SessionUser, AdminIdentity, TTL
│   ├── build-target.ts       # list of targets
│   ├── client.ts             # Client, presence, mask, artifact name
│   ├── errors.ts             # DomainError + codes
│   ├── secret.ts             # Secret, masking, merge patch
│   ├── session.ts            # Session, duration, close reasons
│   ├── stats.ts              # Stats
│   └── validation.ts         # pure build/secret validation
├── application/
│   ├── ports/
│   │   ├── admin-session-repository.ts
│   │   ├── artifact-store.ts
│   │   ├── build-scheduler.ts
│   │   ├── client-repository.ts
│   │   ├── clock.ts
│   │   ├── event-publisher.ts
│   │   ├── hasher.ts
│   │   ├── presence.ts
│   │   ├── secret-repository.ts
│   │   ├── session-repository.ts
│   │   └── token-factory.ts
│   ├── services/
│   │   ├── event-bus.ts          # in-process publisher/subscriber
│   │   ├── login-rate-limiter.ts # in-memory throttle policy
│   │   └── presence-tracker.ts   # in-memory presence
│   ├── use-cases/
│   │   ├── auth.ts               # login/session/Basic/rate limit
│   │   ├── clients.ts            # list/get/build/download/revoke
│   │   ├── secrets.ts            # CRUD + events
│   │   ├── sessions.ts           # history/open/close
│   │   └── stats.ts              # aggregates
│   └── views.ts                  # ClientView = entity + presence
├── infrastructure/
│   ├── build/
│   │   ├── artifact-store.ts     # mock/real build, Bun.write/spawn
│   │   └── build-queue.ts        # at most 2 builds
│   ├── crypto/
│   │   ├── crypto.ts             # SHA-256, random, constant-time
│   │   └── token-factory.ts      # ag_live_/cl_/sec_/uuid
│   ├── sqlite/
│   │   ├── admin-session-repository.ts
│   │   ├── client-repository.ts
│   │   ├── database.ts           # schema, PRAGMA, reconcile
│   │   ├── secret-repository.ts
│   │   ├── seed.ts               # demo + flat import
│   │   └── session-repository.ts
│   ├── clock.ts                  # SystemClock
│   └── config.ts                 # env -> ServerConfig
├── presentation/
│   ├── cli/banner.ts
│   ├── http/
│   │   ├── controllers/{auth,clients,secrets,sessions,stats}.ts
│   │   ├── middleware/auth.ts    # cookie/Basic/auth_token
│   │   ├── body.ts               # JSON body, IP, path helpers
│   │   ├── dto.ts                # public ClientRecord/SecretRecord/...
│   │   ├── errors.ts             # HttpError + DomainError -> status
│   │   ├── response.ts           # json/error/CORS/preflight
│   │   ├── router.ts             # manual routing and auth
│   │   ├── static.ts             # SPA fallback + path traversal
│   │   └── types.ts              # HttpConfig (no infra types)
│   └── ws/
│       ├── gateway.ts            # upgrade and role check
│       ├── hub.ts                # sockets, heartbeat, snapshot, broadcast
│       └── socket-data.ts
├── composition/
│   ├── container.ts              # all adapters -> use cases
│   └── server.ts                 # startMuzzleServer, Bun.serve, stop
├── index.ts                      # entry point + banner + signals
└── seed.ts                       # CLI seed
```

```text
server/test/
├── helpers.ts
├── architecture.test.ts          # dependency rule check
├── domain.test.ts                # pure unit tests
├── application.test.ts           # use cases without HTTP/WS server
├── auth.test.ts
├── clients.test.ts
├── config.test.ts
├── secrets.test.ts
├── seed.test.ts
├── static.test.ts
└── ws.test.ts
```

### Dependency rule

| Layer              | May import                                                              |
| ------------------ | ----------------------------------------------------------------------- |
| `domain`           | only `domain`                                                           |
| `application`      | `domain`, `application`                                                 |
| `infrastructure`   | `domain`, `application`, `infrastructure`, `bun:*`, `node:*`            |
| `presentation`     | `domain`, `application`, `presentation`, `bun:*`, `node:*` (no SQLite)  |
| `composition`      | everything                                                              |
| `index.ts/seed.ts` | everything (these are entry points)                                     |

Type-only imports are **not** an exception: `import type` from an outer layer
is considered a violation. The reason is conceptual coupling and the risk that
`verbatimModuleSyntax` turns such an import into a runtime dependency. That is
why `presentation` uses its own `HttpConfig` rather than
`ServerConfig` from `infrastructure`.

### Where to add changes

- **New HTTP endpoint.** First domain validation/entity if rules
  change. Then a use case in `application/use-cases` (or a new method on an
  existing one) and a port if new I/O is needed. A controller in
  `presentation/http/controllers` and a branch in `presentation/http/router.ts`.
  DTO in `dto.ts`. Wiring only in `composition/container.ts`.
- **New WS message.** Command/event in application; event type in
  `application/ports/event-publisher.ts` if it is a domain event. Handling in
  `presentation/ws/hub.ts` or `gateway.ts`. Application must not know about
  sockets.
- **New policy for secrets.** Pure function in `domain/secret.ts` or
  `domain/validation.ts` + unit test in `domain.test.ts`. Infrastructure and
  HTTP do not change.
- **New storage adapter** (Postgres, S3, external build service).
  Implement the existing port from `application/ports` in
  `infrastructure/...` and swap the adapter in `composition/container.ts`.
  Other layers are untouched.
- **New auth policy.** `application/use-cases/auth.ts` +
  `application/services/login-rate-limiter.ts`; cookie/Basic parsing stays
  in `presentation/http/middleware/auth.ts`.

### What is easy and what is expensive

Easy:

- unit-testing domain rules and use cases without `Bun.serve`, HTTP, or
  WebSocket (`domain.test.ts`, `application.test.ts`);
- replacing SQLite/cryptography/build without rewriting business logic;
- finding auth, secrets, clients, and sessions by use case rather than across the entire router;
- maintaining the public contract: DTOs and error mapping are concentrated in
  `presentation`;
- adding canary-like read-only endpoints: the `get()` use case already exists,
  only a controller and route are needed.

Expensive:

- more files and jumps: one endpoint means controller + use case +
  port/repository + DTO + wiring;
- `composition/container.ts` grows and requires discipline;
- DTO mapping and event bus add indirection where the baseline got by with
  a single function;
- strict prohibition of type-only imports sometimes forces introducing small
  local interfaces (`HttpConfig`);
- for a small tweak in one layer, you have to check whether it broke the
  contract of an adjacent one.

### How the architecture test works

`server/test/architecture.test.ts` recursively reads all `server/src/**/*.ts`,
extracts static and dynamic imports (including `import type` and
`export ... from`), resolves relative paths, and compares the file's layer with
the target's layer against the table above. The test fails if:

- `domain` or `application` imports an outer layer or package;
- `presentation` imports `bun:sqlite`, `infrastructure`, or `composition`;
- a relative import escapes `server/src`;
- a file appears outside a known layer;
- runtime dependencies appear in `server/package.json`.

Run standalone:

```bash
bun test server/test/architecture.test.ts
```

### When this style is a bad choice

- A small prototype or CRUD server without complex rules: the ports and
  DTO-mapping layer costs more than it pays back.
- One infrastructure forever (only SQLite, only Bun) with no plans to
  change it: repository abstractions do not pay off.
- A solo team where navigating 4–5 files per endpoint
  slows down work more than it helps.
- If a framework already provides DI/modules/controllers (NestJS), a manual hexagonal
  layer duplicates its mechanisms.
- When maximum code density and minimal ceremony matter more than
  test isolation and replaceability boundaries.

For Muzzle, this style is justified while the server remains small yet already has
multiple transports (HTTP + WS), background timers, SQLite history, and the
prospect of extracting builds/storage. If in 6–12 months business logic
does not grow, some ports can be collapsed without changing the public
contract.

---

## 3. Configuration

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
| `MUZZLE_STATIC_DIR` (`web/dist`)                                     | If the directory exists, the SPA is served from it.                                           |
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

Tokens and secret values are not printed to the log. If a password is generated in
production, it is printed once at startup — save it.

---

## 4. Authentication

### Admin session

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

`POST /api/auth/logout` deletes the session hash from the DB and sets the cookie with `Max-Age=0`.

### Client tokens

- Generated at build time: `ag_live_` + 24 random bytes in hex.
- Only `token_hash` (SHA-256 hex) and `token_prefix` (last 8 characters) are
  stored in the DB.
- The API returns the mask `"••••••••" + token_prefix`; the raw token never appears
  in responses or logs.
- The raw token is passed only to the build script via env `TOKEN` (or written
  into the mock artifact manifest).

### WebSocket auth

- Client: `GET /ws?role=client&token=<raw>` or
  `Authorization: Bearer <raw>`.
- Admin: `muzzle_session` cookie, `?auth_token=<base64("user:password")>`, or
  HTTP Basic.
- Invalid/revoked client → close `4401`, reason `invalid_token`.
- Invalid admin → HTTP `401` before upgrade.

---

## 5. SQLite

When opening the DB, the following is executed:

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

The schema is created idempotently (`CREATE TABLE IF NOT EXISTS`):

- `secrets` — `id`, `key` (UNIQUE), `value`, `plain`, `inject`, `rest`,
  `allowed_domains` (JSON array), `allowed_bins` (JSON array), timestamps.
- `clients` — `id`, `name` (UNIQUE COLLATE NOCASE), `token_hash` (UNIQUE),
  `token_prefix`, `base_url`, `target`, `artifact_path`, `artifact_size`,
  `downloads`, `created_at`, `revoked_at`.
- `sessions` — connection history: `client_id` (FK → clients, ON DELETE
  CASCADE), `connected_at`, `disconnected_at`, `last_heartbeat_at`,
  `remote_addr`, `user_agent`, `close_reason`.
- `admin_sessions` — only `token_hash`, name, role, `created_at`, `expires_at`.

Indexes: `idx_sessions_client`, partial `idx_sessions_open`,
`idx_admin_sessions_expiry`.

### Reconciliation after restart

Before accepting traffic:

```sql
UPDATE sessions
SET disconnected_at = ?, close_reason = 'server_restart'
WHERE disconnected_at IS NULL;
```

Therefore history is not lost: after a crash/restart, "dangling" sessions
are closed with reason `server_restart`. A new connection always creates a new
row; old rows are not reused.

On graceful shutdown (`SIGINT`/`SIGTERM`), all open sessions receive
`close_reason = 'server_shutdown'`, and sockets are closed with code `1001`.

### Seed

```bash
bun run seed          # demo data, only if DB is empty
bun run seed -- --force  # clear secrets/clients/sessions and seed again
```

Demo dataset: 6 secrets, 4 clients (one revoked), 3 sessions (one open).
Re-running without `--force` exits with an error and changes nothing.
`MUZZLE_SEED_DEMO=1` automatically seeds an empty DB at startup.

`VAULT_SEED_FILE_PATH` imports the legacy flat format `{ "key": "value" }`
only if the `secrets` table is empty. Imported secrets receive
`plain=0, inject=1, rest=1`.

---

## 6. REST API

All responses are JSON, except file downloads and static files. Errors are always
`{ "error": "<string>" }`. API responses have `cache-control: no-store`.

| Method | Path                                         | Auth          | Response / behavior                      |
| ------ | -------------------------------------------- | ------------- | ---------------------------------------- |
| GET    | `/api/health`                                | public        | `{ "ok": true, "mock": false }`          |
| POST   | `/api/auth/login`                            | public        | `{ user, expiresAt }` + cookie           |
| GET    | `/api/auth/session`                          | session/Basic | `{ authenticated, user, expiresAt }`     |
| POST   | `/api/auth/logout`                           | session/Basic | `{ "ok": true }`, cookie cleared         |
| GET    | `/api/clients`                               | admin         | `ClientRecord[]`                         |
| GET    | `/api/clients/:id`                           | admin         | `200 ClientRecord`, 404 if not found     |
| POST   | `/api/clients/build`                         | admin         | `201 { client, fileName }`               |
| GET    | `/api/clients/:id/download`                  | admin         | file, `Content-Disposition: attachment`  |
| DELETE | `/api/clients/:id`                           | admin         | `204`, client revoked                    |
| POST   | `/api/clients/:id/revoke`                    | admin         | `200 ClientRecord`                       |
| GET    | `/api/clients/:id/sessions`                  | admin         | `SessionRecord[]`, newest first          |
| GET    | `/api/sessions?clientId=&active=true&limit=` | admin         | `SessionRecord[]`, default 100           |
| GET    | `/api/secrets`                               | admin         | `SecretRecord[]`                         |
| POST   | `/api/secrets`                               | admin         | `201 SecretRecord`, duplicate → `409`    |
| PATCH  | `/api/secrets/:id`                           | admin         | partial update, `200 SecretRecord`       |
| DELETE | `/api/secrets/:id`                           | admin         | `204`                                    |
| GET    | `/api/stats`                                 | admin         | aggregates                               |
| GET    | `/`, static                                  | public        | `MUZZLE_STATIC_DIR` + SPA fallback       |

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

- `name`: `/^[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}$/`, case-insensitively unique.
- `baseUrl`: `http`/`https`, without path/query/hash/credentials; port is taken from
  the `port` field (1–65535), and the result is normalized to an origin.
- `target`: `bun-linux-x64`, `bun-linux-arm64`, `bun-darwin-arm64`,
  `bun-darwin-x64`, `bun-windows-x64`.
- `key`: `/^[A-Za-z0-9_.-]{1,128}$/`, unique.
- `value`: non-empty string, maximum 64 KiB.
- `allowedDomains`/`allowedBins`: arrays of non-empty strings, maximum 32 items
  of 255 characters each.
- Validation errors — `422` with a specific message; duplicates — `409`.

### Masking

`maskedValue` is constructed as follows:

- contains `=` → the part before `=` is preserved, the rest is masked
  (`bb_session=••••••••`);
- known prefix (`sk-proj-`, `sk-`, `ghp_`, `xoxb-`, `eyJ...`) is preserved,
  the rest is masked;
- otherwise `••••••••` + the last 4 characters.

The full value is never returned from `GET /api/secrets`.

---

## 7. WebSocket protocol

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

The client may send:

```json
{ "type": "ping", "ts": 1730000000000 }
```

Response:

```json
{ "type": "pong", "ts": 1730000000000, "serverTime": "2026-11-23T19:00:01.000Z" }
```

Any message/pong updates `last_heartbeat_at`. Multiple sessions for the same
client are allowed: `connected=true` if at least one exists, `activeSessions` is
their count, `lastSeenAt` is the latest heartbeat.

The server also sends WS ping frames. If there has been neither a pong nor a
message for `MUZZLE_SESSION_TIMEOUT_MS` — close `4408 heartbeat_timeout`.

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

When a client socket closes, `disconnected_at` and `close_reason`
(`client_closed`, `error`, `heartbeat_timeout`, `revoked`, `server_shutdown`) are written.
On an unclean restart — `server_restart`.

---

## 8. Building clients

- Artifact: `muzzle-<name>-<tokenPrefix>`; for `bun-windows-x64`, `.exe` is
  appended.
- Real mode (default) runs `sh <MUZZLE_BUILD_SCRIPT>` with env:
  `BUN_BIN`, `BASE_URL`, `TOKEN`, `OUTFILE`, `BUILD_TARGET`.
- `MUZZLE_BUILD_MOCK=1` writes a JSON manifest with `mock: true`, `client`,
  `runtime.baseUrl`, `runtime.token`, `runtime.tokenEmbedded`.
- At most 2 builds run concurrently; the rest wait in a queue.
- On build failure: `502`, stderr tail (token and password stripped), partial
  file removed, client row not created.
- The raw token never enters `ClientRecord`, API responses, or logs.

---

## 9. Static files and CORS

- If `MUZZLE_STATIC_DIR` exists, files are served from it.
- Unknown non-API and non-`/ws` GET/HEAD requests return `index.html` (SPA routing).
- `/api/*` never falls back to SPA: an unknown API path returns JSON `404`.
- Path traversal protection: path decoding, disallowing `..`, verifying that
  the resolved file lies inside the root.
- CORS: if `Origin` is in `MUZZLE_CORS_ORIGIN`, echo Origin,
  `Access-Control-Allow-Credentials: true`, allow
  `Authorization`, `Content-Type`, `x-request-id`, expose
  `Content-Disposition`, OPTIONS is handled before auth.
- The UI uses `credentials: "same-origin"`, so the primary deployment
  option is for the server to serve `web/dist` from the same origin. In dev mode,
  the Vite proxy must forward `/api` and `/ws` to the server.

---

## 10. Running

```bash
# from the repository root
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

Variables for local startup:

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
bun run build        # output is usually in web/dist
```

Then the server will serve `web/dist` (or specify `MUZZLE_STATIC_DIR`).

### Compiling into a single binary

```bash
bun build --compile server/src/index.ts --outfile /tmp/muzzle-server
/tmp/muzzle-server
```

`bun:sqlite`, `Bun.serve`, `Bun.file`, and Web Crypto are part of the Bun runtime, so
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

## 11. Tests

`bun test` runs both server tests and existing `clients/basic` tests.
Server scenarios (`server/test`):

1. Public `/api/health`.
2. Login: wrong password, cookie, session, logout, Basic, malformed JSON.
3. Rate limit: 8 failures → 401, 9th → 429 + `Retry-After`.
4. Secrets: array, create/list/patch/delete, 409, 422, no value leak.
5. Clients: mock build, array, download + `Content-Disposition`, downloads,
   revoke → 410, DELETE, validation, stats.
6. Client WS: welcome, ping/pong, multiple sessions, 4401, Bearer, history,
   `active=true`, idle → 4408 `heartbeat_timeout`, revoke → 4403.
7. Admin WS: snapshot, ping/pong, `client.connected`, `client.disconnected`,
   `client.revoked`, `secret.created`, cookie auth, 401 before upgrade.
8. Restart: open session → `server_restart`; graceful shutdown → `server_shutdown`; admin session survives restart.
9. Static/SPA, path traversal, JSON 404 for `/api/nope`, CORS preflight.
10. Configuration (demo/env/alias/generated/overrides) and demo seed
    (idempotency, `--force`, token hashes).
11. Architecture: layer dependency rule and empty runtime dependencies
    (`architecture.test.ts`).
12. Pure unit tests of `domain` (masking, validation, duration, close
    reasons) and `application` use cases on SQLite `:memory:` without starting an
    HTTP/WS server.
13. Canary `GET /api/clients/:id`: 200 with presence fields, 404 for unknown
    id, 401 without admin auth.

Tests use a temporary DB/directory and a random port (`port: 0`); servers are
stopped via `stop(true)`, and the DB is closed.

---

## 12. Tradeoffs of this variant

### What was easy

- `Bun.serve` provides HTTP and WebSocket in a single object; `server.upgrade()` and
  the `websocket` handler cover the entire hub without `ws`.
- `bun:sqlite` is synchronous: services end up as simple functions, without a
  connection pool or async wrappers.
- `Bun.file`/`Bun.write` cover static files, artifact downloads, and mock builds.
- Web Crypto (`crypto.subtle.digest`, `getRandomValues`) is sufficient for
  SHA-256, tokens, and constant-time comparison.
- `bun build --compile` bundles the server into a single binary without node_modules.

### What was harder

- Manual routing: you have to carefully parse segments, methods, and query strings, and
  return `405`/`404` without bypassing auth.
- Cookie/Basic/CORS/static — all manual; it is easy to get `Secure`,
  `SameSite`, `Max-Age`, `Vary: Origin`, or path traversal wrong.
- WebSocket state machine: multiple sessions per client, presence, heartbeat,
  close reasons, restart reconciliation, graceful shutdown.
- Validation and secret masking without a schema/ORM: every field is checked
  manually.
- SQLite errors (UNIQUE) have to be recognized by message text.
- The layered structure adds ceremony: an endpoint means controller, use case,
  port/repository, DTO, and wiring in `composition`. For small edits this is
  noticeably more expensive than the baseline.

### Bun compatibility notes

- `Bun.serve` takes `fetch(req, server)` and `websocket`; `server.upgrade`
  must be called before returning from `fetch`.
- `server.requestIP(req)` returns an IPv6-mapped address (`::ffff:127.0.0.1`).
- `bun:sqlite` `Database` is synchronous; `db.transaction(fn)` rolls back changes
  on exception.
- `Bun.file(path).exists()` and `.size` are async/sync respectively; `statSync`
  is used to check directory/file in static serving.
- `import.meta.main` works both in source and in `bun build --compile`.
- `server.stop(true)` closes active connections; after it, the DB is closed.

---

## 13. Known limitations

- No encryption of secrets at rest: values are stored in SQLite in plaintext.
- The client protocol (MCP/JSON-RPC over WS) is not implemented yet; the hub only
  tracks connections and heartbeat.
- Rate limiting exists only on login. Other API routes are not rate-limited.
- Presence and admin sockets are stored in process memory. History is in SQLite, but
  live connections do not survive a restart (this is expected).
- Single process per DB. WAL is enabled, but multiple server instances are not
  supported: startup reconciliation would close another instance's open sessions.
- No CSRF token; protection relies on `SameSite=Strict` and same-origin
  deployment. The Basic password is sent over the network — use HTTPS/reverse
  proxy.
- No TLS inside `Bun.serve`; a reverse proxy is assumed.
- No periodic cleanup of expired `admin_sessions` — only at startup and
  login.
- No audit log of secret reads (that is the next stage).
- Demo seed creates one open session for nicer stats; there is no real
  socket behind it, and after a restart it will become `server_restart`.
- Artifact download is full-file only, without Range/resume.
- The build script is treated as trusted and is not isolated (no sandbox).
- Symlinks inside `MUZZLE_STATIC_DIR` are not checked for escaping the root.
- `API_PORT=0` via env is treated as invalid and replaced with 8081; tests
  use the programmatic override `port: 0`.

---

## 14. Differences from the common specification

The API/WS/schema contract is followed. Minor clarifications:

- `GET /api/auth/session` under Basic authentication returns a computed
  `expiresAt` (now + 12 h), because Basic does not create a session row.
- Added `active=false` and `limit` on `GET /api/sessions` (beyond the requirement).
- `DELETE /api/clients/:id` is idempotent: calling it again for an already revoked
  client returns `204`.
- `POST /api/clients/:id/revoke` returns `ClientRecord`; `DELETE` returns `204`.
- `close_reason` may take the value `server_shutdown` (graceful
  shutdown) in addition to those listed in the specification.
- The mock artifact contains the raw token in `runtime.token` — this is a requirement
  of the mock build; there is no token in API responses.
- JSON body limit is 1 MiB (protection against junk), secret values — 64 KiB.
- `MUZZLE_BUILD_MOCK` accepts `1`, `true`, `yes` (case-insensitive).
