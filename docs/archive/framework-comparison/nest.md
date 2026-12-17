# Muzzle Server (NestJS on Bun)

The Muzzle server has been rewritten on NestJS 12 and Bun 1.4. It serves a REST API for the web console,
stores secrets, clients, and session history in SQLite, and maintains a WebSocket hub for
clients and administrators.

This is one of three independent implementations of the same contract (NestJS, Hono, pure
Bun). The API contract, database schema, and WebSocket protocol match; only the
internal structure and framework idioms differ.

## Stack

- Bun 1.4.4, TypeScript strict, ESM.
- NestJS: `@nestjs/common`, `@nestjs/core`, `@nestjs/platform-express`,
  `@nestjs/websockets`, `@nestjs/platform-ws`.
- Express 5 as the HTTP adapter, `ws` as the WebSocket server.
- `class-validator` / `class-transformer` for DTOs.
- `bun:sqlite` directly, without an ORM.
- `bun:test` for tests.

## Structure

```
server/src/
  index.ts                 entry point: bun server/src/index.ts
  main.ts                  Nest application creation, listen, startup box
  app.module.ts            root module, global guard/filter
  app.setup.ts             CORS, body parser, SPA, ValidationPipe
  shutdown.service.ts      unified shutdown sequence
  config/                  env reading, APP_CONFIG, ConfigModule.forRoot()
  database/                bun:sqlite, schema, seed, reconciliation
  auth/                    cookie sessions, Basic, rate limit, guard, controller
  clients/                 clients, build queue, download/revoke
  secrets/                 secrets CRUD, masking
  sessions/                session history and filters
  stats/                   dashboard aggregates
  events/                  in-process event bus for the WS hub
  ws/                      WsAdapter, gateway, hub, upgrade authentication
  seed.ts                  demo data CLI seeder
server/test/               bun:test scenarios
```

Why an event bus: `HubService` needs `ClientsService`/`SessionsService` for
snapshots, while `ClientsService` and `SecretsService` need to notify the hub about
changes. Instead of circular dependencies, services publish events to
`DomainEventsService`, and the hub subscribes to them.

## Architecture and Request Flow

```
                       ┌──────────────────────────────────────────────┐
  browser / UI  ──────▶│ node:http on Bun (Express 5 adapter)         │
                       └───────────────┬──────────────────────────────┘
                                       │
              ┌────────────────────────┼───────────────────────────┐
              │                        │                           │
        /api/* (JSON)             /ws (upgrade)                 other
              │                        │                           │
   CORS → no-store → JSON parser       │                    express.static
              │                        │                           │
      Global AuthGuard                 │                    SPA fallback
   (cookie / Basic, except @Public)    │                    index.html
              │                        │
   Controllers → Services              │
              │                        │
        DatabaseService                │
         (bun:sqlite, WAL)             │
              │                        │
     DomainEventsService ──────────────┤
              │                        │
              │                MuzzleWsAdapter
              │             (verifyClient: token/session)
              │                        │
              │                 MuzzleGateway
              │                        │
              └──────────────────▶ HubService
                                  ├─ sessions in SQLite
                                  ├─ welcome/pong, ping frames
                                  ├─ snapshot and broadcast for admins
                                  └─ closing sessions on revoke/shutdown
```

Startup order:

1. `ConfigModule.forRoot()` reads env once.
2. `DatabaseService` opens the file, enables WAL/foreign keys/busy timeout,
   and creates the schema.
3. Before accepting traffic, open sessions from the previous process are marked
   `server_restart`.
4. `VAULT_SEED_FILE_PATH` is imported, and demo data if needed.
5. Nest brings up the HTTP server; `WsAdapter` attaches to the same server.
6. On `SIGINT`/`SIGTERM`, `ShutdownService` closes sockets with code `1001`,
   marks sessions `server_shutdown`, and only then closes SQLite.

## Authentication

The web console uses a cookie session rather than HTTP Basic.

- `POST /api/auth/login` with `{ "password": "..." }`.
- On success, a cookie is set:

  ```
  muzzle_session=<opaque>; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200
  ```

  `Secure` is added if the request arrived over HTTPS or with
  `x-forwarded-proto: https`.
- Session TTL is 12 hours. Only the SHA-256 hash of the token is stored in `admin_sessions`,
  so a restart does not log out the administrator.
- The password is compared in constant time: SHA-256 of both values, then XOR of all
  bytes.
- Default password:
  - `MUZZLE_WEB_PASSWORD` (alias `MUZZLE_SERVER_PASSWORD`), if set;
  - otherwise `muzzle`, if `NODE_ENV !== "production"` (demo);
  - otherwise a generated random password printed once in the
    startup box.
- Rate limit: 8 failed attempts per IP within 60 seconds. The ninth attempt receives
  `429` with `Retry-After`. A successful login clears the counter.
- For CLI and tests, all API routes accept
  `Authorization: Basic base64("operator:<password>")`.
- `GET /api/health` is public.

Public routes are marked with the `@Public()` decorator. All others are protected by the
global `AuthGuard`. WebSocket upgrade is authenticated separately in
`MuzzleWsAdapter`, so the global guard skips non-HTTP contexts.

### WebSocket auth

- Client: `GET /ws?role=client&token=<raw>` or `Authorization: Bearer <token>`.
  Checks `sha256(token)` against `clients.token_hash` and `revoked_at IS NULL`.
  Invalid/revoked token: close `4401 invalid_token` already after upgrade.
- Admin: `GET /ws?role=admin` + cookie `muzzle_session`, or
  `?auth_token=base64("<username>:<password>")`, or HTTP Basic.
  An invalid admin receives HTTP `401` before upgrade (done by `verifyClient` in the
  custom `WsAdapter`).

### Client Tokens

- Format: `ag_live_` + 24 random bytes in hex (48 characters).
- In DB: `token_hash` (SHA-256 hex) and `token_prefix` (last 8 characters).
- The raw token is neither stored nor logged. It is passed only to the build script
  via the `TOKEN` env var and embedded inside the artifact.
- The UI receives the mask `"••••••••" + token_prefix`.

## SQLite

Default file is `./data/muzzle.db`. On open:

```sql
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;
```

Schema:

```sql
CREATE TABLE secrets (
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

CREATE TABLE clients (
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

CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  connected_at TEXT NOT NULL,
  disconnected_at TEXT,
  last_heartbeat_at TEXT NOT NULL,
  remote_addr TEXT,
  user_agent TEXT,
  close_reason TEXT
);

CREATE TABLE admin_sessions (
  token_hash TEXT PRIMARY KEY,
  user_name TEXT NOT NULL,
  role TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
```

Indexes: `idx_sessions_client(client_id, connected_at DESC)`,
`idx_sessions_open(disconnected_at) WHERE disconnected_at IS NULL`,
`idx_admin_sessions_expiry(expires_at)`.

### Reconciliation After Restart

Before starting the HTTP server:

```sql
UPDATE sessions
SET disconnected_at = ?, close_reason = 'server_restart'
WHERE disconnected_at IS NULL;
```

A new connection always creates a new session row; old ones are not
reused. Therefore history survives restarts, and "stale" open
sessions do not remain dangling after a process crash.

### Seed

- `VAULT_SEED_FILE_PATH` — flat JSON `{ "key": "value" }`; imported
  only if the `secrets` table is empty. Modes `plain=0, inject=1, rest=1`,
  scopes empty.
- `MUZZLE_SEED_DEMO=1` — auto-seed demo data into an empty DB (outside production).
- `bun run seed` (from `server/`) or `bun server/src/seed.ts` — 6 secrets,
  4 clients, 3 sessions. The seeder is idempotent: on a non-empty DB it refuses
  to run and asks for `--force`.
- `bun server/src/seed.ts --force` clears `secrets`, `clients`, `sessions`,
  `admin_sessions` and seeds again.

Demo clients get mock artifacts in `MUZZLE_ARTIFACT_DIR` so the download
button works without real compilation. The size in the UI remains
demonstrational (as in the UI mock), while the actual file is a small JSON.

## REST API

All responses are JSON, except artifact downloads and static assets. Errors always have
the shape `{ "error": "<text>" }`. All `/api/*` responses include `Cache-Control: no-store`.

| Method | Path                                         | Access        | Response                                   |
| ------ | -------------------------------------------- | ------------- | ------------------------------------------ |
| GET    | `/api/health`                                | public        | `{ ok: true, mock: false }`                |
| POST   | `/api/auth/login`                            | public        | `{ user, expiresAt }` + cookie             |
| GET    | `/api/auth/session`                          | session/Basic | `{ authenticated: true, user, expiresAt }` |
| POST   | `/api/auth/logout`                           | session/Basic | `{ ok: true }`                             |
| GET    | `/api/clients`                               | admin         | `ClientRecord[]`                           |
| POST   | `/api/clients/build`                         | admin         | `201 { client, fileName }`                 |
| GET    | `/api/clients/:id/download`                  | admin         | file, `Content-Disposition`                |
| DELETE | `/api/clients/:id`                           | admin         | `204`                                      |
| POST   | `/api/clients/:id/revoke`                    | admin         | `200 ClientRecord`                         |
| GET    | `/api/clients/:id/sessions`                  | admin         | `SessionRecord[]`                          |
| GET    | `/api/sessions?clientId=&active=true&limit=` | admin         | `SessionRecord[]`                          |
| GET    | `/api/secrets`                               | admin         | `SecretRecord[]`                           |
| POST   | `/api/secrets`                               | admin         | `201 SecretRecord`                         |
| PATCH  | `/api/secrets/:id`                           | admin         | `SecretRecord`                             |
| DELETE | `/api/secrets/:id`                           | admin         | `204`                                      |
| GET    | `/api/stats`                                 | admin         | aggregates                                 |
| GET    | `/` and static assets                        | public        | SPA from `MUZZLE_STATIC_DIR`               |

### Examples

```bash
curl -i -X POST http://localhost:8081/api/auth/login \
  -H 'content-type: application/json' \
  -d '{"password":"muzzle"}'
# 200
# set-cookie: muzzle_session=...; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200
# {"user":{"name":"operator","role":"Administrator"},"expiresAt":"..."}

curl -s http://localhost:8081/api/auth/session -b 'muzzle_session=...'
# {"authenticated":true,"user":{"name":"operator","role":"Administrator"},"expiresAt":"..."}

curl -s http://localhost:8081/api/clients -b 'muzzle_session=...'
# [{"id":"cl_...","name":"demo-media","token":"••••••••1a2b3c4d",
#   "baseUrl":"http://192.0.2.100:8081","target":"bun-linux-x64",
#   "createdAt":"...","status":"active","sizeBytes":109576192,"downloads":3,
#   "connected":false,"activeSessions":0,"lastSeenAt":null}]

curl -s -X POST http://localhost:8081/api/clients/build \
  -b 'muzzle_session=...' -H 'content-type: application/json' \
  -d '{"name":"my-client","baseUrl":"http://192.0.2.100","port":8081,"target":"bun-linux-x64"}'
# 201
# {"client":{...},"fileName":"muzzle-my-client-1a2b3c4d"}

curl -s -X POST http://localhost:8081/api/secrets \
  -b 'muzzle_session=...' -H 'content-type: application/json' \
  -d '{"key":"openai_api_key","value":"sk-proj-...","modes":{"plain":true,"inject":false,"rest":false}}'
# 201
# {"id":"sec_...","key":"openai_api_key","maskedValue":"sk-proj-••••••••",...}
```

### Validation

- `name`: `/^[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}$/`, case-insensitively unique.
- `baseUrl`: valid `http(s)` URL without path/query/hash; port is substituted from
  the `port` field (1–65535).
- `target`: `bun-linux-x64`, `bun-linux-arm64`, `bun-darwin-arm64`,
  `bun-darwin-x64`, `bun-windows-x64`.
- `key`: `/^[A-Za-z0-9_.-]{1,128}$/`, unique.
- `value`: non-empty string, at most 64 KiB in UTF-8.
- `allowedDomains` / `allowedBins`: up to 32 non-empty strings, each up to 255
  characters.
- Invalid input: `422`; duplicate: `409`; malformed JSON: `400`
  `{"error":"Expected a JSON request body."}`.

### Client Build

- Artifact name: `muzzle-<name>-<tokenPrefix>` (`.exe` for Windows).
- `MUZZLE_BUILD_MOCK=1` — writes a JSON manifest with `mock: true`, `client`,
  `runtime.baseUrl`, `runtime.token`, `runtime.tokenEmbedded`.
- Otherwise runs `sh <MUZZLE_BUILD_SCRIPT>` with env:
  `BUN_BIN`, `BASE_URL`, `TOKEN`, `OUTFILE`, `BUILD_TARGET`.
- stderr is captured; on non-zero exit code — `502`, tail of stderr (token
  is replaced with `[redacted]`), partial file is deleted, client row is not
  created.
- At most two builds run concurrently; the rest wait in a queue.
  The HTTP response arrives after the build finishes (the UI does not poll status).

### Masking

- Contains `=`: the part before `=` is preserved (`bb_session=••••••••`).
- Known prefix (`sk-proj-`, `sk-`, `ghp_`, `xoxb-`, `eyJ`): prefix +
  `••••••••`.
- Otherwise: `••••••••` + last 4 characters.
- The full value is never returned from `GET /api/secrets`.

## WebSocket Protocol

Single endpoint: `GET /ws?role=client|admin`.

### Client

1. Token authentication.
2. A row is created in `sessions`.
3. Server sends:

   ```json
   {
     "type": "welcome",
     "sessionId": "uuid",
     "clientId": "cl_...",
     "serverTime": "2026-11-23T18:00:00.000Z",
     "heartbeatIntervalMs": 30000
   }
   ```

4. Client may send:

   ```json
   { "type": "ping", "ts": 123 }
   ```

   Response:

   ```json
   { "type": "pong", "ts": 123, "serverTime": "2026-11-23T18:00:01.000Z" }
   ```

5. Server sends WS ping frames every `heartbeatIntervalMs`. The sweeper closes
   the session if there was no pong/message for longer than `MUZZLE_SESSION_TIMEOUT_MS`:
   close `4408 heartbeat_timeout`.
6. On close/error, the session row gets `disconnected_at` and `close_reason`.
   Admins receive `client.disconnected`.
7. Multiple concurrent sessions for one client are allowed:
   `connected=true`, `activeSessions=N`, `lastSeenAt` is the latest heartbeat.

### Admin

1. Authentication before upgrade.
2. Immediately receives a snapshot:

   ```json
   {
     "type": "snapshot",
     "stats": {
       "clients": { "total": 1, "active": 1, "revoked": 0, "connected": 1 },
       "secrets": { "total": 2 },
       "sessions": { "active": 1, "total": 5 }
     },
     "clients": [ /* ClientRecord[] */ ],
     "sessions": [ /* active SessionRecord[] */ ]
   }
   ```

3. Events:

   ```json
   { "type": "client.connected", "client": { ... }, "session": { ... } }
   { "type": "client.disconnected", "client": { ... }, "session": { ... } }
   { "type": "client.revoked", "client": { ... } }
   { "type": "secret.created", "secret": { ... } }
   { "type": "secret.updated", "secret": { ... } }
   { "type": "secret.deleted", "secret": { ... } }
   ```

4. Ping frames every `heartbeatIntervalMs`, idle timeout is the same as for
   clients.

### Close Codes

| Code   | Reason              | When                                           |
| ------ | ------------------- | ---------------------------------------------- |
| `1000` | `client_closed`     | normal close by client                         |
| `1001` | `server_shutdown`   | server shutdown                                |
| `4401` | `invalid_token`     | invalid/revoked client token                   |
| `4403` | `revoked`           | client revoked during an active session        |
| `4408` | `heartbeat_timeout` | no pong/messages for longer than timeout       |
| other  | `error`             | abnormal close                                 |

On restart, open sessions receive `close_reason = server_restart`; on
graceful shutdown — `server_shutdown`.

## Configuration

All variables are read once at startup.

| Variable                      | Default                                       | Description                                                |
| ----------------------------- | --------------------------------------------- | ---------------------------------------------------------- |
| `API_PORT`                    | `8081`                                        | HTTP port; `0` for random (tests).                         |
| `MUZZLE_WEB_PASSWORD`         | demo `muzzle` outside production              | Administrator password.                                    |
| `MUZZLE_SERVER_PASSWORD`      | —                                             | Alias for the above.                                       |
| `MUZZLE_WEB_USERNAME`         | `operator`                                    | Username.                                                  |
| `NODE_ENV`                    | `development`                                 | Affects demo password.                                     |
| `MUZZLE_DB_PATH`              | `./data/muzzle.db`                            | SQLite file; `:memory:` is supported.                      |
| `MUZZLE_ARTIFACT_DIR`         | `./data/artifacts`                            | Where to store artifacts.                                  |
| `MUZZLE_BUILD_SCRIPT`         | `<repo>/clients/basic/build.sh`               | Build script.                                              |
| `MUZZLE_BUILD_MOCK`           | `0`                                           | `1` — write a JSON manifest instead of compiling.          |
| `MUZZLE_STATIC_DIR`           | `web/dist`                                    | SPA; if `index.html` is missing, static serving is off.    |
| `MUZZLE_CORS_ORIGIN`          | `http://localhost:3000,http://localhost:5173` | Allowed Origins separated by commas.                       |
| `MUZZLE_SESSION_HEARTBEAT_MS` | `30000`                                       | Ping frame interval.                                       |
| `MUZZLE_SESSION_TIMEOUT_MS`   | `90000`                                       | Session idle timeout.                                      |
| `VAULT_SEED_FILE_PATH`        | —                                             | Flat JSON for initial secret import.                       |
| `MUZZLE_SEED_DEMO`            | `0`                                           | `1` — auto-seed demo data into an empty DB (non-prod).     |

Startup output:

```
┌─ Muzzle Server ────────────────────────────────┐
│ Muzzle Server  http://localhost:8081           │
│ User:          operator                        │
│ Password:      muzzle (demo mode, set ...)     │
│ Database:      ./data/muzzle.db                │
└────────────────────────────────────────────────┘
```

Tokens and secret values are never printed.

## Running, Seed, Tests, UI

```bash
# from repository root
bun install
bun server/src/index.ts                 # or: bun run dev:server

# demo data
bun server/src/seed.ts                  # refuses if DB is not empty
bun server/src/seed.ts --force          # reset and seed

# tests and checks
bun test
bun run typecheck
bun run check
```

Building the UI (in a separate worktree/directory `web/`):

```bash
bun --cwd web install
bun --cwd web run build                 # output in web/dist
```

The supported deployment is same-origin: the server itself serves `web/dist`
(`MUZZLE_STATIC_DIR`), so `SameSite=Strict` cookies and `credentials:
"same-origin"` work without a proxy. For UI development, you can run a dev server
and proxy `/api` and `/ws` to `http://localhost:8081`; CORS already allows
`http://localhost:3000` and `http://localhost:5173`.

## NestJS on Bun: What Was Easy and What Was Hard

**Easy**

- Bun 1.4.4 fully supports `node:http` upgrade events, so
  `ws` and `@nestjs/platform-ws` work on top of Express without adapters.
- `bun:sqlite` is synchronous and predictable; prepared statements and transactions
  fit into services without async boilerplate.
- Nest modules, DI, and guard/filter work just like on Node. Bun emits
  `emitDecoratorMetadata` correctly; constructor injection does not require `@Inject`.
- `app.useBodyParser`, `enableCors`, `useStaticAssets` from
  `NestExpressApplication` work under Bun.
- `bun:test` quickly spins up the application on a random port; the full suite of
  55 tests runs in about 1.3 s.

**Hard / had to work around**

- **tsconfig and decorators.** Bun picks tsconfig based on the current working directory, not
  the file's location. When running `bun server/src/index.ts` from the root,
  the root config was used, and decorators were treated as standard
  TC39 (failing on `descriptor.value`). Therefore a root
  `tsconfig.json` was added enabling `experimentalDecorators` and
  `emitDecoratorMetadata`; they are also enabled in `server/tsconfig.json` for
  `tsc` and the editor.
- **Parameter decorators and `import type`.** `@MessageBody()` and
  `@ConnectedSocket()` are runtime functions; they cannot be imported as
  `import type`, otherwise Bun leaves a reference to a removed identifier.
- **Global guard on WebSocket.** `APP_GUARD` also applies to gateways.
  We had to skip non-HTTP contexts (`context.getType() !== "http"`);
  WS authentication is still performed in `verifyClient` before upgrade.
- **401 before upgrade.** The standard `WsAdapter` does not provide a hook for async
  verification. The solution is a small subclass `MuzzleWsAdapter` that
  injects `verifyClient` into gateway options. It also attaches the
  authentication result to `request`, and the gateway reads it in `handleConnection`.
- **Message format.** `@nestjs/platform-ws` expects `{ event, data }`, whereas
  the contract uses `{ type, ... }`. The adapter's `messageParser` is used:
  `type → event`, the whole message → `data`.
- **body-parser errors.** Nest wraps `entity.parse.failed` in
  `BadRequestException` with the text "Bad Request". To get the exact
  contract `{"error":"Expected a JSON request body."}`, an
  error middleware was added right after the JSON parser; the global filter also knows how
  to parse such errors.
- **Shutdown order.** Nest providers shut down in a non-obvious order.
  To guarantee the hub writes `server_shutdown` before `db.close()`,
  shutdown is centralized in `ShutdownService`.
- **Static assets and API.** Express static middleware is registered before controllers,
  so the SPA fallback explicitly skips `/api` and `/ws`, as well as paths with
  a file extension.
- **ETag and `no-store`.** Express sets ETag by default; on the API this is
  harmless, but `Cache-Control: no-store` is set by middleware before the parser
  so that it covers errors as well.

## Differences from the Shared Specification

- `GET /api/health` returns `mock: true` if
  `MUZZLE_BUILD_MOCK=1` is enabled; in normal mode — `false`. This is convenient for tests and
  smoke checks.
- `ClientRecord` contains additional fields `connected`, `activeSessions`,
  `lastSeenAt` (the specification permits them).
- `POST /api/clients/:id/revoke` closes live sockets with code `4403`; the code
  itself is not fixed by the specification, what matters is `close_reason = revoked`.
- `snapshot` for admin contains only active sessions (up to 100); the full
  history is available via `GET /api/sessions`.
- The demo seed writes mock manifests to `MUZZLE_ARTIFACT_DIR`, so the artifact
  size in the UI (demo value) does not match the file size on disk.
- A root `tsconfig.json` was added — a necessary measure for decorators when
  running from the root (see above).

## Known Limitations

- No encryption of secrets at rest: values are stored in SQLite in plain text.
  This is intentionally deferred.
- The client protocol (WebSocket MCP / custom framing) is not implemented yet.
  The hub only tracks connections and heartbeats.
- Single process: the in-memory socket map and rate limiter are not shared between
  replicas. Multiple instances require external pub/sub and a shared limiter.
- Rate limiting is only on login; other API routes are not covered by it.
- No background cleanup of old `sessions` and expired `admin_sessions` (except
  at startup and when checking a specific token). Large installations need
  periodic cleanup.
- `MUZZLE_BUILD_MOCK=1` writes JSON rather than a binary; this is a test mode.
- Artifacts are not deleted when revoking a client or rebuilding with the same name
  (the name is unique, so rebuilding requires a new name; the old file
  remains on disk).
- No build queue size limit: with a large number of concurrent
  requests, they will wait while holding HTTP connections open.
- `express.static` and SPA fallback do not cache aggressively; for production,
  immutable headers can be added for hashed assets.
