# Muzzle Server

The Muzzle Hub runs as a single Bun process exposing three surfaces: HTTP/REST
on `API_PORT` (default `8081`), the admin WebSocket `GET /ws/admin` on the same
port, and a separate mTLS TCP listener for exclaves on
`MUZZLE_EXCLAVE_TCP_PORT` (default `8443`, wire v2).

The stack is Bun-only: `Bun.serve`, `Bun.listen` (via `@muzzle/tunnel/bun`),
`bun:sqlite`, `Bun.file`, Web Crypto, and `node:*`. There are no external
runtime dependencies — `server/package.json` depends only on the workspace
packages `@muzzle/{protocol,tunnel,validator,wire}`. The target runtime is
**Bun 1.5.0** (`.bun-version`, `engines`); `startMuzzleServer` aborts at startup
on older versions because the mTLS channel uses ML-DSA.

For quick start (`bun install`, `bun run seed`, `MUZZLE_WEB_PASSWORD=… bun run
start`), see the root [`README.md`](../README.md). This document covers server
internals: startup, layout, configuration, auth, REST API, WebSocket, wire v2,
builds, and deployment.

> **Sources of truth:** the exclave wire contract is
> [`docs/design/muzzle-tunnel.md`](../docs/design/muzzle-tunnel.md) and
> `packages/wire/src/*`; server behavior is `server/src/**`.

---

## Upgrading to 0.10.8 (action required for secret access and execd installs)

The 0.10.8 security batch changes secret-access defaults and execd release
trust. Check these before restarting an upgraded Hub:

1. **New secrets are deny-by-default; existing secrets are grandfathered
   (T22).** A secret created after the upgrade starts with all modes off
   (`plain`/`inject`/`browser`), `require_approval` ON, empty
   `allowed_bins`/`allowed_domains` meaning deny-all, and **no exclave
   grants** (`exclave_scope='none'`) — no exclave can read, inject or
   browser-fill it until an admin opens access. Pre-existing rows are
   migrated to `exclave_scope='all'` (every exclave keeps its previous
   access, modes and approval flags untouched) and the Hub prints a one-time
   console warning naming the grandfathered count. Review those rows and
   re-scope them with `PATCH /api/secrets/:id/exclave-acl`
   (`{ "scope": "all" | "granted" | "none", "exclaveIds": [...] }`; ids are
   only meaningful under `granted`). External-source imports and flat seed
   files also land deny-by-default now. Admin/Console management behavior is
   unchanged — the ACL gates the exclave-facing paths (`secrets.get`,
   `secrets.inject`, `browser.fill_secret`).
2. **Execd releases are signature-enforced (T24a).** Release assets carry
   detached Ed25519 signatures (`<asset>.sig`) verified against the public
   key pinned in `packages/protocol/src/execd-signing.ts`. The Hub refuses
   unsigned releases and the installer refuses unsigned downloads; the
   temporary migration opt-ins are `MUZZLE_EXECD_ALLOW_UNSIGNED_RELEASES`
   (Hub env) and `--allow-unsigned-execd` (installer flag) — both default
   OFF and both meant to be removed once every release is signed. CI
   prerequisite: the `EXECD_RELEASE_SIGNING_KEY` Actions secret must exist
   before tagging an `execd-v*` release — the workflow fails closed
   (publishes nothing) when it is absent, and it now also derives the public
   key from the secret and refuses to publish unless it matches the pinned
   `EXECD_RELEASE_PUBLIC_KEY_PEM`. Key rotation = new secret + updated pinned
   constant in the same change (docs/design/self-update.md §11).
3. **Smaller fail-closed tightenings (T15/T5).** SPKI pins
   (`MUZZLE_NAVIGATOR_URL` and grant `spkiSha256`) must now be canonical
   32-byte base64 SHA-256 pins (44 chars) — a non-canonical pin fails startup
   loudly instead of mismatching every dial. The execd installer compares
   SHA-256 bytes (not just `--version`) and restarts the daemon on a
   same-version byte change, validates grant-keys candidates (kid/alg/PEM)
   before writing `/etc/muzzle/grant-keys.json`, and runs root commands with
   `/usr/sbin:/usr/bin` ahead of `/usr/local/sbin` in `PATH`.

---

## Upgrading to 0.10.6 (no action required)

The 0.10.6 security batch is backward compatible with 0.10.x peers; nothing
in an existing deployment needs to change before restarting an upgraded Hub:

1. **`MUZZLE_OPS_FRAME_BYTES` has a 16 KiB floor.** Values below 16384 are
   clamped up to 16384 (the `ErrorMessage` wire cap) at config load, so a
   misconfigured knob can no longer shrink the frame budget below what a
   structured error answer needs. Oversized op results are answered with a
   structured `too_large` error instead of killing the tunnel.
2. **`op_cancel.v1` capability activates automatically.** Welcome/Ready
   advertise it and 0.10.6 clients send the optional-range `OP_CANCEL` frame
   (0x81) to abort in-flight ops; 0.10.x peers never see the frame (unknown
   optional-range frames are skipped within the unknown-frame budget, not a
   tunnel kill), and clients only send it to Hubs that advertise the
   capability. Mixed-version fleets need no configuration.

---

## Upgrading to 0.10.5 (action required for in-place upgrades)

The 0.10.5 security batch changes startup defaults that can refuse or alter
an existing deployment. Check these before restarting an upgraded Hub:

1. **Database directory permissions (fail-closed startup).** `openDatabase`
   now refuses to open a database whose **directory** is group/world-accessible
   (e.g. an existing `./data` created with the default `0755` umask). Startup
   fails with a remediation message and nothing is modified — the Hub never
   auto-chmods an operator-owned directory. Fix before restart:
   `chmod 700 <db-dir> && chmod 600 <db> <db>-wal <db>-shm` (for the default
   `./data/muzzle.db`: `chmod 700 data && chmod 600 data/muzzle.db*`). New
   directories are created `0700` and database files are tightened to `0600`
   automatically; `:memory:` databases skip all of this. The schema version is
   stamped `3`: older binaries refuse a 0.10.5 database (downgrade not
   supported), and an unrecognized legacy `ops_log` layout is preserved as
   `ops_log_backup` instead of being dropped.
2. **Loopback bind by default.** The HTTP listener now binds `127.0.0.1`
   unless `MUZZLE_HTTP_HOST` is set. A Hub that must be reachable from the
   network (containers, reverse proxies) needs the explicit bind host, e.g.
   `MUZZLE_HTTP_HOST=0.0.0.0` (docker-compose.yml already sets it).
3. **Trusted proxy is opt-in.** Forwarded headers (`X-Forwarded-For/Proto/
   Host`) are honored only when the socket peer matches `MUZZLE_TRUST_PROXY`
   (comma-separated IPs/CIDRs; `true`/`1`/`*` trusts every peer; a malformed
   entry fails startup). Behind a TLS-terminating proxy, set it to the
   proxy's address so client IPs, the `Secure` cookie flag and same-origin
   CSRF checks keep working; without it, forwarded headers are ignored.
4. **Demo password is explicit opt-in.** The well-known `muzzle` demo
   password now requires `MUZZLE_ALLOW_DEMO_PASSWORD=1` (non-production);
   otherwise a random password is generated. Generated passwords and the
   rotating pairing code are printed only on an interactive terminal —
   non-interactive logs (containers, aggregation) never collect them; use
   `bun run pair` on the host, or `docker exec -it muzzle bun run pair`
   against the running container (0.10.13 T45), to mint a pairing code.
5. **Stricter cookie-mutation CSRF.** Browser cookie mutations now require a
   non-empty same-origin `Origin` and (when a body is present) a
   `Content-Type: application/json`; `POST /api/auth/pair/redeem` likewise.
   Same-origin browser fetches are unaffected; cross-site forms and
   origin-less cookie POSTs are refused `403`.

---

## 1. Startup and lifecycle

`startMuzzleServer()` in `src/app.ts` is the sole composition root:
`loadConfig()` → `openDatabase()` (WAL, `foreign_keys=ON`, `busy_timeout=5000`,
idempotent migrations) → `closeAllOpenSessions(db, "server_restart")` →
`ensureServerCertificate()` (`MUZZLE_TLS_CERT_PATH`/`_KEY_PATH` or self-signed
`ml-dsa-65` valid 3650 days) → domain wiring (`createVaultOpsHandler`, `Hub`,
`ExclaveTcpTransport`, `AdminWsTransport`, `BuildQueue(2)`, `Router` + feature
routes) → `Bun.serve` (TLS only when cert/key paths are set) →
`exclaveTransport.start()`.

The server then prints the startup banner and starts background loops: a
pairing code rotated every 5 minutes, `ops_log` pruning every 5 minutes, and
external source sync (`MUZZLE_SOURCE_SYNC_MS`). On `SIGINT`/`SIGTERM`, `stop()`
stops timers → `exclaveTransport.shutdown()` (`DRAIN` 5 s, then `1001`) →
`hub.shutdown()` (`server_shutdown` on open session rows, `1001` on admin
sockets) → `server.stop(true)` → `db.close()`.

`src/index.ts` is a thin wrapper printing the banner (`URL`, `User`, `Password`
with its source, `Database`, `Artifacts`, `Static`, `Builds: mock|real`) and
wiring signals; `requireBunVersion` runs inside `startMuzzleServer`. The banner
reads `server.port`, so ephemeral test ports are shown accurately.

```bash
bun run start          # bun server/src/index.ts
bun run dev:server     # same, with --watch
bun run seed -- --force
```

---

## 2. Layout of `server/src`

```text
server/
├── package.json, fixtures/demo.json   # @muzzle/* deps; demo seed data
├── src/
│   ├── index.ts              # entry point: banner and signals
│   ├── app.ts                # composition root: config → db → auth → hub → router → serve
│   ├── seed.ts               # demo data; CLI `bun run seed [-- --force]`
│   ├── core/
│   │   ├── config.ts, db.ts        # env → ServerConfig; schema, PRAGMA, migrations
│   │   ├── sudo-state.ts           # SQLite JSON sudo projections: corrupt → deny-all shape
│   │   ├── ops.ts                  # transport-neutral port: OpsPeer, handler, OpOutcome
│   │   ├── tls.ts, cookies.ts      # self-signed certs; port-aware session cookie
│   │   ├── ratelimit.ts, context.ts, text.ts, crypto.ts, errors.ts, validation.ts, ws.ts
│   │   ├── http/                   # body.ts, origin.ts, response.ts, router.ts
│   │   └── providers/              # port, registry, process, http-status, singleflight
│   └── features/
│       ├── auth/, exclaves/        # credentials, pairing, rate limits; CRUD, pins, build, rotation
│       ├── secrets/, vault/        # local secrets; read-model + ops handler
│       ├── sources/, external/     # external sources (drivers/); bindings and presence
│       ├── sessions/, logs/, stats/, health/, static/
│       ├── sudo/                   # gate service/routes, signing, expiry, ops, execd-dist
│       └── hub/                    # service, slot-registry, session-lifecycle, presence
│           ├── ports.ts, ports-v2.ts             # domain ports; bridge to @muzzle/tunnel/hub
│           ├── transport-tcp-exclave.ts          # mTLS listener and pre-auth caps (wire v2)
│           ├── transport-ws-admin.ts, ws-handler.ts   # /ws/admin and single WS handler
│           ├── admin-bus.ts, admin-requests.ts   # snapshot, events, resync, logs tail
│           └── heartbeat.ts, close.ts, types.ts
└── test/                     # integration tests; feature-local *.test.ts live in src
```

---

## 3. Dependency rules

```text
app.ts / index.ts / seed.ts  →  features/*  →  core/
(composition root)              (slices)       (config, db, http, ws, ops, tls, cookies,
                                                ratelimit, providers, context, text)
```

1. `core/*` never imports `features/*` or the composition root; a feature
   imports another feature **only** through its `index.ts` (deep imports,
   including `import type`, are forbidden).
2. Inside a feature, layers flow one way: `routes.ts` → `service.ts` →
   `repository.ts`; only `repository.ts` runs SQL. In `hub`, transport adapters
   play the role of `routes.ts`, and the domain sees only ports from `ports.ts`.

This is enforced by `server/test/architecture.test.ts`, which parses AST imports
with `Bun.Transpiler.scanImports` and fails on deep imports, `core → feature`,
SQL outside `repository.ts`, or feature cycles.

---

## 4. Configuration

All server environment variables are read by `loadConfig()` (`core/config.ts`).
An empty string is treated as unset.

| Variable                                                       | Default                                                 | Purpose                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| -------------------------------------------------------------- | ------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `API_PORT`                                                     | `8081`                                                  | HTTP port; `0` from env is rejected (falls back to `8081`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `MUZZLE_HTTP_HOST`                                             | `127.0.0.1`                                             | HTTP bind host; loopback by default so the admin console is not network-reachable unless explicitly bound (set `0.0.0.0` inside a container that publishes the port)                                                                                                                                                                                                                                                                                                                                                                                            |
| `MUZZLE_TRUST_PROXY`                                           | off                                                     | trusted reverse proxies as comma-separated IPs/CIDRs (e.g. `10.0.0.0/8`); forwarded headers (`X-Forwarded-For/Proto/Host`) are honored only from these peers. `true`/`1`/`*` trusts every peer; a malformed entry fails startup                                                                                                                                                                                                                                                                                                                                 |
| `MUZZLE_WEB_USERNAME`                                          | `operator`                                              | admin username                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `MUZZLE_WEB_PASSWORD`                                          | see below                                               | admin password                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `MUZZLE_SERVER_PASSWORD`                                       | —                                                       | legacy alias for `MUZZLE_WEB_PASSWORD`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `MUZZLE_ALLOW_DEMO_PASSWORD`                                   | off                                                     | `1`/`true`/`yes` — non-production only: use the well-known `muzzle` demo password instead of generating a random one (explicit opt-in; never printed in the banner)                                                                                                                                                                                                                                                                                                                                                                                             |
| `MUZZLE_ALLOW_ROOT`                                            | off                                                     | `1` — explicit opt-out for running the Hub as root (uid 0); a production Hub as uid 0 REFUSES to start without it (root reads through every 0600/0700 mode the data layer enforces). Disposable dev containers only, never production; the Docker image drops to the `bun` user in its entrypoint (0.10.9 T25, see docs/ops/docker-deployment.md)                                                                                                                                                                                                               |
| `MUZZLE_DB_PATH`                                               | `./data/muzzle.db`                                      | SQLite database path                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `MUZZLE_ARTIFACT_DIR`                                          | `./data/artifacts`                                      | output directory for compiled artifacts                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `MUZZLE_STATIC_DIR`                                            | `web/dist`                                              | SPA static directory; API still runs if absent                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `MUZZLE_BUILD_SCRIPT`                                          | `<repo>/clients/basic/build.sh`                         | exclave artifact build script                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `MUZZLE_EXECD_GITHUB_REPO`                                     | `AngerHuman/Muzzle`                                     | repo whose public `execd-v*` Releases the Hub downloads execd from                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `MUZZLE_EXECD_GITHUB_API_BASE`                                 | `https://api.github.com`                                | GitHub REST API base (Enterprise override)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `MUZZLE_BUILD_MOCK`                                            | off                                                     | `1`/`true`/`yes` — write a JSON manifest instead of a compiled binary                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `MUZZLE_SEED_DEMO`                                             | off                                                     | seed demo data at startup when the DB is empty                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `VAULT_SEED_FILE_PATH`                                         | —                                                       | flat JSON secrets seed; imported only when 0 secrets exist                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `MUZZLE_CORS_ORIGIN`                                           | non-prod: `http://localhost:3000,http://localhost:5173` | comma-separated origin allowlist; empty in production                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `MUZZLE_TLS_CERT_PATH` / `_KEY_PATH`                           | —                                                       | PEM pair for HTTPS/WSS and mTLS listener; self-signed if unset                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `MUZZLE_TLS_CERT_ALG` / `_DAYS`                                | `ml-dsa-65` / `3650`                                    | `ed25519` for rollback; lifetime of generated certs                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `MUZZLE_EXCLAVE_CERT_ALG`                                      | `ml-dsa-65`                                             | exclave client certificate algorithm                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `MUZZLE_ENROLL_ALLOW_HTTP`                                     | off                                                     | 0.10.11 explicit opt-in allowing exclave CSR enrollment over a plain HTTP baseUrl — only for HTTP inside an already-encrypted private network (Tailscale/WireGuard, e.g. `http://muzzle`); never plaintext internet (the enrollment token and CSR would travel unencrypted). Strict boolean parse (`1`/`true`/`yes`; junk warns and fails closed); enabling it warns at startup. When set, builds embed `MUZZLE_EMBED_ENROLL_ALLOW_HTTP=1`. Default off: enrollment stays https-only (loopback http excepted); HTTPS preferred. See docs/ops/upgrade-0.10.11.md |
| `MUZZLE_ROTATION_WINDOW_MS`                                    | `86400000`                                              | rotation-gate window: unseen longer → stale                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `MUZZLE_UPDATE_CERT_GRACE_MS`                                  | `604800000` (7 days)                                    | grace window after an exclave update during which the PREVIOUS certificate fingerprint is still accepted (dual-fingerprint rotation; see docs/design/self-update.md)                                                                                                                                                                                                                                                                                                                                                                                            |
| `MUZZLE_EXCLAVE_TCP_PORT` / `_HOST`                            | `8443` / `0.0.0.0`                                      | mTLS listener; port `0` = ephemeral; legacy `MUZZLE_ENCLAVE_TCP_*`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `MUZZLE_EXCLAVE_MAX_CONNECTIONS` / `_MAX_PER_IP`               | `256` / `128`                                           | pre-auth socket caps: global and per-IP                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `MUZZLE_SESSION_HEARTBEAT_MS` / `_TIMEOUT_MS`                  | `30000` / `90000`                                       | ping interval and silence timeout (`4408`); kernel `deadWindowMs`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `MUZZLE_SESSION_STALE_MS`                                      | `heartbeat × 2`, at least `+1`                          | "alive but stale" window for 4409/4410 and `retryAfterMs` on 4409                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `MUZZLE_OPS_LIMIT` / `_WINDOW_MS`                              | `20` / `10000`                                          | ops per window per exclave                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `MUZZLE_OPS_FRAME_BYTES`                                       | `131072`                                                | clamped to 128 KiB wire cap in `welcome.limits.maxBody`; floored at 16 KiB (the `ErrorMessage` cap) since 0.10.6                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `MUZZLE_OPS_MAX_CONCURRENT`                                    | `4`                                                     | `welcome.limits.maxInflight`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `MUZZLE_SUDO_SIGNING_{KEY,PUB}_PATH`                           | `<dbDir>/sudo-grant-key.pem` / `sudo-grant-pub.pem`     | Ed25519 grant key pair (`0600`/`0644`); half pair aborts startup                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `MUZZLE_SUDO_SIGNING_{KEY,PUB}_NEXT_PATH`                      | —                                                       | staged rotation pair; set both or neither                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `MUZZLE_SUDO_SIGNING_ALG`                                      | `ed25519`                                               | grant signature algorithm (`ed25519`/`ml-dsa-65`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `MUZZLE_SUDO_GRANT_TTL_SEC` / `MUZZLE_SUDO_DEFAULT_TIMEOUT_MS` | `60` / `60000`                                          | grant TTL (clamped 5..60) / default command timeout (1 000..600 000)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `MUZZLE_SOURCE_SYNC_MS`                                        | `60000`                                                 | background external source sync interval                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `MUZZLE_SOURCE_MAX_CONCURRENT` / `_TIMEOUT_MS` / `_OUTPUT_CAP` | `4` / `15000` / `4194304`                               | ops per source, single-op timeout, subprocess output cap                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `MUZZLE_NAVIGATOR_URL` / `_TOKEN`                              | —                                                       | navigator control API base URL + shared secret; a configured URL is itself the enable signal (absent URL = browser disabled, fail-closed)                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `MUZZLE_NAVIGATOR_CA_CERT`                                     | —                                                       | CA certificate path pinned for the HTTPS navigator control channel (required when `MUZZLE_NAVIGATOR_URL` is set, unless `MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR=1`)                                                                                                                                                                                                                                                                                                                                                                                            |
| `MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR`                      | off                                                     | dev-only opt-in (`1`): allows an `http://` navigator URL without a pinned CA; otherwise Hub startup refuses an insecure/unpinned control channel. REFUSED at startup under `NODE_ENV=production` unless `MUZZLE_ALLOW_INSECURE_KNOBS=1` is set (explicit dev/test harness only)                                                                                                                                                                                                                                                                                 |
| `MUZZLE_BROWSER_EGRESS_INGRESS_HOST`                           | —                                                       | host the EXCLAVE dials for the navigator egress ingress (required when `MUZZLE_NAVIGATOR_URL` is set)                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `MUZZLE_BROWSER_EGRESS_INGRESS_PORT`                           | `9444`                                                  | navigator egress ingress port                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PINS`                      | —                                                       | comma-separated accepted RFC 7469 SPKI pins (`sha256/<base64>`) of the ingress TLS certificate — current + next during rotation (required when the URL is set; singular `..._SPKI_PIN` alias accepted)                                                                                                                                                                                                                                                                                                                                                          |
| `MUZZLE_BROWSER_GRANT_TTL_MS`                                  | `3600000`                                               | egress grant lifetime (MVP ~1h; active revoke on close/idle/teardown)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `MUZZLE_BROWSER_OPEN_READY_TIMEOUT_MS`                         | `150000`                                                | deadline for the navigator openSession call at browser.open                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `MUZZLE_BROWSER_SESSION_IDLE_MS` / `_HEALTH_MS`                | `600000` / `15000`                                      | idle TTL; navigator health interval (probes capped at 5 s)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `MUZZLE_BROWSER_MAX_SESSIONS` / `_PER_EXCLAVE`                 | `3` / `2`                                               | global / per-exclave concurrent browser session caps (two sessions per exclave by default); beyond the cap `browser.open` answers `rate_limited` with a cap-specific frame message naming the cap kind and limit (0.9.8; `details.cap`/`details.limit`), distinct from the ops-window throttle's generic text + `retryAfterMs`                                                                                                                                                                                                                                  |
| `MUZZLE_BROWSER_MAX_RECORDING_SESSIONS`                        | `1`                                                     | cap on concurrent sessions with `recordVideo` (.webm) enabled; `0` disables recording entirely (browser.open with recordVideo fails closed with `record_video_disabled`); beyond the cap `browser.open` answers `rate_limited` with the recording-cap frame message (0.9.8)                                                                                                                                                                                                                                                                                     |
| `MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS`                           | off                                                     | test-only knob for self-signed test targets; REFUSED at startup under `NODE_ENV=production` unless `MUZZLE_ALLOW_INSECURE_KNOBS=1` is set (explicit dev/test harness only)                                                                                                                                                                                                                                                                                                                                                                                      |
| `MUZZLE_BROWSER_AUTO_SCREENSHOT`                               | `off`                                                   | 0.9.3 default automatic inline-screenshot mode for browser sessions: `off` or `on_change` (navigate/act attach a bounded inline JPEG, deduplicated by frame hash and suppressed with `screenshotOmitted: "sensitive_page"` while a filled password is armed). Applied when `browser.open` omits `autoScreenshot`; an explicit open value wins per session. An invalid value FAILS Hub startup fast                                                                                                                                                              |

The `MUZZLE_BROWSER_*` / `MUZZLE_NAVIGATOR_*` set is the browser feature's
configuration; see [docs/design/navigator.md](../docs/design/navigator.md). All
of it is fail-closed: a configured `MUZZLE_NAVIGATOR_URL` is itself the enable
signal — with no URL set (the default) the browser runtime is disabled and none
of the rest has any effect; a URL without its mandatory pieces (`_TOKEN`, CA
cert, egress ingress host + SPKI pins) fails Hub startup loudly. With the URL
configured, Hub startup also refuses an insecure or unpinned control channel —
a non-`https://` `MUZZLE_NAVIGATOR_URL` or a missing/unreadable
`MUZZLE_NAVIGATOR_CA_CERT` — unless `MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR=1`
is explicitly set (local development only; that opt-in and
`MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS` are themselves production-gated: under
`NODE_ENV=production` they are refused at startup unless the explicit dev/test
harness allowance `MUZZLE_ALLOW_INSECURE_KNOBS=1` is set — see
docs/design/navigator.md §production gate). There is no domain allowlist
anywhere (Hub, navigator proxy, exclave dialer) and no per-secret opt-in list:
which sites the agent visits is the agent's decision. The surviving egress
invariants each have a single owner — port 443 + the SSRF/public-IP check in
the exclave policy dialer (the SOLE enforcement point: the Hub validates only
the `https://` URL shape on navigate and the navigator proxy performs no port
or host checks), the secret's own `allowed_domains` in the
`browser.fill_secret` policy, and audit/navigation logging Hub-side. Redirects
and subresources to other hosts are followed; every egress CONNECT still passes
the dialer's port + SSRF checks.

Password resolution order: `MUZZLE_WEB_PASSWORD` (or `MUZZLE_SERVER_PASSWORD`) →
`muzzle` in demo mode (non-production AND the explicit `MUZZLE_ALLOW_DEMO_PASSWORD`
opt-in) → random password generated at startup. A generated password is printed
once in the startup banner and only on an interactive terminal — non-interactive
logs (containers, log aggregation) never collect a reusable credential, and the
rotating pairing code is likewise printed only on a terminal (use `bun run pair`
on the host, or `docker exec -it muzzle bun run pair` in the container,
otherwise).

**Build-time (not in `ServerConfig`):** `MUZZLE_EMBED_SERVER_CERTS` is a JSON
array of PEMs for additional server pins. It is read directly in
`features/exclaves/build.ts` (`parseServerCertPins`) and passed to the build as
is; an invalid array logs a warning and falls back to a single pin.

**Non-server variables:** `MUZZLE_URL` is read by `scripts/pair.ts` and
`web/vite.config.ts` (as `VITE_API_BASE`); `MUZZLE_PUBLIC_URL` and
`MUZZLE_PASSWORD` (third password fallback) are used by `scripts/pair.ts`.
`scripts/pair.ts` resolves its target URL as: explicit `MUZZLE_URL`, then the
`API_PORT` the server binds (so `docker exec -it muzzle bun run pair` hits the
port the Hub actually listens on), then the shared default 8081.

---

## 5. Authentication and security

**Credentials, in priority order** (`credentialsFromRequest` in
`features/auth/service.ts`, consumed by `Auth.identityFromRequest`): session
cookie → `Authorization: Bearer <token>` → HTTP Basic (for CLI). Basic does not
create a session row, so `GET /api/auth/session` returns a computed `expiresAt`.

**Cookie.** Named `muzzle_session`; when `Host` includes an explicit port, the
name is suffixed with `_<port>` (`muzzle_session_8081`) so local instances do
not collide (reads also accept the unsuffixed name). Attributes: `Path=/`,
`HttpOnly`, `SameSite=Lax`, `Secure` on `https`/`X-Forwarded-Proto: https`,
30-day TTL. The cookie stores the bearer token; SQLite stores its `sha256`.

**Brute-force limits.** Password: 8 failures per 60 s per IP → `429` with
`retry-after`; passwords longer than 512 characters are rejected without
hashing. The same per-IP budget applies to all admin routes (`requireAdmin` and
`/ws/admin` upgrade) and the exclave TCP listener. Pairing codes: 6 digits,
5-minute TTL, single-use, up to 32 live, 5 failures/60 s per IP and 25/60 s
globally.

**CSRF.** Protected by an **Origin guard** (`core/http/origin.ts`): cookie-bearing
mutations (`POST`/`PATCH`/`DELETE` with a `cookie` header) must carry an
`Origin` matching `Host` or `MUZZLE_CORS_ORIGIN`. Requests without `Origin` are
treated as non-browser and allowed; requests without a cookie are not checked.
`SameSite=Lax` (rather than `Strict`) is intentional so normal navigation into
the console keeps the cookie while Origin-guard blocks cross-site POSTs.

**Exclave identity is the certificate, not a token.** The client certificate is
self-signed and its normalized `sha256` fingerprint (no colons) is stored in
`exclaves.cert_fingerprint`: unknown → `4401 invalid_certificate`, revoked →
`4403 revoked`. Conversely, the compiled binary pins the server certificate
(plus `MUZZLE_EMBED_SERVER_CERTS`), and a mismatched server closes with `4402`.
The `exclaves` row stores `token_hash`/`token_prefix` for API masking
(`••••••••<prefix>`) and artifact naming; there is no wire token auth.

---

## 6. SQLite

Single file (`MUZZLE_DB_PATH`), WAL mode, `foreign_keys=ON`,
`busy_timeout=5000`. Tables: `secrets`, `secret_values`, `secret_sources`,
`secret_bindings`, `source_kinds`, `secret_exclave_grants`, `exclaves`,
`sessions`, `admin_sessions`, `ops_log`, `operations`, `sudo_executions`,
`browser_profiles`, `browser_profile_secrets`, `schema_meta`. (The legacy
`sudo_requests` table is migrated into `operations` + `sudo_executions` on
open and dropped.) Migrations are idempotent and run on database open; the
schema stamp is `PRAGMA user_version` = `DB_SCHEMA_VERSION` (2 since 0.10.0),
and a database stamped HIGHER is refused before anything writes.

- **`secret_exclave_grants` (0.10.8 T22):** the per-exclave secret ACL.
  `secrets.exclave_scope` is `all` (every exclave), `granted` (only the
  exclaves with a row here) or `none` (deny-all). New secrets default to
  deny-by-default: every mode off, `require_approval` on, scope `none`, and an
  empty `allowed_bins`/`allowed_domains` denies the corresponding path.
  Secrets that existed before the ACL migration are grandfathered to scope
  `all` (with a startup console warning) so legacy access keeps working until
  an admin re-scopes them via `PATCH /api/secrets/:id/exclave-acl`.

- **`operations`:** the unified async-operations plane (0.10.0) — the
  lifecycle and human decision of every approval-gated capability request.
  Design: [`../docs/design/operations.md`](../docs/design/operations.md);
  the policy decision that routes requests into it:
  [`../docs/design/capability.md`](../docs/design/capability.md).

- **`ops_log`:** request side only (`{ts, exclave_id, session_id, op_id,
  method, params, status, error_code, duration_ms, source_id}`). Results (and
  secret values) are never logged; `params` is truncated to 4 KiB, `method` to
  64 chars. Retention: 30 days and 250 000 rows per exclave, pruned at startup
  and every 5 minutes.
- **`sessions`:** one row per admitted session (`connected_at`,
  `last_heartbeat_at`, `disconnected_at`, `remote_addr`, `close_reason`); live
  presence is held in memory and merged into responses as
  `connected`/`activeSessions`/`lastSeenAt`.
- **`admin_sessions`:** token hash, user, `expires_at`; expired rows are
  cleaned up at startup and when creating a new session.

Demo data: `bun run seed` (empty DB only) or `bun run seed -- --force` (resets
demo tables); `MUZZLE_SEED_DEMO=1` does the same at startup;
`VAULT_SEED_FILE_PATH` imports a flat JSON seed when no secrets exist.

---

## 7. REST API

All routes except `/api/health` and public auth steps require admin
credentials. Errors are JSON `{ "error": "..." }`, request bodies are capped at
1 000 000 bytes, and responses carry `cache-control: no-store`.

| Method and path                                              | Notes                                                                                                                                                                                               |
| ------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /api/health`                                            | `{ok, mock, version, commit}`; public, no auth. `version` is the root `version.txt`, `commit` the image build                                                                                       |
| `POST /api/auth/login`                                       | `{password}` → `{token, user, expiresAt}`; does **not** set a cookie                                                                                                                                |
| `POST /api/auth/pair`                                        | admin-only; `{code, expires_in}`                                                                                                                                                                    |
| `POST /api/auth/pair/redeem`                                 | public (code = credential); sets HttpOnly cookie                                                                                                                                                    |
| `POST /api/auth/pair/consume`                                | public; returns bearer token for CLI                                                                                                                                                                |
| `GET /api/auth/session`                                      | `{authenticated, user, expiresAt}`                                                                                                                                                                  |
| `POST /api/auth/logout`                                      | deletes session and clears cookie                                                                                                                                                                   |
| `GET /api/exclaves`                                          | list with live presence                                                                                                                                                                             |
| `POST /api/exclaves/build`                                   | `{name, port, baseUrl, target}` → `201 {exclave, fileName}`; `409` on duplicate name                                                                                                                |
| `GET /api/exclaves/rotation-status`                          | `?pinsHash=<sha256-hex>`; `{rotationWindowMs, expectPinsHash, safeToRotate, exclaves[]}`                                                                                                            |
| `GET`/`DELETE /api/exclaves/:id`                             | record; hard delete (row, artifact, live socket) → `204`                                                                                                                                            |
| `GET /api/exclaves/:id/download`                             | streams artifact; `410` after revoke                                                                                                                                                                |
| `POST /api/exclaves/:id/revoke`                              | `ExclaveRecord`; closes live session with `4403`                                                                                                                                                    |
| `POST /api/exclaves/update-all`                              | fleet rebuild; mints new client credentials for every exclave (forces browser-session termination)                                                                                                  |
| `POST /api/exclaves/:id/update`                              | rebuild one exclave (new certificate); forces that exclave's browser sessions to terminate                                                                                                          |
| `POST /api/exclaves/:id/rollback`                            | `{allowDowngrade:true}` REQUIRED; reinstates the previous artifact + certificate                                                                                                                    |
| `GET /api/exclaves/:id/release`                              | release metadata (current/previous versions) for the console                                                                                                                                        |
| `GET /api/exclaves/:id/sessions`                             | session history for one exclave                                                                                                                                                                     |
| `GET /api/secrets`                                           | masked entries + provenance (origin, source, freshness, pending…)                                                                                                                                   |
| `POST /api/secrets`                                          | `201`; `data` up to 256 KiB, `note` up to 4 KiB                                                                                                                                                     |
| `PATCH /api/secrets/:id`                                     | editing `value`/`data`/`type` on a bound secret → `422 value_managed_by_source`                                                                                                                     |
| `PATCH /api/secrets/:id/exclave-acl`                         | `{scope: "all"\|"granted"\|"none", exclaveIds?}`; replaces the per-exclave ACL (0.10.8 T22); ids only with scope `granted`, each must exist → `422` otherwise                                       |
| `DELETE /api/secrets/:id`                                    | `204`                                                                                                                                                                                               |
| `GET /api/sources`                                           | `{sources}` + `bindingCount`                                                                                                                                                                        |
| `POST /api/sources`                                          | `201`                                                                                                                                                                                               |
| `GET /api/sources/kinds`                                     | `{kinds}` — form descriptors; sole driver is `vaultwarden`                                                                                                                                          |
| `GET`/`PATCH`/`DELETE /api/sources/:id`                      | record, partial update, delete (`?force=1` unbinds secrets)                                                                                                                                         |
| `POST /api/sources/:id/probe`                                | tests connection/decryption; success triggers sync                                                                                                                                                  |
| `GET /api/sources/:id/items`                                 | source items as seen by the provider                                                                                                                                                                |
| `GET /api/sources/:id/bindings`                              | `{bindings}`                                                                                                                                                                                        |
| `POST /api/sources/:id/sync`                                 | `{report}`; manual presence sync                                                                                                                                                                    |
| `GET /api/secrets/:id/binding`                               | secret binding; `404` if unbound                                                                                                                                                                    |
| `POST /api/secrets/:id/unbind`                               | unbind secret → `{secretId}` (also `DELETE /api/bindings/:secretId`)                                                                                                                                |
| `GET /api/sessions`                                          | `exclaveId` (legacy `enclaveId`), `active=true\|false`, `limit` 1..1000 (100)                                                                                                                       |
| `GET /api/logs`                                              | `exclaveId`, `method`, `status=ok\|err`, `before` (id cursor), `limit` 1..1000 (200)                                                                                                                |
| `GET /api/stats`                                             | `{exclaves{total,active,revoked,connected}, secrets{total}, sessions{active,total}}`                                                                                                                |
| `PATCH /api/exclaves/:id/sudo`                               | `{enabled?}`; `409` for revoked/non-Linux target; enabling pre-execd (bootstrap) is allowed                                                                                                         |
| `POST /api/exclaves/:id/sudo/revoke`                         | `{killInFlight?}` → `{revoked, pushed}`; pushes `Event sudo.revoke`                                                                                                                                 |
| `GET /api/sudo/requests`                                     | sudo audit history (`exclaveId`, `status`, `before`, `limit` 1..200, `requestId`) → `{requests, nextBefore}`                                                                                        |
| `GET /api/sudo/signing-keys`                                 | active/staged grant public keys + `/etc/muzzle/grant-keys.json` snippet; also accepts a Bearer download token                                                                                       |
| `GET /api/sudo/rotation-status?kid=`                         | rotation gate over `pinnedGrantKids` of enabled exclaves                                                                                                                                            |
| `GET /api/execd/download`                                    | Bearer-token-only (query ignored); streams `muzzle-execd` with `x-execd-sha256`; tokens minted over mTLS                                                                                            |
| `GET /api/execd/latest`                                      | latest public `execd-v*` release; feeds the console's "update available" badge                                                                                                                      |
| `GET /api/browser/sessions/:sessionId/artifacts/:artifactId` | operator-authenticated (`requireAdmin`) Phase 1 artifact relay: streams navigator media bytes (screenshots / recordings) with Range passthrough (`200`/`206`/`416`/`404`); feature disabled → `404` |
| `GET /api/browser/sessions`                                  | live browser session list — metadata-only projection (`sessionId`, `exclaveId`, `status`, `urlHost` hostname-only, `createdAt`, `grantExpiresAt`, takeover state + viewerCount); disabled → `404`   |
| `POST /api/browser/sessions/:sessionId/live-ticket`          | body `{}` → `{ticket, expiresAt}`; single-use 30 s ticket bound to the session + operator (returned once in the body, never in a URL/log); same-origin Origin + JSON body required                  |
| `POST /api/browser/sessions/:sessionId/takeover/claim`       | body `{}` → `{leaseId, status, operationId, expiresAt, claimedBy, takeover}`; exclusive operator claim (concurrent second claim → `409 takeover_already_claimed`); suppresses recording fail-closed |
| `POST /api/browser/sessions/:sessionId/takeover/release`     | body `{leaseId}` → `{ok, released, operationId, takeover}`; returns control to the agent (linked operation `waiting_human` → `ready`); foreign/stale lease → structured conflict                    |
| `WS /ws/browser/sessions/:sessionId/live`                    | live-view relay (binary JPEG frames + JSON control; ticket auth within 5 s; close 4001/4002/4004/4401; 1 controller + 2 viewers; 30 s grace) — details in `docs/design/hitp-browser-takeover.md`    |

- `before` on `/api/logs` is an exclusive id cursor: responses return only rows
  with a smaller `id`; request `limit + 1` to check for more.
- `before` on `/api/sudo/requests` is an opaque base64url `(created_at, id)`
  cursor returned in `nextBefore` (`null` at the end of history). Invalid or
  non-canonical cursors return `400 {reason:"before"}`.
- `/api/sudo/requests` in list mode returns `argsCount` and a capped
  `argsPreview` (`MAX_REQUESTS_LIMIT = 200`); full `args` is returned only by
  detail reads (`?requestId=`), in the same `{requests, nextBefore}` envelope.
- Unknown `/api/*` → JSON `404` (not SPA fallback); wrong method → `405` +
  `allow`; `400` malformed request; `422` validation; `429` rate limit with
  `retry-after`; `413` body too large.

---

## 8. Admin WebSocket `/ws/admin`

Upgrade uses the same admin credentials: invalid → HTTP `401`, exhausted per-IP
budget → `429` **before** upgrade. On `open`, the server sends `snapshot`
(`{stats, exclaves, sessions up to 100}`), then pushes
`exclave.created|connected|disconnected|deleted|revoked|updated`,
`session.conflict {exclave, remoteAddr, occurredAt}`,
`secret.created|updated|deleted`, `source.created|updated|deleted|synced`,
`operation.created` / `operation.updated` (0.10.0 — bounded value-free
projection of the unified operations plane; replaces the retired
`sudo.resolved` nudge; the snapshot also carries `pendingApprovals`), and
`logs.entry` (matching
filters only). Events larger than 64 KiB are logged and dropped by
`AdminBus.broadcast` (the console re-fetches over REST). The operations
plane contract: [`../docs/design/operations.md`](../docs/design/operations.md).

There are exactly three client requests (`features/hub/admin-requests.ts`),
deny-by-default: unknown `type` is ignored silently; known `type` with invalid
fields returns `admin.error`.

| Request                    | Response                                                                    |
| -------------------------- | --------------------------------------------------------------------------- |
| `{"type":"resync"}`        | fresh `snapshot`; more than once per second → `admin.error rate_limited`    |
| `{"type":"logs.watch", …}` | no reply; filter `{exclaveId?, method?, status?}` replaces the previous one |
| `{"type":"logs.unwatch"}`  | no reply; disables live log tail                                            |

`reqId` (string 1..64 or non-negative integer) is echoed in `snapshot` and
`admin.error`; `admin.error` is `{type, for, code: "bad_request"|"rate_limited",
message, reqId?}` and leaves the socket open.

Bounds: incoming frames up to 64 KiB (`maxPayloadLength`), larger → `1009`;
failed writes (`send` returns `false`) close cleanly with `1001 send_failed`.
The server sends `ping` every `MUZZLE_SESSION_HEARTBEAT_MS` and closes silent
sockets after `MUZZLE_SESSION_TIMEOUT_MS` with `4408 heartbeat_timeout`.

---

## 9. Exclave channel (wire v2)

**Transport and framing.** Normative spec:
[`docs/design/muzzle-tunnel.md`](../docs/design/muzzle-tunnel.md) and
`packages/wire/src/*`. A dedicated TCP+TLS listener (`transport-tcp-exclave.ts`
over `@muzzle/tunnel/bun`) requires a client certificate with chain verification
disabled (self-signed); identity is the fingerprint in `resolvePeer` (§5), and
pre-auth caps apply on `open`. Frames use a 10-byte header
`MZ2\0 | 0x02 | type | bodyLen` (big-endian) plus a UTF-8 JSON body. Global body
cap is 512 KiB; per-type caps: `Op`/`OpResult` 128 KiB, `Error` 16 KiB, `Event`
8 KiB, `EventAck` 1 KiB, `bye.reason` 1024 bytes. Exceeding a cap closes with
`1009`, not `1002`.

**Handshake** `hello → welcome → attest → ready`:

- `welcome`: `version`, `sessionId`, `serverNonce`, `heartbeatMs`,
  `ackEvery: 1`, `trustEpoch: 0`, `resume: false`, `limits{maxBody,
  maxInflight, opsPerWindow, windowMs, sendWindowBytes: 0, eventWindow: 0}`,
  `capabilities`, `serverTime`. Limits come from `MUZZLE_OPS_*`; `maxBody` is
  clamped to 128 KiB; `resume`/`sendWindowBytes`/`eventWindow` are reserved and
  always zero.
- `attest.pins`: server-pin fingerprints embedded in the binary; hashed into
  `exclaves.last_pins_hash` (for the rotation gate). `attest.posture` is stored
  in `exclaves.last_posture_json`/`last_posture_at` (8 KiB cap; empty `{}` does
  not overwrite previous posture) and feeds `Ready.sudoEnabled`.
- `ready`: `capabilities`, `sudoEnabled` (from `sudo_enabled` + elevating
  posture; `false` by default), `expiresAt` (+1 hour), `trustEpoch: 0`.
  `enroll`/`renew` are not served: an unknown certificate always gets `4401`.

**Slot policy.** One admitted tunnel per exclave (`slot-registry.ts`). A second
connection while the active slot is fresh (idle < `MUZZLE_SESSION_STALE_MS`)
gets `4409 session_conflict` with structural `retryAfterMs = sessionStaleMs`
and emits `session.conflict` to admins. A stale slot is evicted: the old tunnel
closes with `4410 superseded` and the new one is admitted.

**Ops.** The method catalog is `OPS_METHOD_NAMES` in
`packages/protocol/src/vocabulary.ts` — the single source of truth read by the
gateway's capability descriptor, the ops log and the console's method filter:
`secrets.list {limit?, offset?}`, `secrets.get {key, field?}`,
`secrets.inject {key, env, command, args?}`, `sudo.request`,
`sudo.report`, `sudo.execdDownloadToken` (the installer's one-shot mint over
the ephemeral pre-HELLO path), `operations.get` / `operations.wait` /
`operations.claim` / `operations.cancel` (0.10.0 — the unified async-operation
plane; `sudo.status` is retired, the operation lifecycle is read through
these), `update.check` / `update.fetch` (self-update,
docs/design/self-update.md), and the browser feature's `browser.open` /
`browser.navigate` / `browser.reload` (0.9.19 — `page.reload` of the current
HTTPS document, no `url` input) / `browser.snapshot` / `browser.act`
(0.9.19 adds the `drag` action with `from`/`to` endpoints) /
`browser.fill_secret`
/ `browser.screenshot` / `browser.close` (absent from a Hub with the browser
feature disabled — the handler then answers `browser_disabled`).
`secrets.inject` is env-map only: `env` is a plain object of
1..16 entries mapping environment variable names to fields of ONE secret
(`{USER: "username", PASS: "password"}`; `text`/`note` use `{TOKEN: "value"}`),
each name must pass `isAllowedInjectEnvVar` in `@muzzle/protocol` (syntax plus
the loader/shell/runtime/TLS/proxy denylist, prototype names included) and each
value a `FIELD_RE` field name. It answers `{values, sensitiveFields}` — one
value per field and the Hub-computed sensitive subset; the single-field
`envVar`/`field` form and the `{value}` answer are gone (`bad_request`). Any
missing, denied or empty field fails the whole op with zero values. Sudo returns
the signed one-shot grant in `OpResult` (never in `Event`). Per-exclave rate
limiting (`MUZZLE_OPS_LIMIT` / `MUZZLE_OPS_WINDOW_MS`) runs before param
validation. Error codes: `unknown_op`,
`bad_request`, `not_found`, `mode_forbidden`, `bin_not_allowed`,
`secret_pending`, `busy`, `rate_limited`, `server_error`, `sudo_unavailable`,
`sudo_disabled`, `sudo_expired`, `upstream_unavailable`, `upstream_auth`,
`upstream_timeout`, `upstream_rate_limited`; `retryable` is set on `busy`,
`rate_limited`, `server_error`, and `upstream_*` except `upstream_auth`. The
tunnel kernel itself may also return `error {code:"draining"|"overloaded",
retryable:true}`. Every op is logged to `ops_log` (request side only).

**`Op.deadlineMs` is required on the wire, but the server does not enforce it:**
the 10 s deadline is enforced client-side (`clients/basic/src/api/tcp.ts`).

**Close codes** (`packages/wire/src/close.ts`; `1006` never travels on the
wire): `1000` normal close (`drained` after `DRAIN`); `1001`
`server_shutdown`/`server_restart` (and `send_failed` on admin WS); `1002`
protocol/frame error (`bad_frame`, `bad_version`, `bad_schema`,
`unknown_type`); `1009` `too_large` or inbound queue overflow; `1011`
`session_failed`; `4401` invalid certificate; `4402` untrusted server
(client-side); `4403` revoked; `4408` handshake or heartbeat timeout; `4409`
`session_conflict` (+ `retryAfterMs`); `4410` `superseded`.

**Shutdown.** Each admitted tunnel receives `DRAIN` with a 5 s deadline; after
`DRAIN_ACK` and in-flight drain it closes with `1000 drained`, otherwise hard
close.

---

## 10. Building exclave artifacts

`POST /api/exclaves/build` accepts `{name, port, baseUrl, target}`: `name` is
2–32 chars (alphanumeric start, then alphanumeric/`-`/`_`), `port` is required,
`baseUrl` is `http(s)` without credentials/path/query/hash, and `target` is one
of `bun-linux-x64`, `bun-linux-arm64`, `bun-darwin-arm64`, `bun-darwin-x64`,
`bun-windows-x64`.

The server generates `exclaveId`, a self-signed client certificate
(`MUZZLE_EXCLAVE_CERT_ALG`, `MUZZLE_TLS_CERT_DAYS`), `token_hash`/`token_prefix`,
and filename `muzzle-<name>-<prefix>[.exe]`. Builds run through `BuildQueue(2)`
(at most two concurrent processes).

The build script (`MUZZLE_BUILD_SCRIPT`) runs as `sh <script>` with:
`BUN_BIN`, `OUTFILE`, `BUILD_TARGET`, `MUZZLE_EMBED_EXCLAVE_ID` (required by
`--sudo-gate`; without it `--sudo-gate` refuses with `"this binary was built
without MUZZLE_EMBED_EXCLAVE_ID"`), `MUZZLE_EMBED_BASE_URL`,
`MUZZLE_EMBED_EXCLAVE_TCP_PORT`, `MUZZLE_EMBED_CLIENT_CERT`,
`MUZZLE_EMBED_CLIENT_KEY`, `MUZZLE_EMBED_SERVER_CERT`, plus the inherited
environment stripped of `MUZZLE_WEB_PASSWORD`, `MUZZLE_SERVER_PASSWORD`,
`MUZZLE_TLS_KEY_PATH`, all `MUZZLE_SOURCE_*`, and source credentials.
`MUZZLE_EMBED_SERVER_CERTS` passes through and is validated before the build.
`MUZZLE_EMBED_ENROLL_TOKEN` (0.10.10 enrollment-era builds) is set explicitly
from the minted token, and — only when `MUZZLE_ENROLL_ALLOW_HTTP` is enabled
(0.10.11, see docs/ops/upgrade-0.10.11.md) — `MUZZLE_EMBED_ENROLL_ALLOW_HTTP=1`
is set from the parsed config; the raw Hub-side variables are never inherited
by the build subprocess.

`MUZZLE_BUILD_MOCK=1` writes a JSON manifest (`mock: true`) instead of a
compiled binary. Artifacts are stored in `MUZZLE_ARTIFACT_DIR`; `download`
streams the file (`Content-Disposition`), `revoke` closes the live socket and
turns downloads into `410`, and `DELETE` removes both the row and the file.

---

## 11. Static files and CORS

Everything outside `/api/*` and `/ws*` is served by `features/static` from
`MUZZLE_STATIC_DIR`, falling back to `index.html` (SPA fallback). `index.html`
is served with `no-cache`, other assets with `public, max-age=3600`; paths are
normalized against traversal (`..`, NUL, `resolve` prefix), and non-GET/HEAD
returns `405`. If `MUZZLE_STATIC_DIR` is missing, the API still runs and static
routes return JSON `404`.

CORS: origins in `MUZZLE_CORS_ORIGIN` receive `access-control-allow-origin`,
`allow-credentials: true`, `vary: Origin`, and
`expose-headers: Content-Disposition, X-Request-Id`; preflight returns `204`
(`max-age: 600`). The Vite dev console talks to the server directly over CORS
using `VITE_API_BASE` (from `MUZZLE_URL`).

---

## 12. Docker and deployment

`server/Dockerfile` is a multi-stage build on `oven/bun:1.5.0` (build context =
repo root): the `web` stage builds the SPA into `web/dist`, and the runtime
stage installs production deps and copies `server/src`, `clients/basic`,
`clients/execd`, and `packages/{protocol,validator,wire,tunnel}`. Both
stages copy all workspace manifests but install with
`bun install --frozen-lockfile --production --filter …`, so the image links
only the workspaces it needs (`@muzzle/web` in the web stage;
`@muzzle/server`, `@muzzle/exclave`, `@muzzle/execd` at runtime) — camoucat/
playwright (`@muzzle/navigator`), e2e and scripts never enter the Hub image. Image env defaults:
`NODE_ENV=production`, `API_PORT=8081`, `MUZZLE_EXCLAVE_TCP_PORT=8443`,
`MUZZLE_DB_PATH=/app/data/muzzle.db`,
`MUZZLE_ARTIFACT_DIR=/app/data/artifacts`, `MUZZLE_STATIC_DIR=/app/web/dist`;
`EXPOSE 8081 8443`.

`docker-compose.yml` requires `MUZZLE_WEB_PASSWORD`
(`${MUZZLE_WEB_PASSWORD:?…}`) and mounts `./data:/app/data`. To enable the
optional vault seed:

```bash
cp secrets.example.json secrets.json      # otherwise Docker creates a directory at that path
# then uncomment VAULT_SEED_FILE_PATH and the mount in docker-compose.yml
MUZZLE_WEB_PASSWORD=change-me docker compose up --build
```

Expose HTTPS externally via a reverse proxy or by setting
`MUZZLE_TLS_CERT_PATH`/`MUZZLE_TLS_KEY_PATH`.

**Optional navigator:** the root `docker-compose.yml` also defines a
`navigator` service behind the `browser` profile (built from
`navigator/Dockerfile`, internal `navigator_net` for the Hub control channel
plus `egress_net` with the egress ingress `:9444` published, Camoucat cache +
fpgen mounts, egress-lockdown entrypoint: OUTPUT default-drop + UDP REJECT).
A plain `docker compose up` never starts it and the browser feature stays
disabled (no `MUZZLE_NAVIGATOR_URL`); enabling it needs the profile plus
`MUZZLE_NAVIGATOR_URL` and the related env above. The navigator is the
`@muzzle/navigator` workspace; its image installs only that
workspace via a filtered root install, so the Hub image never contains
camoucat/playwright. See
[docs/design/navigator.md](../docs/design/navigator.md) for the architecture
and [navigator/README.md](../navigator/README.md) for the navigator env vars
and operator runbook.

---

## 13. Tests and verification

There are 11 workspaces, each with `typecheck`: `server`,
`navigator`, `clients/basic`, `clients/execd`, `scripts`, `e2e`, `web`, and
`packages/{protocol,tunnel,wire,validator}`.

```bash
bun test                # unit + integration (server/test + src/features/*/*.test.ts + client/execd)
bun run test:coverage   # same, with coverage/lcov.info
bun run coverage:check  # file-presence manifest check
bun run bench:server    # external contract bench: 30 checks
bun run test:e2e        # compiled binary ↔ separate server process
bun run test:e2e:browser # browser compose suite (Docker)
bun run verify          # check → typecheck → coverage → bench → e2e
```

- **Integration tests** launch the server on an ephemeral port with a temp DB
  (`useTestServer` in `server/test/helpers.ts`).
- **Coverage manifest** (`scripts/check-coverage.ts`): every file under
  `server/src`, `clients/basic/src`, `clients/execd/src`,
  `navigator/src`, `packages/protocol/src`, and
  `packages/validator/src` must have an `SF` entry
  in `lcov.info` (excluding the e2e-only `navigator/src/main.ts` and
  `clients/basic/src/index.ts`, and the type-only
  `packages/validator/src/types.ts`). Percentages are advisory.
- **Contract matrix** (`server/test/contract.test.ts` + `contract/ops.json`):
  every advertised method has a vector and every error code is covered or
  marked `DEDICATED`.
- **Bench** (`scripts/contract-bench.ts`) runs 30 black-box HTTP/WS checks.
  **E2E** runs the binary suite (15 s/test, 60 s setup) and root-gated sudo
  suite (30 s/test, 90 s setup); `KEEP=1` preserves the temp directory.

---

## 14. Known limitations and historical notes

- Local secret values are stored in SQLite **in plaintext**
  (`secret_values.data`), without encryption at rest. Single-process per DB
  file: presence and admin channels live in memory, and open `sessions` rows
  are closed as `server_restart` on boot.
- The credential rate limit (8/60 s per IP) protects against password guessing,
  not general DoS. Symlinks inside `MUZZLE_STATIC_DIR` are not checked for root
  escape; the build script is trusted (credentials are stripped, no sandbox);
  artifacts download whole without Range support; `API_PORT=0` from env is
  invalid (`8081`), ephemeral ports are programmatic only (tests).
- **Historical:** the previous wire was removed; the live contract is
  `docs/design/muzzle-tunnel.md` + `packages/wire/src/*`.
