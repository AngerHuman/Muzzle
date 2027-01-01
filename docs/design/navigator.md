# Navigator: Camoucat browser in a separate Hub-side container

Named after Netscape Navigator, the browser that put the web on the desktop.

Ticket `bafyreidgqeofsc7w2jhe5ttbykb4xfzcrhpkdqfbcyy6mikb6hm5usqbpm`.
**Experimental browser runtime entering production pilot** — the
architecture is proven end-to-end; remaining limitations are listed below.

The egress transport is the **per-stream TLS + READY pool** design — see the
ADR in [`navigator-egress-transport.md`](navigator-egress-transport.md) for the
decision record, the full wire contract and the canonical Bun runtime notes.

## What this proves

A separate `navigator` container runs the Camoucat browser (anti-detect
Firefox via the official npm launcher, driven directly under Bun — no Python
sidecar, no Node child) behind a per-session **loopback** HTTP CONNECT proxy,
controlled by the Hub over a narrow authenticated control API. The agent
reaches it only through the existing agent→Hub ops contour (`browser.*` ops on
the exclave mTLS TCP wire plane). The egress path is real and verified
end-to-end — and it is initiated by the **exclave host**, not the navigator:

```
agent --MCP/ops--> exclave --mTLS TCP (muzzle-tcp-v2)--> Hub
                                                              │ browser.* ops, grant issuance
                                                              ▼
                        navigator (control API :9300, navigator_net, private)
                          │ browser session (Camoucat)
                          │ loopback CONNECT proxy 127.0.0.1:<per-session>
                          ▼
                egress ingress :9444 (dedicated TLS listener; egress_net)
                          ▲
                          │ outbound TLS per stream + READY pool
                          │ HTTP POST /egress/ready (Upgrade) → 101 | error
                          │ HTTP CONNECT host:port → 200 | error → raw bytes
                          │
                        exclave host (clients/basic EgressManager)
                          │ policy dialer: 443-only + SSRF +
                          │ all-A/AAAA-public + dial validated IP
                          ▼
                        target:443 (sees the EXCLAVE host IP)
```

- The target observes the **exclave host's** IP, never the navigator's or
  Hub's — verified in target logs (compose e2e).
- The egress wire is **standard HTTP/1.1 over TLS** (full contract in
  [navigator-egress-transport.md](navigator-egress-transport.md)): phase 1
  `POST /egress/ready` with `Upgrade: muzzle-egress-connect` + grant headers
  → `101` (parked) or an error status with `X-Muzzle-Error`; phase 2
  `CONNECT <authority>` over the claimed socket → `200 Connection
  Established` (or error status) → raw pipe. node:http parses/serializes
  everything; coalesced bytes ride in `head` buffers.
- The exclave dialer only ever sees `CONNECT host:port` plus **TLS ciphertext**;
  the navigator proxy only ever sees `CONNECT host:port` plus ciphertext.
- The navigator initiates **no outbound connection**: the entrypoint
  default-drops OUTPUT (fail-closed, verified) except loopback and replies on
  the two inbound service ports, and rejects all UDP — complementing
  `block_webrtc: true` in the launcher.
- HTTPS-only, with NO domain allowlist anywhere: the Hub validates only the
  `https://` URL shape on every navigate (initial + final redirect URL) and on
  the `fill_secret` live-URL check — no port check Hub-side. Port 443 + the
  strict all-address public-IP (SSRF) rule are enforced SOLELY by the exclave
  policy dialer on every egress CONNECT (its port config is the grant's
  `allowedPorts:[443]`); the navigator loopback proxy forwards every
  well-formed, authenticated CONNECT with no port or host checks. Which sites
  the agent visits is the agent's decision — redirects and subresources to
  other hosts are followed, and every egress CONNECT still passes the dialer's
  port + SSRF checks; a dialer refusal surfaces back through the tunnel as a
  browser-facing 403. No open proxy (non-CONNECT → 405, bad auth → 407; egress
  open failures map to 403 policy denial / 502 dial failure / 503 active-stream
  cap / 504 open timeout — the full mapping lives in the ADR).
- `browser.open` is **fail-closed**: the exclave client waits for the first
  READY before returning `{sessionId}` to the agent; on failure it stops the
  pool and best-effort closes the session.

## Layout (real project structure)

```
navigator/                       @muzzle/navigator workspace package (root
                                bun install covers it; its image installs ONLY
                                this workspace via `bun install --filter`, so
                                camoucat/playwright never enter the Hub image)
  Dockerfile                    oven/bun:1.5.0 + iptables + xvfb + Firefox
                                runtime libs
  docker-entrypoint.sh          egress lockdown (OUTPUT default-drop + UDP
                                REJECT, verified), then setpriv drop + exec
  src/{main,control-api,sessions,dto}.ts
  src/artifact-store.ts         session-scoped RAM store for media artifacts
                                (hard per-session quota, per-MIME caps — 2 MiB
                                images / 20 MiB video — TTL, wipe on
                                close/teardown/revoke, id bound to
                                session+exclave+boot+expiry; metadata-only
                                logs — never bytes)
  src/egress-ingress.ts         TLS ingress :9444 (raw accept + TLS wrap),
                                phase-1 HTTP upgrade auth, per-session READY
                                pools, CONNECT negotiation, stale retry,
                                revoke, grant-expiry timers, plus the
                                header-only media route
                                `GET /media/artifacts/:id` with RFC 9110
                                single-Range support (Phase 1: 206/416/400,
                                bounded activeMediaStreams, revoke/expiry
                                destroy in-flight downloads and wipe the
                                store, media-only retention window for
                                closed recordings)
  src/connect-proxy.ts          per-session loopback CONNECT proxy (Basic auth,
                                no port/host checks — dialer-owned policy,
                                backpressure + half-close)
clients/basic/src/egress/       exclave side: manager.ts (READY pool, SPKI pin,
                                backoff, revoke, phase-1 client + phase-2
                                CONNECT server), policy-dialer.ts (strict
                                all-public DNS rule, one shared dial deadline)
packages/protocol/src/egress-policy.ts
                                shared isPublicIp + wire constants +
                                the EgressGrant shape
server/src/features/browser/    Hub side: service (session registry + grant
                                issuance + hubBootId), navigator client, fill
                                policy, ops handler + audit policy
docker-compose.yml              owns the optional navigator service
                                (profile "browser") + navigator_net (internal,
                                control only) + egress_net (published :9444);
                                the browser feature stays disabled by default
e2e/browser.e2e.ts              the compose e2e suite
e2e/browser/                    suite helpers (stack.ts, wire.ts), the
                                test-only exclave egress agent
                                (exclave-agent.ts), the HTTPS login target,
                                cert generator (incl. the ingress SPKI pin),
                                test image Dockerfile and the compose overlay
docs/design/navigator.md          this document
docs/design/navigator-egress-transport.md
                                the transport ADR (decision record; canonical
                                wire contract + Bun runtime notes)
```

Compose split: the root `docker-compose.yml` owns the production Hub service
and the optional `navigator` service (profile `browser`): `navigator_net`
(internal, Hub control channel only) and `egress_net` (the dedicated ingress
the exclave hosts dial; `:9444` published, parameterized). The test-only
pieces — the exclave egress agent, the HTTPS login target, and the
`target_net` network — live in the e2e overlay
`e2e/browser/compose.override.yml`, which the suite combines with the root
file. The navigator definition exists in exactly one place (the root compose).

## Reproduce

Prerequisites: Docker + compose, Bun 1.5.0, openssl, and the host Camoucat
cache at `~/.cache/camoucat` (pinned build `v159.0-beta.48`, ~2.5 GB — mounted
read-only into the navigator; override with `CAMOUCAT_CACHE_DIR`).

```bash
cd <repo root>
export PATH="$HOME/.bun/bin:$PATH"
bun install --frozen-lockfile                  # all 11 workspaces, incl. the navigator (camoucat@0.5.12, playwright-core@1.62.0)

bun run test:e2e:browser                        # prep state, compose up --build, teardown
```

Image dependency isolation: every Dockerfile copies all workspace manifests but
installs with `bun install --frozen-lockfile --production --filter <workspace>`
(Bun 1.5.0), so each image links only its own workspaces — camoucat/playwright
land only in the navigator image (`--filter @muzzle/navigator`), never in the
Hub (`server/Dockerfile`: `--filter @muzzle/web` web stage;
`--filter @muzzle/server --filter @muzzle/exclave --filter @muzzle/execd`
runtime) or the e2e agent/target image (`--filter @muzzle/exclave
--filter @muzzle/e2e`).

Notes:

- Host ports default to 18081/18443 (`MUZZLE_HTTP_PORT` / `MUZZLE_TCP_PORT`)
  so a local dev Hub can keep 8081/8443; the published ingress port defaults
  to 9444 (`MUZZLE_NAVIGATOR_EGRESS_INGRESS_PUBLISHED_PORT`, the suite uses
  19444).
- The suite pre-provisions the fpgen model into `e2e/.browser-state/fpgen` via
  a throwaway host-side launch (the navigator has no outbound route), generates
  certs **including the ingress SPKI pin** (`ingress.spki.pin`, computed from
  `navigator.crt` — the same pin the exclave verifies), mints a mock exclave
  through the Hub build API (`MUZZLE_BUILD_MOCK=1`), creates the `poc-login`
  secret, then drives the real exclave mTLS wire protocol.
- Grant handoff in the suite: the host-side driver receives the grant inside
  the internal `browser.open` op result and writes it to
  `e2e/.browser-state/grants/grant-<sessionId>.json`; the exclave agent
  container picks it up and runs the **real** `EgressManager` (real TLS + SPKI
  pin + READY pool + policy dialer), writing `ready-<sessionId>` once the pool
  is up. In production the grant travels the ops wire directly into the
  client's `TcpApi` (unit-tested in `clients/basic/src/api`).
- Teardown is automatic (`compose down -v`, `e2e/.browser-state` removed unless
  `KEEP_STATE=1`). No background processes are left behind.
- The test Hub's persistent state (muzzle.db, server certs, artifacts) lives in
  `e2e/.browser-state/data`: the overlay's `/app/data` mount replaces the root
  compose's `./data` bind (compose merges volumes by container target), so test
  runs never read or write the repo `./data` and every run starts from a fresh
  state dir. Root-owned entries the containers create are removed via a
  throwaway container when the direct removal fails.
- Manual stack (same combination the suite uses):

  ```bash
  export MUZZLE_WEB_PASSWORD=... MUZZLE_NAVIGATOR_TOKEN=... \
         BROWSER_E2E_STATE_DIR=$PWD/e2e/.browser-state \
         BROWSER_E2E_INGRESS_SPKI_PINS=$(cat e2e/.browser-state/certs/ingress.spki.pin) \
         MUZZLE_HTTP_PORT=18081 MUZZLE_TCP_PORT=18443 \
         CAMOUCAT_FPGEN_DIR=$PWD/e2e/.browser-state/fpgen
  bash e2e/browser/certs/gen-certs.sh e2e/.browser-state/certs
  docker compose -f docker-compose.yml -f e2e/browser/compose.override.yml \
    --profile browser up -d --build
  ```

## Versions (proven)

| component              | version                                                   |
| ---------------------- | --------------------------------------------------------- |
| Bun                    | 1.5.0 (repo engine pin; navigator image `oven/bun:1.5.0`) |
| camoucat (npm)         | 0.5.12 → camoucore 0.8.3, fpgen-js 1.3.0                  |
| playwright-core (peer) | 1.62.0 (`<1.63` hard pin)                                 |
| browser pin            | `v159.0-beta.48` (`daijro/camoucat`, "Official")          |
| Docker / compose       | 29.10.2 / v5.8.1 (verification host)                      |

## Configuration

Hub env (the `MUZZLE_BROWSER_*` / `MUZZLE_NAVIGATOR_*` set, all fail-closed):
the canonical table lives in [server/README.md](../../server/README.md) §4. A
configured `MUZZLE_NAVIGATOR_URL` is itself the enable signal — an absent URL
means the browser runtime is disabled (fail-closed; `BrowserService.ready()`
answers `{ok:false, reason:"disabled"}`), and a URL without its mandatory
pieces (token, CA cert, egress ingress host + SPKI pins) fails Hub startup
loudly. With the URL configured, Hub startup refuses an insecure or unpinned
control channel (non-`https://` `MUZZLE_NAVIGATOR_URL`, or a missing/unreadable
`MUZZLE_NAVIGATOR_CA_CERT`) unless `MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR=1`
is explicitly set (and that opt-in is itself production-gated — see the gate
below). There is no domain allowlist and no per-secret opt-in list
anywhere (Hub, navigator proxy, exclave dialer) — which sites the agent visits
is the agent's decision. The surviving egress invariants each have a single
owner: port 443 + the SSRF/public-IP check in the exclave policy dialer (the
SOLE enforcement point — the Hub validates only the `https://` URL shape on
navigate and the navigator proxy performs no port or host checks), the
secret's own `allowed_domains` in the Hub `browser.fill_secret` policy, and
audit/navigation logging Hub-side. The 0.7.1 `*` wildcard workaround existed
only for the removed allowlist and is gone with it.

Exclave-side env (clients/basic): `MUZZLE_EGRESS_POOL_SIZE` (READY pool
target, 1..8, default 4 — the max is aligned with the navigator's per-session
READY cap of 8), `MUZZLE_EGRESS_READY_TIMEOUT_MS` (first-READY deadline,
default 30 s), `MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS` (**test-only**, default
off — skips the public-IP rule; the e2e agent sets it because
`login.poc.test` resolves to a private compose address; production-gated, see
below).

Navigator-side env and the operator runbook (including the SPKI pin rotation
runbook): [navigator/README.md](../../navigator/README.md).

### Production gate for the test-only/insecure knobs

Four env knobs relax a security invariant and exist only for local development
and the test harnesses. The shared gate (`@muzzle/protocol/insecure-knobs`,
one policy definition consumed by the Hub, the navigator and the exclave
client) refuses them at startup under `NODE_ENV=production` unless the
explicit dev/test harness allowance `MUZZLE_ALLOW_INSECURE_KNOBS=1` is also
set:

| knob                                      | component      | relaxes                                                    |
| ----------------------------------------- | -------------- | ---------------------------------------------------------- |
| `NAVIGATOR_ALLOW_INSECURE_HTTP`           | navigator      | plaintext HTTP control channel (no TLS key/cert)           |
| `MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR` | Hub            | `http://` navigator URL without a pinned CA                |
| `MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS`      | Hub            | `ignoreHTTPSErrors` browser contexts (self-signed targets) |
| `MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS`     | exclave client | dialing private/special IPs (SSRF rule)                    |

Mode matrix (fail-closed):

| runtime mode                               | knob=1, no allowance                                                               | knob=1 + `MUZZLE_ALLOW_INSECURE_KNOBS=1` |
| ------------------------------------------ | ---------------------------------------------------------------------------------- | ---------------------------------------- |
| local dev (`NODE_ENV` unset/`development`) | allowed                                                                            | allowed                                  |
| unit tests (`NODE_ENV=test`)               | allowed                                                                            | allowed                                  |
| production (`NODE_ENV=production`)         | **refused at startup** (clear config error naming the knob and the allowance flag) | allowed — explicit harness only          |

Both service Dockerfiles set `ENV NODE_ENV=production`, so compose-deployed
Hub/navigator run under the gate; the browser e2e overlay
(`e2e/browser/compose.override.yml`) sets `MUZZLE_ALLOW_INSECURE_KNOBS=1` as
its explicit harness allowance. Local development (`bun src/index.ts` /
`bun src/main.ts` directly, no `NODE_ENV`) keeps every knob usable exactly as
before. Env parsing for the gate goes through `@muzzle/validator` DTOs at each
call site; the gate itself is a pure function of already-parsed booleans.

## The grant and its lifecycle

`browser.open` returns — inside the **internal op result only** — a grant:
`{sessionId, exclaveId, token (256-bit CSPRNG hex), grantExpiresAt, hubBootId,
ingressHost, ingressPort, ingressSpkiPins (list of accepted pins),
allowedPorts:[443]}` — no host list rides in the grant; `allowedPorts` stays as
the exclave policy dialer's port CONFIG (the single owner's enforcement input,
consumed only by the exclave client — no duplicate port check Hub-side or in
the navigator proxy); which sites the agent visits is the agent's decision.
The exclave client's `TcpApi` consumes it, starts the `EgressManager`, waits
for the first READY (fail-closed) and returns only `{sessionId}` to the MCP
tool. The token never appears in MCP responses, audit rows or logs.

- **Phase-1 auth** (at every new ingress connection): the HTTP
  `POST /egress/ready` upgrade request must carry the registered sessionId +
  exclaveId, the token (compared timing-safe), the grant expiry (equal to the
  registered value and in the future) and the Hub boot id, and the session
  must not be revoked. Failures answer a standard error status with
  `X-Muzzle-Error` (`400 bad_request`, `401 auth` — unknown session and bad
  token collapsed, no enumeration oracle — `409 boot_id_mismatch`,
  `410 revoked`/`grant_expired`, `429 pool_full`) and close.
- **Revoke**: Hub close/idle-sweep/teardown → navigator `closeSession` →
  ingress `revokeSession` kills the READY pool and every active stream;
  re-requests answer `410 revoked` (TTL tombstone). The exclave manager stops
  on any phase-1 error except `429 pool_full` (nonfatal backoff).
- **Hub restart**: a new `hubBootId` invalidates all outstanding grants — the
  Hub calls `POST /admin/revoke-stale` at startup and the navigator also
  revokes older-boot sessions it observes on `openSession`; phase-1 requests
  under an old boot id answer `409 boot_id_mismatch` regardless.
- **Navigator restart**: the in-memory registry is empty → phase-1 requests
  answer `401 auth`; the Hub health probe marks sessions `terminated`.
- **Grant expiry** is the session lifetime bound on both sides, fail-closed on
  each side: the navigator revokes pool + active streams at `grantExpiresAt`
  (timer plus claim-time check) and closes the browser session; the Hub marks
  the session terminated (`grant_expired`) in `requireSession`/idle-sweep. No
  renewal.
- **Exclave exit/self-update**: `TcpApi.stopAllEgress()` stops every manager
  (session terminal/closed state changes, stdin close, self-update exec).

## Session model and forced termination

Two browser sessions per exclave by default: `MUZZLE_BROWSER_MAX_SESSIONS_PER_EXCLAVE`
defaults to **2** and the global cap `MUZZLE_BROWSER_MAX_SESSIONS` to **3**,
sized against the compose navigator `mem_limit` (default `8g`, override with
`MUZZLE_NAVIGATOR_MEM_LIMIT`) using the shared formula in
`@muzzle/protocol/vocabulary` (`navigatorMemoryBytes`): worst-case 2 GB per
Camoucat+Firefox session x the cap + 2 GB runtime headroom — cap 3 => 8g,
cap 4 => 10g — so the defaults cannot OOM-kill the navigator and every
session at once. `scripts/generate-compose.ts` (CI: `bun run check:compose`)
renders the compose default from this formula and fails when the checked-in
file drifts from its template.

Because a live session holds page state (cookies, filled credentials) that
was resolved under the policy and credentials in effect at open time, any
Hub-side change to browser-relevant policy or credentials **force-terminates
the affected sessions** (`BrowserService.terminateForPolicyChange`): the
Hub closes the session (navigator context destroyed, ingress pool revoked,
`session.close` lifecycle event with the reason) and cancels any in-flight
`browser.open` in scope, so an open that is mid-flight when the change
lands cannot register a session under the stale policy. The routes await
the termination inside the request path; the teardown is fail-closed — the
local registry entry is always removed even when the navigator close
fails (best-effort navigator call, logged).

What triggers forced termination:

| change                                                                                 | scope                                | trigger                                                  |
| -------------------------------------------------------------------------------------- | ------------------------------------ | -------------------------------------------------------- |
| `POST/PATCH/DELETE /api/secrets` (value, policy, `allowed_domains`)                    | global (secrets are not per-exclave) | `onBrowserPolicyChanged` in `features/secrets/routes.ts` |
| `POST/PATCH/DELETE /api/sources` (external provider config)                            | global                               | `features/sources/routes.ts`                             |
| `POST /api/secrets/:id/unbind`, `DELETE /api/bindings/:secretId`                       | global                               | `features/external/routes.ts`                            |
| `POST /api/exclaves/:id/revoke`                                                        | that exclave                         | `features/exclaves/routes.ts`                            |
| `DELETE /api/exclaves/:id`                                                             | that exclave                         | `features/exclaves/routes.ts`                            |
| `POST /api/exclaves/:id/update` / `:id/rollback` (mints/reinstates client credentials) | that exclave                         | `features/exclaves/routes.ts`                            |
| `POST /api/exclaves/update-all` (fleet credential rotation)                            | global                               | `features/exclaves/routes.ts`                            |

Deliberately NOT triggers: `POST /api/sources/:id/sync`, the probe reconcile
and the periodic presence pass — `browser.fill_secret` re-resolves the live
secret value and re-checks `allowed_domains` against the live page URL at
fill time and fails closed (`secret_pending`) while an import is stale, so
a running session never acts on stale credential material. Static env
configuration (the navigator URL/token/CA, the ingress host/port and the SPKI
pin list) is read at Hub startup: changing it requires a Hub restart, which
mints a new `hubBootId` and invalidates every outstanding grant (startup
`revoke-stale` + per-request boot-id check) — the static-config invalidation
path, no hook needed.

## Hub close / tombstone / reconciliation policy

The Hub deliberately keeps **no persistent "closing" state and no deferred-delete
queue**: `BrowserService.close()` removes the registry entry **synchronously,
before awaiting** the navigator `closeSession` call. That synchronous delete is
the fail-closed tombstone — no op, no second close and no policy cascade can
touch a session that is mid-close, because every lookup misses the map:

- A concurrent/duplicate `close()` is a safe no-op answered `false`; the
  navigator `closeSession` runs exactly once (proven in
  `server/test/browser-service.test.ts`).
- The `activeProfileIds` ownership lock is released **only in `finally`, after
  the navigator `closeSession` settles** (success or failure), so a concurrent
  open of the same profile cannot restore the saved tree mid-commit. The
  release is ownership-aware: a stale close of a dead session cannot release a
  newer session's lock on the same profile.
- A navigator `closeSession` **failure** never blocks the local teardown: the
  entry is already gone, the lock is released in `finally`, a structured
  `session.close_navigator_failed` log entry is emitted, and a later `close()`
  answers `false` without a second navigator call. Reopening the profile is not
  blocked by an orphan lock.
- **Profile-save / revocation race**: `revokedProfileIds` (marked synchronously
  at revocation time, before any await) is a defense-in-depth override — a
  close that was mid-flight when its profile was revoked/deleted reports
  `profileSaved: false` (log: `profile.save_refused_revoked`) and never
  re-touches the deleted registry row or its lock, even if the navigator
  answers `profileSaved: true`. The navigator-side tombstone
  (`ProfileStore.revokeProfile`) is the authoritative refusal of the commit.
- Best-effort `markTerminated` / forced closes (idle, grant expiry, policy
  cascade, Hub-session teardown, shutdown, navigator-health loss) **never save
  a profile** — `saveProfile` defaults to false and a terminated session never
  saves, even on the agent's explicit close.

Reconciliation covers what the synchronous tombstone cannot reach:

- **Navigator side**: a revoked/closed session id leaves an id-only
  `revokedTombstones` entry (bounded TTL) answered `410 revoked` on both
  re-READY and CONNECT (`openStream`) — no resurrection through either phase;
  `grantExpiresAt` bounds every session lifetime and the expiry timer revokes
  and tombstones the session at that bound.
- **Hub restart**: a new `BrowserService` mints a fresh `hubBootId`; `start()`
  calls `revokeStale(newBootId)` (the navigator closes every session
  registered under an older boot) and runs the startup profile GC (expired-row
  sweep + `gc-profiles` with the live id list), so navigator close failures
  and Hub restarts leave no orphan sessions or profile bytes that could be
  resurrected. Per-request boot-id checks fail closed regardless.

## Security hardening

- **TOCTOU host policy** (fill_secret): the Hub fetches the live page URL from
  the navigator at fill time — the cached `currentHost` is never trusted.
  The live URL must be `https://` (scheme/shape only — no Hub-side port check;
  port 443 is enforced solely by the exclave dialer on egress) and the
  secret's own `allowed_domains` (when configured) are
  re-checked against the live host before any secret material is resolved.
  The navigator's `assertLiveHost` independently verifies HTTPS + port 443 +
  host equality immediately before filling — a page-identity TOCTOU check,
  not egress port enforcement.
- **Password target type**: the navigator verifies the target element is
  `<input type="password">` before filling a password field, and rejects
  password inputs for username fills.
- **Field minimization**: targeted fills (`ref`+`field` or just `field`) send
  only that field's value to the navigator, never both username+password.
- **`parseAllowedDomains` fail-closed**: corrupt JSON/non-array/invalid entries
  deny (`not_allowed`); only empty/`[]`/whitespace means unconfigured.
- **CSPRNG session tokens**: egress grant tokens use `crypto.randomBytes(32)`
  (hex) and are compared with `timingSafeEqual` — no `Math.random()`/`Date.now()`.
- **No hardcoded compose token**: `MUZZLE_NAVIGATOR_TOKEN` has no default; the
  navigator refuses to start with an empty token.
- **Navigator privilege drop + browser uid split**: the entrypoint exits
  non-zero if the egress lockdown cannot be applied/verified, then drops root
  via `setpriv` to the `bun` supervisor (uid 1000). The supervisor keeps ONLY
  ambient CAP_SETUID/CAP_SETGID (so the browser wrapper can drop the child to
  the dedicated `browser` uid (1001)) plus CAP_DAC_OVERRIDE (so Playwright,
  running in the supervisor process, can delete the browser-uid-owned profile
  tree at close — Firefox force-sets umask 077, making its profile subdirs
  0700; without the cap, cleanup fails and leftover profiles hold session
  cookies). Everything else is dropped and NoNewPrivs is set; the wrapper
  clears inheritable+ambient before exec'ing the real
  binary, so the browser runs with CapEff/CapPrm/CapInh/CapAmb all 0 and
  NoNewPrivs 1 (verified in the e2e). Residual risk, accepted and documented:
  a compromised SUPERVISOR could setuid and bypass file permissions (e.g.
  read browser profile files) — it already sees all page content through the
  control ops; its attack surface is the
  token-authenticated control API on an isolated network, not the browser.
- **Egress lockdown (fail-closed)**: OUTPUT policy DROP; only loopback and
  replies on the inbound service ports are allowed; all UDP rejected. The
  reply rules are SYN-guarded (`--sport 9300/9444 ! --syn`, no conntrack
  dependency): a fresh outbound SYN never matches them, so a compromised
  browser cannot bind the service source ports and initiate direct TCP
  egress.
  The listeners bind IPv4 only, so ip6tables carries NO source-port rules
  and every outbound IPv6 packet dies on the default policy. Every rule is
  verified after application, including a negative check that ip6tables has
  no `--sport` rules.
- **SPKI-pinned ingress (multi-pin)**: the exclave verifies the ingress
  certificate's RFC 7469 SPKI pin is IN the grant's accepted-pin list
  (`ingressSpkiPins`) after the TLS handshake; chain validation is off — the
  pin IS the server identity. The ingress must not be TLS-terminated at a
  load balancer. A pin mismatch is fatal (no retries). Because the grant
  carries a LIST, the next pin can be staged before the certificate swap
  (current + next), so rotation has no window in which a legitimately
  presented certificate is rejected; both sides still read their TLS
  material at startup, so each changing step is a (session-affecting)
  restart — the exact runbook lives in `navigator/README.md`
  ("SPKI pin rotation runbook").
- **Session caps**: configurable global (`MUZZLE_BROWSER_MAX_SESSIONS`,
  default 3) and per-exclave (`..._PER_EXCLAVE`, default 2 — two browser
  sessions per exclave) limits; beyond the cap, `browser.open` fails with
  `rate_limited`. 0.9.8: the wire code stays `rate_limited`, but the frame
  `message` names the cap kind and the configured limit (e.g. "Per-exclave
  browser session limit reached (2); another browser session is active on
  this exclave. Close it or retry after it finishes.", with structured
  `details.cap`/`details.limit`) so the agent can tell a busy session slot
  from ops-window throttling — which keeps the generic "Operation rate limit
  exceeded." text and its `retryAfterMs`. The cap texts never name another
  session's id, profile, page or content. The defaults are sized so they
  cannot OOM the compose navigator `mem_limit` (default `8g`): worst-case
  budget 2 GB per Camoucat+Firefox session x the global cap 3 + 2 GB runtime
  headroom, per the shared `navigatorMemoryBytes` formula in
  `@muzzle/protocol/vocabulary`). Operators raising the caps MUST raise
  `mem_limit` accordingly — set `MUZZLE_NAVIGATOR_MEM_LIMIT` to the computed
  `navigatorMemoryBytes(cap)` value (~2 GB per session + headroom).
- **`markTerminated` best-effort close**: when a session is marked terminated,
  the Hub best-effort closes the navigator context so cookies do not outlive
  termination (the close also revokes the ingress pool).
- **Duplicate openSession race guard**: the navigator tracks in-flight opens
  per sessionId; a concurrent duplicate is refused instead of leaking a browser.
- **Strict DNS rebinding/SSRF protection** (exclave dialer): resolves ALL
  A/AAAA answers fresh at dial time and denies the whole dial when ANY answer
  is non-public/special (loopback/link-local/RFC1918/ULA/multicast/NAT64/
  Teredo/6to4/documentation…, IPv4+IPv6, byte-level parsing) — stricter than
  the retired connector, which accepted the first public answer. Dials only
  the validated IP, never the hostname. `MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS`
  is a test-only opt-in (used by the e2e agent; production-gated — see the
  gate above).
- **Ingress DoS caps**: pre-TLS raw connections capped globally (64) with
  an explicit TLS handshake timeout (5 s); post-handshake pre-auth
  connections capped globally (64) with an explicit phase-1 header deadline
  (5 s, enforced by a per-connection timer — see the ADR's Bun runtime notes)
  and `maxHeaderSize` 8192; phase 1 is header-only (rejects `Transfer-Encoding`
  and non-zero/malformed `Content-Length`; accepts `Content-Length: 0`);
  READY pool capped per session (8) — parked sockets idle beyond 10 min are
  destroyed (the exclave refills) while active streams are never idle-killed;
  active streams capped per session (64).
- **Stale READY retry**: a NAT-killed READY socket detected during CONNECT
  negotiation (close/end/error before the response) is retried on the next
  READY connection up to 2 attempts within the open timeout, then the proxy
  answers the mapped status (504 timeout / 503 no READY).
- **Per-session CONNECT proxy auth**: the navigator generates random Basic
  auth credentials per session at openSession time and passes them straight
  into the Camoucat launch options (they never leave the process); the proxy
  is loopback-only and rejects unauthenticated CONNECT with 407.
- **HTTPS control channel**: the navigator control API serves TLS
  when `NAVIGATOR_TLS_KEY`/`NAVIGATOR_TLS_CERT` are set (production MUST set
  them). The Hub pins the CA via `MUZZLE_NAVIGATOR_CA_CERT`. Plaintext HTTP
  to the TLS port is rejected at the handshake layer. The Bearer token
  remains as a second auth factor.
- **Control API bind isolation**: the control API binds ONLY
  `NAVIGATOR_CONTROL_HOST` (compose pins the navigator_net static address;
  default loopback) — egress_net peers have no listener to reach. When
  `NAVIGATOR_CONTROL_SOURCE_CIDR` is set (compose: the navigator_net subnet),
  the entrypoint additionally firewalls the control port on INPUT (lo drop +
  control-CIDR accept + drop) and destination-scopes its SYN-guarded OUTPUT
  reply rule — rule detail in
  [navigator/README.md](../../navigator/README.md). The e2e
  proves an egress_net container cannot reach :9300 while the Hub can.
- **Browser/supervisor trust split**: the browser child runs as the
  dedicated `browser` uid (1001) via the setpriv wrapper
  (`NAVIGATOR_BROWSER_EXECUTABLE_PATH`, prepared by the entrypoint in
  /opt/browser-runtime with fonts/version.json symlinks beside it) — or as
  a derived per-session uid in the opt-in
  `NAVIGATOR_BROWSER_PER_SESSION_UID=1` mode (0.10.9, see "Browser session
  isolation" below). Its
  environment is scrubbed to an allowlist (HOME/PATH/TMPDIR/LANG/LC_ALL/TZ —
  no control token, no TLS paths), the TLS key material is copied to
  root:bun 0640 tmpfs files readable only by the supervisor, /app is
  root-owned under a read-only rootfs, and compose sets `cap_drop: ALL`,
  `security_opt: no-new-privileges` and `read_only: true` with tmpfs overlays
  for /tmp, the fontconfig cache, the browser home, the wrapper runtime dir
  and the secure TLS dir. The e2e verifies: browser uid 1001 with zero
  capabilities, browser uid cannot read the key or /proc/1/environ, and the
  browser child env carries no control token.
- **Per-session operation serialization**: every page operation
  (navigate/reload/snapshot/act/fill_secret/screenshot) runs under a per-session
  lock; closeSession marks the session closed and removes it from the
  registry FIRST (queued ops abort), waits briefly for in-flight ops
  (bounded), then tears down in kill order — ingress revoke first (kills the
  READY pool and active streams), then bounded proxy/context/browser closes
  so an active CONNECT tunnel cannot deadlock shutdown. Operation backstop
  timeouts taint the session (remove + async teardown) so a late-completing
  Playwright call cannot mutate a session the caller already saw fail; a
  browser launch completing after the launch timeout is closed on resolve.
- **Fill_secret atomic re-check**: under the session lock, the live-URL
  host check runs again IMMEDIATELY before each injection (after the
  target-type check), so no navigator operation can navigate between
  validation and fill, and a page-initiated navigation fails the second
  check closed.
- **Container hardening**: `shm_size` (default `1g`, override
  `MUZZLE_NAVIGATOR_SHM_SIZE` — Firefox breaks with the 64m default),
  `mem_limit` (default `8g`, override `MUZZLE_NAVIGATOR_MEM_LIMIT` — derived
  from `MUZZLE_BROWSER_MAX_SESSIONS` via the shared `navigatorMemoryBytes`
  formula: cap x 2 GB + 2 GB headroom), `memswap_limit` (same value as
  `mem_limit` — swap capped at the memory limit so a heavy spike OOM-kills
  the navigator cleanly instead of thrashing the host disk), `pids_limit`
  (default `512`, override `MUZZLE_NAVIGATOR_PIDS_LIMIT`), `cap_drop: ALL`
  (only NET_ADMIN survives for the entrypoint), `security_opt:
  no-new-privileges`, `read_only: true` on the navigator service. The
  defaults and the formula are enforced in CI by `scripts/generate-compose.ts`
  (`bun run check:compose`).
- **Read-only cache/fpgen mounts**: the Camoucat cache and fpgen
  model are mounted `:ro` (kernel-enforced EROFS). Writable runtime paths
  (fontconfig cache, temp profiles, browser home, wrapper runtime dir, secure
  TLS copies) are provided via tmpfs overlays (the rootfs is read-only).
- **Bounded timeouts**: Camoucat launch (120s), aria snapshot (30s),
  screenshot (60s per attempt), navigate (30s), reload (30s, 0.9.19 — the
  same fixed navigate bound, no public timeout override), act actions (30s,
  drag included), fill_secret
  (30s), phase-1 header deadline (5s), CONNECT negotiation (10s), target dial
  (10s), ingress dial + TLS handshake (10s), closeSession teardown steps
  (proxy 10s / context 10s / browser 15s) all have bounded timeouts. Each page
  operation also carries a
  backstop above its native Playwright timeout that TAINTS the session
  (remove + async teardown) when wedged, so a late completion cannot mutate
  a live session. The
  Hub's browser.open wait (`MUZZLE_BROWSER_OPEN_READY_TIMEOUT_MS`, default
  150s) and the exclave client's browser.open op timeout (180s) are aligned
  ABOVE the 120s launch timeout: a shorter wait would abandon an open
  the navigator still completes, orphaning a browser session — on any open
  failure/timeout the Hub best-effort closes the navigator session,
  and the navigator cancels an in-flight open on close instead of
  answering unknown_session. Parked READY
  sockets idle beyond `readyIdleMs` (10 min default) ARE destroyed (the
  exclave refills with backoff); active streams are never killed by an idle
  timer (TCP keepalive ~30 s handles dead peers). The per-result snapshot
  budget comes from the Hub (`browserMaxResultBytes`: the 256 KiB
  `OP_RESULT_MAX_BYTES` wire cap minus the derived envelope headroom,
  ~262028 B); only direct control-API access with no Hub in the path falls
  back to `LOCAL_DEV_MAX_RESULT_BYTES` (1 MiB). `killAll` cancels
  in-flight opens. The control API enforces the 1 MiB body limit while
  streaming, not after buffering. 0.9.19 capture-budget rule: an included
  capture on drag/reload (or any op) gets only the REMAINING op-deadline
  budget — when the capture cannot finish inside it, the result degrades to
  the structured omission markers (`snapshotOmitted` / `screenshotOmitted`)
  instead of failing the action, and the action's own result still stands.
  Batch-wide timeout caveat: there is NO batch-wide deadline refactor in this
  release — a batched `actions[]` run draws every item (drag included) from
  the same per-op backstop, so a long batch can exhaust the op deadline
  mid-batch and answer `act_timeout` with the per-action statuses of the
  items that already ran. 0.9.19 retry rule: drag and reload are NOT
  auto-retried anywhere on the path (they are non-idempotent — a timeout may
  mean the action applied); only the explicitly idempotent read-only ops keep
  the idempotency-key retry.

## Agent-facing ops (action-only)

`browser.open` → `{sessionId}` (the egress grant rides only inside the
internal op result — see "The grant and its lifecycle") ·
`browser.navigate {sessionId, url, waitUntil?, includeSnapshot?, snapshotMode?}` ->
`{url, title, challenge, httpStatus?, snapshot?, snapshotOmitted?}` —
SpeedUp Phase 2 options: `waitUntil` is `"load"` (default, backward-compatible)
or `"domcontentloaded"` (opt-in faster mode that resolves when the HTML is
parsed, without waiting for images/fonts/trackers; `networkidle` is
deliberately not offered — it flakes on polling/WebSocket apps), and
`includeSnapshot` (opt-in, default false) makes the bounded post-navigation
aria snapshot ride in the result — a snapshot failure or an over-budget
capture NEVER fails the navigation, the result carries a structured
`snapshotOmitted` reason code instead ·
`browser.reload {sessionId, waitUntil?, includeSnapshot?, snapshotMode?, includeScreenshot?}` ->
`{url, title, challenge, httpStatus?, snapshot?, snapshotOmitted?, screenshot?, ...}`
(0.9.19) — a SEPARATE op (not a navigate flag, not `goto(currentUrl)`): the
navigator runs `page.reload` on the current document under the fixed
navigate timeout. The input is the SpeedUp Phase 2 navigation option set
WITHOUT `url` (STRICT DTO — a `url` key is an unknown-key `bad_request`, and
there is no public `timeoutMs`). The current document must be HTTPS:
`about:blank`, `about:srcdoc`, `data:`, `file:` and plain-http documents are
refused with `not_allowed` BEFORE any reload happens. The result carries the
same NavigateResult shape as navigate (a 4xx/5xx error page is a SUCCESSFUL
reload carrying `httpStatus`, exactly like navigate). Cookies and storage
survive (same browser context); the document and JS heap are new. Failures
answer `reload_timeout` / `reload_failed`. Reload is NOT auto-retried
(non-idempotent — a timeout may mean the reload already applied); the agent
re-reads state with a fresh snapshot before deciding to retry ·
`browser.snapshot {sessionId, mode?, maxDepth?}` -> aria snapshot with `eN` refs (main-frame
refs may carry an `fN` prefix like `f1e12` after navigations/reloads;
frame-qualified `fNeN` inside iframes — consumers must accept the `f?eN`
shape everywhere) + `challenge`; 0.9.2 compact interactive-only snapshot
mode: optional `mode` (`"full"` default - byte-identical to pre-0.9.2 -,
`"compact"`, `"interactive"`, 0.9.21 opt-in `"diff"`) and optional
`maxDepth` (1..32, top-level nodes are depth 1; clipped children are
replaced by a `- ... [truncated]` marker line). 0.9.16: the MCP `browser_snapshot` tool (clients/basic)
defaults an OMITTED mode to `"compact"` at the client layer, so a follow-up
snapshot after a truncated navigate fits the budget instead of failing
`snapshot_too_large`; the Hub/Navigator wire default stays `"full"` and an
explicit `"full"`/`"interactive"` is passed through unchanged. Compaction runs NAVIGATOR-SIDE on the already-redacted aria
tree, AFTER every security gate (editable-content clear/scan, reveal scan,
value redaction, the string-level injected-password backstop on the FULL
redacted tree), so no gate is skipped in any mode and no unredacted DOM
channel exists; `eN`/`fNeN` refs are preserved verbatim (the transform only
ever removes already-redacted content, and refs that survive are
byte-identical - act resolves them live via `aria-ref` locators).
`"compact"` prunes empty structural wrappers, collapses single-child
unnamed chains (a wrapper may carry ref markers - real captures mark every
node with a ref - but any state marker like `[expanded]` blocks collapsing)
and truncates long static text (>200 chars, ASCII `...`; the `[ref=eN]`
marker is re-emitted verbatim; headings and alert/status subtrees are never
truncated). `"interactive"` keeps only actionable controls (interactive
roles, plus `[cursor=pointer]` custom controls that also carry a ref - a
bare `[ref]` does NOT make a node actionable, because live captures mark
every node) plus minimal NAMED ancestor context
(dialog/alertdialog/iframe/form/region/row/listitem/navigation/main) that
disambiguates duplicate controls with zero DOM scraping; static text,
decorative images and unnamed wrappers are dropped (kept children are
flattened), including ref-carrying ones. A settled page with zero interactive elements returns an EMPTY
snapshot in `interactive` mode - fall back to `compact`/`full` to read
static content (the empty result does NOT retry `snapshot_not_settled`:
`rawEmpty` is computed from the raw capture). Modal scoping applies ONLY
when a dialog/alertdialog explicitly carries `[modal]` (the topmost one, last
in document order); non-modal dialogs never hide the page, and ref-carrying
iframe subtrees (Turnstile-style challenge widgets) are emitted verbatim and
never pruned - including under modal scoping. The wire byte budget
(`snapshotByteLimit`) is enforced on the COMPACTED output while an internal
OOM guard (2 MiB) bounds the raw capture, so a large raw snapshot that
compacts under the budget succeeds. 0.9.15 budget-aware fitting: when an
optional `maxBytes` budget is set, `"compact"`/`"interactive"` FIT the
output to it instead of failing wholesale — pass 2 tightens (static text
200 -> 80 chars, listbox/combobox option lists over 20 options collapse to
the first 20 plus an explicit `- ... [N options omitted to fit budget]`
marker), and pass 3 truncates the output top-down with a footer marker
`- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]`
(0.9.16: the marker carries a short actionable hint so the agent knows how to
recover the omitted tail), always preserving
ref-carrying iframe subtrees (Turnstile) and `[modal]` dialogs (their cost
is reserved up front, so a challenge iframe at the very bottom survives
inside the budget) and never cutting a ref token. `"full"` ignores the
budget and stays verbatim/strict (`snapshot_too_large` when over). The
final byte hard guard in the snapshot cycle remains as defense in depth,
and refusals log `stage: "raw"` (2 MiB OOM guard) vs `stage: "compact"`
(output budget); a fitted compaction logs `snapshot.compacted_to_budget`
with raw/compact/final bytes, the omitted line count, and (0.9.16) the
effective `mode` plus the `delivery` path (`"inline"` for a navigate/act
included capture, `"standalone"` for a direct browser.snapshot) so organic
telemetry can distinguish inline compact / standalone compact / interactive
fittings — metadata only, never page content.
0.9.21 opt-in `"diff"` snapshot mode: answers "what changed since the
previous snapshot" without resending the whole tree. The navigator keeps a
per-session RAM-only baseline of the previous compact output (<= 256 KiB,
never persisted, cleared on navigate/reload/popup adoption/session
teardown and on any security refusal). The diff is a pure line-oriented
Myers diff (`navigator/src/snapshot-diff.ts`) over the REDACTED compact
output vs the baseline - every security gate has already run on the full
tree before the diff sees any line, and refs are compared verbatim (a line
whose ref changed is a remove+add pair; added lines carry the current
refs, so every emitted ref stays actionable through `browser_act` /
`browser_fill_secret`). Unchanged runs of 3+ lines collapse to
`- ... [N unchanged lines]` (runs of 1-2 stay verbatim as local context);
removed lines are NEVER emitted verbatim - a removed run collapses to a
ref-less `- ... [N lines removed]` marker, so a stale baseline ref can
never leak into the output; byte-identical input short-circuits to
`# snapshot diff: no changes since previous snapshot`. The mode
auto-falls back to `"compact"` when there is no usable baseline, the URL
scope changed, the diff would exceed 60% of the compact bytes or the
result would be over budget (the Myers search also aborts into the
fallback when it would exceed its CPU work budget); the mode that actually
produced the output is recorded as `modeEffective` in `ops_log` (metadata
only, never snapshot text).
`browser.act {sessionId, action: click|fill|type|press, ref, text?, key?}` →
`{ok, url, title, urlChanged}` (post-action state) ·
`browser.act {sessionId, action: click_at, x, y}` → `{ok, url, title, urlChanged}`
— the coordinate fallback: `x`/`y` are viewport pixel coordinates (top-left
origin, non-negative integers capped at 100000 on the wire), the navigator
fail-closes (`click_at_out_of_viewport`) when they fall outside the live
viewport (`page.viewportSize()`, or `window.innerWidth/Height` under
camoucat's noViewport launch, where the spoofed window IS the viewport), and
executes a plain `page.mouse.click(x, y)` bounded
by the same act timeout + backstop taint as every other action. Use it when an
element is rendered but absent from the aria snapshot (a challenge widget in
a closed shadow root / unevaluable iframe, e.g. the Cloudflare Turnstile
checkbox on rutracker.org) — prefer ref clicks whenever a ref exists. For the
click to register inside the cross-origin Turnstile iframe the launch sets
`disable_coop: true` (camoucore sets
`browser.tabs.remote.useCrossOriginOpenerPolicy=false`; ticket
`bafyreihrlhmorda3xygnzgdpsgmtzyuv2xewobvrp62z6mhjoheqfjkt74`, Camoucat
issue #150 — without it the humanized mouse moves over the widget but clicks
never activate the checkbox). Trade-off: camoucore warns disabling COOP can
potentially be detected by sophisticated WAFs; accepted deliberately (the
warning is suppressed by `i_know_what_im_doing: true`) ·
`browser.act {sessionId, action: "drag", from: {ref}|{x,y}, to: {ref}|{x,y}, steps?}` →
`{ok, url, title, urlChanged}` (0.9.19) — the drag action. Each `from`/`to`
endpoint takes EXACTLY one of `ref` (aria snapshot ref, frame-qualified
`fNeN` allowed) or `x`+`y` (integer CSS viewport pixels, wire-capped at
100000 and fail-closed against the live viewport at runtime with
`drag_out_of_viewport`); mixing `ref` with `x`/`y` inside one endpoint is a
`bad_request`. `steps` is an optional hint (integer 1..64, runtime default 8)
for the intermediate mouse moves. Drag forbids the top-level
`ref`/`text`/`key`/`x`/`y` fields, and every other action forbids
`from`/`to`/`steps` (enforced identically by the shared DTO on every
surface). Runtime sequence: the source endpoint is resolved BEFORE
`mouse.down` (a stale ref source answers `act_target_unresolvable` within the
bounded resolution timeout); a ref destination is resolved AFTER
`mouse.down`, so a source-triggered DOM change cannot invalidate it; the move
runs as raw `page.mouse` with Camoucat humanization in `steps` increments;
`mouse.up` is best-effort in a `finally`, so a failed move never leaves the
button pressed. Error codes: `drag_out_of_viewport` (an endpoint outside the
live viewport), `drag_timeout` (the act timeout/backstop expired mid-drag),
`drag_failed` (the mouse sequence itself failed), plus
`act_target_unresolvable` for an unresolvable ref endpoint. All drag errors
carry UNCERTAIN-OUTCOME semantics — the drag may have partially applied — so
the agent must take a FRESH snapshot before any retry, and there is NO
auto-retry (drag is non-idempotent, like reload). In batched `actions[]` mode
a drag item follows the same endpoint rules and the batch stays fail-fast on
the first error ·

Deferred OUT of 0.9.19 (deliberately not implemented, recorded here so a
future ticket can pick them up): a generic `computer_use` tool (any future
version must be a thin client adapter over the existing ops, with no new
runtime command language and no raw evaluate); a dedicated `browser_drag`
tool/op or convenience alias (drag stays an action inside `browser_act`);
`durationMs`, a public `timeoutMs`, right/middle mouse buttons, modifiers and
touch input for drag; drag-to-scroll/wheel, `drag_scroll_changed` and an
exact-step raw input channel; first-class Camoucat drag humanization;
`browser_navigate({reload:true})` consolidation; `networkidle`/`commit`
reload `waitUntil` values; richer screenshot viewport/DPR metadata beyond the
`scale: "css"` contract; automatic retry of drag/reload; and a batch-wide
deadline refactor ·
`browser.act {sessionId, actions: [...], includeSnapshot?}` — SpeedUp Phase 2
BATCHED mode: 1-16 action objects (each shaped exactly like a single action
with its companion rules) executed in order in ONE round-trip under one
session lock, fail-fast on the first error, JS dialog or popup. `actions[]`
is mutually exclusive with the single-action fields (`action`/`ref`/`text`/
`key`/`x`/`y`/`from`/`to`/`steps` — enforced identically by the shared DTO on
every surface and re-checked at runtime navigator-side). Every item keeps ALL per-action safety
checks (native-control fast refusal, hidden-checkbox fallback, fill gates,
browser-chrome shortcut refusal, click_at viewport bounds, humanized input,
session lock). The result carries per-action statuses of the executed items
(`actions: [{action, ok, code?, message?}]`) plus the final page state;
`ok: false` with `stoppedReason` (`"error"` / `"dialog"` / `"popup"`) when
the batch stopped early — a well-formed batch answer is a successful op
result carrying the statuses, NOT an op error (single-action failures still
throw navigator-side and answer coded op errors, strictly
backward-compatible). Items after a fail-fast stop are not executed ·
`browser.act` also accepts opt-in `includeSnapshot: true` (default false) in
both modes — the bounded post-op snapshot rides in the result
(`snapshotOmitted` with a reason code when it cannot be captured; never a
failure of the action itself). 0.9.21: the MCP client layer
(`clients/basic` `browser_act` tool) now defaults `includeSnapshot` to true
with `snapshotMode: "compact"` when the caller omits both `includeSnapshot`
and `includeScreenshot` (single-action AND batch mode — the navigator
captures once after the final action), matching `browser_navigate` /
`browser_reload`; opt out with `includeSnapshot: false` (zero snapshot
overhead), `includeScreenshot: true` alone suppresses the default snapshot,
and `snapshotMode: "diff"` is the 0.9.21 opt-in detail level. The Hub/
Navigator wire contract keeps `includeSnapshot` opt-in — the default lives
only in the tool's `execute()`.
Native browser-UI inputs are refused FAST with structured codes instead of
wedging for the full action timeout (round-3 findings E02/E04/E23):
`press` with a browser-chrome shortcut (new/close tab or window, tab
switching, zoom, address-bar/chrome focus — combos the browser intercepts
before the page) answers `act_native_shortcut`, and `click` on a native
picker control (`<input type=date/time/datetime-local/month/week/color/
file>`, whose click opens a browser-native dialog) answers
`act_native_control`. Both refusals are fail-closed for page confinement —
a refused shortcut can never open/close a tab or focus the address bar.
0.9.1 fail-fast: a stale/missing/unresolvable ref (single action and each
batch item, click/fill/type/press) answers `act_target_unresolvable`
within a few seconds; target resolution is bounded
(`ACT_TARGET_RESOLUTION_TIMEOUT_MS`) instead of being absorbed by the
action's full 30 s wait, which wedged the whole op past the exclave
client's 35 s browser-op deadline and destroyed the structured response.
Actionability waits for a RESOLVED target (overlay/disabled/not-visible)
are unchanged; only resolution is bounded, and the refusal never taints
the session. The click pre-check stays best-effort for its EVALUATION half
(an evaluation failure falls through to the normal click path).
`browser.fill_secret {sessionId, secretKey, ref?, field?}` — `ref` is optional
but REQUIRES `field` when present (a ref without a field is rejected); without
`ref` the fill targets the page's login form generically → the filled field
NAMES, never values, plus `status` (`filled` / `no_form` / `challenge`) ·
`browser.screenshot {sessionId}` → an artifact descriptor
`{artifactId, mimeType, byteLength, sha256, expiresAt}` for clients that
advertised `browser_direct_media_v1`, else legacy `image/jpeg` base64 (see
"MCP tools") · `browser.downloads {sessionId}` → the session's recent
download descriptors (metadata only; direct-media clients only, else
`download_unsupported`) · `browser.close {sessionId}`.

`browser.navigate` and `browser.act` carry an optional `download` descriptor
`{artifactId, filename, mimeType, byteLength, sha256, expiresAt}` when the
navigation or action triggered a file download (see "File downloads" below) —
for direct-media clients only; other clients answer `download_unsupported`.

No raw cookies, CDP, network interception, `file://`, or arbitrary browser
commands exist anywhere on the path, and there is no agent-facing `evaluate` —
the only in-page evaluation is internal to the navigator (the snapshot
redaction guard and the fill target-type check). Sessions bind to
`(exclaveId, hubSessionId)`; a mismatch answers `session_not_found`.

`browser.fill_secret`: the secret is addressed by key
only. **TOCTOU protection**: the Hub does NOT trust the cached `currentHost` —
at fill time it fetches the LIVE page URL from the navigator (new `url`
control route), requires an `https://` URL (scheme/shape only — no port
check), and validates the live host against the
secret's own `allowed_domains` (when configured) before resolving any secret
material. The expected live host is passed to the navigator, whose
`assertLiveHost` independently re-checks `new URL(page.url())` immediately
before filling (HTTPS + port 443 + host equality — a page-identity TOCTOU
check) and fails closed on mismatch/non-HTTPS/non-443/unparseable. The Hub checks, in order and
before any provider is touched: the secret exists, its `browser` mode flag is
set (0.10.0 PR 3 — the fill opt-in, renamed from the never-enforced `rest`
placeholder; a secret with the flag off is refused `not_allowed` before any
domain or provider work), the secret's own
`allowed_domains` (when configured) covers the live session host — exact or
`*.example.com` subdomain matching, case-insensitive; corrupt JSON denies
(fail-closed, never allow-all), unconfigured means NO domain restriction, and
a legacy bare `*` entry matches nothing (it denies everything) — login secret
type, and TOTP/MFA absence (session binding is
enforced by the ops layer first). It then resolves **only** username/password —
from the local vault for local secrets, or through the external provider
(`ProviderRegistry` + reveal single-flight, the same port `secrets.get` uses)
for provider-bound secrets such as Vaultwarden. **Field minimization**: when
`ref`+`field` (or just `field`) targets a single field, the Hub sends ONLY that
field's value to the navigator — never both. The navigator verifies the target
element type immediately before filling: password values go only into
`<input type="password">`, username values never into password inputs
(0.10.4 T19a: the check cross-reads the IDL `type` property AND the content
attribute and refuses elements carrying own `type`/`tagName` accessor
overrides, so a page-defined getter can no longer spoof a password target;
0.10.9 T19b: the probe reads through the native-intrinsics vault when
present — the captured native type/tagName getters, `getAttribute` and
`Object.getOwnPropertyDescriptor` — so a page that overrode the prototype
getters AND `getAttribute` after load can no longer mislabel an input
either; vault-absent frames fall back to the T19a baseline).
Browser fill never grants or consumes the plain/inject
policy modes to resolve external values. External binding/source/provider
states fail closed onto the shared op error vocabulary (`not_found`,
`secret_pending`, `upstream_unavailable/auth/timeout/rate_limited`,
`rate_limited` for inflight overflow); error messages never carry secret
values or raw provider payloads. The navigator
fills login forms generically by `autocomplete`/`type` attributes (or a
specific snapshot `ref` + `field`). Values never appear in responses,
snapshots, ops_log, audit rows, or logs; TOTP/MFA material (local `totp` field
or external presence) fails as `human_required`.

**Approval-gated fills (0.10.0 PR 3, kind `secret.browser`)**: a secret whose
row carries `require_approval = 1` is never filled synchronously. The request
path runs the same cheap preflight (browser mode flag, `allowed_domains` vs
the live host, login type, no TOTP, binding/source state — zero external
provider I/O), then consults the `CapabilityPolicyEvaluator`: `allow` keeps
the sync path above; `require_approval` fails closed with
`approval_required_upgrade_client` for a peer without the `operations.v1`
capability, and otherwise creates a `waiting_human` operation whose
`details_json` is metadata only (`secretId`, `secretKey`, `sessionId`,
`expectedHost`, `ref`, `field` — zero plaintext/ciphertext). The fill itself
executes on the Hub at `operations.claim` under the two-phase contract:
pre-consume TOCTOU re-checks (session ownership + active + unexpired grant —
the approval wait does NOT extend `grantExpiresAt`; the LIVE host strictly
equal to the approved `expectedHost`; browser mode, domains, binding state
re-verified) transition `ready → failed` with a stable reason
(`host_changed` / `session_expired` / …) on any mismatch; the atomic
`ready → consumed` follows; only then does the post-consume phase resolve the
values (the ONLY provider I/O of the flow), re-check the session, drive
`navigator.fillSecret` with `expectedHost` (the navigator re-checks the live
host at injection time — a page that navigated during the resolve refuses),
and record the fill. A post-consume failure never reverts `consumed`. The
claim result is value-free (`{kind: "secret.browser", operationId, filled,
status, challenge?}`); the Hub claim deadline signal threads through all
three I/O hops. Clients wait through `wait_for_operation`, whose registered
`secret.browser` continuation returns the same value-free shape. The
operations plane contract behind this flow (state machine, two-phase claim,
wire ops) is [operations.md](operations.md); the policy decision is
[capability.md](capability.md).

## MCP tools (clients/basic)

MCP agents call the same seven ops through tools in `clients/basic/src/tools/browser.ts`,
registered in the exclave client's static tool catalog. Each tool wraps exactly
one op over the same mTLS ops plane — no control traffic reaches the navigator
outside the Hub's own control API (the only client->navigator traffic is the
granted per-stream TLS egress data path dialed by the EgressManager):

| Tool                    | Args                                                                                                                                                      | Returns                                                                                                                                                                                                                                                                                    |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `browser_open`          | `{recordVideo?}`                                                                                                                                          | `{sessionId}`                                                                                                                                                                                                                                                                              |
| `browser_navigate`      | `{sessionId, url, waitUntil?, includeSnapshot?, snapshotMode?, includeScreenshot?}`                                                                       | `{url, title, challenge?, httpStatus?, snapshot?, snapshotOmitted?, screenshot?, screenshotOmitted?, screenshotUnchanged?, download?}`                                                                                                                                                     |
| `browser_reload`        | `{sessionId, waitUntil?, includeSnapshot?, snapshotMode?, includeScreenshot?}` (0.9.19 — NO `url`; non-HTTPS current document refused with `not_allowed`) | `{url, title, challenge?, httpStatus?, snapshot?, snapshotOmitted?, screenshot?, screenshotOmitted?, screenshotUnchanged?}` — the NavigateResult shape; `page.reload`, cookies/storage survive, document/JS heap new                                                                       |
| `browser_snapshot`      | `{sessionId, mode?, maxDepth?}`                                                                                                                           | `{snapshot, challenge?}` (aria, `eN`/`fNeN` refs - main-frame refs may carry an `fN` prefix after navigations; 0.9.2 `mode` full/compact/interactive, wire default full; 0.9.16 this MCP tool defaults an omitted mode to compact at the client layer; 0.9.21 adds the opt-in `diff` mode) |
| `browser_act`           | `{sessionId, action?, ref?, text?, key?, x?, y?, from?, to?, steps?, actions?, includeSnapshot?, snapshotMode?, includeScreenshot?}`                      | `{ok, url?, title?, urlChanged?, actions?, stoppedReason?, snapshot?, snapshotOmitted?, screenshot?, screenshotOmitted?, screenshotUnchanged?, download?}`                                                                                                                                 |
| `browser_fill_secret`   | `{sessionId, secretKey, ref?, field?}`                                                                                                                    | `{filled, status?, challenge?}` — or `{status: "waiting_human", operationId, expiresAt, summary}` when the secret requires approval (0.10.0 PR 3; the approved fill executes on the Hub at `operations.claim` and returns the same value-free shape)                                       |
| `browser_screenshot`    | `{sessionId}`                                                                                                                                             | MCP `image` content block (JPEG) - artifact fetch over the direct :9444 media path for `browser_direct_media_v1` clients, legacy inline base64 otherwise                                                                                                                                   |
| `browser_downloads`     | `{sessionId}`                                                                                                                                             | `{downloads: [{artifactId, filename, mimeType, byteLength, sha256, expiresAt}, ...]}` - the session's recent download descriptors (ring buffer)                                                                                                                                            |
| `browser_download_save` | `{sessionId, artifactId, destPath, overwrite?}`                                                                                                           | `{path, byteLength, sha256}` - fetches the bytes over :9444 (sha256-verified) and writes them atomically to `destPath`, confined to the safe download root (0.10.4 T26a)                                                                                                                   |
| `browser_close`         | `{sessionId}`                                                                                                                                             | `{ok, recording?}` - metadata-only recording descriptor (Phase 1 `recordVideo`; operator retrieval only)                                                                                                                                                                                   |

The `ref?`/`text?`/`key?`/`x?`/`y?`/`from?`/`to?`/`steps?` markers in the
table above are conditional,
not freely optional (the companion rule, enforced identically client-side and
Hub-side): `browser_act` `click` requires `ref` and no `x`/`y`; `fill`/`type`
require `ref`+`text`; `press` requires `ref`+`key`; `click_at` requires `x`+`y`
with no `ref`/`text`/`key`; 0.9.19 `drag` requires `from`+`to` (endpoint
objects taking exactly one of `ref` or `x`+`y` each, frame-qualified refs
allowed) with no top-level `ref`/`text`/`key`/`x`/`y`, plus optional `steps`
(1..64 hint, default 8) — and every other action forbids `from`/`to`/`steps`.
0.9.19 `browser_reload` takes the navigate option set WITHOUT `url` (a `url`
key is an unknown-key `bad_request`) and refuses a non-HTTPS current document
with `not_allowed` before any reload. `browser_act` takes exactly one of `action`
(single-action mode) or `actions[]` (batched mode, 1-16 items, each with the
same companion rules) — never both, never neither; `action` is therefore
optional at the schema level and the mode rule runs in the shared DTO.
`browser_fill_secret`'s `ref` is optional but
requires `field` when present; without `ref` the fill targets the page's login
form generically. `waitUntil` is `"load"` (default) or `"domcontentloaded"`;
`includeSnapshot` is opt-in (default false) on the `browser_navigate` and
`browser_act` WIRE contract (flipping the default to true was evaluated for
0.9.7 and deferred); when the capture fails or exceeds the ops frame budget
the result carries `snapshotOmitted` with a structured reason code instead
of failing the op. 0.9.13/0.9.19/0.9.21: the MCP client layer
(`clients/basic`) nevertheless defaults the TOOLS to a compact inline
snapshot — `browser_navigate` (0.9.13), `browser_reload` (0.9.19) and
`browser_act` (0.9.21) each resolve `includeSnapshot: true` with
`snapshotMode: "compact"` in the tool's `execute()` when the caller omits
both capture flags (opt-out `includeSnapshot: false`; `includeScreenshot:
true` alone suppresses the default; `snapshotMode` alone implies
`includeSnapshot`; 0.9.21 also adds the opt-in `"diff"` mode) — the Hub/
Navigator wire contract stays opt-in and is untouched. 0.9.2: both also
accept optional `snapshotMode` (`"full"` default /
`"compact"` / `"interactive"`) which compacts the included capture
navigator-side; 0.9.7 relaxed the companion rule — a `snapshotMode` with
`includeSnapshot` OMITTED implies the snapshot (every DTO surface normalizes
the omission to `includeSnapshot: true` through the shared
`normalizeSnapshotCompanion` helper in `@muzzle/protocol/browser-dto`), while
an explicit `includeSnapshot: false` together with `snapshotMode` stays
contradictory and is rejected with `bad_request` -
the whole-result budget check then measures the compacted
text, so an included snapshot that would be omitted as `snapshot_too_large`
in `full` mode can ride along in `interactive` mode. `maxDepth` is
deliberately NOT offered on navigate/act (agents needing depth limits call
`browser_snapshot`).

**Audit (0.9.7).** Every settled `browser.act` / `browser.snapshot` op
records exactly one metadata-only `ops_log` row (success or error) — the
FACT of the call: `sessionId`, the action name (single-action mode) or the
action-name list plus `actionCount` (batch mode), and safe option flags
(`includeSnapshot` / `snapshotMode` / `includeScreenshot` on act; `mode` /
`maxDepth` on snapshot). The row params are constructed explicitly from the
raw request params, so `text`, `key`, `ref`, `x`/`y` coordinates, typed
values, snapshot body/ARIA content and arbitrary extra keys never reach the
log — even a rejected (`bad_request`) call records one sanitized row with
its status/errorCode. 0.9.19: `browser.reload` rows take the same sanitized
whitelist (sessionId + safe option flags only), and drag rows record the
action name alone — the nested `from`/`to` refs, endpoint coordinates and
`steps` NEVER reach the log. 0.9.21: snapshot rows also record
`modeEffective` - the mode that actually produced the delivered output
after the diff-mode fallback chain - metadata only, never snapshot text.
Aggregated audit across calls remains out of scope
(see Follow-ups).

`recordVideo` and the close-time recording descriptor are specified in
"Binary streaming Phase 1" below; recording retrieval is operator/admin-only
via the Hub artifact relay. File downloads (see "File downloads" below) are
the one agent-facing artifact fetch: `browser_download_save` pulls the bytes
over the direct :9444 media path and writes them to a validated local path.

Persistent profiles (Phase 1 — see "Persistent browser profiles (Phase 1)"
below) extend this surface: `browser_open` gains an optional `profile`
name, `browser_close` answers `profileSaved`, and two tools are added —
`browser_profiles_list` and `browser_profile_delete`.

- **Listing is static, calls are fail-closed.** The tools always appear in
  `tools/list` (same pattern as the secrets tools). A Hub that did not
  advertise the `browser.*` capabilities rejects the call locally before any
  round-trip; a disabled feature answers `browser_disabled`. There is no
  capability-negotiated listing because the MCP handler answers `tools/list`
  before the tunnel handshake completes.
- **Input validation** uses `@muzzle/validator` DTOs (AGENTS.md) mirroring the
  Hub's op param DTOs: sessionId shape, https-only URL, action enum
  (`click|fill|type|press|click_at|drag`), ref shape (`eN`, or `fNeN` — main-frame
  refs may carry an `fN` prefix after navigations/reloads, so consumers must
  accept `f?eN`, not parse `^e\d+$` only), secretKey shape, field
  enum (`username|password`), and `x`/`y` as non-negative integer viewport
  coordinates (0..100000), plus 0.9.19 drag endpoints (`from`/`to` objects
  taking exactly one of `ref` or `x`+`y`, optional `steps` 1..64). Bad input
  returns a tool error and never reaches
  the Hub. Companion-field rules (click needs ref; fill/type need ref+text;
  press needs ref+key; click_at needs x+y and no ref/text/key; 0.9.19 drag
  needs from+to and no top-level ref/text/key/x/y, and every other action
  forbids from/to/steps; ref actions
  take no x/y; ref needs field) are enforced client-side identically to the
  Hub.
- **Errors** preserve the Hub's codes verbatim in the tool error message
  (`browser_disabled`, `session_not_found`, `session_terminated`, `not_allowed`,
  `secret_unsupported`, `secret_pending`, `not_found`,
  `human_required`, `upstream_unavailable/auth/timeout/rate_limited`,
  `rate_limited`, `navigator_error`, `bad_request`, plus the structured
  navigator codes the Hub passes through: `snapshot_too_large`,
  `snapshot_timeout`, `snapshot_unredactable`, `snapshot_blocked_sensitive`,
  `snapshot_not_settled`,
  `snapshot_capture_failed`, `screenshot_timeout`,
  `screenshot_too_large`, `artifact_too_large`, `screenshot_blocked_sensitive`,
  `screenshot_unmaskable`, `click_at_out_of_viewport`, `act_timeout`,
  `act_fill_disabled`, `act_fill_not_fillable`, `act_dialog_auto_dismissed`,
  `act_native_shortcut`, `act_native_control`, `act_target_unresolvable`,
  0.9.19 `drag_out_of_viewport`, `drag_timeout`, `drag_failed`,
  `reload_timeout`, `reload_failed` (drag/reload errors carry
  uncertain-outcome semantics — the action may have partially applied; take a
  fresh snapshot before any retry, there is no auto-retry),
  `fill_cross_origin_target`, `fill_target_unresolvable`, plus the file
  download codes `download_too_large`, `download_timeout`, `download_failed`,
  `artifact_quota_exceeded` and `download_unsupported` (a client without the
  `browser_direct_media_v1` capability cannot fetch download bytes)). No secret values or
  provider payloads appear in any error. 0.9.8: a `rate_limited` from the
  browser session caps carries the cap-specific Hub message (cap kind +
  limit, see "Session caps"); the ops-window throttle keeps the generic
  "Operation rate limit exceeded." text with `retryAfterMs`. A tool execution
  failure answers a
  standard MCP `tools/call` result — `{ content: [{ type: "text", text }],
  isError: true }` (modern revisions also carry `resultType: "complete"`) —
  never a JSON-RPC error; JSON-RPC errors stay reserved for protocol-level
  failures (unknown tool, not initialized, duplicate id, queue overflow,
  unknown method). The error texts avoid substrings that stdio MCP client
  heuristics classify as a dead transport (e.g. "session not found",
  "connection closed"), so a tool error never triggers a client-side MCP
  subprocess restart. `server/test/browser-error-messages.test.ts` scans every
  agent-facing browser error message against that marker list.
- **Screenshots** return a native MCP `image` content block (not JSON text).
  Binary streaming Phase 0 (ticket
  `bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq`): the navigator
  captures ONE bounded-quality JPEG (no resize ladder, no viewport downscale),
  0.9.19 at `scale: "css"` — 1 screenshot pixel = 1 CSS pixel at ANY device
  pixel ratio, so pixel coordinates read off an image match the viewport CSS
  pixels used by `click_at` and drag endpoints (the accepted risk is a visual
  change on high-DPI displays, where captures are less dense than the old
  device-pixel output),
  stores it in the session-scoped RAM ArtifactStore (hard ~25 MiB/session quota,
  short expiry, wipe on close/teardown/revoke, 128-bit id bound to
  (sessionId, exclaveId, hubBootId, expiresAt)) and answers a metadata-only
  descriptor `{artifactId, mimeType, byteLength, sha256, expiresAt}` (≤ 2 MiB).
  The Hub passes the descriptor through in the `browser.screenshot` op result
  ONLY to clients that advertised `browser_direct_media_v1` in HELLO (and
  records the descriptor metadata in the audit row before the fetch); the
  exclave downloads the raw bytes itself over the direct :9444 media path
  (`GET /media/artifacts/:id`, header-only, grant-authenticated, SPKI-pinned,
  sha256-validated, ≤ 2 MiB) and base64-codes them locally into the MCP image
  block. Clients without the capability keep the legacy inline base64 answer
  (bounded quality ladder ≤ 96 KiB ops-frame budget, `screenshot_too_large`
  last resort). The Hub never relays media bytes on the agent ops path — the
  exclave fetches them directly over :9444; the separate operator-authenticated
  Hub admin relay (`GET /api/browser/sessions/:sessionId/artifacts/:artifactId`,
  Phase 1, see "Web-UI relay" below) streams artifact bytes to the Web UI.
  Tools opt into native
  content by returning `{ $mcpContent: [...] }` from `execute()`; all other
  tools keep their JSON text results unchanged.
  **Phase 1 (implemented)**: HTTP `Range`/206 partial-content on the media
  route (see "Binary streaming Phase 1" below), the `:9300` control-API artifact
  route plus the Hub's operator-authenticated Web-UI relay, and the opt-in
  `recordVideo` `.webm` capture with its bounded post-close retention.
  **Disclosure protection** (ticket
  `bafyreiatux7irhvxoqaww643lbqd33pxqcjspxkwtej6cuxea5j6bo6gba`): the
  navigator keeps a RAM-only set of every password value injected via
  `fill_secret` on the current document (never logged, never in errors or
  responses; cleared on real main-frame document navigation — not hash-only —
  and on teardown). While that set is non-empty, `screenshot` AND `snapshot`
  run a
  read-only reveal scan across all SAME-ORIGIN frames and open shadow roots
  before AND after the capture (TOCTOU) — round-3 finding E38 extended the
  scan to the snapshot channel, which previously leaked a password mirrored
  into visible text while the screenshot was already blocked. The snapshot
  additionally runs a string-level backstop on the returned (value-redacted)
  text, so a password that reached the aria capture through an accessible
  name (aria-label etc.) refuses the snapshot too. 0.10.4 (T19a) removed the password
  values from the scan entirely: the request carries NO secrets to ANY
  frame — the in-page op only EXTRACTS bounded candidate strings (control
  values, rendered text, every attribute value) and the matching against
  the injected-password set happens in the navigator process, so no
  frame's page JS can hook an evaluate argument and steal passwords. The
  extractor and the closed-shadow registry avoid mutable prototypes
  (indexed loops, direct comparisons, no getComputedStyle), so page-side
  prototype overrides cannot blind the scan. 0.10.9 (T19b, ticket 29) added
  the native-intrinsics vault for the remaining main-world exposure:
  Playwright's Juggler protocol exposes NO isolated/utility world (unlike
  CDP `Page.createIsolatedWorld`), so every `frame.evaluate` runs in the page
  MAIN world and page JS can redefine the DOM accessors the walks read after
  load (`HTMLInputElement.prototype.value`, `Node.prototype.textContent`,
  `HTMLElement.prototype.isContentEditable`, the `CSSStyleDeclaration`
  `display` accessor, `getComputedStyle`, `Document.prototype.querySelector`,
  `String.prototype` methods, …). `installNativeIntrinsics`
  (navigator/src/native-intrinsics.ts) therefore runs via
  `context.addInitScript` at document-start — before any page script in
  every frame — and captures the native function/accessor references into a
  frozen, non-writable, non-configurable vault on globalThis; the reveal
  scan, editable-content ops, challenge detection and the fill-target probe
  then perform every assertion-critical read through the captured natives
  (invoked via the captured `Reflect.apply` as a direct call, which
  `Function.prototype.call` tampering cannot intercept), falling back to the
  direct-read baseline when the vault or an entry is absent. Full
  out-of-realm evaluation is NOT achievable over Juggler and no isolation is
  claimed: the ops still execute in the page main world, page JS can still
  deny service (every such failure fails closed), owns its own DOM, and deep
  arms-race residuals (prototype index setters, non-genuine-interface nodes
  such as SVG falling back to direct reads for interface-specific getters,
  frames whose document committed before the init scripts were installed)
  are accepted and documented in native-intrinsics.ts. Unit tests
  (native-intrinsics.test.ts, reveal-scan.test.ts, editable-content.test.ts,
  serialized-ops.test.ts)
  prove post-load tampering with JSON.stringify / Object.keys /
  Array.prototype.map / value setters / getComputedStyle no longer blinds
  the assertions, with control runs showing the same tampering blinds the
  vault-less baseline. 0.10.14 (T43): the vault read/call prelude and the
  challenge detector are no longer copied inline into each op —
  `withSerializedParts` (navigator/src/serialized-ops.ts) splices their
  single shared sources into every op's serialized source at module load,
  so the generated function's `toString()` (what Playwright ships to the
  page) carries everything inline while the op bodies stay typechecked
  TypeScript. Cross-origin frames are
  SKIPPED (scan scope), and about:blank/about:srcdoc frames are scanned
  only when a no-argument SOP probe proves they INHERIT the parent origin
  — a sandboxed one has an opaque origin and is excluded. A truncated or
  malformed extraction fails CLOSED (the operation is refused). Threat
  model: the reveal scan is defense-in-depth against BENIGN UI
  accidentally exposing a filled password (show-password toggles, text
  mirrored into the DOM); the hard boundary is the pre-fill
  `allowed_domains` check — a malicious page can read the filled input
  value with its own JS and render it where no scan looks (canvas, a
  sandboxed srcdoc iframe, literal CSS pseudo-element content), a
  documented residual rather than a scan bug. Any input/textarea holding an
  injected password
  while its type is not `password` (Show-password toggle, page-swapped
  element), or any visible text node containing an injected password
  (length >= 4), fails the operation closed with
  `screenshot_blocked_sensitive` / `snapshot_blocked_sensitive` — as does a
  scan that cannot run in a
  same-origin frame (evaluation error, detached frame, timeout). Every capture also passes a
  Playwright mask over password inputs (`input[type=password]`,
  `input[autocomplete*=password]`) with `maskColor #000000`, so password
  fields render as solid black boxes. The mask locators are built per frame
  with the same classification as the snapshot path (ticket
  `bafyreia45kletk72gpwbyjxoycalfkh5p7tcdjq47rntjkta5otf3cfxkm`): every
  EVALUABLE frame contributes its locators (masking is never dropped for a
  frame that can render password content); a frame that never committed a
  document (`frame.url() === ""`, e.g. the wedged Cloudflare Turnstile
  widget iframe on a challenge interstitial) or is detached cannot
  contribute rendered content to the capture and is skipped; a COMMITTED
  frame that cannot be evaluated fails the screenshot closed with the
  sanitized structured code `screenshot_unmaskable` (also used when a raw
  Playwright error escapes the capture itself — such errors are never
  propagated, so the control API never answers a generic internal error).
  The Hub maps the structured code
  through to the agent and emits a `session.screenshot_blocked` lifecycle
  event (session id only — never page content or secrets). Known boundaries:
  visibility is best-effort (inline styles / hidden attribute; stylesheet-driven
  hiding is not computed — fail-closed direction); canvas/WebGL-rendered
  secrets are out of scope. The HITP Phase 1 operator live view reuses this
  same masked capture path for its frames (see
  [`hitp-browser-takeover.md`](hitp-browser-takeover.md)).
- **Proxy-refusal mapping**: a Firefox `NS_ERROR_PROXY_FORBIDDEN`
  navigation failure (an egress-policy denial surfaced through the per-session
  proxy — a dialer refusal: bad port or non-public IP; the proxy itself
  performs no port or host checks) is
  answered by the navigator with the structured code `not_allowed`, which the
  Hub maps onto its own `not_allowed` op error instead of the generic
  `navigator_error`.
- **No tools exist** for cookies, storage, CDP, evaluate, network interception,
  `file://`, arbitrary selectors, or downloads — the action-only whitelist is
  the entire surface. `browser_fill_secret` returns field names only, never
  values, plus a `status` that distinguishes `no_form` from `challenge` (an
  anti-bot interstitial is showing). `human_required` is produced ONLY for
  secrets carrying MFA/TOTP material — the agent still cannot fill those
  itself; since HITP Phase 1 an operator can take exclusive control of the
  session in the live view and complete the challenge there (see
  [`hitp-browser-takeover.md`](hitp-browser-takeover.md)). The agent
  completes ordinary challenge pages itself via `browser_act` on the snapshot
  refs (the navigator launches with tuned `myuri` humanization
  (SpeedUp Phase 1 — see "Browser iteration speed"), and iframe refs are
  frame-qualified `fNeN` — main-frame refs may carry an `fN` prefix after
  navigations too — so the Turnstile checkbox is clickable). When the
  widget is rendered but absent from the aria snapshot (closed shadow DOM /
  unevaluable iframe — the real rutracker.org Turnstile case), the agent
  falls back to `browser_act` `click_at` with viewport pixel coordinates read
  off a screenshot; that click only lands because the launch also sets
  `disable_coop: true` (COOP off, so the cross-origin/OOPIF widget iframe is
  not process-isolated — see the `click_at` note above; WAF-detectability
  trade-off documented there).

## Browser iteration speed (SpeedUp Phase 1 + Phase 2)

Measured baseline (0.8.5, all browser MCP calls): persistent-profile
`browser_close` slept a blind 6 s flush grace; every click/press paid a
blocking 500 ms popup-settle poll; `myuri` defaults typed at ~125 ms/char with
intentional typos; navigation waited for `"load"`; every navigate/act was
followed by a separate `browser_snapshot` round-trip. Phase 1 + Phase 2 attack
these without regressing the Round 2-5 reliability, security, durability or
anti-bot stealth contracts:

- **Tuned `myuri` humanization (Phase 1).** The launch passes
  `humanize: { settings: ... }` (HUMANIZE_SETTINGS in `navigator/src/sessions.ts`)
  instead of bare `true`: mouse `speedFactor 2.2`, overshoot only past 900 px
  with a 10-25 ms dwell, scroll `speedFactor 2.0`, typing at 180 wpm with
  `mistakeMultiplier 0` (no intentional typos/backspaces) and pauses at
  0.2 rate / 0.3 length. Real Bezier mouse paths and a non-zero human cadence
  are preserved on every channel — the Turnstile/WAF stealth contract
  (synthetic instant input scores as a bot) is intact; `headless: "virtual"`
  and `disable_coop: true` are unchanged.
- **Non-blocking popup grace (Phase 1).** `act()` no longer blocks up to
  500 ms in `waitForLatePopup` after every click/press. It stamps
  `session.popupGraceUntil = now + 500 ms` and returns immediately; the
  context `"page"` listener queues any popup arriving within the window
  (round-2 regression R2 preserved) and the NEXT op adopts it via
  `adoptPendingPopup`. Non-popup clicks pay 0 ms. Boundary (unchanged): a
  popup arriving after the window is still closed as spontaneous.
- **Merged click pre-check (Phase 1).** The native-picker fast refusal
  (round-3 E23) and the hidden-checkbox synthetic fallback (round-5 finding 8)
  used to cost two elementHandle resolutions + two evaluations per click; they
  now run as ONE `inspectClickTarget` (one handle, one in-page evaluation).
  Best-effort fall-through, refusal codes and the narrow fallback conditions
  are unchanged.
- **Parallel per-frame snapshot ops (Phase 1).** The per-frame
  editable-content clear/scan/restore loops, the reveal scan and the challenge
  scan run concurrently (`Promise.allSettled`) instead of sequentially.
  Fail-closed semantics are preserved: every frame op SETTLES before any error
  propagates (so a refusing frame can never leave a still-running clear
  unrestored), and the first failure in frame order wins — deterministic error
  semantics, per-frame isolation, same refusal codes.
- **Fused snapshot cycle (0.9.21).** The snapshot capture cycle's
  pre-capture work used to cost three IPC rounds per frame (the
  editable-content clear/hide op, the main-frame aria-capture root
  selector, the challenge detection). They now run as ONE self-contained
  `frame.evaluate` per frame (`snapshotPrepOp` in
  `navigator/src/editable-content.ts`, driven by `runSnapshotPrepPhase`)
  that merges the phase-1 clear/hide, the main-frame root selector
  (`body` for HTML documents, `:root` for non-HTML/bodiless documents)
  and the per-frame challenge detection into a single round; per-frame
  retry, the fail-closed error mapping (`frame_unverifiable`) and the
  first-failure-in-frame-order semantics are unchanged, and the preps
  still run concurrently under `Promise.allSettled`. The phase-3
  post-capture editable-content scan is SKIPPED only when every fast-path
  condition proves it cannot find anything the prep did not already
  handle: tier `clear` (the `hide` tier always re-verifies the hiding),
  no injected passwords armed, nothing was cleared, NO `isContentEditable`
  element existed in any frame (not even an empty one - an empty editor
  hydrated mid-capture would otherwise evade a cleared==0-only gate) and
  the frame set did not grow during the capture (a mid-capture iframe was
  never prepped). Any doubt runs the full fail-closed scan exactly as
  before. The matching restore runs in a `finally` over exactly the frames
  that stashed content and is skipped entirely (0 IPC) when no frame
  stashed anything.
- **Single wire encode (Phase 1).** `clients/basic/src/api/tcp.ts` encoded
  every op twice (once to measure the frame size, once inside the tunnel
  kernel on send). The tunnel `send` chain now accepts the caller's
  pre-encoded bytes (`send(message, encoded?)` through
  `packages/tunnel` → the client channel façade), so each op is encoded
  exactly once. Wire format and limits are unchanged.
- **Idle-aware profile flush (Phase 2).** The clean persistent-profile close
  used to sleep the blind 6 s `PROFILE_FLUSH_GRACE_MS`. The session now tracks
  `lastMutationAt` (updated on every successful navigate/act/fill_secret) and
  sleeps only `max(0, grace - idle)` (`remainingFlushGraceMs`) — Firefox's
  ~5 s storage flush cadence runs from the last write, so agent think time and
  snapshots already count toward it. An immediate close after a write still
  gets the full window (durability invariant preserved); `page.close()` is
  deliberately NOT called before `context.close()` on persistent contexts
  (Playwright issue #24021: it can disrupt the final profile write sequence).
  All Round 4/5 commit/revocation/lock invariants are unchanged.
- **Configurable `waitUntil` (Phase 2).** `browser_navigate` accepts
  `waitUntil: "load" | "domcontentloaded"` through the full path (shared DTO →
  Hub → navigator → `page.goto`). DEFAULT IS `"load"` (backward-compatible):
  the faster `"domcontentloaded"` default was NOT adopted because the full
  reliability/error-page/Turnstile/e2e gates could not be re-verified against
  it in this change — it stays opt-in. `networkidle` is deliberately not
  offered.
- **Opt-in `includeSnapshot` (Phase 2).** `browser_navigate` and `browser_act`
  accept `includeSnapshot: true` (default false) — the post-op snapshot rides
  in the result, saving a full MCP round-trip and LLM turn. It stays opt-in
  because large snapshots bloat agent context (Playwright MCP issue #1304).
  0.9.7: passing `snapshotMode` without `includeSnapshot` implies the
  snapshot — the exclave client tool, the Hub op params and the navigator
  control API each normalize the omission to `includeSnapshot: true` (shared
  `normalizeSnapshotCompanion`), so the mode actually reaches the capture;
  an explicit `includeSnapshot: false` with `snapshotMode` remains rejected
  as contradictory.
  Bounded: the whole result object must fit the session's per-result budget
  (derived from the OpResult wire cap minus envelope headroom), with a
  reserve for the wrapper delta. 0.9.15: the inline budget is computed
  BEFORE the capture — `min(session.maxResultBytes, 128 KiB)` minus the
  result wrapper and the 64 B reserve — and handed to the compaction, so a
  `compact`/`interactive` capture is ATTACHED (fitted, with an explicit
  truncation marker when needed) instead of omitted; `full` stays strict and
  an over-budget capture is still omitted. The standalone `browser_snapshot`
  keeps the full session budget (~256 KiB via the Hub). The capture also runs under the SAME overall
  timeout as a standalone snapshot (0.9.1): a slow included snapshot degrades
  to the omission instead of hanging the host op past the Hub/client
  deadlines, and (unlike standalone) does not taint the session; the host op
  already succeeded and the capture is opt-in decoration. OMISSION SHAPE: a
  snapshot failure or oversized capture never fails the host op; the result
  carries `snapshotOmitted` with a structured reason code (the snapshot
  pipeline's own code, e.g. `snapshot_blocked_sensitive` /
  `snapshot_unredactable`, `snapshot_timeout` for the overall bound,
  `snapshot_too_large` for the budget, `snapshot_failed` as the generic
  fallback). All redaction/reveal/editables gates run exactly as in a
  standalone `browser_snapshot`.
- **Batched `actions[]` on `browser_act` (Phase 2).** 1-16 whitelisted actions
  in ONE MCP → Hub → Navigator round-trip (see "Agent-facing ops" above for
  the semantics). Collapses multi-field form flows from N turns to 1.

## Inline visual feedback (0.9.3)

Opt-in inline JPEG captures that ride in `browser_navigate` / `browser_act`
results, so an agent gets visual confirmation of a page state without a
separate `browser_screenshot` round-trip. DEFAULT OFF everywhere:
`MUZZLE_BROWSER_AUTO_SCREENSHOT` defaults to `"off"`, `autoScreenshot`
defaults to `"off"`, `includeScreenshot` defaults to false — a session that
requests nothing gets byte-for-byte the pre-0.9.3 result shape.

- **Two triggers.** `browser_open({ autoScreenshot: "on_change" })` makes
  every navigate/act attach a capture automatically (the Hub resolves its
  `MUZZLE_BROWSER_AUTO_SCREENSHOT` default when the open omits the field; an
  explicit open value wins per session). `includeScreenshot: true` on a
  single navigate/act requests one capture explicitly and always returns the
  image (it also refreshes the dedup baseline). `browser_fill_secret` has NO
  `includeScreenshot` field (strict DTO) and never captures, even on an
  `on_change` session.
- **Pipeline** (navigator, inside the session lock, after the optional
  included snapshot so the snapshot is budgeted first): bounded visual
  settle (two `requestAnimationFrame` ticks, capped at 350 ms, advisory —
  a timeout never fails or taints the host op) → `withScreenshotProtection`
  (pre/post reveal scan + cross-frame `#000000` password-input masking +
  fail-closed `screenshot_unmaskable` wrap — the same disclosure gate as a
  standalone screenshot) → quality ladder `[40, 20]` under a 3 s per-capture
  bound (shorter than the standalone 60 s so inline feedback never stalls an
  action; a breach degrades to an omission WITHOUT tainting the session) →
  budget check → sha256 frame dedup.
- **Budget.** The base64 payload must fit
  `min(96 KiB, maxResultBytes - resultWithoutScreenshot - 128 B reserve)`
  (0.9.15: the inline ceiling rose from 48 KiB to 96 KiB, matching
  `MAX_SCREENSHOT_BASE64`) —
  the included snapshot (if any) is already inside the measured result and
  budgeted first. Neither quality fitting answers `screenshotOmitted:
  "too_large"`. The whole result stays within `session.maxResultBytes`
  (OpResult wire cap minus envelope headroom), so a valid result can never
  hard-close the tunnel.
- **Dedup (auto mode).** The sha256 of the JPEG buffer is compared against
  `session.lastScreenshotSha256`; an unchanged frame answers
  `screenshotUnchanged: true` and sends 0 image bytes. No DOM-diff heuristic
  and no background polling — visual changes (CSS modals, canvas, validation
  errors) often occur without URL/title changes, so every auto trigger
  captures at q=40 and dedups by hash.
- **Sensitive-page suppression (auto mode).** While
  `session.injectedPasswords` is non-empty after the reconcile that
  navigate/act already ran, the automatic capture is suppressed with
  `screenshotOmitted: "sensitive_page"` WITHOUT touching pixels. The set
  inherits the non-forgeable document marker (non-configurable/non-writable
  `globalThis` property under a random key) and the fail-closed SPA
  prove-it-is-gone scan — there is no separate boolean to drift. An EXPLICIT
  `includeScreenshot` on such a page still runs the full disclosure gate
  (a plain-text reveal blocks with `screenshot_blocked_sensitive`).
- **Omission shape.** `screenshot`, `screenshotOmitted` and
  `screenshotUnchanged` are mutually exclusive and absent when no capture
  was requested. Reasons: `too_large`, `sensitive_page`,
  `screenshot_blocked_sensitive`, `screenshot_unmaskable`,
  `screenshot_timeout`, `screenshot_failed`. A capture problem NEVER fails
  the host navigate/act (except `UnknownSessionError` for a dead session).
- **Hub policy re-check on act.** A click can navigate, so `browser.act`
  re-checks the post-action URL like `browser.navigate` does: a well-formed
  HTTPS host is recorded (`recordNavigation`); a non-HTTPS/unparseable one
  clears the cached host fail-closed and any attached screenshot is STRIPPED
  (`screenshotOmitted: "screenshot_failed"`) — the action already succeeded,
  so the op still answers ok rather than inviting a retry of an action that
  landed.
- **MCP mixed content.** When a screenshot is attached, the exclave client
  answers `$mcpContent` mixed blocks: a JSON text block with the metadata
  WITHOUT `imageBase64` (`screenshotAttached: true`, `screenshotBytes`)
  plus a native `{ type: "image", data, mimeType }` block. With no screenshot
  attached the plain JSON result is returned unchanged. `mcp.ts` sanitizes
  native blocks to the permitted shapes and never logs base64.
- **Audit.** `browser.navigate` audit rows carry metadata only
  (`screenshotAttached` / `screenshotBytes` / `screenshotOmitted` /
  `screenshotUnchanged`) — `imageBase64` never reaches ops_log, navigator
  log lines, Hub logs or stdout/stderr.

## Verification

- Compose e2e suite: `bun run test:e2e:browser` — covers the full login flow
  via the ops wire path over the real per-stream TLS tunnel (real Camoucat →
  loopback proxy → ingress READY pool → exclave agent dialer → target),
  grant shape + fail-closed tunnel bring-up, egress policy enforcement
  (a non-443 port or non-public target refused at the exclave dialer,
  surfacing as a browser-facing 403; a redirect to another host is followed
  and stopped at the exclave dialer), ingress auth negative (wrong-token phase-1
  request → `401 auth`), 407
  unauthenticated proxy CONNECT, target-sees-exclave-IP proof, navigator
  egress lockdown (OUTPUT default-drop, no direct target/internet, UDP
  REJECT), control-channel auth (401/200/plaintext-rejected), lifecycle
  (close revokes the tunnel, temp profile cleaned, new context has no cookie,
  navigator restart → `session_terminated` + tunnel death (phase-1 requests
  answer `401 auth` against the empty registry)), container hardening, and leak forensics (no
  password/cookie/grant-token in any op response, snapshot, or service log).
- Navigator unit tests: `bun test navigator/src` — phase-1 auth (every error
  code), pool caps, pre-auth cap, phase-1 header timeout, CONNECT negotiation,
  stale retry (bounded), revoke, proxy rejections (405/400/407/403/502/503/504)
  and the raw pipe, DTO validation, control API.
- Exclave unit tests: `bun test clients/basic/src/egress` — policy dialer
  (strict all-public rule, validated-IP dial, test-only knob), manager pool
  fill/waitReady/pin-mismatch/phase-1-error fatality/CONNECT serving/refill/revoke
  against a real fake TLS ingress, wire framing; `bun test
  clients/basic/src/api` — grant consumption, fail-closed open, close/state
  cleanup.
- Hub-side unit/integration tests (no docker): `bun test
  server/test/browser-ops.test.ts server/test/browser-fill.test.ts` — grant
  issuance shape, ops flow with fake navigator, session binding, fill_secret
  no-leak (local and external paths, mock provider registry), metadata-only
  act/snapshot audit rows, teardown, idle TTL, health loss.
- Shared policy tests: `bun test packages/protocol/src/egress-policy.test.ts`
  — the full `isPublicIp` range table.

## Limitations (current scope)

- `fill_secret` resolves login secrets only (local vault or provider-bound);
  other secret types are refused with `secret_unsupported`, and TOTP/MFA
  material with `human_required`. External resolution reuses the vault's
  provider port, so source health (locked/disabled/missing) surfaces as the
  same `upstream_*` codes `secrets.get` answers.
- One browser launch per session (the proxy is a launch-level option);
  fingerprint identity is stable within a session, redrawn across sessions
  (profile-bound sessions are the exception: the fingerprint persisted in
  `meta.json` is reused on every restore — see "Persistent browser
  profiles (Phase 1)").
- `MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS=1` is set in the e2e overlay because the
  test target presents an e2e-CA cert Firefox does not trust; production
  targets must present valid TLS and leave it false (the knob is
  production-gated — see the gate above).
- Grant refresh is deliberately NOT built (MVP): TTL ~1h + active revoke on
  close/idle/teardown + boot-id invalidation on Hub restart. Longer interactive
  sessions need a renew flow if the TTL proves too short.
- One outbound TLS connection per browser stream (plus the READY pool):
  connection churn/FD count on restrictive NATs is the known trade-off of the
  selected transport (see the ADR); pool sizing on high-RTT links is a
  production tuning item (`MUZZLE_EGRESS_POOL_SIZE`).
- The e2e driver speaks the ops wire protocol directly (same path the exclave
  client uses) and hands the grant to the agent container via the shared state
  dir; production delivers it over the ops wire into `TcpApi` (unit-tested).
- Target-server-side sessions persist until site expiry/logout; logout is
  best-effort and out of scope. BrowserContext state is RAM-only for
  non-profile sessions; temp profiles are removed on close (verified).
  Profile-bound sessions auto-save on a normal `browser_close` — see
  "Persistent browser profiles (Phase 1)" below.
- Anti-detect/anonymity guarantees, Chromium backend, multi-navigator scheduling,
  automated MFA/CAPTCHA solving, app-level encryption of the profile
  volume: explicitly out of scope (Phase 1 profiles are plaintext on the
  host volume — see "Persistent browser profiles (Phase 1)"). Human
  MFA/CAPTCHA completion is no longer out of scope: HITP Phase 1 shipped an
  operator live view with exclusive takeover (see
  [`hitp-browser-takeover.md`](hitp-browser-takeover.md)) — only automated
  solving remains excluded.
- **Snapshot redaction is fail-closed**: single-line form-control values
  (the `: value` suffixes on value-carrying roles) are redacted, and the
  multiline rendering shapes the parser recognizes (YAML block-scalar headers
  `: |`/`: >`, bare-colon parents) have their indented subtrees redacted —
  original value lines are never returned. Contenteditable text renders
  byte-identically to static text (`- generic [ref=eN]: text`), so no string
  rule can distinguish it — instead the snapshot operation briefly EMPTIES
  the editable regions in the page around the capture (atomic per-frame
  clear, original child nodes stashed NON-ENUMERABLY on the op result
  object — held by the navigator as a driver JSHandle and passed back to
  the restore op, never written to the page's globalThis, where page JS
  could enumerate or tamper with the stash during the capture window
  (0.10.4 T19a) — and re-appended afterwards, shadow roots included,
  restore guarded against clobbering content added during the window) and refuses the snapshot with the structured error
  `snapshot_unredactable` (mapped through the Hub to the op error of the
  same name) whenever the clear or the post-capture verification scan cannot
  run on a capturable frame or finds content that reappeared mid-capture.
  The semantics are per-frame: the clear phase SKIPS frames that are
  detached or never committed a document (`frame.url()===""`) — they cannot
  contribute content to the capture — but fails closed for any attached,
  committed frame whose clear cannot run; the post-capture scan fails closed
  on a frame that detached or changed mid-capture. Ticket
  `bafyreiabokvih5pvb2vt5frtejnmedvmfmbzfhmvly2gdcqkt77uvi6wt4` ("Navigator:
  snapshot redaction for multiline and contenteditable values") is thereby
  addressed; the mechanism, threat model and documented boundaries live in
  `navigator/src/editable-content.ts` and
  [navigator/README.md](../../navigator/README.md) ("Security notes").
- **Challenge/interstitial recognition**: navigate, snapshot and fill_secret
  carry a `challenge` state (`{detected, kind}` — cloudflare / anubis /
  generic; `detected: true, kind: null` means the scan could not verify the
  page, fail-closed) produced by an in-page marker scan (only the matched
  kind leaves the browser — page text never reaches the navigator process).
  Detection requires a challenge-wall shape for both text markers AND vendor
  script matches (0.9.5: normal full-content pages such as the Reddit
  homepage load reCAPTCHA/hCaptcha for their own login/signup modals without
  being challenge walls — sparse visible text plus an interactive element
  distinguishes real interstitials); strong title markers ("just a moment",
  "attention required") remain unconditional.
  `browser.act` returns the post-action `{ok, url, title, urlChanged}` so the
  agent gets feedback instead of a bare `{ok:true}`, and `fill_secret`
  distinguishes `no_form` from `challenge` instead of answering a blind
  `{filled: []}`. The agent completes challenges itself in the same session
  (Turnstile checkbox via its frame-qualified `fNeN` ref; the launch runs
  tuned `myuri` humanization (SpeedUp Phase 1) and `disable_coop: true` — the latter keeps the
  cross-origin Turnstile iframe in the same process group so `click_at`
  clicks register; Camoucat issue #150, ticket
  `bafyreihrlhmorda3xygnzgdpsgmtzyuv2xewobvrp62z6mhjoheqfjkt74`). When the
  agent cannot complete a challenge itself, HITP Phase 1 lets it request an
  operator takeover — the operator finishes the challenge in the live view
  (see [`hitp-browser-takeover.md`](hitp-browser-takeover.md)); automated
  MFA/CAPTCHA solving remains out of scope.

## Binary streaming Phase 1 (ticket `bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq`)

Phase 0 built the whole-artifact channel (`GET /media/artifacts/:id` on :9444,
descriptor in the op result, `EgressManager.fetchArtifact`). Phase 1 adds
Range requests, a Hub-only Web-UI relay, and opt-in video recording:

### Range (RFC 9110) on both artifact surfaces

- `GET /media/artifacts/:id` on :9444 (exclave, grant-authenticated) and
  `GET /sessions/:id/artifacts/:id` on :9300 (Hub, control-token) both accept an
  optional single-range `Range` header: `bytes=start-end`, `bytes=start-`,
  `bytes=-suffix` (bounded by the artifact length — `end` clamps to
  total-1, a suffix >= total yields the whole artifact). A range answer is
  `206` with `Content-Range: bytes start-end/total`, `Accept-Ranges: bytes`
  and an exact `Content-Length`; no `Range` answers `200` with
  `Accept-Ranges: bytes`. Multi-range and unsatisfiable ranges answer
  `416` with `Content-Range: bytes */total` (+ `X-Muzzle-Error:
  range_not_satisfiable` on :9444); invalid syntax answers `400 bad_request`.
  The header shape is DTO-validated at each surface (`@muzzle/validator`,
  `@MaxLength(128)` on the Range header DTOs); the classification is the
  shared `resolveMediaRange()` in `packages/protocol/src/egress-policy.ts`,
  which rejects non-safe-integer totals and bounds as syntax (no precision
  loss on huge digit strings). All prior semantics are unchanged:
  header-only GET, no body/Transfer-Encoding, non-GET rejected, same
  grant/TLS/SPKI/tombstone/active-stream-cap (`activeMediaStreams`, 4 per
  session) and bounded-timer/wipe behavior; revoke/expiry destroy in-flight
  range sockets synchronously.
- Client: `EgressManager.fetchArtifactRange(artifact, {start,end?|suffix})`
  (and standalone `fetchArtifactRangeBytes`) dials a fresh pinned-TLS media
  connection, sends the `Range` header and validates the `206` framing
  (`Content-Range` total/start/end must match the locally resolved range,
  `Content-Length` exact, MIME match). A partial range CANNOT verify the
  whole-artifact sha256 — the sha is checked only when the range covers the
  whole artifact, or when the server answered `200` (whole body verified, then
  sliced locally). Bounds are validated against the descriptor BEFORE dialing
  (unsatisfiable → `range_not_satisfiable` without a socket); fatal session
  verdicts (auth/revoked/grant_expired/boot_id_mismatch) stop the pool exactly
  like `fetchArtifact`.

### Web-UI relay (Hub-only) — endpoint shape

The operator browser can reach neither :9444 nor :9300, so the Hub proxies:

```
Web UI --GET /api/browser/sessions/:sessionId/artifacts/:artifactId--> Hub (:8081, requireAdmin)
        --GET /sessions/:sessionId/artifacts/:artifactId--> navigator :9300 (Bearer control token, navigator_net)
```

- `server/src/features/browser/routes.ts` registers
  `GET /api/browser/sessions/:sessionId/artifacts/:artifactId` with the existing
  admin convention (`requireAdmin`; 401 unauthenticated; no open route). Path
  segments and the `Range` header are DTO-validated (malformed → 404/400).
- Ownership/policy: `(sessionId, artifactId)` must belong to a known browser
  session — an active session, or a closed session whose recording descriptor
  matches the artifactId (bounded closed-recording registry on the Hub, see
  below). A miss answers 404 (no existence leak). Feature disabled → 404.
- The Hub NEVER buffers the artifact: `NavigatorClient.fetchArtifactStream`
  returns the raw fetch `Response` and the route streams `upstream.body`
  through with the navigator's framing headers (Content-Range,
  Accept-Ranges, Content-Length, Content-Type, nosniff, no-store). Only the
  navigator's `200`/`206`/`416` answers pass through; an upstream `404` maps to
  `404`, and EVERY other upstream status (401/403/429/5xx...) cancels the
  upstream body and maps to `502` so raw navigator error bodies never leak.
  The whole-relay deadline (120 s) stays armed until the body stream settles —
  headers, stalled body and all — and a downstream Web-UI disconnect
  (`req.signal`) is forwarded to the upstream fetch. Audit is metadata only
  (`session.artifact_relay`: sessionId, artifactId, status, range, length —
  never bytes; the API access log line carries path+status only). `Range` is
  in the CORS preflight allow-headers so a cross-origin Web UI can send Range
  requests to this route.
- The navigator side of the relay is the control-API artifact route above:
  control-token auth, DTO-validated path, the ArtifactStore's
  (sessionId, exclaveId, hubBootId) binding re-checked on every get, active
  streams bounded per session (same cap as the ingress) and destroyed on
  close/revoke/teardown. The artifact relay itself still has no Web UI
  consumer — this is the secured backend contract for a future Phase 2
  UI/API client (operator-authenticated admin relay). The HITP Phase 1 live
  view (web console `/browser` + `BrowserLiveModal`) consumes the separate
  live-frame / operator-input / takeover-state endpoints, not this relay
  (see [`hitp-browser-takeover.md`](hitp-browser-takeover.md)).

### Opt-in recordVideo (.webm) and the close-time conflict

`browser_open({recordVideo: true})` (default OFF — `browser_open({})` is
unchanged) opts the session into a Playwright `recordVideo` capture:
`browser.newContext({ recordVideo: { dir, size: 640x360 } })` with a
per-session dir under the tmpfs (`NAVIGATOR_VIDEO_DIR`, default the OS temp
dir = the compose `/tmp` tmpfs overlay; the rootfs is read-only). The 640x360
cap bounds the encoded bitrate for the whole session; the hard byte bound is
enforced again at close. Hub-side cap: `MUZZLE_BROWSER_MAX_RECORDING_SESSIONS`
(default 1; 0 → `record_video_disabled`; exceeded → `rate_limited` with the
recording-cap frame message, see "Session caps" above).

ffmpeg dependency: Playwright renders the `.webm` through its pinned ffmpeg
build (`ffmpeg-<rev>/ffmpeg-*` under the browser registry dir —
`PLAYWRIGHT_BROWSERS_PATH`, else `~/.cache/ms-playwright`). The navigator image
bakes it at build time (`navigator/Dockerfile`, ~5 MB; the container has no
runtime internet route). `openSession` pre-checks the binary
(`ffmpegAvailable()`) and fails the open with `record_video_unavailable` when
it is missing — without the pre-check a missing binary throws inside a
Playwright page-attach handler, an uncaught exception that kills the whole
supervisor and every live session (observed in browser e2e before the image
bake; fixed by the image layer + the coded pre-check).

**The conflict and its resolution (documented deviation for review):**
Playwright finalizes the `.webm` only on `context.close()`, while the Phase 0
security rule wipes artifacts on close. Resolution: on `browser.close` of a
recording session the navigator (a) wipes all older artifacts, (b) suspends
the ingress session to a bounded MEDIA-ONLY window
(`EgressIngress.suspendForMediaRetention`, `NAVIGATOR_MEDIA_RETENTION_MS`
default 5 min, also bounded by the grant expiry): READY/CONNECT answer
410 revoked immediately, media GETs stay grant-authenticated; (c) after
`context.close()` reads the finalized file (size-checked against the 20 MiB
video cap, `MEDIA_MAX_VIDEO_ARTIFACT_BYTES`, inside the 25 MiB session quota),
**deletes the raw tmpfs file in every path**, and stores the bytes in RAM as
a `video/webm` artifact; the close answer carries the metadata-only descriptor
(`browser.close` → `{ok, recording?}` for `browser_direct_media_v1` clients;
metadata-only audit). MCP clients never download the recording bytes: no MCP
tool fetches artifacts, the agent's egress tunnel is stopped at `browser_close`,
and the descriptor carries metadata only — retrieval is operator/admin-only via
the Hub's authenticated Web-UI artifact relay
(`GET /api/browser/sessions/:sessionId/artifacts/:artifactId`, streaming from
the navigator control API) during the bounded post-close retention window
below. If no video materializes (close failed, over cap,
suppressed), the session is fully revoked immediately — no window. At the
window end (or any revoke/killAll/navigator restart) the ingress fully
revokes: artifacts wiped + 410 tombstone. So: raw files never outlive close;
only the RAM artifact copy has a short bounded post-close retention, wiped on
TTL/revoke/restart — never forever, never in Hub logs/audit (metadata only).

- Secret safety on video: Playwright cannot pause/mask a live recording
  retroactively, so a session that injected a password (`fill_secret`) while
  recording is marked suppressed and the whole recording is DISCARDED at
  close (fail-closed; values never reach logs/responses either way).
- MIME/quota: `video/webm` joins `MEDIA_ARTIFACT_MIME_TYPES`; per-artifact caps
  are per-MIME (images 2 MiB, video 20 MiB) inside the shared 25 MiB
  per-session RAM quota; teardown wipe covers close/expiry/revoke/killAll/
  failed capture (no orphan files: the per-session video dir is removed in
  every path — including the immediate-revoke paths, which wipe it
  unconditionally; in-flight media streams are destroyed on revoke).
- Capture hardening (review fix): the finalized file is opened once with
  `O_RDONLY|O_NOFOLLOW` (symlinks rejected), `fstat`-checked on the open
  descriptor (`isFile`, 1..20 MiB), read into a `size+1`-bounded buffer
  (growth/shrink mid-read discards), closed in `finally`, and must start with
  the EBML magic bytes (`1A 45 DF A3`) before it is stored as `video/webm`.
- Closed-recording registry hardening (review fix): TTL expiry, cap eviction
  (8 entries) and stale-boot revoke (`revokeStaleHubSessions`) each clear the
  entry's timer, cancel its :9300 streams, delete the stored artifact and
  revoke its media-only ingress session — no orphan artifact, stream or
  retention window survives any of them.

## File downloads

Navigating to an attachment response (`Content-Disposition: attachment` or a
non-renderable binary MIME) or clicking a download link no longer fails with a
generic `navigator_error` — the download is captured, stored and described:

- **Capture.** The navigator listens for Playwright's `download` event on every
  session page (Playwright 1.62 defaults `acceptDownloads` to true — the
  default is relied on and pinned by tests, no explicit flag is set).
  `page.goto()` rejecting with "Download is starting" is treated as a
  SUCCESSFUL navigation whose result carries `download` (a download firing
  while goto still resolves — meta refresh / JS on load — is attached too);
  a click that triggers a download attaches `download` to the `browser_act`
  result: the merged click pre-check detects an explicit download link
  (`<a download>`, no extra round trip) and arms an event-driven grace
  (bounded, ends early on capture or an attachment `Content-Disposition`
  response) because such a click can resolve BEFORE Playwright delivers the
  download event under load; an attachment response observed during ANY
  action additionally arms a bounded event-driven wait for the download
  event. Every other click pays nothing (the SpeedUp Phase 1 no-per-click-wait
  contract is pinned by tests). Downloads that fire asynchronously AFTER an op
  returns (e.g. a `setTimeout`-delayed JS navigation) are still ingested by
  the session-level listener and recorded in a bounded per-session ring
  buffer (last 16 descriptors, oldest overwritten), listed by
  `browser.downloads` / `browser_downloads`.
- **Error attachments (4xx/5xx, 0.9.6).** A 4xx/5xx response that carries
  `Content-Disposition: attachment` (e.g. a 404 with an empty body) is NEITHER
  a download NOR a generic `navigator_error`: the browser rejects
  `page.goto` (Firefox `NS_BINDING_ABORTED`) and no `download` event fires
  (the browser never starts a download for an error attachment). The
  navigator answers a SUCCESSFUL navigation carrying the captured
  `httpStatus` and response URL with NO `download` descriptor - nothing is
  ingested and the ring buffer stays unchanged. The 200 attachment flow
  above is unchanged (descriptor + ring buffer), and plain empty-body 4xx/5xx
  HTML pages keep resolving with `httpStatus`. Fail-closed: a captured >=400
  response WITHOUT the attachment header plus an unrecognized goto error
  still throws the generic `NavigatorError("navigation failed")` and never
  leaks page content.
- **Download directory (uid split).** Playwright's default download dir
  (`tmpdir()/playwright-artifacts-*`) is mkdtemp'ed by the DRIVER process
  (mode 0700) while the BROWSER process writes the files — under the
  container's uid split (supervisor uid 1000, browser uid 1001) the browser
  cannot write there, so the download never starts. The navigator therefore
  creates a per-session dir (`muzzle-downloads-*`, mkdtemp — no pre-planting)
  and passes it as the `downloadsPath` launch option (camoucore forwards it
  via `...passthrough` to playwright-core, which honors it), chmod'ed 01777
  BEFORE the browser launches (sticky world-writable, mirroring the /tmp
  tmpfs semantics; no /tmp scanning, no symlink following). The dir is
  removed at session teardown on every path.
- **Ingestion bounds** (`ingestDownload` in `navigator/src/sessions.ts`):
  at most 2 concurrent ingestions per session (excess is cancelled,
  `download_failed`); the stream read is bounded (30 s, `download_timeout`);
  past 20 MiB (`MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES`) the stream is destroyed
  mid-read and the download cancelled (`download_too_large`, never
  truncated); ANY stream failure (over-cap, read timeout, read error) cancels
  the Playwright download so a stalled remote response is not downloaded to
  tmpfs in the background; a non-null `download.failure()` is
  `download_failed`; the Playwright temp file is ALWAYS deleted in a
  `finally`. A teardown race guard refuses `store.put`/ring-buffer pushes for
  a session that was torn down mid-ingestion (`download_failed`), so a closed
  session's wiped ArtifactStore is never re-populated. In-flight downloads
  are cancelled and the ring buffer cleared at session close; the
  ArtifactStore's synchronous `wipeSession` destroys the bytes on
  close/revoke/expiry exactly like screenshots and recordings.
- **Storage and transport.** Bytes are stored in the same session-scoped RAM
  ArtifactStore as `application/octet-stream` with a sanitized filename
  (`sanitizeDownloadFilename`: basename only, path separators/control
  chars/quotes/semicolons/leading dots stripped, 128-char cap, fallback
  `download.bin`) inside the existing 25 MiB per-session quota
  (`artifact_quota_exceeded` on overflow). The exclave fetches them over the
  direct :9444 media path (`GET /media/artifacts/:id`, grant-authenticated,
  SPKI-pinned, sha256-verified, RFC 9110 Range supported) served with
  `Content-Type: application/octet-stream`, `X-Content-Type-Options: nosniff`
  and a `Content-Disposition: attachment` header whose value is ALWAYS plain
  ASCII (RFC 6266/5987 via `downloadContentDisposition` in
  `packages/protocol/src/egress-policy.ts`): a printable-ASCII filename rides
  the quoted-string form verbatim (`attachment; filename="report.pdf"`); any
  other name gets an ASCII-only fallback plus `filename*=UTF-8''<percent-encoded>`
  so modern clients recover the exact UTF-8 name. The header value can never
  trip `ERR_INVALID_CHAR` on `writeHead` -- the 0.9.6 bug where a non-ASCII
  (e.g. Cyrillic) download filename destroyed the media socket mid-response
  and the exclave's fetch failed with "socket hang up". The descriptor itself
  keeps the Unicode filename (UI and local paths show the real name); only
  the header value is ASCII-folded. The Hub never
  relays download bytes on the agent ops path.
- **Descriptor.** Metadata only — `{artifactId, filename, mimeType,
  byteLength, sha256, expiresAt}` — returned under `download` on
  `browser.navigate`/`browser.act` and listed by `browser.downloads`. The Hub
  passes it through ONLY to clients that advertised
  `browser_direct_media_v1`; other clients answer `download_unsupported`
  (they cannot fetch the bytes, so the op fails explicitly instead of
  silently dropping the descriptor). The exclave client caches descriptors
  per session (cleared on `browser_close`).
- **Saving.** `browser_download_save {sessionId, artifactId, destPath,
  overwrite?}` fetches the bytes over :9444 (sha256-verified) and writes them
  atomically (unique temp file in the same directory, mode 0600) to an
  absolute, `..`-free `destPath`. 0.10.4 (T26a) confines the write to one
  allowlisted **safe download root** — `MUZZLE_DOWNLOAD_DIR` when set,
  otherwise the workspace-scoped `<cwd>/muzzle-downloads` (created on
  demand, mode 0700): destinations outside the root are refused, dotfile
  components (`.ssh`, `.bashrc`, …) and the muzzle-internal names
  (`muzzle-mcp`, `muzzle-mcp.prev`, `activate.json`) are refused at the DTO
  shape level and again at the write, the muzzle data tree
  (`~/.local/share/muzzle`, `MUZZLE_RUNTIME_DIR`, `MUZZLE_DATA_DIR`) is a
  forbidden zone lexically and after realpath resolution, intermediate
  symlinks are resolved and must stay inside the root, and an executable
  destination is refused even with `overwrite: true` (a download never
  strips `+x`). Symbolic-link destinations are always refused and an
  existing destination requires `overwrite: true` — enforced atomically by
  the OS via `link(2)` (EEXIST) when overwrite is false, closing the
  check-then-act race, and via `rename(2)` (which replaces a symlink itself,
  never its target) when overwrite is true. Client-local refusal codes
  (`DOWNLOAD_SAVE_ERROR_CODES` in `clients/basic/src/api/tcp.ts`):
  `download_not_found` (unknown artifactId), `download_exists`,
  `download_save_refused`.
- **Errors.** `download_too_large`, `download_timeout`, `download_failed`,
  `artifact_quota_exceeded` pass through the Hub's structured navigator-code
  mapping with Hub-controlled catalog texts (scanned by
  `server/test/browser-error-messages.test.ts`); `download_unsupported` is
  Hub-generated at the capability gate.

## Persistent browser profiles (Phase 1)

Phase 1 of persistent sessions — **engine only, no Web UI yet**. Named
persistent browser profiles let an agent keep a site identity (cookies,
storage) across browser sessions: the agent passes an optional `profile`
name to `browser_open`, the Hub maps the name to an opaque `profileId`,
and the navigator stores the full Firefox profile on a dedicated Docker
volume. The operator runbook (volume setup, permissions, backup/
encryption, disk monitoring, troubleshooting) lives in
[navigator/README.md](../../navigator/README.md) ("Persistent browser
profiles (Phase 1) — operator guide").

### Concept and scoping

- **One credential set / site identity per profile** is the recommended
  usage — a recommendation, NOT hard-enforced: nothing stops an agent
  from filling several secrets into one profile, but mixing identities in
  one profile defeats the isolation the feature exists for.
- Profiles are **scoped per exclave**: the Hub registry keys them by
  `(exclave_id, name)` with `UNIQUE(exclave_id, name)`; max **10 per
  exclave** (`MUZZLE_BROWSER_MAX_PROFILES_PER_EXCLAVE`, default 10) —
  beyond the cap `browser_open` fails with `profile_quota_exceeded`.
- **Idle TTL 30 days** (`MUZZLE_BROWSER_PROFILE_TTL_DAYS`, default 30):
  `last_used_at` is refreshed on every open and `expires_at` derives from
  it; expired profiles are swept by the Hub's startup garbage collection.
- **Per-profile and store-wide size quotas (0.10.9)** — the navigator's
  ProfileStore enforces byte + inode caps at commit time (defaults 512 MiB /
  65536 entries per profile, 8 GiB / 1048576 entries store-wide; see
  "Profile quotas and staging reclamation" below).

### Navigator storage layout

Root: env `NAVIGATOR_PROFILES_DIR` (compose: `/var/lib/navigator/profiles`,
backed by the `navigator-profiles` named volume). When unset, every
profile open **fails closed** with `profile_storage_disabled`.

```
<root>/                        mode 0711, uid 1000 (supervisor) — the
                               entrypoint chowns the volume to uid 1000
                               while still root; the supervisor enforces
                               the 0711 mode itself as the owner at store
                               init (self-healing on every start)
  <profileId>/                 mode 0700, uid 1000 — DORMANT profile,
                               INACCESSIBLE to the browser uid (1001)
    profile/                   the Firefox user-data dir (cookies, storage)
    meta.json                  {schemaVersion:1, browserVersion, fingerprint}
  .staging/                    mode 0711, uid 1000 — traverse-only, so
                               concurrent uid-1001 browsers cannot list
                               sibling session dirs
    <sessionId>/               the LIVE session's user_data_dir, staged on the
                               SAME persistent volume (not tmpfs — avoids
                               ENOSPC and makes the commit a same-filesystem
                               atomic rename)
    .old-<profileId>           the old profile swapped out during a commit,
                               removed right after
```

- **Open**: copy `<profileId>/profile` → `.staging/<sessionId>`, validate
  `meta.json` (`schemaVersion` + `browserVersion` must match, else
  `profile_unrestorable`), then launch Camoucat with
  `persistent_context` / `user_data_dir` / `fingerprint` — the fingerprint
  is persisted in `meta.json` and **reused on every restore** (fingerprint
  continuity across sessions). On profile CREATION the store draws a full
  fpgen fingerprint object once via camoucore's own `generateFingerprint`
  (resolved through the camoucat package path — no new dependency) and
  persists that object; a partial placeholder is never passed to the
  launcher.
- **Normal `browser_close` (auto-save)**: after the context close
  **completes cleanly** (a close that threw or timed out discards the
  staging dir instead — the browser may still be writing it), strip the
  transient caches (`cache2`, `startupCache`, `thumbnails`, `safebrowsing`,
  `shader-cache`) and Firefox lockfiles (`.parentlock`, `parent.lock`,
  `lock`, `.lock`) — several are **symlinks by design** (Firefox's
  `.parentlock` on Linux), and `rmSync` never follows links, so stripping a
  planted link is safe — then walk what remains with `lstat` and **REJECT
  any symlink** (symlink-escape protection; the walk covers exactly the
  tree that persists), write `meta.json`, `chmod 0700`, then atomically
  rename (same filesystem) into `<profileId>/` — the old profile is swapped
  out via
  `.staging/.old-*` and removed. The close answer carries
  `profileSaved: true`.
- **No-save paths**: crash / taint / timeout / grant expiry / forced
  policy termination / Hub-session teardown save NOTHING — the staging dir
  is wiped unconditionally. Staging leftovers from a hard crash are wiped
  at navigator startup and by the Hub's startup garbage collection
  (`POST /admin/gc-profiles` with the live profileId list).
- **`DELETE /profiles/:id`** (Hub-driven) removes a saved profile.
- `meta.json`'s `browserVersion` comes from env `NAVIGATOR_BROWSER_VERSION`,
  exported by `docker-entrypoint.sh` from the camoucat build's
  `version.json` (e.g. `"159.0-beta.48"`). A version mismatch makes the
  profile `profile_unrestorable` — the agent must delete it with
  `browser_profile_delete` and open a fresh session (profile data is not
  migrated across browser versions).

### Hub side: registry, secret binding and revocation cascades

SQLite tables:

| table                     | columns                                                      | notes                                                                                                     |
| ------------------------- | ------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------- |
| `browser_profiles`        | `id, exclave_id, name, created_at, last_used_at, expires_at` | `UNIQUE(exclave_id, name)`; the name → opaque `profileId` mapping                                         |
| `browser_profile_secrets` | `profile_id, secret_key`                                     | **KEY NAMES ONLY, never values**; populated when `browser_fill_secret` fills into a profile-bound session |

Because a profile holds credential-derived state, credential changes
revoke it exactly like a live session:

- Editing or deleting a secret **revokes every profile that used it**:
  active sessions using the profile are force-closed **WITHOUT saving**,
  the registry rows are deleted, and the navigator profile is deleted
  best-effort.
- Unbinding an external secret does the same; deleting or editing an
  external source revokes the profiles using secrets from that source;
  exclave revoke/delete revokes all of that exclave's profiles.
- **Startup orphan GC**: at Hub startup (alongside `revoke-stale`) the Hub
  sends its live profileId list to the navigator's
  `POST /admin/gc-profiles` — the navigator sweeps staging leftovers and
  profile dirs not on the list — and sweeps expired (TTL) profiles. The
  sweep **never touches a live or in-flight session**: the navigator passes
  its active session ids and profile ids through to the store, which skips
  them when wiping `.staging` and when removing unlisted profile dirs (a
  Hub restart must not delete the profile a running session is using).

### MCP surface

- `browser_open` gains an optional `profile` name; the result adds
  `profile` + `profileStatus` (`"created"` | `"restored"`).
- `browser_close` result adds `profileSaved` (true only on the normal
  auto-save path).
- New tools: `browser_profiles_list` → `[{name, lastUsedAt, expiresAt,
  inUse}]` and `browser_profile_delete {name}` — fails with
  `profile_in_use` while a session uses the profile.
- Error codes: `profile_in_use`, `profile_unrestorable` (the message tells
  the agent to delete the profile and create a new session),
  `profile_quota_exceeded` (10 per exclave), `profile_storage_disabled`
  (the navigator has no profile volume configured),
  `profile_storage_quota_exceeded` (0.10.9: the navigator-side byte/inode
  quota at commit — distinct from the Hub-side per-exclave count cap;
  until the Hub maps it, it surfaces to the agent as a generic
  `navigator_error`).
- All new inputs (the `profile` name, list/delete args, the gc-profiles
  body) are `@muzzle/validator` DTOs per AGENTS.md; unknown keys are
  rejected.

### Operator security notes (read before enabling)

- **Profiles are stored PLAINTEXT on the navigator host volume** — no
  app-level encryption in Phase 1. The host disk **AND its backups** must
  be encrypted.
- **Byte/inode quotas are enforced at commit (0.10.9)** — per-profile and
  store-wide caps (defaults 512 MiB / 65536 entries per profile, 8 GiB /
  1048576 entries store-wide) fail the commit closed with
  `profile_storage_quota_exceeded`; nothing is silently truncated and the
  previous committed profile stays intact. Operators can still add a
  host-level filesystem quota on top.
- Profile data contains **cookies/session tokens** — treat the volume as
  sensitive as the secrets vault.
- The browser uid (1001) **cannot read dormant profiles** (0700 uid-1000
  dirs) and **cannot list `.staging` siblings** (0711 traverse-only).
- Symlink walks **reject planted links on both restore and commit**
  (`lstat` on every entry).

### Compose and env summary

- Named volume `navigator-profiles` mounted at
  `/var/lib/navigator/profiles`; navigator env `NAVIGATOR_PROFILES_DIR`
  and `NAVIGATOR_BROWSER_VERSION` (entrypoint-exported from the camoucat
  build's `version.json`); Hub env
  `MUZZLE_BROWSER_MAX_PROFILES_PER_EXCLAVE` /
  `MUZZLE_BROWSER_PROFILE_TTL_DAYS`.
- 0.10.9 quota knobs (navigator env, compose-parameterized as
  `MUZZLE_NAVIGATOR_*`): `NAVIGATOR_PROFILE_QUOTA_BYTES` (default
  536870912 = 512 MiB), `NAVIGATOR_PROFILE_QUOTA_INODES` (65536),
  `NAVIGATOR_PROFILES_QUOTA_BYTES` (8589934592 = 8 GiB),
  `NAVIGATOR_PROFILES_QUOTA_INODES` (1048576),
  `NAVIGATOR_PROFILE_STAGING_TTL_SECONDS` (3600). "0" disables the
  respective cap; a malformed value reads as the default — it never
  disables a quota.
- The entrypoint prepares the volume root (uid 1000, mode 0711) and
  `.staging` (0711) **while still root, before dropping privileges**; the
  uid split (supervisor 1000 / browser 1001), read-only rootfs, egress
  lockdown and tini reaping are unchanged.

### Profile quotas and staging reclamation (0.10.9)

The ProfileStore enforces hard byte + inode quotas at **commit time**,
before any rename of the atomic swap:

- **Per-profile caps** apply to the staged tree (after transient
  cache/lock stripping) plus the meta.json payload.
- **Store-wide caps** apply to every _other_ saved profile plus the
  committing staged tree — the replaced profile's old tree is excluded
  (the swap frees it), and the `.staging` area is excluded (other live
  sessions' in-flight trees are bounded by session concurrency × the
  per-profile cap; stale ones are reclaimed by the TTL sweep below).
- **Fail-closed, never truncating**: an over-cap commit throws
  `ProfileStoreError` code `profile_storage_quota_exceeded` with a fixed
  reason (`profile_bytes` / `profile_inodes` / `store_bytes` /
  `store_inodes`); the staging dir is left for the caller to discard and
  the previous committed profile stays byte-identical. The code is
  distinct from the Hub-side `profile_quota_exceeded` (the per-exclave
  profile _count_ cap). Until the Hub adds a mapping for it, the code
  surfaces to the agent as a generic `navigator_error` (the Hub flattens
  unknown navigator codes fail-closed).
- **Bounded, async accounting**: usage walks are iterative, `lstat`-only
  (symlinks never followed), yield to the event loop every 512 entries,
  and carry hard caps (depth 64, 1,000,000 entries). A tree that cannot
  be fully accounted fails closed (`usage_walk_capped`) instead of being
  under-counted; a raw fs error mid-walk maps to `profile_io`
  (`usage_walk_failed`).
- **Serialized commits**: the quota check + swap run under a
  promise-chain mutex, so two concurrent closes cannot both pass the
  store-wide check against the same saved bytes.
- **Disk exhaustion**: ENOSPC/EDQUOT during the commit swap rolls back
  (best-effort) and answers a clean `profile_io` with reason
  `disk_exhausted` — the previous committed profile intact.
- **Staging TTL reclamation**: orphaned staging dirs and commit temp
  entries older than `NAVIGATOR_PROFILE_STAGING_TTL_SECONDS` (default
  3600) are reclaimed opportunistically at the top of `prepare()` and
  `commit()` (top-level readdir + one lstat per entry — never a deep
  walk). Sessions the store tracks as live (prepared, not yet
  committed/discarded) are never reclaimed — age alone never deletes a
  live user-data dir — and a sweep never touches commit temp entries or
  runs crash recovery while a commit swap is in flight (a mid-swap store
  looks exactly like an interrupted commit). Startup/gc `wipeStaging`
  keeps its exact previous contract (caller-provided active list).

### Browser session isolation (0.10.9)

The uid-split wrapper (`navigator/browser-launcher.sh`) has two modes;
the wrapper's header comment is the authoritative enforced/residual
statement.

- **Default mode** (`NAVIGATOR_BROWSER_PER_SESSION_UID=0`, compose
  default `MUZZLE_NAVIGATOR_PER_SESSION_UID=0`): the browser child keeps
  the shared uid 1001, but the profile-dir grant is now **group-scoped**:
  the wrapper chgrps the supervisor-owned profile tree to the drop gid
  and chmods `g+rwX,o-rwx` — the old world-bits `chmod -R o+rwX` is gone
  in both modes, and the top-dir grant fails closed (the launcher refuses
  to start rather than falling back to world bits). **Not enforced:
  sibling-session isolation.** All browser children share uid 1001, and
  POSIX owner-bit precedence plus same-uid `/proc/<pid>/fd`, ptrace and
  `process_vm_readv` access mean no directory mode can isolate two
  same-uid processes. Per-session _groups_ alone would not change this
  (owner bits apply to every process with the owner uid regardless of
  group) — which is why the real fix is per-session uids.
- **Per-session-uid mode** (`NAVIGATOR_BROWSER_PER_SESSION_UID=1`,
  opt-in): the wrapper derives a unique uid+gid per session from the
  profile dir path (cksum hash into the 20000..1019999 pool, avoiding all
  system uids), chgrps the tree to that gid, and drops the child to that
  uid/gid. Browser-created files are owned by the session uid (Firefox
  umask 077 → 0600/0700), so a sibling session is denied at the top-dir
  gate, by owner-bit mismatch, and by the kernel's same-uid checks on
  `/proc/<pid>/fd` and ptrace. **This is real sibling isolation**, proven
  by the root-gated functional test in
  `navigator/src/browser-launcher.test.ts` (run with `sudo bun test`),
  which recreates the exact production cap set (supervisor uid 1000 with
  ambient CAP_SETUID/CAP_SETGID/CAP_DAC_OVERRIDE) and asserts a sibling
  uid is denied read/list/write on another session's profile dir while
  the supervisor retains full access for commit/cleanup. The mechanism
  needs no new compose capabilities — only the CAP_SETUID/CAP_SETGID the
  supervisor already holds (the chgrp uses the owner + group-membership
  rule via a `setpriv --groups` helper; no CAP_CHOWN).
- **Residuals, honestly stated**: (1) uid-pool collisions — two
  concurrent sessions whose profile paths hash to the same pool id share
  a uid (~1e-6 per pair; deterministic per path); (2) the mode is opt-in
  and was **not e2e-validated against the pinned camoucat/Firefox build**
  in the 0.10.9 batch environment (no Docker available) — Firefox running
  as a uid with no /etc/passwd entry and the browser-home writes are the
  known unknowns; the entrypoint opens `/home/browser` mode 1777 sticky
  in this mode (mirroring the per-session downloads-dir pattern) so
  dynamic session uids can write HOME state — validate with the browser
  e2e suite before enabling in production; (3) **X11**: Xvfb still runs
  with `-ac` (access control disabled) — the flag is hardcoded in the
  upstream camoucore `virtdisplay.js` `xvfbArgs` and cannot be removed
  without patching the pinned dependency, so any local process (any
  session uid) can connect to any session's X display socket in
  `/tmp/.X11-unix`. Mitigations that do hold: `-nolisten tcp` (unix
  socket only), one display per session, loopback-only container, and the
  entrypoint's OUTPUT default-drop. xauth-based isolation is moot while
  `-ac` is compiled in; replacing it is an upstream camoucore change.

## Egress identity: per-session locale/timezone (0.9.18)

With `geoip: false` and no explicit `locale`/`config.timezone`, camoucore
hardcodes `intl.locale.requested = "en-US"` and the browser inherits the
container `TZ` (unset → UTC) — regardless of the region the exclave
actually dials from. 0.9.18 closes that gap: the **exclave** (the only
party that really dials targets, through its policy dialer) resolves its
own egress region in a background worker and attaches the resolved
identity to every `browser.open`; the Hub and the navigator re-validate
and forward it per session; Camoucat launches with
`geoip: false, locale, config: { timezone }`.

### The exclave worker (`clients/basic/src/egress/egress-identity.ts`)

- **Zero-config, in-memory only**: no env knobs, no Hub DB columns, no
  disk cache. The endpoint list and the country→locale table are built-in
  constants; a process restart is a cold start by design (muzzle-mcp is
  spawned on demand — the first `browser_open` of each process either
  waits the bounded probe or falls back with a warning; accepted
  trade-off).
- **Starts inside `getState()`** (after the `--version` / `--self-check` /
  `--sudo-gate` early exits, before the stdin read loop), so the initial
  probe overlaps the MCP `initialize` and the tunnel handshake. Stops on
  stdin EOF and inside `tryActivate()` before the self-update `execve`
  (clear timer + destroy the in-flight probe socket WITH an explicit
  error, so the in-flight dial/TLS/HTTP stage settles on the resulting
  error/close events immediately instead of hanging until its stage
  timer; no probe starts after stop). All timers `.unref()`'d.
- **Probe path** (every outbound byte passes the egress gate): the
  `dialTarget` policy dialer with worker-owned `{ allowedPorts: [443] }`
  and a per-attempt dial-timeout override (~1.5 s, not the 10 s default)
  returns a raw TCP socket to a validated public IP; the worker upgrades
  it with `tls.connect({ socket, servername: host, rejectUnauthorized:
  true })` (SNI + WebPKI hostname verification against the endpoint
  HOSTNAME, never the dialed IP), then issues a bounded HTTP/1.1 `GET`
  via `http.request({ createConnection })` (the artifact-fetch pattern):
  **no redirect following** (any non-200 fails the attempt), content-type
  must be JSON, hard body cap 64 KiB. The geo-JSON answer is parsed
  through the shared `@muzzle/protocol` `EgressGeoJsonDto`
  (`ip` + `timezone` + `country_code`; untrusted third-party input,
  never typeof checks).
- **Endpoints**: 2–3 fixed built-in HTTPS geo-JSON endpoints
  (`ipapi.co/json/`, `get.geojs.io/v1/ip/geo.json`, `api.ip.sb/geoip`),
  tried in order as failover inside ONE absolute deadline: **total probe
  budget 4 s < the 5 s `browser_open` wait bound**. The remaining budget
  is recomputed before EVERY stage (dial, TLS handshake, HTTP read), so
  slow stages cannot compound past the deadline; a stage that finds the
  budget exhausted fails immediately.
- **Resolution**: `country_code` → primary BCP-47 locale via a curated
  built-in table (deliberately approximate for multilingual countries —
  CH/BE/CA/IN have no single "correct" locale); the IANA timezone comes
  from the geo answer directly. A country absent from the table yields
  NO locale (the timezone still applies) — the worker never guesses and
  **never falls back to the host `LANG`/`TZ`** (that would reintroduce
  the host-identity leak this feature removes).
- **State machine**: `resolving` / `ready` / `failed` (`failed` = no
  value has EVER been resolved). A scheduled refresh failure **never
  downgrades a ready cache** — the last-known value keeps being served.
  The network probe runs on every refresh tick (30–60 min base + jitter;
  failures back off exponentially — first retry after 1 min, doubling per
  consecutive failure, with base + jitter together capped at 30 min) so an
  egress IP change is detectable; "IP unchanged" skips
  only the country→locale re-map. IPv4-mapped IPv6 (`::ffff:a.b.c.d`)
  is normalized before the comparison.
- **Privacy**: the raw public IP is never logged, never returned to
  callers and never leaves the exclave process — only the derived
  locale/timezone do. Probe failures are logged by fixed machine-readable
  CLASS only (`ProbeError.kind`): stack/TLS/HTTP error texts and
  validator issue messages can echo peer-controlled content (and dialer
  errors name IPs), so none of that reaches the log. (Weighed and
  accepted: the exclave reveals its IP to the probe endpoint at every
  process start and every refresh, even when no browser session is ever
  opened.)

### Hybrid `browser_open` (`clients/basic/src/api/tcp.ts`)

- `ready` cache → the values ride the op params immediately, zero wait;
  a background refresh (successful or failed) never blocks the open and
  never drops the last-known value (it applies to the NEXT sessions).
- In-flight probe with no ready value → all concurrent opens await the
  ONE shared single-flight promise, each with its own bounded timeout
  (**5 s**) and its own `AbortSignal` (forwarded from
  `Tool.execute`); a caller timeout/abort never cancels the shared probe,
  and a late completion warms the cache so the NEXT open uses the values
  without a warning. The open path **never starts a new probe**.
- `failed` / timeout / backoff (no in-flight probe) → the session opens
  **WITHOUT** `egressLocale`/`egressTimezone` (Camoucat's en-US/UTC
  defaults apply — the fields are deliberately NOT sent as explicit
  defaults, so a profile created during an outage does not freeze them)
  and the result carries
  `egressIdentityWarning: { code: "egress_identity_unavailable",
  locale: "en-US", timezone: "UTC", message }` — **suppressed when
  `profileStatus === "restored"`** (a restored profile launches with its
  own frozen identity, not the live fallback). No raw IP, no secrets.

### Wire path and validation

`egressLocale`/`egressTimezone` (exclave → Hub op params, attached in
`TcpApi.browserOpen` when building opParams — NOT via the agent-facing
input DTO) → Hub `OpenParamsDto` (STRICT, Hub-local fields) →
`BrowserService.open` opts → `navigator.openSession` as
`locale`/`timezone` (`NavigatorSessionOpen`) → navigator `OpenSessionDto`
(STRICT) → Camoucat launch options. The shared BCP-47 regex +
`Intl.DateTimeFormat` IANA check + length caps (35/64) live in
`@muzzle/protocol/src/browser-dto.ts` and are reused at every hop and in
the profile meta, so a malformed value is rejected as
`bad_request`/422 at the boundary — never surfacing as a camoucore
`launch_failed`. The agent-facing `browser_open` MCP schema is
**unchanged** (`additionalProperties: false`, exactly `recordVideo` /
`profile` / `autoScreenshot`); the egress fields are exclave
infrastructure assertions, not agent choices. `ops_log.params` records
the two values (coarse, non-secret — consistent with the already-logged
`url`; accepted deliberately).

### Persistent profiles

Resolved values are frozen **additively** into `meta.json`
(`locale`/`timezone`, no `schemaVersion` bump — old meta files without
the fields still restore) at create/commit; the session carries its
EFFECTIVE values so every subsequent commit re-writes them (a repeat
close never erases them). Restore precedence: stored values **win** over
the incoming per-open ones (a restored profile keeps one coherent
identity — frozen UA/screen must not flap with a changed egress region).
A profile created during a fallback stores no fields and adopts the live
values on its next restore, freezing them at that commit; an old
pre-0.9.18 profile behaves the same. Ephemeral sessions always use the
live values.

### Known limitations (accepted)

- Mid-session IP changes cannot be applied (Camoucat reads prefs at
  launch); two sessions opened across a worker refresh may carry
  different identities.
- The probe measures the same host/source-address selection as browser
  CONNECTs, but per-destination variance remains (IPv6 vs IPv4 answers,
  NAT/CDN steering) — best-effort, not exact.
- The country→locale table is inherently lossy for multilingual
  countries and wrong for expats/VPN/datacenter IPs; unmapped countries
  get no locale.
- Cold start: every muzzle-mcp process start re-probes (no disk cache),
  so the first `browser_open` of a process may wait up to 5 s or fall
  back with the warning.

## Follow-ups (explicitly NOT in this change)

- Capability-gated MCP `tools/list` (tools are statically listed; calls are
  fail-closed at the API layer).
- Aggregated audit of `browser.act`/`browser.snapshot` (per-call
  metadata-only fact rows are recorded since 0.9.7; aggregation across
  calls remains out of scope).
- Full `deadlineMs` cancellation propagation from client to Hub to navigator.
- Grant renew/refresh flow for sessions longer than the grant TTL.
- Full proxy/UDP/WebRTC/SOCKS5/MASQUE support.
- Automated MFA/CAPTCHA solving (the HITP Phase 1 operator live view +
  exclusive human takeover shipped — see
  [`hitp-browser-takeover.md`](hitp-browser-takeover.md) — but no automated
  solver).
- App-level encryption of the persistent profile volume (Phase 1 stores
  profiles plaintext — the host disk and its backups must be encrypted;
  see "Persistent browser profiles (Phase 1)").
- Popup/OAuth tab handling.
- Re-run the finalist transport comparison over a real internet path (RTT/
  loss) before locking pool sizing — see the ADR.

## Operational notes

- The navigator image needs the Firefox runtime libraries and `xvfb`
  (installed in `navigator/Dockerfile`) and `iptables` (the base image has
  none of them).
- **The browser launches headed on a per-session virtual display**
  (`headless: "virtual"` in `navigator/src/sessions.ts`): the Camoucat
  launcher (camoucore `virtdisplay.js`) starts one Xvfb per session INSIDE
  the supervisor process (uid 1000 — not via the uid-split wrapper), found
  via `which Xvfb` and spawned under `setpriv --pdeathsig TERM` with the
  display number picked atomically (`-displayfd`; concurrent sessions get
  distinct displays). The launcher itself sets `DISPLAY`/`GDK_BACKEND` in
  the scrubbed child env, so the `buildBrowserEnv()` allowlist has no
  `DISPLAY` entry. The browser uid (1001) connects over the
  `/tmp/.X11-unix` socket (Xvfb runs `-ac -nolisten tcp`; the entrypoint
  pre-creates the dir mode 1777). **0.10.9 residual, stated honestly**:
  `-ac` (X access control disabled) is hardcoded in the upstream camoucore
  `virtdisplay.js` `xvfbArgs` and cannot be removed without patching the
  pinned dependency, so any local process can connect to any session's
  display socket; xauth-based isolation is moot while `-ac` is compiled
  in. Mitigations that hold: `-nolisten tcp`, one display per session,
  loopback-only container, the entrypoint OUTPUT default-drop. See
  "Browser session isolation (0.10.9)" above. Teardown is the launcher's own:
  `browser.close()` is wrapped to kill Xvfb and unlink its lock/socket, a
  `disconnected` listener covers unexpected browser death, and `pdeathsig`
  kills Xvfb if the supervisor dies — every navigator close path goes
  through `browser.close()`. Verified in a container smoke: Xvfb runs as
  uid 1000 with zero effective/permitted/ambient capabilities (the X
  server self-drops them at startup; the dormant inheritable set cannot be
  activated by child execs — verified) and NoNewPrivs=1; snapshot,
  screenshot (full identity-window size — the default `1x1x24` X screen
  does not constrain rendering; `CAMOUCAT_VIRTUAL_DISPLAY_SIZE` overrides
  it), the loopback-proxy policy path, per-session cleanup (processes +
  lock/socket files) and concurrent-session display allocation all
  verified. Cost: one extra process per session (~30-60 MB RSS Xvfb).
- **COOP disabled on every launch** (`disable_coop: true` in
  `navigator/src/sessions.ts`): camoucore sets the Firefox pref
  `browser.tabs.remote.useCrossOriginOpenerPolicy=false`, so cross-origin
  iframes (OOPIFs) are not isolated into a separate process group and
  synthetic mouse clicks dispatched into them — the Cloudflare Turnstile
  checkbox on rutracker.org — actually register (Camoucat issue #150;
  ticket `bafyreihrlhmorda3xygnzgdpsgmtzyuv2xewobvrp62z6mhjoheqfjkt74`;
  verified end-to-end: click_at at the checkbox center + navigate to
  login.php cleared the challenge). Fingerprint trade-off: camoucore warns
  that disabling COOP can potentially be detected by sophisticated WAFs —
  a deliberate, required trade-off, unconditional (no env knob); the leak
  warning is suppressed by the already-set `i_know_what_im_doing: true`.
- The launcher writes a fontconfig runtime conf into the cache dir at every
  launch (hash varies with the container's font set) — the cache mount is
  read-only (:ro, kernel-enforced EROFS), so the compose file overlays a
  writable tmpfs on `/home/bun/.cache/camoucat/fontconfig` and `/tmp`.
  Without it, launches fail intermittently with EROFS.
- Firefox bypasses HTTP proxies for localhost hostnames — the target uses
  `login.poc.test`, resolved only on the exclave side (`extra_hosts`).
- Camoucat `geoip` must be explicit (`false`); auto-geoip CONNECTs to
  third-party ip-echo services through the session's egress path without the
  agent asking for it.
- The ingress SPKI pin is computed from the served certificate
  (`openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER | openssl
  dgst -sha256 -binary | openssl base64`, prefixed `sha256/`) and must be
  recomputed whenever the ingress key changes.
