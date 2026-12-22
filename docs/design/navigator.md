# Navigator: Camoucat browser in a separate Hub-side container

Named after Netscape Navigator, the browser that put the web on the desktop.

Ticket `bafyreidgqeofsc7w2jhe5ttbykb4xfzcrhpkdqfbcyy6mikb6hm5usqbpm` — branch
`navigator`. **Experimental browser runtime entering production pilot** — the
architecture is proven end-to-end; remaining limitations are listed below.

## What this proves

A separate `navigator` container runs the Camoucat browser (anti-detect
Firefox via the official npm launcher, driven directly under Bun — no Python
sidecar, no Node child) behind a per-session HTTP CONNECT proxy, controlled by
the Hub over a narrow authenticated control API. The agent reaches it only
through the existing agent→Hub ops contour (`browser.*` ops on the exclave
mTLS TCP wire plane). The egress path is real and verified end-to-end:

```
agent --MCP/ops--> exclave --mTLS TCP (muzzle-tcp-v2)--> Hub
                                                              │ browser.* ops
                                                              ▼
agent-side session bound to (exclaveId, hubSessionId)   Hub in-process gateway
                                                              │ per-session CONNECT proxy (navigator_net)
navigator (navigator_net, internal, NO default route) ──CONNECT──► │
                                                              │ mTLS mux channel, one per (exclaveId, sessionId)
                                                     connector (channel_net + target_net)
                                                              │ TCP dial
                                                              ▼
                                                     target HTTPS site (target_net)
```

- The target observes the **connector's** IP (172.30.0.11), never the navigator's
  or Hub's — verified in target logs.
- The connector only ever sees `CONNECT host:port` plus **TLS ciphertext**
  (first bytes `1603…`, verified with DEBUG_HEX logging).
- The navigator has **no default route** (internal network), cannot reach the
  target or the internet directly, and blocks **all UDP egress**
  (iptables/ip6tables OUTPUT REJECT, verified) — complementing
  `block_webrtc: true` in the launcher.
- HTTPS/443 only; domain allowlist enforced on the gateway, re-checked on the
  connector, and pre-checked Hub-side on every navigate. No open proxy
  (non-CONNECT → 405, disallowed host → 403, no channel → 502).

## Layout (real project structure)

```
navigator/                       @muzzle/navigator workspace package (root
                                bun install covers it; its image installs ONLY
                                this workspace via `bun install --filter`, so
                                camoucat/playwright never enter the Hub image)
  Dockerfile                    oven/bun:1.4.5 + iptables + Firefox runtime libs
  docker-entrypoint.sh          UDP egress REJECT (verified), then exec
  src/{main,control-api,sessions,dto}.ts
server/Dockerfile               the Hub image (multi-stage web + runtime build,
                                context = repo root, filtered workspace installs)
clients/egress-connector/       @muzzle/connector workspace package: the
                                exclave-host connector (lease-directory poller,
                                per-session mTLS channels)
packages/egress/                @muzzle/egress workspace package: the shared
                                gateway<->connector mux wire (frames, MuxChannel,
                                hostAllowed) used by BOTH the Hub gateway and
                                the connector
server/src/features/browser/    Hub side: gateway (in-process), service, navigator
                                client, fill policy, ops handler + audit policy
docker-compose.yml              owns the optional navigator service
                                (profile "browser") + the internal navigator_net;
                                the browser feature stays disabled by default
e2e/browser.e2e.ts              the compose e2e suite (50 checks)
e2e/browser/                    suite helpers (stack.ts, wire.ts), the test-only
                                HTTPS login target, cert generator, test image
                                Dockerfile and the compose overlay
docs/design/navigator.md          this document
```

Compose split: the root `docker-compose.yml` owns the production Hub service
and the optional `navigator` service (profile `browser`, internal
`navigator_net`, no published ports, cache/fpgen mounts, NET_ADMIN + UDP-block
entrypoint). The test-only pieces — egress connector, HTTPS login target, and
the `channel_net`/`target_net` networks — live in the e2e overlay
`e2e/browser/compose.override.yml`, which the suite combines with the root
file. The navigator definition exists in exactly one place (the root compose).

## Reproduce

Prerequisites: Docker + compose, Bun 1.4.5, openssl, and the host Camoucat
cache at `~/.cache/camoucat` (pinned build `v159.0-beta.48`, ~2.5 GB — mounted
read-only into the navigator; override with `CAMOUCAT_CACHE_DIR`).

```bash
cd <repo root>
export PATH="$HOME/.bun/bin:$PATH"
bun install --frozen-lockfile                  # all 13 workspaces, incl. the navigator (camoucat@0.5.12, playwright-core@1.62.0)

bun run test:e2e:browser                        # prep state, compose up --build, 50 checks, teardown
```

Image dependency isolation: every Dockerfile copies all workspace manifests but
installs with `bun install --frozen-lockfile --production --filter <workspace>`
(Bun 1.4.5), so each image links only its own workspaces — camoucat/playwright
land only in the navigator image (`--filter @muzzle/navigator`), never in the
Hub (`server/Dockerfile`: `--filter @muzzle/web` web stage;
`--filter @muzzle/server --filter @muzzle/exclave --filter @muzzle/execd`
runtime) or the e2e connector/target image (`--filter @muzzle/connector
--filter @muzzle/e2e`).

Notes:

- Host ports default to 18081/18443 (`MUZZLE_HTTP_PORT` / `MUZZLE_TCP_PORT`)
  so a local dev Hub can keep 8081/8443.
- The suite pre-provisions the fpgen model into `e2e/.browser-state/fpgen` via
  a throwaway host-side launch (the navigator has no internet route), generates
  certs, mints a mock exclave through the Hub build API (`MUZZLE_BUILD_MOCK=1`),
  generates the connector cert (CN = exclave id), creates the `poc-login`
  secret, then drives the real exclave mTLS wire protocol.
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
         MUZZLE_HTTP_PORT=18081 MUZZLE_TCP_PORT=18443 \
         CAMOUCAT_FPGEN_DIR=$PWD/e2e/.browser-state/fpgen
  bash e2e/browser/certs/gen-certs.sh e2e/.browser-state/certs
  docker compose -f docker-compose.yml -f e2e/browser/compose.override.yml \
    --profile browser up -d --build
  ```

## Versions (proven)

| component              | version                                                   |
| ---------------------- | --------------------------------------------------------- |
| Bun                    | 1.4.5 (repo engine pin; navigator image `oven/bun:1.4.5`) |
| camoucat (npm)         | 0.5.12 → camoucore 0.8.3, fpgen-js 1.3.0                  |
| playwright-core (peer) | 1.62.0 (`<1.63` hard pin)                                 |
| browser pin            | `v159.0-beta.48` (`daijro/camoucat`, "Official")          |
| Docker / compose       | 29.10.2 / v5.8.1 (verification host)                      |

## Configuration (Hub env, all fail-closed)

| env                                                          | default           | meaning                                                                |
| ------------------------------------------------------------ | ----------------- | ---------------------------------------------------------------------- |
| `MUZZLE_BROWSER_ENABLED`                                     | false             | master switch; disabled ⇒ no `browser.*` capability is advertised      |
| `MUZZLE_NAVIGATOR_URL` / `..._TOKEN`                         | —                 | navigator control API base URL + shared secret (required when enabled) |
| `MUZZLE_NAVIGATOR_CA_CERT`                                   | —                 | P1-20: CA cert path for the HTTPS control channel (Hub pins the CA)    |
| `MUZZLE_BROWSER_ALLOWLIST`                                   | empty (deny all)  | CSV domains/wildcards enforced on gateway + connector + Hub navigate   |
| `MUZZLE_BROWSER_OPT_IN_SECRETS`                              | empty (none)      | CSV secret keys allowed for `browser.fill_secret`                      |
| `MUZZLE_BROWSER_LEASE_DIR`                                   | —                 | directory of per-exclave connector lease files                         |
| `MUZZLE_BROWSER_CHANNEL_CERTS_DIR` / `..._BIND` / `..._PORT` | — / 127.0.0.1 / 0 | mTLS egress channel listener (certs: `gateway.key/.crt`, `ca.crt`)     |
| `MUZZLE_BROWSER_PROXY_BIND` / `..._ADVERTISE_HOST`           | 127.0.0.1         | per-session CONNECT proxy bind + the host the navigator uses           |
| `MUZZLE_BROWSER_SESSION_IDLE_MS` / `..._HEALTH_MS`           | 600000 / 15000    | idle TTL; navigator health interval (probes capped at 5 s)             |
| `MUZZLE_BROWSER_MAX_SESSIONS`                                | 16                | global cap on concurrent browser sessions (rate_limited beyond)        |
| `MUZZLE_BROWSER_MAX_SESSIONS_PER_EXCLAVE`                    | 4                 | per-exclave cap on concurrent browser sessions                         |
| `MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS`                         | false             | **Test-only** knob for self-signed test targets                        |

## Security hardening (PR #37 review findings)

- **TOCTOU host policy** (fill_secret): the Hub fetches the live page URL from
  the navigator at fill time — the cached `currentHost` is never trusted.
  HTTPS/443 + allowlist + secret `allowed_domains` are re-checked against the
  live host before any secret material is resolved. The navigator independently
  re-checks the live URL host immediately before filling.
- **Password target type**: the navigator verifies the target element is
  `<input type="password">` before filling a password field, and rejects
  password inputs for username fills.
- **Field minimization**: targeted fills (`ref`+`field` or just `field`) send
  only that field's value to the navigator, never both username+password.
- **`parseAllowedDomains` fail-closed**: corrupt JSON/non-array/invalid entries
  deny (`not_allowed`); only empty/`[]`/whitespace means unconfigured.
- **CSPRNG session tokens**: gateway session tokens use `crypto.randomBytes(32)`
  (hex) and are compared with `timingSafeEqual` — no `Math.random()`/`Date.now()`.
- **No hardcoded compose token**: `MUZZLE_NAVIGATOR_TOKEN` has no default; the
  navigator refuses to start with an empty token.
- **Navigator privilege drop**: the entrypoint exits non-zero if the UDP egress
  block cannot be applied/verified, then drops root via `setpriv` to the
  `bun` user (uid 1000) with all capabilities removed
  (`--inh-caps=-all --bounding-set=-all --no-new-privs`) before starting the
  browser. After the drop, CapEff/CapPrm/CapInh/CapAmb are all 0 and
  NoNewPrivs is 1.
- **Session caps**: configurable global (`MUZZLE_BROWSER_MAX_SESSIONS`,
  default 16) and per-exclave (`..._PER_EXCLAVE`, default 4) limits; beyond
  the cap, `browser.open` fails with `rate_limited`.
- **Stale lease cleanup**: the Hub removes all lease files on startup (the
  registry is in-memory; any on-disk file is from a previous lifetime).
- **`markTerminated` best-effort close**: when a session is marked terminated,
  the Hub best-effort closes the navigator context so cookies do not outlive
  termination.
- **Duplicate openSession race guard**: the navigator tracks in-flight opens
  per sessionId; a concurrent duplicate is refused instead of leaking a browser.
- **Connector DNS rebinding/SSRF protection**: the connector resolves the
  target hostname and denies loopback/link-local/RFC1918/ULA/multicast/
  unspecified/private ranges (IPv4+IPv6) by default, then dials the validated
  IP. `ALLOW_PRIVATE_TARGETS=1` is a test-only opt-in (used by the e2e overlay).
- **Lease file path traversal fix**: `LeaseFileDto.exclaveId` requires
  `^[A-Za-z0-9._-]{1,64}$` — no `/` or `..` in cert file name components.
- **Configurable TLS servername**: `GW_SERVERNAME` env (default `localhost`)
  for the connector's gateway mTLS channel.
- **Client timeout alignment**: browser ops use a 35 s client deadline
  (screenshot 60 s) instead of the flat 10 s default.
- **Capability check fail-closed**: `TcpApi` requires the method to be IN the
  advertised capabilities list — an empty list denies every call.
- **MuxChannel drain listener leak fix**: `onDrain` uses `once` semantics.
- **Content-Length byte accuracy**: gateway HTTP error responses use
  `Buffer.byteLength` for multi-byte safety.
- **Per-session CONNECT proxy auth** (P1-20): the gateway generates random
  per-session Basic auth credentials at `registerSession` time and embeds
  them in the proxy URL passed to the navigator
  (`http://user:pass@host:port`). The browser presents
  `Proxy-Authorization` on every CONNECT; unauthenticated CONNECT is
  rejected with 407. The proxy port alone is not a credential.
- **HTTPS control channel** (P1-20): the navigator control API serves TLS
  when `NAVIGATOR_TLS_KEY`/`NAVIGATOR_TLS_CERT` are set (production MUST set
  them). The Hub pins the CA via `MUZZLE_NAVIGATOR_CA_CERT`. Plaintext HTTP
  to the TLS port is rejected at the handshake layer. The Bearer token
  remains as a second auth factor.
- **Container hardening** (P0-13): `shm_size: 1gb` (Firefox breaks with the
  64m default), `mem_limit: 4g`, `pids_limit: 512` on the navigator service.
  The entrypoint drops all capabilities via setpriv
  (`--inh-caps=-all --bounding-set=-all --no-new-privs`).
- **Read-only cache/fpgen mounts** (P0-2): the Camoucat cache and fpgen
  model are mounted `:ro` (kernel-enforced EROFS). Writable runtime paths
  (fontconfig cache, temp profiles) are provided via tmpfs overlays owned
  by uid 1000.
- **Bounded timeouts** (P1-19): Camoucat launch (120s), aria snapshot (30s),
  screenshot (60s per attempt), navigate (30s), and the gateway HELLO
  handshake (10s) all have bounded timeouts. Maximum snapshot size is 1 MiB.
  `killAll` cancels in-flight opens. The control API enforces the 1 MiB body
  limit while streaming, not after buffering.

## Agent-facing ops (action-only)

`browser.open` → `{sessionId}` · `browser.navigate {sessionId, url}` ·
`browser.snapshot {sessionId}` → aria snapshot with `eN` refs ·
`browser.act {sessionId, action: click|fill|type|press, ref, text?, key?}` ·
`browser.fill_secret {sessionId, secretKey, ref?, field?}` ·
`browser.screenshot {sessionId}` · `browser.close {sessionId}`.

No raw cookies, CDP, evaluate, network interception, `file://`, or arbitrary
browser commands exist anywhere on the path. Sessions bind to
`(exclaveId, hubSessionId)`; a mismatch answers `session_not_found`.

`browser.fill_secret`: the secret is addressed by key
only. **TOCTOU protection**: the Hub does NOT trust the cached `currentHost` —
at fill time it fetches the LIVE page URL from the navigator (new `url`
control route), requires HTTPS/443, and validates the live host against the
allowlist AND the secret's `allowed_domains` before resolving any secret
material. The expected live host is passed to the navigator, which
independently re-checks `new URL(page.url())` immediately before filling and
fails closed on mismatch/non-HTTPS/unparseable. The Hub checks, in order and
before any provider is touched: the opt-in
list, the live session host against the allowlist, the secret's own
`allowed_domains` (corrupt JSON denies — fail-closed, never allow-all), login
secret type, and TOTP/MFA absence (session binding is
enforced by the ops layer first). It then resolves **only** username/password —
from the local vault for local secrets, or through the external provider
(`ProviderRegistry` + reveal single-flight, the same port `secrets.get` uses)
for provider-bound secrets such as Vaultwarden. **Field minimization**: when
`ref`+`field` (or just `field`) targets a single field, the Hub sends ONLY that
field's value to the navigator — never both. The navigator verifies the target
element type immediately before filling: password values go only into
`<input type="password">`, username values never into password inputs.
Browser mode never grants or consumes the plain/inject/rest
policy modes to resolve external values. External binding/source/provider
states fail closed onto the shared op error vocabulary (`not_found`,
`secret_pending`, `upstream_unavailable/auth/timeout/rate_limited`,
`rate_limited` for inflight overflow); error messages never carry secret
values or raw provider payloads. The navigator
fills login forms generically by `autocomplete`/`type` attributes (or a
specific snapshot `ref` + `field`). Values never appear in responses,
snapshots, ops_log, audit rows, or logs; TOTP/MFA material (local `totp` field
or external presence) fails as `human_required`.

## MCP tools (clients/basic)

MCP agents call the same seven ops through tools in `clients/basic/src/tools/browser.ts`,
registered in the exclave client's static tool catalog. Each tool wraps exactly
one op over the same mTLS ops plane — there is no side channel to the navigator:

| Tool                  | Args                                     | Returns                          |
| --------------------- | ---------------------------------------- | -------------------------------- |
| `browser_open`        | `{}`                                     | `{sessionId}`                    |
| `browser_navigate`    | `{sessionId, url}`                       | `{url, title}`                   |
| `browser_snapshot`    | `{sessionId}`                            | `{snapshot}` (aria, `eN` refs)   |
| `browser_act`         | `{sessionId, action, ref?, text?, key?}` | `{ok}`                           |
| `browser_fill_secret` | `{sessionId, secretKey, ref?, field?}`   | `{filled: [field names]}`        |
| `browser_screenshot`  | `{sessionId}`                            | MCP `image` content block (JPEG) |
| `browser_close`       | `{sessionId}`                            | `{ok: true}`                     |

- **Listing is static, calls are fail-closed.** The tools always appear in
  `tools/list` (same pattern as the secrets tools). A Hub that did not
  advertise the `browser.*` capabilities rejects the call locally before any
  round-trip; a disabled feature answers `browser_disabled`. There is no
  capability-negotiated listing because the MCP handler answers `tools/list`
  before the tunnel handshake completes.
- **Input validation** uses `@muzzle/validator` DTOs (AGENTS.md) mirroring the
  Hub's op param DTOs: sessionId shape, https-only URL, action enum
  (`click|fill|type|press`), ref shape (`eN`), secretKey shape, field enum
  (`username|password`). Bad input returns a tool error and never reaches the
  Hub. Companion-field rules (click needs ref; fill/type need ref+text; press
  needs ref+key; ref needs field) are enforced client-side identically to the
  Hub.
- **Errors** preserve the Hub's codes verbatim in the tool error message
  (`browser_disabled`, `session_not_found`, `session_terminated`, `not_allowed`,
  `secret_not_opted_in`, `secret_unsupported`, `secret_pending`, `not_found`,
  `human_required`, `upstream_unavailable/auth/timeout/rate_limited`,
  `rate_limited`, `navigator_error`, `bad_request`). No secret values or
  provider payloads appear in any error.
- **Screenshots** return a native MCP `image` content block (not JSON text).
  The navigator compresses adaptively — JPEG quality ladder (80→60→40→20) then
  viewport downscale — until the base64 result fits the ops frame budget
  (~96 KiB base64 target). If even the minimum quality cannot fit, the Hub
  answers `screenshot_too_large`. The client allows a 60 s deadline for the
  transfer. Tools opt into native content by returning `{ $mcpContent: [...] }`
  from `execute()`; all other tools keep their JSON text results unchanged.
- **No tools exist** for cookies, storage, CDP, evaluate, network interception,
  `file://`, arbitrary selectors, or downloads — the action-only whitelist is
  the entire surface. `browser_fill_secret` returns field names only, never
  values; descriptions warn the agent to close sessions and that MFA/CAPTCHA
  returns `human_required`.

## Verification

- Compose e2e suite: `bun run test:e2e:browser` — 50 checks covering the full
  login flow via the ops wire path, allowlist enforcement (direct + redirect),
  target-sees-connector-IP proof, TLS-ciphertext proof, navigator isolation (no
  default route, no direct target/internet, UDP REJECT), control-channel auth
  (401/200), lifecycle (temp profile cleaned, lease removed, new context has
  no cookie, navigator crash → `session_terminated`), and leak forensics (no
  password/cookie in any op response, snapshot, or service log).
- Hub-side unit/integration tests (no docker):
  `bun test server/test/browser-gateway.test.ts server/test/browser-ops.test.ts server/test/browser-fill.test.ts`
  — gateway auth/policy/data-path, ops flow with in-process gateway + test
  connector + fake navigator, session binding, fill_secret no-leak (local and
  external paths, mock provider registry), audit suppression, teardown, idle
  TTL, health loss.
- Wire codec unit tests: `bun test packages/egress` and connector lease-poller
  tests: `bun test clients/egress-connector`.

## Limitations (current scope)

- `fill_secret` resolves login secrets only (local vault or provider-bound);
  other secret types are refused with `secret_unsupported`, and TOTP/MFA
  material with `human_required`. External resolution reuses the vault's
  provider port, so source health (locked/disabled/missing) surfaces as the
  same `upstream_*` codes `secrets.get` answers.
- One browser launch per session (the proxy is a launch-level option);
  fingerprint identity is stable within a session, redrawn across sessions.
- `MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS=1` is set in the e2e overlay because the
  test target presents an e2e-CA cert Firefox does not trust; production
  targets must present valid TLS and leave it false.
- Connector leases are delivered via a polled directory on a shared volume
  (single-host compose). A production exclave host would receive leases over
  the authenticated channel instead.
- Within-session head-of-line blocking under backpressure is accepted
  (PAUSE_MAX_MS escape hatch); production needs per-stream flow-control credits.
- The e2e driver speaks the ops wire protocol directly (same path the exclave
  client uses). MCP agents reach the same ops through the seven `browser_*`
  tools in `clients/basic` (see below).
- Target-server-side sessions persist until site expiry/logout; logout is
  best-effort and out of scope. BrowserContext state is RAM-only; temp profiles
  are removed on close (verified).
- Anti-detect/anonymity guarantees, Chromium backend, multi-navigator scheduling,
  MFA/CAPTCHA takeover, persistent storageState: explicitly out of scope.

## Follow-ups (explicitly NOT in this change)

- Capability-gated MCP `tools/list` (tools are statically listed; calls are
  fail-closed at the API layer).
- MCP `isError: true` convention for expected tool errors (currently JSON-RPC
  error responses).
- Aggregated audit of `browser.act`/`browser.snapshot` (currently suppressed
  to avoid per-click spam).
- Full `deadlineMs` cancellation propagation from client to Hub to navigator.
- Full proxy/UDP/WebRTC/SOCKS5/MASQUE support.
- MFA/CAPTCHA human takeover flow.
- Persistent encrypted `storageState`.
- Popup/OAuth tab handling.
- Per-stream flow-control credits on the mux channel (within-session HOL
  under backpressure is accepted with the PAUSE_MAX_MS escape hatch).

## Operational notes discovered during verification

- The navigator image needs the Firefox runtime libraries (installed in
  `navigator/Dockerfile`) and `iptables` (base image has neither).
- The launcher writes a fontconfig runtime conf into the cache dir at every
  launch (hash varies with the container's font set) — the cache mount is
  read-only (:ro, kernel-enforced EROFS), so the compose file overlays a
  writable tmpfs on `/home/bun/.cache/camoucat/fontconfig` and `/tmp`.
  Without it, launches fail intermittently with EROFS.
- Advertise the proxy by its bind IP, not the compose service name: DNS returns
  all of the Hub's addresses and the proxy is bound to one interface only.
- Firefox bypasses HTTP proxies for localhost hostnames — the target uses
  `login.poc.test`, resolved only on the connector side (`extra_hosts`).
- Camoucat `geoip` must be explicit (`false`); auto-geoip CONNECTs to ip-echo
  services through the proxy and fails on the allowlist.
