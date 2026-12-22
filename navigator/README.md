# Navigator — `navigator/`

Navigator for Muzzle: runs the **Camoucat** anti-detect Firefox behind a
per-session loopback HTTP CONNECT proxy whose upstream is the dedicated egress
ingress (`:9444`) that the exclave host dials OUT to — one TLS connection per
browser stream, maintained as a READY pool by the exclave client. Controlled by
the Hub over a narrow authenticated HTTP control API. The navigator owns the
BrowserContexts/pages; the agent never gets raw CDP/Playwright — only the
whitelisted actions below. See `docs/design/navigator.md` for the architecture
and `docs/design/navigator-egress-transport.md` for the transport ADR.

- **Official Camoucat npm launcher, no Python sidecar**: the navigator imports the
  `camoucat` npm package (ESM) directly and runs under **Bun** — the same launcher
  the spike proved 15/15 under Bun 1.4.5 (`camoucat-ts` spike, branch
  `spike/browser-egress`).
- **Workspace package, isolated image**: this directory is a root workspace
  (`@muzzle/navigator`), so the root `bun install` covers it and root
  `bun run typecheck` includes it. Camoucat/Playwright do enter the root dev
  install and `bun.lock`, but every Docker image installs with
  `bun install --filter`, so they land **only** in the navigator image — never in
  the Hub (`server/Dockerfile`) or the e2e agent/target image.

## Proven versions

| component                | version          | notes                                                                                                   |
| ------------------------ | ---------------- | ------------------------------------------------------------------------------------------------------- |
| Bun                      | 1.4.5            | repo engine pin (root `package.json`); navigator image `oven/bun:1.4.5`                                 |
| `camoucat` (npm)         | 0.5.12           | ESM-only release wrapper; re-exports `camoucore/camoucat`                                               |
| `camoucore` (npm)        | 0.8.3            | exact pin inside camoucat 0.5.12; the actual launcher                                                   |
| `playwright-core` (peer) | 1.62.0           | hard peer pin `<1.63` — 1.65.x fails with ERESOLVE                                                      |
| `fpgen-js`               | 1.3.0            | fingerprint model reader (transitive via camoucore)                                                     |
| browser pin              | `v159.0-beta.48` | `camoucat/camoucat_pin/browser-pin.json`; shares the `~/.cache/camoucat` cache with the Python launcher |

## Control API

Base URL: `http://<navigator>:9300` (env `NAVIGATOR_PORT`). **Every** request —
including `/health` — requires the header:

```
authorization: Bearer <NAVIGATOR_CONTROL_TOKEN>
```

The token is compared constant-time; it is never logged. Bodies are JSON and are
validated with `@muzzle/validator` DTOs (`src/dto.ts`); request bodies are capped
at 1 MiB (enforced while streaming, not after buffering).

**P1-20 — HTTPS**: when `NAVIGATOR_TLS_KEY` and `NAVIGATOR_TLS_CERT` are both
set, the API serves HTTPS only — plaintext HTTP is rejected at the TLS
handshake layer. Production MUST set both. The Hub pins the CA via
`MUZZLE_NAVIGATOR_CA_CERT`. Providing only one of key/cert fails closed at
startup.

| method | path                        | body                                                                                                                   | response                                           |
| ------ | --------------------------- | ---------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------- |
| GET    | `/health`                   | —                                                                                                                      | `200 {ok:true, sessions:<count>, version:"0.1.0"}` |
| POST   | `/sessions`                 | `OpenSessionDto {sessionId, exclaveId, token, grantExpiresAt, hubBootId, allowlist, allowedPorts, ignoreHTTPSErrors?}` | `201 {ok:true, sessionId}`                         |
| POST   | `/sessions/:id/navigate`    | `NavigateDto {url}` (https, optional path/query)                                                                       | `200 {ok:true, url, title}`                        |
| POST   | `/sessions/:id/snapshot`    | empty object                                                                                                           | `200 {ok:true, snapshot}` (aria snapshot)          |
| POST   | `/sessions/:id/act`         | `ActDto {action, ref?, text?, key?}`                                                                                   | `200 {ok:true}`                                    |
| POST   | `/sessions/:id/fill-secret` | `FillSecretDto {username?, password?, ref?, field?}`                                                                   | `200 {ok:true, filled:[...]}`                      |
| POST   | `/sessions/:id/screenshot`  | empty object                                                                                                           | `200 {ok:true, imageBase64, mimeType:"image/png"}` |
| POST   | `/sessions/:id/close`       | empty object                                                                                                           | `200 {ok:true}`                                    |
| POST   | `/admin/kill`               | empty object                                                                                                           | `200 {ok:true}` (closes every session)             |

Error shapes: `401 {error:"unauthorized"}`, `404 {error:"not_found"}` (unknown
path), `404 {error:"unknown_session"}`, `405 {error:"method_not_allowed"}`,
`413 {error:"payload_too_large"}`, `422 {error:"bad_request"}` (DTO validation or
malformed JSON), `500 {error:"navigator_error", message:<sanitized>}`.

`act` actions are whitelisted to `click` / `fill` / `type` / `press` on
`aria-ref=<ref>` locators taken from a previous snapshot — no `evaluate`, no
arbitrary selectors, no `file://`, no navigation. `fill`/`type` require
`ref`+`text`, `press` requires `ref`+`key`, `click` requires `ref`.

The snapshot is taken with Playwright's `ariaSnapshot({ mode: "ai" })`, which is
**required**: it emits `[ref=eN]` markers for interactable elements, and the
`aria-ref` selector engine resolves those refs against the last snapshot taken on
the page (the default mode emits no refs at all — verified against
playwright-core 1.62.0). Refs go stale after navigation or DOM changes; snapshot
again before acting. The navigate DTO accepts https URLs with an optional
path/query/fragment (no credentials, no whitespace); the Hub re-checks the host
against the egress allowlist before the navigator ever sees the URL.

`fill-secret` with `ref`+`field` fills that single input with the corresponding
provided value; otherwise it fills the first visible match of a fixed
username/password selector list. Only provided values are filled; the response
lists which of `"username"`/`"password"` were filled — never the values. The
values themselves are resolved Hub-side (local vault or an external provider
such as Vaultwarden — see `docs/design/navigator.md`); the navigator only ever
receives the two fill fields, and TOTP/MFA material is refused Hub-side as
`human_required` before any value reaches this API.

## Env vars

| var                                  | required | meaning                                                                                                                                  |
| ------------------------------------ | -------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `NAVIGATOR_CONTROL_TOKEN`            | **yes**  | bearer token for the control API; navigator fails fast at startup if absent/empty                                                        |
| `NAVIGATOR_PORT`                     | no       | control API port, default `9300` (integer 1..65535; junk/blank → default)                                                                |
| `NAVIGATOR_TLS_KEY`                  | no*      | P1-20: TLS private key path; *required for HTTPS (production MUST set both key+cert)                                                     |
| `NAVIGATOR_TLS_CERT`                 | no*      | P1-20: TLS certificate path; must be set together with `NAVIGATOR_TLS_KEY`                                                               |
| `NAVIGATOR_EGRESS_INGRESS_HOST`      | no       | egress ingress bind host, default `0.0.0.0`                                                                                              |
| `NAVIGATOR_EGRESS_INGRESS_PORT`      | no       | egress ingress port, default `9444`                                                                                                      |
| `NAVIGATOR_EGRESS_TLS_KEY` / `_CERT` | no*      | ingress TLS identity; *falls back to `NAVIGATOR_TLS_KEY`/`_CERT` — one of the two pairs is REQUIRED (the data path never runs plaintext) |
| `CAMOUCAT_ENTRY`                     | no       | camoucat launcher entry for the dynamic `import()` — bare specifier (default `"camoucat"`) or absolute path                              |
| `CAMOUCAT_FPGEN_DATA`                | no*      | fpgen model dir; *required in practice — see pre-provisioning below                                                                      |
| `NODE_ENV`                           | no       | set to `production` in the image                                                                                                         |

## Browser cache and fpgen model — pre-provisioning (no internet route)

The navigator has **no internet route** at runtime, so neither the browser nor the
fpgen model can be downloaded on first launch. Both must be staged into the
container beforehand:

1. **Browser cache** (~2.5 GB, pinned build `v159.0-beta.48`): bind-mount the host
   cache read-only at the default location:

   ```
   -v ~/.cache/camoucat:/home/bun/.cache/camoucat:ro
   ```

   The launcher locates the browser under `~/.cache/camoucat` (XDG-aware); the
   TS and Python launchers share this one cache dir. The mount is `:ro` —
   the kernel enforces EROFS on writes.

   **Read-only caveat (found during verification):** the launcher writes a
   fontconfig runtime conf into `<cache>/fontconfig/` at every launch (the file
   hash varies with the container's font set), so a fully read-only cache mount
   makes launches fail intermittently with `EROFS`. Overlay a writable tmpfs on
   that one subdirectory (as the root `docker-compose.yml` navigator service does):

   ```yaml
   tmpfs:
     - /home/bun/.cache/camoucat/fontconfig:uid=1000,gid=1000,mode=0755,size=64m
     - /tmp:uid=1000,gid=1000,mode=1777,size=512m
   ```
2. **fpgen model** (~1.5 MB): set `CAMOUCAT_FPGEN_DATA` to a pre-populated model
   dir and mount it, e.g.:

   ```
   -e CAMOUCAT_FPGEN_DATA=/models/fpgen -v /path/to/fpgen-model:/models/fpgen:ro
   ```

   (`~/.cache/camoucat/fpgen` inside the mounted cache works too. Note:
   `FPGEN_DATA_DIR` is ignored through the camoucore launcher — use
   `CAMOUCAT_FPGEN_DATA`.)

## Egress ingress (:9444) and the egress lockdown

The navigator serves a dedicated TLS listener — the **egress ingress**
(default `:9444`, env `NAVIGATOR_EGRESS_INGRESS_PORT`/`_HOST`, identity from
`NAVIGATOR_EGRESS_TLS_KEY`/`_CERT` falling back to the control-channel
key/cert). The **exclave host dials OUT** to this port, one TLS connection per
browser TCP stream, and parks them in a per-session READY pool
(`src/egress-ingress.ts`). Each connection presents a HELLO carrying the
session id, exclave id, the per-session 256-bit token (compared
timing-safe), the grant expiry and the Hub boot id; a valid HELLO is answered
`READY`. The per-session loopback CONNECT proxy (`src/connect-proxy.ts`,
random Basic credentials generated at openSession, 407 without them) claims one
READY connection per browser stream, sends `OPEN {host,port}`, and pipes raw
bytes once the exclave answers `OK` — native TCP backpressure and half-close,
no custom framing on the data path. A stale READY socket (NAT-killed) is
retried on the next READY connection up to 2 attempts within the open timeout,
then the proxy answers 502.

`docker-entrypoint.sh` applies a **fail-closed egress lockdown** before
exec'ing the navigator: the OUTPUT chain default-drops everything
(`-P OUTPUT DROP`) except loopback and replies on the two inbound service
ports (recognized by source port `--sport 9300`/`--sport 9444`, no conntrack
dependency), and rejects all UDP outright. The navigator initiates NO
outbound connection — the browser's traffic leaves through the exclave, not
from this host. Every rule is verified after application; any failure exits
non-zero. The compose service must grant `cap_add: NET_ADMIN`. This
complements the browser-level `block_webrtc: true` launch option.

## Security notes

- **Secret values never appear in logs, errors or responses.** Every fill goes
  through a wrapper that rethrows a sanitized error (`fill failed for <field>`)
  because Playwright fill errors can echo the value. Log lines carry event names,
  session ids, method/path/status only — never bodies, page content or tokens.
- **Aria snapshots are redacted before returning** — raw Playwright aria
  snapshots include form control values as `: value` suffixes; the navigator
  strips these (P0-1) so a post-fill pre-submit snapshot cannot leak secrets.
  Snapshots use `ariaSnapshot({ mode: "ai" })` so interactable elements carry
  `[ref=eN]` markers for the `act`/`fill-secret` ref flow.
- **One browser launch per session**: the proxy is a launch-level option, not a
  per-context one, so a session's egress path and identity are fixed for its
  lifetime. `geoip` is explicitly `false` — auto-geoip would CONNECT to ip-echo
  services through the proxy and fail on the egress allowlist.
- **The egress token never appears in logs**: HELLO rejections log event names
  and error codes only; the per-session token is compared timing-safe inside
  the TLS tunnel and is never written to stdout.
- **The exclave pins the ingress SPKI**: the grant carries the RFC 7469 SPKI
  pin of the ingress certificate; the exclave verifies it after the TLS
  handshake (chain validation is off — the pin IS the identity). The ingress
  must therefore never be TLS-terminated at a load balancer.
- **RAM-only contexts**; the temp Playwright profile dir is removed on
  `browser.close()` (verified in the spike). `close`/`kill`/`SIGTERM` all tear
  sessions down.
- Firefox proxy-refusal (`NS_ERROR_PROXY_FORBIDDEN`, i.e. an egress-allowlist
  denial) is mapped to the sanitized error `"navigation blocked by egress
  policy"`.
- The control token comparison is handwritten constant-time
  (`crypto.timingSafeEqual` on equal-length buffers) — a documented AGENTS.md
  exception: byte-level credential comparison is not DTO-shaped input.

## Limitations (current scope)

- `ignoreHTTPSErrors` exists as a per-session flag for self-signed test targets;
  production targets should use strict public-CA TLS.
- Identity is stable **within** a session (one launch per session) but redrawn
  per launch by default; pass `fingerprint`/`fingerprint_preset` later if a target
  must see a consistent identity across sessions.
- No MFA/CAPTCHA handling; no persistent profiles; single page per session.
- Duplicate `sessionId` is rejected with a `500 navigator_error` ("duplicate
  session") — the Hub is expected to use unique ids.
- The launcher's geoip leak warning is not suppressible; the WebRTC/canvas
  warnings are suppressed via `i_know_what_im_doing: true` (accepted trade-off:
  HTTP proxy ⇒ no UDP ⇒ WebRTC/HTTP3 look like a UDP-dropping firewall).

## Run

```bash
# local (needs the camoucat browser cache + fpgen model on the host):
bun install                    # root install covers this workspace
NAVIGATOR_CONTROL_TOKEN=dev-token bun src/main.ts

# image (build context is the repo root; filtered install of this workspace only):
docker build -f navigator/Dockerfile .
```
