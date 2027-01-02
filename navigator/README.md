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
  `camoucat` npm package (ESM) directly and runs under **Bun** (pinned 1.5.0).
- **Workspace package, isolated image**: this directory is a root workspace
  (`@muzzle/navigator`), so the root `bun install` covers it and root
  `bun run typecheck` includes it. Camoucat/Playwright do enter the root dev
  install and `bun.lock`, but every Docker image installs with
  `bun install --filter`, so they land **only** in the navigator image — never in
  the Hub (`server/Dockerfile`) or the e2e agent/target image.

## Proven versions

| component                | version          | notes                                                                                                   |
| ------------------------ | ---------------- | ------------------------------------------------------------------------------------------------------- |
| Bun                      | 1.5.0            | repo engine pin (root `package.json`); navigator image `oven/bun:1.5.0`                                 |
| `camoucat` (npm)         | 0.5.12           | ESM-only release wrapper; re-exports `camoucore/camoucat`                                               |
| `camoucore` (npm)        | 0.8.3            | exact pin inside camoucat 0.5.12; the actual launcher                                                   |
| `playwright-core` (peer) | 1.62.0           | hard peer pin `<1.63` — 1.65.x fails with ERESOLVE                                                      |
| `fpgen-js`               | 1.3.0            | fingerprint model reader (transitive via camoucore)                                                     |
| browser pin              | `v159.0-beta.48` | `camoucat/camoucat_pin/browser-pin.json`; shares the `~/.cache/camoucat` cache with the Python launcher |

## Control API

Base URL: `http(s)://<navigator>:9300` (env `NAVIGATOR_PORT`; HTTPS when
`NAVIGATOR_TLS_KEY`/`_CERT` are set). **Every** request —
including `/health` — requires the header:

```
authorization: Bearer <NAVIGATOR_CONTROL_TOKEN>
```

The token is compared constant-time; it is never logged. Bodies are JSON and are
validated with `@muzzle/validator` DTOs (`src/dto.ts`); request bodies are capped
at 1 MiB (enforced while streaming, not after buffering).

**Bind isolation**: the API binds ONLY `NAVIGATOR_CONTROL_HOST` (default
`127.0.0.1`; compose pins the navigator_net static address), so peers on
`egress_net` have no listener to reach. The entrypoint firewalls the control
port as defense in depth: on INPUT it drops local (lo) delivery to the control
port, accepts only the control CIDR (`NAVIGATOR_CONTROL_SOURCE_CIDR`, compose:
the navigator_net subnet) and drops the rest; its OUTPUT reply rules are
SYN-guarded (`! --syn`) and, when the CIDR is set, destination-scoped to it.

**HTTPS**: when `NAVIGATOR_TLS_KEY` and `NAVIGATOR_TLS_CERT` are both
set, the API serves HTTPS only — plaintext HTTP is rejected at the TLS
handshake layer. Production MUST set both. The Hub pins the CA via
`MUZZLE_NAVIGATOR_CA_CERT`. Providing only one of key/cert fails closed at
startup.

| method | path                                  | body                                                                                                                                                                                                                     | response                                                                                                                                                                                        |
| ------ | ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| GET    | `/health`                             | —                                                                                                                                                                                                                        | `200 {ok:true, sessions:<count>, version:"0.1.0"}`                                                                                                                                              |
| POST   | `/sessions`                           | `OpenSessionDto {sessionId, exclaveId, token, grantExpiresAt, hubBootId, ignoreHTTPSErrors?, maxResultBytes?, recordVideo?, profileId?}` — `profileId` is the opaque id the Hub resolved from the agent's `profile` name | `201 {ok:true, sessionId}`                                                                                                                                                                      |
| POST   | `/sessions/:id/navigate`              | `NavigateDto {url}` (https, optional path/query/fragment)                                                                                                                                                                | `200 {ok:true, url, title, challenge?}`                                                                                                                                                         |
| POST   | `/sessions/:id/snapshot`              | empty object                                                                                                                                                                                                             | `200 {ok:true, snapshot, challenge?}` (aria snapshot)                                                                                                                                           |
| POST   | `/sessions/:id/act`                   | `ActDto {action, ref?, text?, key?, x?, y?}`                                                                                                                                                                             | `200 {ok:true, url, title, urlChanged}`                                                                                                                                                         |
| POST   | `/sessions/:id/fill-secret`           | `FillSecretDto {username?, password?, ref?, field?, expectedHost}` — `expectedHost` is REQUIRED (TOCTOU re-check)                                                                                                        | `200 {ok:true, filled:[...], status, challenge?}`                                                                                                                                               |
| POST   | `/sessions/:id/screenshot`            | empty object                                                                                                                                                                                                             | `200 {ok:true, imageBase64, mimeType:"image/jpeg"}` (legacy inline)                                                                                                                             |
| POST   | `/sessions/:id/screenshot-artifact`   | empty object                                                                                                                                                                                                             | `200 {ok:true, artifact:{artifactId, mimeType, byteLength, sha256, expiresAt}}` — metadata-only descriptor; the bytes are fetched over the media paths                                          |
| GET    | `/sessions/:id/artifacts/:artifactId` | — (optional `Range` header)                                                                                                                                                                                              | `200` whole artifact / `206` single range (`Content-Range`) / `416` multi-range or unsatisfiable / `404` unknown session or artifact / `400` malformed Range / `429 {error:"media_stream_cap"}` |
| POST   | `/sessions/:id/url`                   | empty object                                                                                                                                                                                                             | `200 {ok:true, url}` (live page URL, TOCTOU)                                                                                                                                                    |
| POST   | `/sessions/:id/close`                 | `CloseSessionDto {saveProfile?}` — fail-closed: absent reads as no save; the Hub always sends an explicit value (`true` only for the agent's explicit `browser_close`)                                                   | `200 {ok:true, recording?, profileSaved?}` — `recording` is the metadata-only descriptor when the session had `recordVideo`; `profileSaved: true` when a profile-bound session auto-saved       |
| POST   | `/admin/kill`                         | empty object                                                                                                                                                                                                             | `200 {ok:true}` (closes every session)                                                                                                                                                          |
| POST   | `/admin/revoke-stale`                 | `RevokeStaleDto {hubBootId}` — Hub-startup stale-session revoke                                                                                                                                                          | `200 {ok:true, revoked:<count>}` (closes browser sessions + ingress registrations registered under older boot ids)                                                                              |
| DELETE | `/profiles/:id`                       | — (Hub-driven saved-profile deletion; best-effort — the Hub row is already gone)                                                                                                                                         | `200 {ok:true, deleted:<bool>}` (never 404: an absent profile is not an error)                                                                                                                  |
| POST   | `/admin/gc-profiles`                  | `GcProfilesDto {keepProfileIds:[...]}` — Hub-startup orphan sweep (the live profileId list)                                                                                                                              | `200 {ok:true, removed:<count>}` (staging leftovers and profile dirs not on the list are wiped)                                                                                                 |

Error shapes: `401 {error:"unauthorized"}`, `404 {error:"not_found"}` (unknown
path), `404 {error:"unknown_session"}`, `405 {error:"method_not_allowed"}`,
`413 {error:"payload_too_large"}`, `422 {error:"bad_request"}` (DTO validation or
malformed JSON), `429 {error:"media_stream_cap"}` (artifact route active-stream
cap). A `NavigatorError` answer carries its structured code as `error`
(e.g. `screenshot_blocked_sensitive`, `screenshot_unmaskable`,
`snapshot_unredactable`, `snapshot_blocked_sensitive`, `act_native_shortcut`,
`act_native_control`, `screenshot_too_large`) with a sanitized `message`;
unexpected errors answer `500 {error:"navigator_error", message:"internal error"}`.

`act` actions are whitelisted to `click` / `fill` / `type` / `press` on
`aria-ref=<ref>` locators taken from a previous snapshot, plus `click_at`
at viewport pixel coordinates `x`/`y` — no `evaluate`, no arbitrary
selectors, no `file://`, no navigation. Companion rules (DTO-enforced):
`fill`/`type` require `ref`+`text`, `press` requires `ref`+`key`, `click`
requires `ref`, and the ref actions take no `x`/`y`; `click_at` requires
`x`+`y` (non-negative integers, wire-capped at 100000 — the live viewport
is the real bound, checked fail-closed as `click_at_out_of_viewport`) and
takes no `ref`/`text`/`key`. Native browser-UI inputs are refused fast with
structured codes instead of wedging for the full action timeout (round-3
E02/E04/E23): `press` with a browser-chrome shortcut (tab/window
management, tab switching, zoom, chrome focus) answers `act_native_shortcut`,
and `click` on a native picker control (date/time/color/file input) answers
`act_native_control` after a best-effort target pre-check.

The snapshot is taken with Playwright's `ariaSnapshot({ mode: "ai" })`, which is
**required**: it emits `[ref=eN]` markers for interactable elements, and the
`aria-ref` selector engine resolves those refs against the last snapshot taken on
the page (the default mode emits no refs at all — verified against
playwright-core 1.62.0). Refs go stale after navigation or DOM changes; snapshot
again before acting. The navigate DTO accepts https URLs with an optional
path/query/fragment (no credentials, no whitespace); the Hub re-checks the URL
is a well-formed `https://` URL (scheme/shape only — no port check) before the
navigator ever sees it. Port 443 + public IPs are enforced SOLELY by the
exclave policy dialer on every egress CONNECT. There is no host
allowlist — which sites the agent visits is the agent's decision; redirects to
other hosts are followed, and every egress CONNECT still passes the exclave
dialer's port + SSRF/public-IP checks.

`fill-secret` with `ref`+`field` fills that single input with the corresponding
provided value; otherwise it fills the first visible match of a fixed
username/password selector list. Only provided values are filled; the response
lists which of `"username"`/`"password"` were filled — never the values. The
values themselves are resolved Hub-side (local vault or an external provider
such as Vaultwarden — see `docs/design/navigator.md`); the navigator only ever
receives the two fill fields, and TOTP/MFA material is refused Hub-side as
`human_required` before any value reaches this API.

## Env vars

| var                                  | required | meaning                                                                                                                                                                                                                                                                                                                                                             |
| ------------------------------------ | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `NAVIGATOR_CONTROL_TOKEN`            | **yes**  | bearer token for the control API; navigator fails fast at startup if absent/empty                                                                                                                                                                                                                                                                                   |
| `NAVIGATOR_PORT`                     | no       | control API port, default `9300` (integer 1..65535; junk/blank → default)                                                                                                                                                                                                                                                                                           |
| `NAVIGATOR_CONTROL_HOST`             | no       | control API bind address, default `127.0.0.1`; compose pins the navigator_net static IP so egress_net peers cannot reach it                                                                                                                                                                                                                                         |
| `NAVIGATOR_CONTROL_SOURCE_CIDR`      | no       | control-port INPUT/OUTPUT firewall scope (compose: the navigator_net subnet); unset → no INPUT scoping                                                                                                                                                                                                                                                              |
| `NAVIGATOR_TLS_KEY`                  | no*      | TLS private key path; *required for HTTPS (production MUST set both key+cert)                                                                                                                                                                                                                                                                                       |
| `NAVIGATOR_TLS_CERT`                 | no*      | TLS certificate path; must be set together with `NAVIGATOR_TLS_KEY`                                                                                                                                                                                                                                                                                                 |
| `NAVIGATOR_ALLOW_INSECURE_HTTP`      | no       | dev-only opt-in (`1`) for a plaintext HTTP control channel; without it the navigator refuses to start when no TLS key/cert is configured. REFUSED at startup under `NODE_ENV=production` unless the explicit harness allowance `MUZZLE_ALLOW_INSECURE_KNOBS=1` is set (see docs/design/navigator.md §production gate)                                               |
| `NAVIGATOR_EGRESS_INGRESS_HOST`      | no       | egress ingress bind host, default `0.0.0.0`                                                                                                                                                                                                                                                                                                                         |
| `NAVIGATOR_EGRESS_INGRESS_PORT`      | no       | egress ingress port, default `9444`                                                                                                                                                                                                                                                                                                                                 |
| `NAVIGATOR_EGRESS_TLS_KEY` / `_CERT` | no*      | ingress TLS identity; *falls back to `NAVIGATOR_TLS_KEY`/`_CERT` — one of the two pairs is REQUIRED (the data path never runs plaintext)                                                                                                                                                                                                                            |
| `CAMOUCAT_ENTRY`                     | no       | camoucat launcher entry for the dynamic `import()` — bare specifier (default `"camoucat"`) or absolute path                                                                                                                                                                                                                                                         |
| `NAVIGATOR_BROWSER_EXECUTABLE_PATH`  | no       | browser executable override — the uid-split wrapper (exported by docker-entrypoint.sh); unset → launcher default                                                                                                                                                                                                                                                    |
| `NAVIGATOR_BROWSER_HOME`             | no       | browser child HOME (exported by the entrypoint as `/home/browser`); the child env is otherwise scrubbed to an allowlist                                                                                                                                                                                                                                             |
| `NAVIGATOR_VIDEO_DIR`                | no       | base dir for per-session Playwright recordVideo dirs; must be absolute and `..`-free. Default: the OS temp dir — in the container that is the compose `/tmp` tmpfs overlay (bounded, lost on restart; the rootfs is read-only)                                                                                                                                      |
| `NAVIGATOR_MEDIA_RETENTION_MS`       | no       | bounded post-close window (ms, default `300000` = 5 min; accepted range 1000..3600000 — an out-of-range or junk value is rejected by the env DTO and FALLS BACK to the default, nothing is clamped) during which a closed session's recording stays fetchable on the media paths; at its end the ingress session is fully revoked (artifacts wiped + 410 tombstone) |
| `NAVIGATOR_PROFILES_DIR`             | no       | root of the persistent profile store (compose: `/var/lib/navigator/profiles` on the `navigator-profiles` named volume); UNSET → every profile open fails closed with `profile_storage_disabled` (non-profile sessions are unaffected)                                                                                                                               |
| `NAVIGATOR_BROWSER_VERSION`          | no*      | browser version string exported by `docker-entrypoint.sh` from the camoucat build's `version.json` (e.g. `"159.0-beta.48"`); written into every profile's `meta.json` and re-validated on restore — a mismatch makes the profile `profile_unrestorable`                                                                                                             |
| `PLAYWRIGHT_BROWSERS_PATH`           | no       | Playwright browser/ffmpeg registry dir override — read by `ffmpegAvailable()` to locate the pinned ffmpeg build (`ffmpeg-<rev>/`); default `~/.cache/ms-playwright` (the image bakes ffmpeg there at build time; a relative path resolves against the process cwd)                                                                                                  |
| `CAMOUCAT_FPGEN_DATA`                | no*      | fpgen model dir; *required in practice — see pre-provisioning below                                                                                                                                                                                                                                                                                                 |
| `CAMOUCAT_VIRTUAL_DISPLAY_SIZE`      | no       | X screen for the per-session Xvfb (e.g. `1920x1080x24`); default is the camoucore Firefox-engine `1x1x24` — the rendered window follows the fingerprint identity, not the X screen                                                                                                                                                                                  |
| `NODE_ENV`                           | no       | set to `production` in the image                                                                                                                                                                                                                                                                                                                                    |

## Browser cache, fpgen model and ffmpeg — build-time/runtime provisioning

The navigator has **no internet route** at runtime. The browser cache and the
fpgen model must be staged via read-only bind mounts (below), while the pinned
Playwright **ffmpeg** build (needed only for opt-in `recordVideo`, ~5 MB,
`ffmpeg-1011` for playwright-core 1.62.0) is baked into the image at build
time by `navigator/Dockerfile` (`playwright-core cli.js install ffmpeg` into
`/home/bun/.cache/ms-playwright`). `openSession` pre-checks the binary
(`ffmpegAvailable()`) and fails a recording open with
`record_video_unavailable` if it is missing — no host staging needed for video.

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

   `/tmp` also carries the per-session Xvfb display socket
   (`/tmp/.X11-unix/X<N>`) and lock file (`/tmp/.X<N>-lock`) for the
   virtual-display launch — the entrypoint pre-creates `/tmp/.X11-unix`
   mode 1777.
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
key/cert; the data path never runs plaintext). The **exclave host dials OUT**
to this port, one TLS connection per browser TCP stream, parked in a
per-session READY pool (`src/egress-ingress.ts`). The wire is standard
HTTP/1.1 over TLS (node:http on both sides): phase 1 is `POST /egress/ready`
with `Connection: Upgrade` + `Upgrade: muzzle-egress-connect` and the grant
headers, answered `101 Switching Protocols` (parked) or an error status with
`X-Muzzle-Error`; phase 2 is a standard HTTP `CONNECT <authority>` over the
claimed socket, answered `200 Connection Established` (or an error status)
followed by a raw bidirectional pipe. Phase 1 is header-only: the navigator
rejects `Transfer-Encoding` and non-zero/malformed `Content-Length` (a zero
`Content-Length` is accepted — Bun's client auto-appends it to empty POSTs).
Parked sockets idle beyond 10 minutes are destroyed (the exclave refills with
backoff); active streams are never idle-killed. A stale (NAT-killed) parked
socket is retried on the next one, up to 2 attempts within the open timeout.
The per-session loopback CONNECT proxy (`src/connect-proxy.ts`, random Basic
credentials generated at openSession, 407 without them) forwards every
well-formed, authenticated CONNECT to the egress ingress with no port or host
checks (the exclave policy dialer is the single owner of port-443 + SSRF
enforcement) and maps open failures to browser-facing statuses: policy denial
→ 403, dial failure → 502,
active-stream cap → 503, no ready socket within the open timeout → 504. The
full wire contract, the status tables and the canonical Bun runtime notes
live in [docs/design/navigator-egress-transport.md](../docs/design/navigator-egress-transport.md).

`docker-entrypoint.sh` applies a **fail-closed egress lockdown** before
exec'ing the navigator: the OUTPUT chain default-drops everything
(`-P OUTPUT DROP`) except loopback and replies on the two inbound service
ports. The reply rules are **SYN-guarded** (`--sport 9300/9444 ! --syn`): a
fresh outbound SYN never matches them, so a compromised browser can no
longer bind the service source ports and initiate direct TCP egress. The listeners bind
IPv4 (`0.0.0.0`) only, so **ip6tables carries no source-port rules at
all** — every outbound IPv6 packet dies on the default policy. All UDP is
rejected outright. The navigator initiates NO outbound connection — the
browser's traffic leaves through the exclave, not from this host. Every
rule is verified after application (including a negative check that
ip6tables has no `--sport` rules); any failure exits non-zero. The compose
service must grant `cap_add: NET_ADMIN` (with `cap_drop: ALL`). This
complements the browser-level `block_webrtc: true` launch option.

**Browser/supervisor isolation**: before dropping root, the entrypoint
copies the TLS key/cert material into root:bun 0640 tmpfs files (browser uid
cannot read them) and prepares `/opt/browser-runtime` with a wrapper that
setpriv-drops the browser child to the dedicated `browser` uid (1001) with
all capabilities cleared. The supervisor (uid 1000, `bun`) keeps only
ambient CAP_SETUID/CAP_SETGID for that drop plus CAP_DAC_OVERRIDE so
Playwright (running in the supervisor process) can delete the
browser-uid-owned profile tree at close — Firefox force-sets umask 077, so
its profile subdirs are 0700 and a cap-less supervisor could not remove
them (leftover profiles hold session cookies). The wrapper clears all caps
before the browser exec, so the browser itself keeps none; NoNewPrivs is
set everywhere.
The browser child env is scrubbed to an allowlist (HOME/PATH/TMPDIR/LANG/
LC_ALL/TZ) — no control token, no TLS paths. Compose adds `cap_drop: ALL`,
`security_opt: no-new-privileges` and `read_only: true` (writable paths are
tmpfs overlays). The e2e verifies the browser runs as uid 1001 with zero
capabilities and cannot read the key material or the supervisor env.

**Browser launch mode — headed on a per-session virtual display**: sessions
launch Camoucat with `headless: "virtual"` (the camoucore `Headless` type),
not Firefox's native headless mode, with `humanize: true` (camoucore
`HumanizeSetting`: myuri human-like mouse paths/clicks, typing and scroll on
every input channel, applied driver-side by the launcher), and with
`disable_coop: true` (camoucore `LaunchOptions.disable_coop`: sets the
Firefox pref `browser.tabs.remote.useCrossOriginOpenerPolicy=false` so
cross-origin/OOPIF iframes are not isolated into a separate process group
and synthetic mouse clicks dispatched into them actually register). The
headed display is what makes the humanized mouse path real, and humanized
input is what lets the agent click anti-bot challenge checkboxes (Cloudflare
Turnstile "Verify you are human") itself in the same session — verified
against the pinned camoucore 0.8.3: aria-ref click/fill/type/press all work
with humanize enabled, including frame-qualified `fNeN` refs inside
cross-origin iframes. `disable_coop: true` is what makes the coordinate
fallback (`browser_act` `click_at`) work on the Turnstile widget itself:
with the default COOP the widget runs in a cross-origin/OOPIF iframe and
synthetic clicks into it never activate the checkbox (Camoucat issue #150;
ticket bafyreihrlhmorda3xygnzgdpsgmtzyuv2xewobvrp62z6mhjoheqfjkt74 —
verified on rutracker.org: click_at at the checkbox center + navigate to
login.php cleared the challenge and the real login form appeared).
**Trade-off**: camoucore warns that disabling COOP can potentially be
detected by sophisticated WAFs (a fingerprinting signal) — a deliberate,
required trade-off for the interactive Turnstile checkbox click; the
warning is suppressed by the already-set `i_know_what_im_doing: true`.
Every launch (ephemeral and persistent-profile alike) also passes
`exclude_addons: ["UBO"]` (EXCLUDED_DEFAULT_ADDONS in
`navigator/src/sessions.ts`): Camoucat bundles uBlock Origin as a default
addon unless excluded, and the bundled UBO broke the Cloudflare Turnstile
login challenge on rutracker.org — the 403 challenge page looped and the
login form never appeared. Verified by a controlled A/B on that host
(Camoucat 0.5.12, identical fingerprint/viewport): 2/2 baseline runs stuck
at 403 vs 2/2 runs 403 -> 200 with the login form rendered within ~6 s.
Launches also pin `os` to the host OS (detectHostOs in
`navigator/src/profile-store.ts`): a follow-up A/B on minik showed the
OS/platform identity is the Turnstile discriminator (5/5 Windows
fingerprints failed on the Linux host, 4/4 Linux fingerprints passed), so
the default fingerprint generator draws host-OS identities and
`ProfileStore.prepare()` migrates saved profiles whose stored fingerprint
declares a foreign OS to a fresh host-OS draw (data/cookies preserved, the
next commit persists the new fingerprint).
The launcher (camoucore `virtdisplay.js`)
starts one **Xvfb per session inside the supervisor process** (uid 1000 — it
does NOT go through the uid-split wrapper), resolved via `which Xvfb` on the
supervisor's PATH and spawned under `setpriv --pdeathsig TERM`, with the
display number picked atomically (`-displayfd`, so concurrent sessions get
distinct displays). The browser then runs **headed** on that display. The
launcher itself sets `DISPLAY`/`GDK_BACKEND`/`MOZ_ENABLE_WAYLAND` in the
child env after copying the scrubbed allowlist, so `buildBrowserEnv()`
deliberately has no `DISPLAY` entry. The browser uid (1001) reaches the
display over the Unix socket in `/tmp/.X11-unix` (Xvfb runs `-ac
-nolisten tcp`; the entrypoint pre-creates the dir mode 1777). Teardown is
the launcher's own and covers every navigator close path (close, taint,
grant expiry, cancel, killAll): `browser.close()` is wrapped to kill Xvfb
and unlink its lock/socket, a `disconnected` listener covers unexpected
browser death, launch-failure paths kill the display, and `pdeathsig` kills
Xvfb if the supervisor itself dies. Verified in the container: Xvfb runs as
uid 1000 with **zero** effective/permitted/ambient capabilities (the X
server drops them at startup; the remaining dormant inheritable set cannot
be activated by child execs — verified) and `NoNewPrivs=1`. Runtime cost
per session: one extra process (Xvfb, ~30-60 MB RSS; the framebuffer is
negligible at the default `1x1x24` X screen — the rendered window follows
the fingerprint identity, not the X screen, verified with a full-size
screenshot; `CAMOUCAT_VIRTUAL_DISPLAY_SIZE` in the supervisor env overrides
the X screen if ever needed). The image therefore installs the Debian
`xvfb` package (no font packages — `-fp built-ins`; no xauth — `-ac`).

## Persistent browser profiles (Phase 1) — operator guide

Phase 1 of persistent sessions — **engine only, no Web UI yet**. An agent
can pass an optional `profile` name to `browser_open`; the Hub maps the
name to an opaque `profileId` and the navigator stores the full Firefox
profile (cookies, storage) on a dedicated Docker volume, restoring it on
the next open with the same name. The design (storage layout, save/no-save
paths, Hub registry and revocation cascades, MCP surface) lives in
[docs/design/navigator.md](../docs/design/navigator.md) ("Persistent
browser profiles (Phase 1)"); this section is the operator runbook.

**Recommended usage: ONE credential set / site identity per profile** — a
recommendation, not hard-enforced. Profiles are scoped per exclave: max 10
(`MUZZLE_BROWSER_MAX_PROFILES_PER_EXCLAVE`, Hub env, default 10), idle TTL
30 days (`MUZZLE_BROWSER_PROFILE_TTL_DAYS`, Hub env, default 30;
`last_used_at` refreshed on every open, expired profiles swept at Hub
startup). Since 0.10.9 the navigator enforces **per-profile and store-wide
byte/inode quotas at commit time** (defaults 512 MiB / 65536 entries per
profile, 8 GiB / 1048576 entries store-wide; knobs in the env table above) —
an over-quota commit fails closed with `profile_storage_quota_exceeded`,
never silently truncating.

0.10.9 knobs (navigator env; compose-parameterized as `MUZZLE_NAVIGATOR_*`):
`NAVIGATOR_PROFILE_QUOTA_BYTES` (default 536870912 = 512 MiB) /
`NAVIGATOR_PROFILE_QUOTA_INODES` (65536) per profile;
`NAVIGATOR_PROFILES_QUOTA_BYTES` (8589934592 = 8 GiB) /
`NAVIGATOR_PROFILES_QUOTA_INODES` (1048576) store-wide;
`NAVIGATOR_PROFILE_STAGING_TTL_SECONDS` (3600) for orphan staging /
commit-temp reclamation. `0` disables the respective cap; a malformed
value reads as the default — it never disables a quota. Separately,
`NAVIGATOR_BROWSER_PER_SESSION_UID` selects the uid-split wrapper mode:
`0` (default) keeps the shared browser uid 1001 with a group-scoped
profile grant (no world bits) — NO sibling-session isolation; `1`
derives a per-session uid+gid from the profile dir path — real sibling
isolation, opt-in pending e2e validation. See
[docs/design/navigator.md](../docs/design/navigator.md) for the precise
enforced/residual statement.

### Volume setup (compose)

```yaml
services:
  navigator:
    volumes:
      - navigator-profiles:/var/lib/navigator/profiles
    environment:
      NAVIGATOR_PROFILES_DIR: /var/lib/navigator/profiles
      # NAVIGATOR_BROWSER_VERSION is exported by docker-entrypoint.sh from
      # the camoucat build's version.json — do not set it by hand.

volumes:
  navigator-profiles:
```

Hub env: `MUZZLE_BROWSER_MAX_PROFILES_PER_EXCLAVE` (default 10),
`MUZZLE_BROWSER_PROFILE_TTL_DAYS` (default 30). When
`NAVIGATOR_PROFILES_DIR` is unset, every profile open **fails closed**
with `profile_storage_disabled` — non-profile sessions are unaffected.

### Permissions model

- `docker-entrypoint.sh` chowns the volume to uid 1000 **while still root,
  before dropping privileges** (it deliberately does not chmod: the root
  phase runs without CAP_FOWNER, so chmod on an already-bun-owned path —
  e.g. a fresh named volume that inherited the image mountpoint's
  ownership — would fail with EPERM). The supervisor's ProfileStore then
  enforces the **0711** mode on the root and `.staging/` itself as the
  directory owner at store init — self-healing on every start; a volume
  the supervisor does not own fails store init closed
  (`profile_storage_disabled`).
- `<root>/<profileId>/` is mode **0700, uid 1000** (the supervisor) — a
  dormant profile is INACCESSIBLE to the browser uid (1001).
- `<root>/.staging/` is mode **0711** (traverse-only) — concurrent
  uid-1001 browsers cannot list sibling session dirs. The live session's
  `user_data_dir` is `.staging/<sessionId>` on the SAME persistent volume
  (not tmpfs — avoids ENOSPC and makes the commit a same-filesystem atomic
  rename).
- Restore walks the saved tree with `lstat` and **rejects any symlink**
  (symlink-escape protection). The commit first strips transient caches
  (`cache2`, `startupCache`, `thumbnails`, `safebrowsing`, `shader-cache`)
  and Firefox lockfiles (`.parentlock`, `parent.lock`, `lock`, `.lock`) —
  several are **symlinks by design** (Firefox's `.parentlock` on Linux) and
  `rmSync` never follows links — then walks what remains and rejects any
  symlink there, so the walk covers exactly the tree that persists, before
  the atomic rename into `<profileId>/` (the old profile is swapped out via
  `.staging/.old-*` and removed).
- Only a **normal `browser_close` auto-saves** (the close answer carries
  `profileSaved: true`), and only when the context close **completed
  cleanly** — a close that threw or timed out discards the staging dir
  instead of committing a tree a still-live browser may be writing.
  Crash / taint / timeout / grant expiry / forced
  policy termination / Hub-session teardown save NOTHING — the staging dir
  is wiped unconditionally. Staging leftovers from a hard crash are wiped
  at navigator startup and by the Hub's startup GC (`POST
  /admin/gc-profiles` with the live profileId list) — the sweep always
  skips live and in-flight sessions' staging dirs and profiles.
- The fingerprint is a full fpgen object drawn once at profile creation
  (camoucore's `generateFingerprint`, resolved through the camoucat package
  path — no new dependency), persisted in the profile's `meta.json`
  (`{schemaVersion:1, browserVersion, fingerprint}`) and reused on every
  restore (fingerprint continuity). `browserVersion` comes from
  `NAVIGATOR_BROWSER_VERSION` (entrypoint-exported from the camoucat
  build's `version.json`, e.g. `"159.0-beta.48"`).
- The uid split (supervisor 1000 / browser 1001), read-only rootfs, egress
  lockdown and tini reaping are unchanged.

### Backup, encryption and disk monitoring — read before enabling

- **Profiles are stored PLAINTEXT on the host volume** — no app-level
  encryption in Phase 1. The host disk **AND its backups must be
  encrypted**.
- Profile data contains **cookies/session tokens** — treat the volume as
  sensitive as the secrets vault (same backup and access policy).
- **Byte/inode quotas are enforced at commit (0.10.9)**: per-profile and
  store-wide caps (defaults 512 MiB / 65536 entries per profile, 8 GiB /
  1048576 entries store-wide) fail the commit closed with
  `profile_storage_quota_exceeded` — the previous committed profile stays
  intact. Operators may still add a host-level filesystem quota on top, and
  should alert on the filesystem backing the Docker volume.
- Backups must preserve uid-1000 ownership and the 0700/0711 modes, or
  restores will fail the permission checks.

### Troubleshooting

| symptom                                                     | meaning                                                                                            | action                                                                                                                                       |
| ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `profile_storage_disabled` on `browser_open` with `profile` | `NAVIGATOR_PROFILES_DIR` unset or the volume not mounted                                           | set the env var + mount the `navigator-profiles` volume, restart the navigator                                                               |
| `profile_unrestorable`                                      | `meta.json` `schemaVersion`/`browserVersion` mismatch (e.g. the camoucat browser was upgraded)     | the agent deletes the profile (`browser_profile_delete`) and opens a fresh session — old profile data is NOT migrated                        |
| `profile_in_use` on `browser_profile_delete`                | a live session is using the profile                                                                | `browser_close` the session first, then delete                                                                                               |
| `profile_quota_exceeded`                                    | more than `MUZZLE_BROWSER_MAX_PROFILES_PER_EXCLAVE` (default 10) profiles on the exclave           | delete unused profiles (`browser_profiles_list` shows `lastUsedAt`/`expiresAt`/`inUse`) or raise the Hub env — size quotas enforced (0.10.9) |
| a profile was silently not saved                            | the session ended on a no-save path (crash/taint/timeout/grant expiry/forced termination/teardown) | expected behavior — only a normal `browser_close` auto-saves (`profileSaved: true`)                                                          |

Since 0.10.9 an over-quota commit also fails with
`profile_storage_quota_exceeded` (it surfaces as a generic
`navigator_error` until the Hub maps the code): the staged profile would
exceed a navigator byte/inode quota — delete data from the profile or
raise `NAVIGATOR_PROFILE_QUOTA_*` / `NAVIGATOR_PROFILES_QUOTA_*`; the
previous saved profile stays intact.

## Security notes

- **Secret values never appear in logs, errors or responses.** Every fill goes
  through a wrapper that rethrows a sanitized error (`fill failed for <field>`)
  because Playwright fill errors can echo the value. Log lines carry event names,
  session ids, method/path/status only — never bodies, page content or tokens.
- **Aria snapshots are redacted before returning** — raw Playwright aria
  snapshots include form control values as `: value` suffixes; the navigator
  strips these so a post-fill pre-submit snapshot cannot leak secrets.
  The redactor is a strict line parser over the value-carrying roles
  (textbox, searchbox, spinbutton, combobox, listbox, slider): everything
  after the `: ` delimiter that follows the metadata markers is replaced
  with `[REDACTED]`. Static text, headings and structure are preserved.
  Snapshots use `ariaSnapshot({ mode: "ai" })` so interactable elements
  carry `[ref=eN]` markers for the `act`/`fill-secret` ref flow (refs inside
  an iframe are frame-qualified, `fNeN` — the snapshot pierces cross-origin
  iframe documents, so a Turnstile checkbox is clickable through its ref).
  **Fail-closed**: malformed value-carrying lines are redacted wholesale,
  block-scalar content (`: |`/`: >`) and bare-colon subtrees are redacted.
- **Contenteditable regions are captured empty and restored** (ticket
  `bafyreiabokvih5pvb2vt5frtejnmedvmfmbzfhmvly2gdcqkt77uvi6wt4`): text typed
  into a contenteditable renders byte-identically to static text in the aria
  snapshot, so no string rule can redact it. Instead the snapshot operation
  briefly empties the editable regions IN THE PAGE around the capture — one
  atomic `frame.evaluate` per frame clears them (original child nodes
  stashed under a random key, shadow roots included), the aria snapshot is
  captured while they are empty, a post-capture scan refuses the snapshot if
  editable content reappeared in the window, and the original nodes are
  re-appended afterwards (only where the element is still connected and
  still empty — content added meanwhile is never clobbered). Failure
  semantics are per-frame and fail-closed for anything capturable: the
  clear phase SKIPS frames that are detached or never committed a document
  (`frame.url()===""`, e.g. the wedged Turnstile widget iframe) — they
  cannot contribute content to the capture — but REFUSES the snapshot with
  `snapshot_unredactable` for any attached, committed frame whose clear
  cannot run (evaluation error, timeout); the post-capture verification
  scan fails closed on a frame that detached or changed mid-capture, and a
  restore failure only logs. See `navigator/src/editable-content.ts` for
  the full threat model and its documented boundaries.
- **In-page assertions read through a document-start native-intrinsics vault**
  (0.10.9 T19b): Playwright drives Camoufox/Firefox over Juggler, which
  exposes no isolated world — every `frame.evaluate` runs in the page MAIN
  world, so page JS can redefine the DOM accessors and globals the
  assertion ops read after load. `installNativeIntrinsics`
  (navigator/src/native-intrinsics.ts) runs via `context.addInitScript`
  before any page script in every frame and captures the native
  function/accessor references into a frozen, non-configurable vault; the
  reveal scan, editable-content ops, challenge detection and the fill-target
  probe read through the captured natives (via the captured
  `Reflect.apply`), falling back to the direct-read baseline when the vault
  is absent. Full out-of-realm evaluation is NOT achievable over Juggler and
  no isolation is claimed — page JS shares the realm, can still deny service
  (fail-closed) and owns its own DOM; the accepted residuals are documented
  in native-intrinsics.ts and docs/design/navigator.md.
- **One browser launch per session**: the proxy is a launch-level option, not a
  per-context one, so a session's egress path and identity are fixed for its
  lifetime. `geoip` is explicitly `false` — auto-geoip would CONNECT to
  third-party ip-echo services through the session's egress path without the
  agent asking for it.
- **The egress token never appears in logs**: phase-1 rejections log event
  names and error codes only; the per-session token is compared timing-safe
  inside the TLS tunnel and is never written to stdout.
- **The exclave pins the ingress SPKI**: the grant carries a LIST of accepted
  RFC 7469 SPKI pins (`ingressSpkiPins`) of the ingress certificate; the
  exclave verifies the presented certificate's pin is in the list after the
  TLS handshake (chain validation is off — the pin IS the identity). The
  ingress must therefore never be TLS-terminated at a load balancer.

### SPKI pin rotation runbook (multi-pin)

Grants carry a LIST of accepted pins (`ingressSpkiPins`), so the next pin can
be staged BEFORE the certificate swap: at no point is a legitimately
presented certificate rejected. The failure mode stays fail-closed: a pin
mismatch stops the exclave's egress manager without retries, so no traffic
ever flows to an unpinned ingress.

Both sides read their TLS material at startup — the Hub reads the pin list
from the env, the navigator loads the ingress key/cert into its TLS listener
— so each changing step is a restart, and both restarts are
session-affecting (a Hub restart drops the in-memory session registry; a
navigator restart destroys every browser context). Plan the rotation as a
maintenance operation; the multi-pin list removes the pin-mismatch outage,
not the restarts.

1. Generate the new ingress identity on the navigator host and compute the
   new pin:

   ```
   openssl req -x509 -newkey rsa:2048 -keyout navigator-new.key \
     -out navigator-new.crt -days 365 -nodes -subj /CN=navigator
   openssl x509 -in navigator-new.crt -pubkey -noout \
     | openssl pkey -pubin -outform DER \
     | openssl dgst -sha256 -binary | openssl base64   # prefix: sha256/
   ```
2. Set `MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PINS` on the Hub to
   `"<current-pin>,<new-pin>"` (comma-separated) and restart the Hub. New
   grants now accept BOTH pins.
3. Install the new key/cert as `NAVIGATOR_EGRESS_TLS_KEY`/`_CERT` on the
   navigator and restart it. Reconnecting exclaves present the new cert,
   whose pin is already in every outstanding grant's list — accepted
   immediately, no mismatch window.
4. Once every exclave has reconnected against the new cert, set
   `MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PINS` to `"<new-pin>"` alone and
   restart the Hub. Old-pin clients now fail closed.
5. Verify with a fresh `browser.open` + `browser.navigate` after each step;
   agents re-open sessions after each restart.

- **RAM-only contexts** for non-profile sessions; the temp Playwright
  profile dir is removed on `browser.close()` (verified). Profile-bound
  sessions instead stage in `.staging/<sessionId>` on the persistent volume
  and auto-save on a normal close (no save on crash/taint/expiry/forced
  termination — see "Persistent browser profiles (Phase 1)" above).
  `close`/`kill`/`SIGTERM` all tear sessions down.
- **Persistent profiles are PLAINTEXT on the host volume** (Phase 1, no
  app-level encryption): the host disk AND its backups must be encrypted,
  and the volume must be treated as sensitive as the secrets vault (it
  holds cookies/session tokens). Dormant profiles are mode 0700 uid 1000 —
  the browser uid (1001) cannot read them — and `.staging` is 0711
  traverse-only, so concurrent browsers cannot list sibling session dirs;
  symlink walks reject planted links on both restore and commit. Since
  0.10.9, byte/inode quotas are enforced at commit (see the env table) and
  the uid-split wrapper grants profile dirs group-scoped access (no world
  bits); sibling-session isolation requires the opt-in
  `NAVIGATOR_BROWSER_PER_SESSION_UID=1` mode — see docs/design/navigator.md
  for the precise enforced/residual statement. Full operator
  notes: "Persistent browser profiles (Phase 1) — operator guide" above
  and [docs/design/navigator.md](../docs/design/navigator.md).
- Firefox proxy-refusal (`NS_ERROR_PROXY_FORBIDDEN`, i.e. an egress-policy
  denial surfaced through the per-session proxy — a dialer refusal: bad port
  or non-public IP; the proxy itself performs no port or host checks) is mapped
  to the sanitized error
  `"navigation blocked by egress policy"` with the structured code
  `not_allowed`, which the Hub maps onto
  its own `not_allowed` op error.
- **Screenshots are masked and reveal-blocked by default** (ticket
  `bafyreiatux7irhvxoqaww643lbqd33pxqcjspxkwtej6cuxea5j6bo6gba`): every
  capture passes a Playwright mask over password inputs
  (`input[type=password]`, `input[autocomplete*=password]`) in every frame
  that can render them, so password fields render as solid black boxes
  (`maskColor #000000`). While the session holds injected passwords (after
  `fill-secret`, until a real document navigation), a read-only reveal scan
  runs across all SAME-ORIGIN frames before AND after the capture: any
  plain-text reveal (a Show-password toggle, page JS copying the value into
  visible text) — or a scan that cannot run — fails the screenshot closed
  with `screenshot_blocked_sensitive`. Constraints and known boundaries:
  cross-origin frames are never scanned and never receive the password
  values (SOP already confines an injected value to same-origin DOM);
  visibility is best-effort (inline styles / hidden attribute —
  stylesheet-driven hiding is not computed, fail-closed direction);
  canvas/WebGL-rendered secrets are out of scope; a committed frame that
  cannot be evaluated fails closed with `screenshot_unmaskable`. The
  agent-facing contract lives in
  [docs/design/navigator.md](../docs/design/navigator.md) ("MCP tools",
  "Screenshots").
- The control token comparison is handwritten constant-time
  (`crypto.timingSafeEqual` on equal-length buffers) — a documented AGENTS.md
  exception: byte-level credential comparison is not DTO-shaped input.

## Limitations (current scope)

- `ignoreHTTPSErrors` exists as a per-session flag for self-signed test targets;
  production targets should use strict public-CA TLS.
- Snapshot redaction is fail-closed (mechanism: see "Security notes" above) —
  a capture that cannot be verified safe is REFUSED with
  `snapshot_unredactable`, never leaked; editable regions are captured empty
  and restored, so rich-text and challenge pages stay snapshottable. While a
  filled password is visible in plain text on the page, the snapshot is
  refused with `snapshot_blocked_sensitive` (round-3 E38: the reveal scan
  guards the snapshot channel exactly like the screenshot channel).
- Identity is stable **within** a session (one launch per session) but redrawn
  per launch by default; pass `fingerprint`/`fingerprint_preset` later if a target
  must see a consistent identity across sessions. Profile-bound sessions
  are the exception: the fingerprint persisted in the profile's `meta.json`
  is reused on every restore (fingerprint continuity — see "Persistent
  browser profiles (Phase 1)" above).
- No automated MFA/CAPTCHA solving; single page per session. A human operator
  CAN now take over a session in the HITP Phase 1 live view (the Hub
  `live-frame` / `operator-input` / `takeover-state` endpoints behind the web
  console `/browser` page — see `docs/design/hitp-browser-takeover.md`) to
  complete a challenge manually; only automated solving remains out of scope.
  Persistent profiles exist in Phase 1 (engine only — see "Persistent browser
  profiles (Phase 1)" above); app-level encryption of the profile volume
  is NOT built (plaintext on the host volume — the host disk and its
  backups must be encrypted). Anti-bot interstitials (Cloudflare/Anubis) are detected and
  reported as challenge state on navigate/snapshot/fill_secret, and the agent
  completes them itself in the same session via `browser_act` on the
  snapshot refs (the launch runs `humanize: true` — myuri human-like
  mouse/keyboard/scroll — on the per-session virtual display, plus
  `disable_coop: true` so clicks land in the cross-origin Turnstile
  iframe — see "Browser launch mode" above for the WAF-detectability
  trade-off).
- Duplicate `sessionId` is rejected with a `500 navigator_error` ("duplicate
  session") — the Hub is expected to use unique ids.
- The launcher's geoip leak warning is not suppressible; the WebRTC/canvas
  warnings are suppressed via `i_know_what_im_doing: true` (accepted trade-off:
  HTTP proxy ⇒ no UDP ⇒ WebRTC/HTTP3 look like a UDP-dropping firewall).
  The same flag suppresses the `disable_coop` leak warning (accepted
  trade-off: disabling COOP can potentially be detected by sophisticated
  WAFs — required for the interactive Turnstile checkbox click, see above).
- Session model (Hub side): two browser sessions per exclave by default
  (`MUZZLE_BROWSER_MAX_SESSIONS_PER_EXCLAVE=2`, global cap 3 against the
  compose `mem_limit: 8g`). Hub policy or credential changes — secret /
  external-source / binding edits (global scope), exclave revoke, delete,
  update or rollback (exclave scope), fleet update (global) — force-terminate
  the affected sessions so none keeps running under stale policy or
  credentials; in-flight opens in scope are cancelled too. The exact trigger
  table lives in `docs/design/navigator.md` ("Session model and forced
  termination").

## Run

```bash
# local (needs the camoucat browser cache + fpgen model on the host):
bun install                    # root install covers this workspace
# Dev-only plaintext (the navigator refuses to start without TLS key/cert
# unless this opt-in is set — never use it in production):
NAVIGATOR_CONTROL_TOKEN=dev-token NAVIGATOR_ALLOW_INSECURE_HTTP=1 bun src/main.ts
# Local WITH TLS (production-shaped): generate a throwaway pair first —
openssl req -x509 -newkey rsa:2048 -keyout /tmp/nav.key -out /tmp/nav.crt \
  -days 1 -nodes -subj /CN=localhost
NAVIGATOR_CONTROL_TOKEN=dev-token \
  NAVIGATOR_TLS_KEY=/tmp/nav.key NAVIGATOR_TLS_CERT=/tmp/nav.crt bun src/main.ts

# image (build context is the repo root; filtered install of this workspace only):
docker build -f navigator/Dockerfile .
```
