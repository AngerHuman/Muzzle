# 0.10.11 upgrade note

Hotfix 0.10.11 (`fix(identity)`): an explicit HTTP enrollment opt-in for
private networks. One change, fail-closed default preserved; no schema
downgrade is involved and `version.txt` / release-please are untouched by the
batch.

## Background: the 0.10.10 scheme gate disconnected HTTP private networks

0.10.10 (T24b) moved exclave identity to CSR enrollment and gated the
enrollment request on the Hub URL scheme (`assertEnrollHubScheme` in
`clients/basic/src/channel/enroll.ts`): `https://` only, with loopback
`http://` as the local-dev opt-in. Production exclaves whose Hub baseUrl is
plain HTTP inside an **already-encrypted private network** — e.g.
`http://muzzle` over Tailscale/WireGuard — self-updated to 0.10.10 and then
refused to enroll (`refusing to enroll against http://muzzle`): fleet
disconnected.

## The fix: `MUZZLE_ENROLL_ALLOW_HTTP` (default OFF)

- **Hub config.** `MUZZLE_ENROLL_ALLOW_HTTP` (boolean, default false) is
  parsed by a strict boolean DTO — only the explicit keywords
  (`1`/`true`/`yes`, `0`/`false`/`no`, any case, trimmed) parse; junk warns
  loudly and fails closed to false, so a typo can never silently enable
  plaintext enrollment. Enabling it prints a security warning at Hub startup.
- **Build.** When the Hub config enables it, built exclave artifacts embed
  `MUZZLE_EMBED_ENROLL_ALLOW_HTTP=1` alongside the baseUrl and enrollment
  token (`server/src/features/exclaves/build.ts`). The raw Hub-side variable
  is never forwarded to the build subprocess — the build-env allowlist is
  unchanged. Mock builds (`MUZZLE_BUILD_MOCK=1`) mirror the flag as
  `runtime.enrollAllowHttp` in the manifest.
- **Client.** The binary carries `enrollAllowHttp` from the embedded flag or
  the runtime env `MUZZLE_ENROLL_ALLOW_HTTP` (either enables it). The
  enrollment scheme gate allows `http:` for non-loopback hosts **only** when
  this explicit flag is true; otherwise the 0.10.10 https/loopback-only
  behavior is unchanged. Enrolling over opt-in HTTP logs a clear warning that
  contains no token and no URL.

**Security warning:** only set `MUZZLE_ENROLL_ALLOW_HTTP=1` when the HTTP path
is inside an already-encrypted private network (Tailscale/WireGuard). Never
expose plaintext HTTP to the internet — the enrollment token and the CSR
would travel unencrypted. HTTPS remains the preferred default; the flag
exists for private-network deployments that cannot terminate TLS at the Hub.

Production Tailscale example:

```sh
# Hub (docker-compose / systemd env):
MUZZLE_ENROLL_ALLOW_HTTP=1
# baseUrl stays http://muzzle (Tailscale/WireGuard-encrypted private network)
```

## Migration / recovery for exclaves that tried 0.10.10

- **Exclaves that still hold a valid identity** (pre-0.10.10 embedded
  credentials or a stored enrolled identity) kept connecting through 0.10.10
  and self-update normally: upgrade the Hub to 0.10.11 with
  `MUZZLE_ENROLL_ALLOW_HTTP=1` set, then trigger the exclave update
  (`POST /api/exclaves/:id/update`) — the pulled 0.10.11 artifact embeds the
  flag and enrolls over `http://muzzle` at first start.
- **Exclaves that cannot enroll** (fresh hosts, wiped runtime dirs) need the
  0.10.11 artifact installed manually once: download the rebuilt artifact
  from the Hub admin console and install it on the host (or start the 0.10.11
  binary once with `MUZZLE_ENROLL_ALLOW_HTTP=1` in its environment — the
  runtime env enables the opt-in without a rebuild). After the first
  successful enrollment the identity is stored 0600 and later starts need no
  flag.
- **No flag, no change.** Hubs that leave `MUZZLE_ENROLL_ALLOW_HTTP` unset
  build artifacts exactly like 0.10.10: enrollment stays https-only
  (loopback http excepted).

Regression coverage: `server/test/config.test.ts` (strict boolean parse,
default off, junk fails closed, startup warning),
`server/src/features/exclaves/build-env.test.ts` (embedded flag propagation,
raw env never forwarded, mock manifest mirror, allowlist unchanged),
`clients/basic/src/config.test.ts` (flag precedence and strict parse) and
`clients/basic/src/channel/enroll.test.ts` (default http non-loopback still
rejected, opt-in http succeeds via embedded flag and runtime env, warning
leaks no token/URL, https path unchanged).
