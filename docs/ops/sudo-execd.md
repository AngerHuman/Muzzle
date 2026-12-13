# `muzzle-execd` — operator runbook

**`muzzle-execd`** is the host root executor of the Sudo Gate: one root daemon
per Linux host, reachable only through a Unix domain socket
(`/run/muzzle/exec.sock`), with no network listener, no mTLS and no agent keys.
An exclave agent (`clients/basic`, unprivileged) asks the Hub for a signed
one-shot grant; the daemon verifies the grant against `SO_PEERCRED` and a
root-owned local policy, then spawns the command. Design and rationale:
[`docs/design/sudo-gate.md`](../design/sudo-gate.md); the wire contract of the
UDS protocol lives in `packages/protocol/src/execd.ts`.

The daemon is **deny-all by default**: without a readable, root-owned
`/etc/muzzle/sudo-policy.json` every `prepare`/`exec` is refused with
`policy_unavailable`, and a grant can only ever _narrow_ the local policy,
never widen it. `sudo_enabled = 0` for every exclave until an operator opts in
(«Allow sudo» in the console), so installing the daemon changes nothing by
itself.

## Install

Everything below runs as root on the target Linux host (systemd, cgroup v2).
The binary embeds no configuration: every path is a root-owned file under
`/etc/muzzle`, passed on the command line.

1. **Group and agent users.** The socket group owns the runtime directory and
   the socket; agent uids must be in `allowedUids` (see
   `executor.json` below):

   ```bash
   sudo groupadd --system muzzle-sudo
   sudo usermod -aG muzzle-sudo <agent-user>
   ```

2. **Binary.** Build it from the repository root (`bun run build:execd` →
   `dist/muzzle-execd`) and install:

   ```bash
   sudo install -m 0755 -o root -g root dist/muzzle-execd /usr/local/sbin/muzzle-execd
   ```

3. **Config directory and the three files** (`0644 root:root`, directory
   `0755 root:root`; every file must be a regular file owned by root and not
   group/world writable — the daemon `lstat`s them and refuses anything
   else): `/etc/muzzle/executor.json`, `/etc/muzzle/grant-keys.json`,
   `/etc/muzzle/sudo-policy.json` — schemas below.

4. **Validate, then install the unit:**

   ```bash
   sudo /usr/local/sbin/muzzle-execd --check-config   # validates all three files, exits 0 or diagnoses
   sudo /usr/local/sbin/muzzle-execd --print-unit     # unit + the three /etc/muzzle snippets
   ```

   `--print-unit` prints the canonical unit followed by the three config
   snippets, each under a `#`-comment with its target path (the same strings
   the console's Host-setup block shows — `@muzzle/protocol/daemon-unit` is
   the single source of truth). Save the `[Unit]…[Install]` block as
   `/etc/systemd/system/muzzle-execd.service` — the JSON lines after it
   belong to the config files, not the unit — then:

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now muzzle-execd
   ```

   The unit itself:
   `User=root`, `Group=muzzle-sudo`, `RuntimeDirectory=muzzle` (`0750`),
   `StateDirectory=muzzle-execd` (`0700`), `ConfigurationDirectory=muzzle`
   (`0755`), `ExecReload=/bin/kill -HUP $MAINPID`, `UMask=0027`,
   `RestrictAddressFamilies=AF_UNIX AF_NETLINK` (the latter is required for
   `systemd-run`), `ProtectHome=read-only`, `NoNewPrivileges=no`.

5. **Client side.** The exclave binary finds the daemon at
   `/run/muzzle/exec.sock` by default; override with `MUZZLE_EXECD_SOCKET`.
   A missing daemon never breaks secrets: `probe` answers `null` and the sudo
   tool reports `sudo_unavailable`/`execd_unavailable` while `secrets.*` keep
   working.

## `/etc/muzzle/executor.json`

```json
{
  "v": 1,
  "hostId": "host_0194f0c0-1111-7222-8333-444455556666",
  "socketPath": "/run/muzzle/exec.sock",
  "socketGroup": "muzzle-sudo",
  "jtiDbPath": "/var/lib/muzzle-execd/jti.db",
  "allowedUids": [1000],
  "maxGrantTtlSec": 60,
  "clockSkewSec": 5,
  "maxConcurrentExecs": 2,
  "maxConcurrentPerUid": 1,
  "maxTimeoutMs": 600000,
  "maxOutputBytes": 1048576,
  "useSystemdScope": true
}
```

| Field                                        | Rule                                                                                                                                                             |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `hostId`                                     | required, `8..128` chars of letters/digits/`._-`; generated once at install, **not** the `hostname`; a grant for another host is refused (`grant_host_mismatch`) |
| `socketPath`                                 | required, absolute                                                                                                                                               |
| `socketGroup`                                | required, non-empty; the group chowned onto the socket (`0660`)                                                                                                  |
| `jtiDbPath`                                  | required, absolute; SQLite WAL replay store, survives restarts                                                                                                   |
| `allowedUids`                                | required, non-empty, unique, whole numbers `>= 1` (uid `0` is the executor, never a caller); enforced on top of the file permissions via `SO_PEERCRED`           |
| `maxGrantTtlSec`                             | `5..60` — the hard local ceiling on any grant's `exp - iat`                                                                                                      |
| `clockSkewSec`                               | `0..60` — tolerated `iat` skew into the future                                                                                                                   |
| `maxConcurrentExecs` / `maxConcurrentPerUid` | `1..64`; per-uid must not exceed the global cap; over the cap → `executor_busy` (retryable)                                                                      |
| `maxConnections`                             | optional, default `128`, `1..1024`; over the cap → `executor_busy` (retryable)                                                                                   |
| `maxTimeoutMs`                               | `1_000..600_000` — host ceiling on any grant's `timeoutMs`                                                                                                       |
| `maxOutputBytes`                             | `1_024..1_048_576` — host ceiling; the runner applies `min(grant, profile, host)`                                                                                |
| `useSystemdScope`                            | required boolean — run each command in a `systemd-run --scope` (see below)                                                                                       |
| `maxTasksPerExec`                            | optional, default `256` (`TasksMax` per scope), `16..4096`                                                                                                       |
| `maxMemoryBytesPerExec`                      | optional, default 512 MiB (`MemoryMax` per scope), 64 MiB..16 GiB                                                                                                |
| `requireSystemdScopeForRoot`                 | optional, **default `true`**: a `runAsUid: 0` profile refuses with `exec_failed {reason: "scope_required"}` when no systemd scope is available (see below)       |

Unknown fields are ignored, so a newer config survives an older binary.
Changing `hostId`/`socketPath` requires a restart; `grant-keys.json` and
`sudo-policy.json` reload on `SIGHUP`.

## `/etc/muzzle/grant-keys.json`

```json
{
  "v": 1,
  "keys": [
    {
      "kid": "a1b2c3d4e5f60708",
      "alg": "ed25519",
      "pubPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
    }
  ]
}
```

Public keys are delivered **out-of-band, by the operator, under root** — there
is no TOFU auto-pickup over the agent channel. Each `pubPem` must parse, its
algorithm must equal `alg` (`ed25519` or `ml-dsa-65`), and
`kid = sha256(spkiDer).slice(0, 16)` must match. A `kid` mismatch, an unknown
algorithm or a duplicate `kid` fails validation. During a two-step rotation the
array carries `[old, new]`; `probe` reports both as `pinnedGrantKids`.

The console renders a ready-to-paste snippet from
`GET /api/sudo/signing-keys` (Exclaves → exclave → Sudo section).

## `/etc/muzzle/sudo-policy.json`

```json
{
  "v": 1,
  "allowedExclaves": ["ex_a1b2c3d4"],
  "profiles": [
    {
      "name": "systemctl-app",
      "execPath": "/usr/bin/systemctl",
      "argv": [
        { "enum": ["status", "restart", "reload"] },
        { "literal": "--" },
        { "enum": ["my-app.service", "nginx.service"] }
      ],
      "allowedCwd": ["/"],
      "runAsUid": 0,
      "runAsGid": 0,
      "env": { "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0" },
      "maxTimeoutMs": 30000,
      "maxOutputBytes": 262144
    }
  ]
}
```

- `policyHash = sha256(raw file bytes)` — attested by every exclave posture,
  so the console can show _which_ policy a host runs.
- **Deny-all everywhere it can be:** missing, corrupt, non-root or
  group/world-writable file → `policyHash: null` and every `prepare`/`exec`
  answers `policy_unavailable`; missing or empty `allowedExclaves` → no exclave
  is allowed; `profiles: []` → nothing matches.
- `execPath`: absolute, no `..`, root-owned, not group/world writable;
  interpreters/shells/re-executors (`sh`, `bash`, `dash`, `zsh`, `ksh`,
  `fish`, `python`, `python2`, `python3`, `perl`, `ruby`, `node`, `nodejs`,
  `bun`, `deno`, `env`, `sudo`, `su`, `doas`, `chroot`, `nsenter`, `unshare`)
  are denied by name, always. `defaultTimeoutMs` and `allowUnsafeInterpreter`
  are deprecated no-ops: still accepted so an old config loads, but ignored.
- `argv`: positional rules — `{ "literal": … }`, `{ "enum": [...] }`,
  `{ "regex": "^…$" }` (full match, no NUL/newline) — plus optional
  `rest: { regex, maxItems }` for trailing lists (package names, unit names).
  No shell expansion anywhere. A profile without explicit `argv` rules matches
  nothing, so `apt -o …` style tricks need a rule per argument shape.
- `allowedCwd` defaults to `["/"]` (exact-match list); the `cwd` must also be
  writable-checked for the caller.
- If the request names a `profile`, it must match strictly; otherwise the first
  profile matching `(execPath, argv, cwd)` wins and its name is fixed into the
  signed grant.

## Socket, group and `SO_PEERCRED`

Under systemd the runtime directory `/run/muzzle` is `0750
root:muzzle-sudo` and the socket `/run/muzzle/exec.sock` is chowned to
`socketGroup` with mode `0660` — file permissions are the first gate (an
outside uid cannot even traverse the directory). The second gate is the
kernel: every connection's `SO_PEERCRED` uid must be in `allowedUids`, or the
connection is dropped silently (with a `refused` audit line). No credentials
means no identity — the daemon never falls back to "the socket mode is the
auth". Running the binary by hand (no systemd) needs `/run/muzzle` created and
chowned manually.

## systemd scope

With `useSystemdScope: true` each run is spawned as
`systemd-run --quiet --collect --scope --unit=muzzle-exec-<jti8>
--property=KillMode=control-group --working-directory=<cwd> …`, which gives a
guaranteed cgroup-v2 kill of the whole tree on `cancel`/timeout (kill targets
`muzzle-exec-<jti8>.scope` — the `.scope` suffix is mandatory; without it the
silent `systemctl kill` failure lets a cancelled command run to its full
timeout). Without systemd (container, unit tests) the runner falls back to a
detached process group (`setsid` + `kill(-pgid)`).

`requireSystemdScopeForRoot` (default **true**) makes the fallback fail-closed
for root profiles: a `runAsUid: 0` command on a host without a real systemd
refuses with `exec_failed {reason: "scope_required"}` instead of silently
running outside a cgroup. That is why the e2e root suite and the smoke test
skip on hosts without `/run/systemd/system` rather than failing.

## Reload and shutdown

- **`SIGHUP`** (`systemctl reload muzzle-execd`): atomically re-reads
  `grant-keys.json` and `sudo-policy.json`. A corrupt keys file keeps the old
  keys active (a typo must not break the host); a removed keys file empties the
  set (deny-all). A corrupt/removed/non-root policy switches straight to
  deny-all. Every reload decision is logged to journald.
- **`SIGTERM`/`SIGINT`**: stop accepting new `exec`s, `SIGTERM → 3 s →
  SIGKILL` every active process group/scope, close `jti.db`, remove the
  socket. The `jti` store survives the restart, so a replayed grant is still
  rejected after `systemctl restart`.

## Signing keys: backup and restore

The Hub signs grants with `<dbDir>/sudo-grant-key.pem` (`0600`) and
`<dbDir>/sudo-grant-pub.pem` (`0644`) (override: `MUZZLE_SUDO_SIGNING_KEY_PATH`
/ `MUZZLE_SUDO_SIGNING_PUB_PATH`; staged rotation pair:
`MUZZLE_SUDO_SIGNING_*_NEXT_PATH`).

- **Back both files up together** with the database. They are one identity:
  the public half is what every host pins in `/etc/muzzle/grant-keys.json`.
- **A half pair on disk aborts startup** (a key without its public half cannot
  serve `GET /api/sudo/signing-keys`) — no silent regeneration. When _both_
  files are missing the pair is generated once; an unparseable PEM, a public
  key that does not match its private key, or an unsupported algorithm also
  abort, naming the files.
- **Losing the pair means a new `kid`.** Every host still pins the old `kid`,
  so grants signed with the new key are refused with
  `grant_invalid_signature` — a fan-out failure, fail-closed and loud (audit
  line per refusal), never a silent break. Restore the backed-up pair (or
  re-distribute the new public half to all hosts before promoting it) and the
  gate recovers without touching the exclaves.
- **Two-step rotation** (zero downtime, same pattern as
  [`cert-rotation.md`](../cert-rotation.md)): stage the next pair on the Hub →
  add `kid_new` to `grant-keys.json` on every host + `SIGHUP` → watch
  `GET /api/sudo/rotation-status?kid=<kid_new>` turn `safeToRotate: true` →
  promote. Old grants expire within ≤ 60 s.

## Diagnostics

| Symptom / code                       | Where                             | What to check                                                                                                                              |
| ------------------------------------ | --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `execd_unavailable` (client)         | `clients/basic` stderr, MCP error | daemon down (`systemctl status muzzle-execd`), wrong `MUZZLE_EXECD_SOCKET`, directory/socket permissions (`0750`/`0660`, group membership) |
| `policy_unavailable`                 | UDS error                         | `/etc/muzzle/sudo-policy.json` missing, corrupt, not root-owned or group/world writable → deny-all; `probe` shows `policyHash: null`       |
| `grant_invalid_signature`            | UDS error + audit `refused`       | `kid` not in `grant-keys.json` (rotate/redistribute mismatch), tampered `payloadB64`, or a key the host never pinned                       |
| `grant_host_mismatch`                | UDS error                         | grant signed for another `hostId` — two hosts sharing one `hostId` by copy-paste                                                           |
| `grant_expired` / `grant_replayed`   | UDS error                         | `exp` past / `iat` skew > `clockSkewSec` / `exp - iat > maxGrantTtlSec`; replay after a restart is expected (`jti.db` survives)            |
| `binary_changed`                     | UDS error                         | the binary changed between `prepare` and `exec` (TOCTOU check) — reinstall or re-profile                                                   |
| `binary_unsafe` / `binary_not_found` | UDS error                         | not a regular file / not root-owned / group-writable; or not in the fixed system `PATH`                                                    |
| `peer_unauthorized`                  | audit `refused`                   | `SO_PEERCRED` uid not in `allowedUids` (file permissions already passed — the kernel refused)                                              |
| `executor_busy`                      | UDS error, **retryable**          | `maxConnections`, `maxConcurrentExecs` or `maxConcurrentPerUid` reached                                                                    |
| `too_large`                          | UDS error                         | response exceeds the 4 MiB frame cap — lower `maxOutputBytes`                                                                              |
| `exec_failed {scope_required}`       | UDS error                         | root profile on a host without a systemd scope and `requireSystemdScopeForRoot: true`                                                      |

**Journald is the audit trail:** `journalctl -u muzzle-execd` shows one compact
JSON line per event (`exec`, `refused`, `cancelled`, `timeout`; statuses `ok`,
`error`, `cancelled`, `timeout`) with `hostId`, `exclaveId`, `requestId`,
`jti`, `callerUid`/`callerPid`, `profile`, `execPath`, `binarySha256`,
`argvCount`/`argvSha256` (the raw argv stays out of journald), `cwd`,
exit/signal, durations and byte counts — never raw stdout/stderr and never env
values. Refusals (including `SO_PEERCRED` drops) are audited too.

## Smoke and e2e

- `bun run smoke:execd-root` — `sudo`-driven end-to-end smoke: builds the
  binary if needed, writes throwaway root-owned config in a temp dir, runs the
  real daemon as root and drives it from `SMOKE_USER` (defaults to `SUDO_USER`,
  i.e. the invoking login; override explicitly to test another uid).
  `SMOKE_SCOPE=1` exercises the `systemd-run --scope` path, `SMOKE_KEEP=1`
  keeps the temp dir. `bun run smoke:execd-client` runs the client half
  directly (it expects the socket/key/kid arguments the root script passes).
- `bun run test:e2e` — the sudo suite in `e2e/sudo.e2e.ts` runs its root level
  only where `rootAvailable()` holds (Linux + `/run/systemd/system` +
  `sudo -n true`); elsewhere it skips, keeping developer runs green. The
  release gate runs it on a Linux/systemd host.

## Uninstall

`systemctl disable --now muzzle-execd`, remove the unit file and
`/usr/local/sbin/muzzle-execd`. `/etc/muzzle` and the signing-key pair can
stay — nothing references them once the unit is gone, and the pair is needed
again if the daemon returns.
