# `muzzle-execd` — operator runbook

**`muzzle-execd`** is the host root executor of the Sudo Gate: one root daemon
per Linux host, reachable only through a Unix domain socket
(`/run/muzzle/exec.sock`), with no network listener, no mTLS and no agent keys
(the daemon itself opens no network socket; commands it runs may use the
network — see "The invariants the runner applies" below). An exclave agent
(`clients/basic`, unprivileged) asks the Hub what to run, the
Hub signs the exact spec, and the daemon verifies that signature against
`SO_PEERCRED` and its pinned keys before it spawns anything. Design and
rationale: [`docs/design/sudo-gate.md`](../design/sudo-gate.md); the wire
contract lives in `packages/protocol/src/execd.ts`.

The gate is **allow-all** once `sudo_enabled` is on for an exclave: there is no
local command policy, no profile file and no bin list. What the daemon enforces
is the _envelope_ — a Hub-signed one-shot grant bound to this host, this caller
uid and this exact binary/argv/cwd, plus a fixed set of invariants (root-owned
binary, clean environment, systemd scope). What command that is, is decided on
the Hub. `sudo_enabled = 0` until an operator flips «Allow sudo» in the Console,
so installing the daemon changes nothing by itself.

## Install: one command

Run it as root on the target Linux host (systemd with cgroup v2). The command
comes **prefilled from the Console** (Exclaves → exclave → Sudo → _Host setup_):
the agent uid and a short-lived download token.

```bash
sudo ./muzzle-mcp --sudo-gate --allow-uid 1001
```

| Flag                    | What it does                                                                                                                           |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `--allow-uid <uid>`     | admit this **existing** uid (the Console prefills it)                                                                                  |
| `--agent-user <name>`   | admit this existing account instead of a uid                                                                                           |
| `--token <token>`       | Console download token: fetches `muzzle-execd` (and the fd-exec shim when the executor requires one) and (if absent) `grant-keys.json` |
| `--token-file <path>`   | read the token from a file, keeping it out of `~/.bash_history`                                                                        |
| `--execd-file <path>`   | offline fallback: install this `muzzle-execd` binary instead of downloading it                                                         |
| `--execd-sha256 <hex>`  | with `--execd-file`: require this sha256 of the file before installing                                                                 |
| `--shim-file <path>`    | offline fallback: install this `muzzle-execd-shim` (required only when the executor's `--requires-shim` probe says so)                 |
| `--shim-sha256 <hex>`   | with `--shim-file`: require this sha256 of the file before installing                                                                  |
| `--grant-keys-file <p>` | offline fallback: install this `grant-keys.json` instead of fetching it                                                                |
| `--force-downgrade`     | allow installing an older `muzzle-execd` than the one already present                                                                  |
| `--help`                | print usage text and exit                                                                                                              |

The installer refuses — loudly, before writing anything — when: it is not run
as root; there is no `/run/systemd/system`; the binary was built without an
embedded exclave id; the source directory is writable by anyone other than root
or the invoking admin (such as `/tmp`); the uid/account does not exist or is uid
`0`; the account is in
`sudo`/`wheel`/`admin`/`root` or has any `sudoers` rule (including one it
reaches through a group such as `%sudo`); there is no `muzzle-execd` source —
neither `--token` nor `--execd-file`, and the installed binary is absent, reports
no SemVer, or reports one outside this exclave's `execdVersionAllowed` range;
`grant-keys.json` is missing and there is no token and no
`--grant-keys-file`. **It never creates a user.** It also never
overwrites an existing `grant-keys.json` — that file is owned by rotation (see
`keys set` below) and by the two-step key dance.

The Console's `--token` is a download token minted by the Hub
(`POST /api/execd/download-token`). The Hub does **not** build `muzzle-execd`
locally anymore: it resolves the latest public `execd-v*` release of
`AngerHuman/Muzzle` (GitHub Releases are public; override with `MUZZLE_EXECD_GITHUB_REPO` / `MUZZLE_EXECD_GITHUB_API_BASE`),
downloads the `muzzle-execd-<version>-linux-<arch>` asset **and the
`muzzle-execd-shim-<version>-linux-<arch>` fd-exec shim** (the daemon fails
closed at exec time without its shim, so the two are distributed and installed
as a version-matched pair), verifies both sha256 against the release's
`sha256sums.txt`, caches them under `<artifactDir>/execd`, and serves them at
`GET /api/execd/download?token=…` and `GET /api/execd/download-shim?token=…`,
each with its `x-execd-sha256` header. Each half is single-use per token: the
executor download consumes the executor half, the shim download the shim half,
and the token dies once both halves are consumed (or at its 10-minute TTL).

**Legacy releases (predating the shim asset) install executor-only.** The
installer does not guess from a 401: it probes the staged binary itself with
`muzzle-execd --requires-shim` (prints `true` on shim-requiring builds; builds
predating the shim exit 2 on the unknown flag). A legacy executor installs
alone and never calls `download-shim`; a shim-requiring executor whose release
carries no shim asset is refused with a precise message (the Hub answers such
tokens with a dedicated `x-execd-shim-status: not-required` response, not a
bare 401). The same probe governs no-source re-runs: a legacy installed
executor is kept with no shim present.

`download-token.version` is the execd's own SemVer (the release tag), and
`GET /api/execd/latest` exposes it to the console for the soft
"update available" badge. Creating a release: tag `execd-vX.Y.Z` matching
`clients/execd/version.txt` — see `docs/versioning.md`.

Offline installs pass `--execd-file <path>` and, when the executor's probe
requires it, `--shim-file <path>` (both built by `clients/execd/build.sh`,
optionally pinned with `--execd-sha256` / `--shim-sha256`). Either way,
everything is staged and verified — the shim must report the executor's exact
version — BEFORE the first rename, and the service restarts only after both
are in place.

**Rollout constraint (old client vs new release):** an old `muzzle-mcp`
sudo-gate downloads only `/api/execd/download` and knows nothing about the
shim, so installing a _shim-requiring_ executor with it leaves the daemon
failing closed (`shim_missing`, audited) until the host is re-run with a
current client or `--shim-file`. Deploy the Hub and the `muzzle-mcp` client
**before** publishing a shim-requiring `execd-v*` release; the daemon's
fail-closed error is the safety net, not the rollout plan.

Re-running is idempotent and additive: the same exclave/uid changes nothing, and
a second exclave appends to `host.json` (keeping `hostId`). Service reload vs.
restart follows three cases:

- **Upgraded binary:** restarts `muzzle-execd.service`.
- **Changed unit file** (for example, migrating a v1 `--config`/`--policy` unit
  to the v2 `--host`/`--keys` unit): restarts `muzzle-execd.service`.
- **Unchanged binary and unchanged unit:** sends `SIGHUP` only
  (`systemctl reload muzzle-execd`).

On a host upgraded from v1, the installer also archives legacy
`/etc/muzzle/executor.json` and `/etc/muzzle/sudo-policy.json` to `*.migrated`.

### Re-running without a token

A re-run that only has to update `host.json`, the socket group or the unit does
not need the Console at all. With neither `--token` nor `--execd-file`, the
installer keeps `/usr/local/sbin/muzzle-execd` when it already reports a valid
SemVer inside this exclave's `execdVersionAllowed` range (default `*`) and
prints:

```
muzzle-execd /usr/local/sbin/muzzle-execd — unchanged 2.0.0 (installed; no token needed)
```

`muzzle-execd` has its **own** version (`clients/execd/version.txt`, currently
`2.2.0`; an installed `2.1.0` compares naturally as older than `2.2.0` and is
allowed under `*`). There is no protocol-version constant to match anymore.
A missing binary, a pre-2.0 one (no `--version`), an unparseable version, or a
version outside `execdVersionAllowed` is **refused** instead of quietly
reused — the refusal names the installed version (and the range) and points at
`--token` / `--execd-file`. Passing either flag always installs the bytes it
names; with `--execd-file` you can pin them with `--execd-sha256 <hex>` (the
token path already verifies the `x-execd-sha256` header), and the downgrade
guard still applies (`--force-downgrade`). `grant-keys.json` keeps its own rule:
never overwritten, and fetched only when it is absent and a token is given.

### The posture summary

The installer ends with what the Console will show, read back from the files it
just wrote:

```
sudo gate posture
  agent account     agent (uid 1001)
  exclave           ex_b9b8d009
  muzzle-execd      /usr/local/sbin/muzzle-execd (2.2.0)
  service           muzzle-execd reloaded (SIGHUP: host.json + grant-keys.json)
  socket            /run/muzzle/exec.sock
  host.json         host host_0194f0c0-… · uids [1001] · exclaves [ex_b9b8d009]
  grant keys        1 key(s): a1b2c3d4e5f60708
  probe             v2.2.0 · hostId host_0194f0c0-…
```

`probe` is a live reachability check, and it runs **as the agent uid** — the
same way [`muzzle-execd status`](#status) does it:

```bash
sudo -n -u #<uid> -- /usr/local/sbin/muzzle-execd --probe --socket /run/muzzle/exec.sock
```

(or `runuser -u <account> -- …` where sudo is absent; both are `no shell` argv
invocations). Root is never a caller: a probe as uid `0` is refused
(`peer_unauthorized`) and writes a `refused` line with `callerUid: 0` to
journald — on every install — so the installer does not do it. A probe that
cannot answer prints an informational line (`probe not answerable as uid 1001:
…`) and the install still exits `0`; a host with neither `sudo` nor `runuser`
prints `probe skipped (no sudo/runuser)` instead of falling back to root. A
missing socket still prints the `warning` line just above the probe result.

### What lands where

| Path                                       | Mode / owner            | Purpose                                                                                                                                                                                   |
| ------------------------------------------ | ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/usr/local/sbin/muzzle-execd`             | `0755 root:root`        | the host executor                                                                                                                                                                         |
| `/usr/local/sbin/muzzle-execd-shim`        | `0755 root:root`        | the fd-exec shim — a regular file, never a symlink (the daemon `lstat`s it and refuses links; installed only when the executor's `--requires-shim` probe says so; removed by `uninstall`) |
| `/etc/muzzle/grant-keys.json`              | `0644 root:root`        | pinned grant-signing public keys                                                                                                                                                          |
| `/var/lib/muzzle-execd/host.json`          | `0644 root:root`        | `hostId` + `allowedUids` + `allowedExclaves`                                                                                                                                              |
| `/var/lib/muzzle-execd/jti.db`             | `0600 root:root`        | the replay ledger (survives restarts on purpose)                                                                                                                                          |
| `/etc/systemd/system/muzzle-execd.service` | `0644 root:root`        | the unit                                                                                                                                                                                  |
| `/run/muzzle/exec.sock`                    | `0660 root:muzzle-sudo` | the UDS (`/run/muzzle` is `0750 root:muzzle-sudo`)                                                                                                                                        |

The installer also ensures the `muzzle-sudo` group exists and adds the agent
account to it. Everything above is written atomically (temp file → `fsync` →
`rename`) and root-owned; the daemon re-checks ownership on `host.json` and
`grant-keys.json` at startup and refuses a file that is a symlink, not a
regular file, not root-owned, or group/world writable.

### The agent's MCP binary is _not_ installed by this command

`--sudo-gate` no longer copies itself anywhere. The binary the agent runs is
user-owned and self-updating
([`../design/self-update.md`](../design/self-update.md)):

```text
~<agent>/.local/share/muzzle/<exclaveId>/muzzle-mcp        0700 <agent>
~<agent>/.local/share/muzzle/<exclaveId>/muzzle-mcp.prev   0700 <agent>   # one-step rollback
```

Root must not write that path: the whole point is that the agent's own process
replaces the file at the next update, and a root-owned copy would be a stale
second binary nobody can update. The installer reports the exact path in its
posture summary (`runtime …`) and warns — without touching anything — when that
directory exists with another owner or with group/world access:

```text
  runtime           /home/agent/.local/share/muzzle/ex_b9b8d009/muzzle-mcp (agent-owned, mode 0700)
  warning           /home/agent/.local/share/muzzle/ex_b9b8d009 is owned by uid 0, not the agent uid 1001; fix it before the agent runs
```

Fix it as the agent, not as root:

```bash
sudo chown -R agent:agent /home/agent/.local/share/muzzle/ex_b9b8d009
sudo -u agent chmod 0700 /home/agent/.local/share/muzzle/ex_b9b8d009
```

### Migrating a host that still runs the root-owned copy

Hosts installed before self-update run `/opt/muzzle/agents/<exclaveId>/muzzle-mcp`.
Moving one over is a one-off, per host, and takes four steps — the full rationale
is in [`../design/self-update.md`](../design/self-update.md) §8:

```bash
# 1. Build the release in the Console (Exclaves → Update), download the artifact.
# 2. Install it as the agent, in the user-owned runtime path.
sudo -u agent install -d -m 0700 /home/agent/.local/share/muzzle/<exclaveId>
sudo -u agent install -m 0700 ./muzzle-<name>-<prefix>      /home/agent/.local/share/muzzle/<exclaveId>/muzzle-mcp
sudo -u agent /home/agent/.local/share/muzzle/<exclaveId>/muzzle-mcp --self-check

# 3. Point the agent's MCP config at the new path, then restart the agent.
#    systemctl --user restart agent-gateway     # reference host

# 4. Remove the stale root-owned copy. host.json, /etc/muzzle and the
#    executor are untouched: the host did not change, only the file it runs.
sudo rm -rf /opt/muzzle/agents/<exclaveId>
```

After step 3 the host updates itself; later releases need no manual step at all.

## `host.json`

```json
{
  "v": 1,
  "hostId": "host_0194f0c0-1111-7222-8333-444455556666",
  "allowedUids": [1001],
  "allowedExclaves": ["ex_b9b8d009"]
}
```

| Field             | Rule                                                                                                                                                                                                                              |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `v`               | must be `1`                                                                                                                                                                                                                       |
| `hostId`          | `8..128` chars of letters, digits, `.`, `_`, `-`; generated once at install as `host_<uuidv7>`. **Immutable**: every grant is bound to it, and a `SIGHUP` that finds a different value refuses the reload and keeps the old state |
| `allowedUids`     | whole numbers `>= 1`, unique — the uids `SO_PEERCRED` must match to reach the socket. `0` is rejected: root is the executor, never a caller                                                                                       |
| `allowedExclaves` | non-empty strings (≤ 128 chars), unique — the exclave ids whose grants this host honours                                                                                                                                          |

The shape is owned by `packages/protocol/src/host-state.ts` and validated by
both sides: the installer writes the file with the same validator the daemon
runs, so writer and reader cannot drift. An empty `allowedUids` or
`allowedExclaves` list is an explicit **deny-all**, not a corrupt file. A broken
`host.json` is a startup failure, never a silent empty state: an executor that
boots with no admitted uid looks healthy in `systemctl status` while refusing
every agent.

`host.json` is the whole local authorization. There is **no**
`/etc/muzzle/sudo-policy.json` and **no** `/etc/muzzle/executor.json` any more:
the policy file is gone with the profile model, and every resource/time ceiling
is compiled into the binary (`EXECD_DEFAULTS` in `clients/execd/src/config.ts` —
60 s grant TTL, 5 s clock skew, 2 concurrent execs (2 per uid), 128 connections,
600 s max timeout, 1 MiB max output, `systemd-run --scope` with
`TasksMax=256` / `MemoryMax=512M`, and `requireSystemdScopeForRoot: true`).
Nothing on disk can widen them. The socket path, socket group and `jti.db` path
default to the values above and can be overridden with `--socket`,
`--socket-group` and `--jti` (the installer's unit passes none of them).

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

Public keys arrive **out-of-band, by the operator, under root** — there is no
TOFU auto-pickup over the agent channel. Each `pubPem` must parse, its
algorithm must equal `alg` (`ed25519` or `ml-dsa-65`), and
`kid = sha256(spkiDer).slice(0, 16)` must match; a duplicate `kid` is rejected.
An empty `keys` array is valid and means deny-all. During a two-step rotation
the array carries `[old, new]` and `probe` reports both as `pinnedGrantKids`.

## CLI

`muzzle-execd` with no command runs the daemon — that is what the unit does;
everything else is a read-mostly operator command. Usage: `muzzle-execd --help`.

| Command                                      | What it does                                                                                                     |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `muzzle-execd` (or `muzzle-execd run`)       | run the executor (the unit's `ExecStart`)                                                                        |
| `muzzle-execd --version`                     | print the execd's own SemVer (`clients/execd/version.txt`, e.g. `2.2.0`) — exactly one line                      |
| `muzzle-execd status`                        | diagnose the host, read-only — see below                                                                         |
| `muzzle-execd keys set <path>`               | validate `<path>`, install it as `--keys` atomically, `SIGHUP` the daemon                                        |
| `muzzle-execd uninstall [--purge] [--force]` | `disable --now`, remove the unit + binary + shim; `--purge` also drops `/etc/muzzle` and `/var/lib/muzzle-execd` |

`keys set` reads `<path>` under the daemon's own root-owned-file rule, so the
source must already be root-owned and not group/world-writable. Copy it into
place first, then rotate:

```bash
sudo cp ~/grant-keys.json /etc/muzzle/grant-keys.next
sudo muzzle-execd keys set /etc/muzzle/grant-keys.next
```

Flags (accepted by every command):

| Flag                 | Default                             | Meaning                                                                      |
| -------------------- | ----------------------------------- | ---------------------------------------------------------------------------- |
| `--host <path>`      | `/var/lib/muzzle-execd/host.json`   | `host.json`                                                                  |
| `--keys <path>`      | `/etc/muzzle/grant-keys.json`       | `grant-keys.json` (the `keys set` target)                                    |
| `--socket <path>`    | `/run/muzzle/exec.sock`             | UDS path                                                                     |
| `--socket-group <g>` | `muzzle-sudo`                       | group chowned onto the socket (`0660`)                                       |
| `--jti <path>`       | `/var/lib/muzzle-execd/jti.db`      | replay ledger                                                                |
| `--shim <path>`      | `/usr/local/sbin/muzzle-execd-shim` | the fd-exec shim (required when the build's `--requires-shim` probe says so) |

Any unknown flag or subcommand exits `2` with the usage text: a typo in a unit
file must never start the executor on defaults.

### `status`

Answers "is this host actually serving the gate?" without touching the daemon
and **without opening any Hub or exclave session** — it reads no secret and
writes nothing.

```bash
sudo /usr/local/sbin/muzzle-execd status
```

It prints `hostId`, `allowedUids` (with the local account name when
`/etc/passwd` resolves it), `allowedExclaves`, the pinned grant `kid`s, the
socket path with mode/owner/group, and `systemctl is-active muzzle-execd`.
It validates both files through the daemon's own loaders, so a broken
`host.json` or `grant-keys.json` is reported here exactly as it would fail at
startup.

For reachability it does the honest check root cannot fake: for each allowed
uid it spawns

```bash
sudo -n -u #<uid> -- <this binary> --probe --socket <socket>
```

(or `runuser -u <account> -- …` where sudo is absent) and the hidden `--probe`
mode makes exactly one UDS `probe` and exits `0`/`1`. Without root the probes
are skipped with that reason printed; on a host with neither `sudo` nor
`runuser` the socket mode/group is all that can be checked, and the command
says so instead of implying success.

It also **warns loudly** when an allowed uid is in `sudo`/`wheel`/`admin`/`root`
or has a `sudoers` rule (main file or `/etc/sudoers.d/*`, including group and
`User_Alias` rules), and when an admitted uid has no account at all.

Exit code: `0` when the two files, the unit, the socket and the per-uid probes
are all good; `1` when anything in that chain is broken; `2` on a usage error.
Root-equivalence warnings do **not** change the exit code — they describe a host
that works while being riskier than it should be, which is exactly what an
operator must see without being blocked.

### `keys set <path>`

The rotation path (the installer writes keys only when the file is absent):

```bash
sudo /usr/local/sbin/muzzle-execd keys set /root/grant-keys.json
```

1. validates `<path>` with the daemon's own `loadGrantKeys` — including the file
   rule: regular file, root-owned, not group/world writable. A symlink is
   refused. Nothing is written when validation fails;
2. re-serialises it canonically and writes `--keys` (`0644 root:root`)
   atomically: temp file in the same directory → `fsync` → `rename` → `fsync`
   the directory. A reader sees the old file or the new one, never a partial
   set;
3. runs `systemctl reload muzzle-execd` (the unit's
   `ExecReload=/bin/kill -HUP $MAINPID`) and prints the new `kid`s. If the
   reload fails the command exits `1` and says the file is in place but the
   daemon still holds the previous set.

`{"v":1,"keys":[]}` is accepted on purpose: it is the emergency-revoke shape
(every grant refused), and the command labels it as such instead of reporting
success quietly.

### `uninstall [--purge] [--force]`

```bash
sudo /usr/local/sbin/muzzle-execd uninstall            # keep /etc/muzzle + /var/lib/muzzle-execd
sudo /usr/local/sbin/muzzle-execd uninstall --purge    # remove them too
```

It warns first that stopping the daemon kills a command that is running right
now, then `systemctl disable --now muzzle-execd`, removes the unit, runs
`systemctl daemon-reload`, removes `/usr/local/sbin/muzzle-execd` and the
fd-exec shim `/usr/local/sbin/muzzle-execd-shim`. A failed
`disable` is a warning and the file removal continues (a broken host must still
be cleanable); a failed `daemon-reload` is an error (exit `1`).

Because one daemon serves the whole host, a `host.json` that lists **more than
one exclave** is refused unless `--force`: the refusal prints each exclave id
and the admitted uids, so nobody discovers the blast radius afterwards. It never
deletes an agent account or a home directory — and it does not touch
`~/.local/share/muzzle/*` either: those binaries belong to the agents, not to
this command.

## Socket, group and `SO_PEERCRED`

Under systemd the runtime directory `/run/muzzle` is `0750 root:muzzle-sudo` and
`/run/muzzle/exec.sock` is chowned to `socketGroup` with mode `0660` — file
permissions are the first gate (an outside uid cannot traverse the directory).
The second gate is the kernel: every connection's `SO_PEERCRED` uid must be in
`host.json`'s `allowedUids`, or the connection is dropped silently (with a
`refused` audit line). No credentials means no identity — the daemon never
falls back to "the socket mode is the auth". The uid list is read per
connection, so a `SIGHUP` that admits a new exclave takes effect without a
restart. Running the binary by hand (no systemd) needs `/run/muzzle` created and
chowned manually.

## The invariants the runner applies to every command

The allow-all channel has no profiles, so these are the only command-shape
rules left — and they are **sanity guards, not a security boundary**:

- the command is resolved through a fixed `PATH`
  (`/usr/sbin:/usr/bin:/sbin:/bin`), never `process.env.PATH`;
- the binary must be a regular, root-owned, non-group/world-writable file whose
  **entire directory chain** is root-owned and non-writable;
- `sha256` is re-checked between `prepare` and `exec` (a changed binary is
  `binary_changed`);
- the interpreter denylist (`sh`, `bash`, `dash`, `zsh`, `ksh`, `fish`,
  `python*`, `perl`, `ruby`, `node`, `bun`, `deno`, `env`, `sudo`, `su`,
  `doas`, `chroot`, `nsenter`, `unshare`) refuses the obvious "run a shell and
  do anything" foot-gun. It is trivially bypassable (`busybox sh`, a compiled
  wrapper, `awk`'s `system()`); it keeps an audit line legible, nothing more;
- the child environment is built by the runner (`PATH`, `HOME`, `LANG` only — no
  `LD_*`, no inherited variables);
- root runs happen inside `systemd-run --quiet --collect --scope
  --unit=muzzle-exec-<jti> --property=KillMode=control-group …` (using the full
  32-hex `jti` without hyphens) with `TasksMax`/`MemoryMax` from the compiled-in
  defaults. A root run on a host without a real systemd scope is refused
  (`exec_failed {reason: "scope_required"}`) rather than silently demoted.
- the command **can use the network** (`AF_INET`/`AF_INET6` — `apt-get update`,
  `curl`, package mirrors all work). The generated unit deliberately carries no
  `RestrictAddressFamilies` (nor `ProtectHome=read-only` or a restrictive
  `UMask`): a `systemd-run --scope` child is forked inside the execd unit and
  inherits its seccomp filter, mount namespace and umask, so such a directive
  would constrain the payload (`EAFNOSUPPORT` for IPv4/IPv6, read-only `/root`,
  0640 file modes), not just the daemon — and a root payload could bypass it
  anyway, so it was never a boundary. The daemon binary itself still opens no
  network listener; what a command may do is decided on the Hub, not here.

## Blast radius

Blunt version, because operators deserve it before they flip the switch:

- **A compromised agent gets root on this host.** It can ask the Hub for any
  command, and while `sudo_enabled = 1` the Hub signs it. Everything the gate
  refuses is an _invariant_ (host identity, caller uid, exclave pairing, pinned
  key, `jti`, root-owned binary), not a judgement about the command.
- **A compromised Hub gets root on every host** whose `grant-keys.json` pins its
  key — up to and including signing whatever it wants for each `allowedExclaves`
  entry. The only local counterweight is `host.json` (which uids, which
  exclaves) and the deny-all shapes (empty `keys`, empty `allowedUids`,
  empty `allowedExclaves`), plus `systemctl stop muzzle-execd`.
- **The denylist is a sanity guard, not a boundary.** Do not count on it in any
  threat model. If you need "only these commands", that restriction belongs on
  the Hub as risk scoring / approval (separate ticket, before signing), not on
  the host.
- **Revocation is bounded by `exp` (≤ 60 s) and `timeoutMs`.** An agent that
  already holds a grant and ignores the `sudo.revoke` nudge can use it exactly
  once inside that window; a running command is killed only if the agent
  cooperates (`cancel`) or the timeout fires.
- The mitigations that do hold: a short-lived signed one-shot grant per call,
  root-owned paths with a `sha256` re-check, a replay ledger that survives
  restarts, a full audit line per call, and the fact that the gate is off
  (`sudo_enabled = 0`) on every exclave by default.

## Reload and shutdown

- **`SIGHUP`** (`systemctl reload muzzle-execd`, or `keys set`): atomically
  re-reads `grant-keys.json` and `host.json`. A corrupt keys file keeps the old
  keys active (a typo must not take a working host offline); a removed keys file
  becomes the empty set (deny-all); a broken or removed `host.json` keeps the
  previous state (the uids/exclaves already being served keep working); a
  `host.json` whose `hostId` changed is refused outright, because every signed
  grant is bound to the old identity. Every decision is logged to journald.
- **`SIGTERM`/`SIGINT`**: stop accepting new `exec`s, `SIGTERM → 3 s → SIGKILL`
  every active process group/scope, close `jti.db`, remove the socket. The `jti`
  store survives the restart, so a replayed grant is still rejected after
  `systemctl restart`.

## Signing keys: backup and restore

The Hub signs grants with `<dbDir>/sudo-grant-key.pem` (`0600`) and
`<dbDir>/sudo-grant-pub.pem` (`0644`) (override: `MUZZLE_SUDO_SIGNING_KEY_PATH`
/ `MUZZLE_SUDO_SIGNING_PUB_PATH`; staged rotation pair:
`MUZZLE_SUDO_SIGNING_*_NEXT_PATH`).

- **Back both files up together** with the database. They are one identity: the
  public half is what every host pins in `/etc/muzzle/grant-keys.json`.
- **A half pair on disk aborts startup** (a key without its public half cannot
  serve `GET /api/sudo/signing-keys`) — no silent regeneration. When _both_
  files are missing the pair is generated once; an unparseable PEM, a public key
  that does not match its private key, or an unsupported algorithm also abort,
  naming the files.
- **Losing the pair means a new `kid`.** Every host still pins the old one, so
  grants signed with the new key are refused with `grant_invalid_signature` — a
  fan-out failure, fail-closed and loud (one audit line per refusal), never a
  silent break. Restore the backed-up pair (or re-distribute the new public half
  to all hosts before promoting it) and the gate recovers without touching the
  exclaves.
- **Two-step rotation** (zero downtime, same pattern as
  [`cert-rotation.md`](../cert-rotation.md)): stage the next pair on the Hub →
  add `kid_new` to `grant-keys.json` on every host (`muzzle-execd keys set
  <file>` does the write + `SIGHUP` in one step) → watch
  `GET /api/sudo/rotation-status?kid=<kid_new>` turn `safeToRotate: true` →
  promote. Old grants expire within ≤ 60 s.

## Diagnostics

| Symptom / code                       | Where                             | What to check                                                                                                                                                                                                                |
| ------------------------------------ | --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `execd_unavailable` (client)         | `clients/basic` stderr, MCP error | daemon down (`muzzle-execd status`), wrong `MUZZLE_EXECD_SOCKET`, directory/socket permissions (`0750`/`0660`, `muzzle-sudo` membership)                                                                                     |
| `executor_version_not_allowed`       | Hub-side 409 on `sudo.request`    | the attested execd version is outside the posture's `execdVersionAllowed` range — update the host (`sudo ./muzzle-mcp --sudo-gate --allow-uid <uid> --token <tok>`, or `--execd-file` offline); the Console shows `outdated` |
| `peer_unauthorized`                  | UDS error + audit `refused`       | `SO_PEERCRED` uid not in `host.json` `allowedUids`; or the exclave id is not in `allowedExclaves`; or the grant's `callerUid` is another uid                                                                                 |
| `grant_invalid_signature`            | UDS error + audit `refused`       | `kid` not pinned on this host (rotation mismatch), tampered `payloadB64`, or an algorithm drift between the Hub and the pinned key                                                                                           |
| `grant_host_mismatch`                | UDS error                         | grant signed for another `hostId` — two hosts sharing one `host.json` by copy-paste                                                                                                                                          |
| `grant_expired`                      | UDS error                         | `exp` passed, `iat` in the future beyond the 5 s skew, or `exp - iat` over the 60 s ceiling                                                                                                                                  |
| `grant_replayed`                     | UDS error + audit                 | the `jti` was already spent (`jti.db` survives restarts, so this is expected after a retry — mint a fresh request)                                                                                                           |
| `binary_changed`                     | UDS error                         | the binary changed between `prepare` and `exec` (the TOCTOU re-check)                                                                                                                                                        |
| `binary_unsafe` / `binary_not_found` | UDS error                         | not a regular file / not root-owned / group-writable / a non-root-writable path chain breaks; or not on the fixed `PATH`                                                                                                     |
| `executor_busy`                      | UDS error, **retryable**          | `maxConnections` (128), `maxConcurrentExecs` (2) or `maxConcurrentPerUid` (2) reached                                                                                                                                        |
| `too_large`                          | UDS error                         | the response exceeds the 4 MiB frame cap                                                                                                                                                                                     |
| `exec_failed {scope_required}`       | UDS error                         | a root run on a host without a systemd scope (`/run/systemd/system` missing, container)                                                                                                                                      |

`muzzle-execd status` is the first stop for all of the above: it separates "the
inputs are broken" (exit `1`) from "an allowed uid cannot connect" (also exit
`1`, but named per uid) from "the host works and is riskier than it should be"
(warnings, exit `0`).

**Journald is the audit trail:** `journalctl -u muzzle-execd` shows one compact
JSON line per event (`exec`, `refused`, `cancelled`, `timeout`; statuses `ok`,
`error`, `cancelled`, `timeout`) with `hostId`, `exclaveId`, `requestId`,
`jti`, `callerUid`/`callerPid`, `execPath`, `binarySha256`,
`argvCount`/`argvSha256` (the raw argv stays out of journald), `cwd`,
exit/signal, durations and byte counts — never raw stdout/stderr and never env
values. Refusals (including `SO_PEERCRED` drops) are audited too.

## Smoke and e2e

- `bun run test:e2e` — the sudo suite in `e2e/sudo.e2e.ts`. Its root level runs
  only where `rootAvailable()` holds (Linux + `/run/systemd/system` +
  `sudo -n true`); elsewhere it skips, keeping developer runs green. The release
  gate runs it on a Linux/systemd host. It writes a throwaway
  `host.json`/`grant-keys.json` in a temp dir and launches
  `muzzle-execd --host … --keys … --socket …` (`e2e/helpers/execd.ts`).
- `bun run smoke:execd-root` — the `sudo`-driven smoke harness
  (`scripts/smoke-execd-root.sh` + `scripts/smoke-execd-client.ts`). It writes a
  throwaway `host.json`/`grant-keys.json`, stages the fd-exec shim in a
  root-owned directory under a safe parent (the daemon refuses a shim on a
  user-writable path chain, so `/tmp` cannot hold it), starts
  `muzzle-execd --host … --keys … --socket … --socket-group … --jti … --shim …`,
  and runs the client as the unprivileged `SMOKE_USER`. Set `SMOKE_USER` to a
  non-root login and `EXECD_BIN`/`EXECD_SHIM` to built binaries (or let the
  script build `dist/muzzle-execd` + `dist/muzzle-execd-shim`).

## Uninstall

```bash
sudo /usr/local/sbin/muzzle-execd uninstall [--purge] [--force]
```

See the CLI section above. After it: the unit, `/usr/local/sbin/muzzle-execd`
and the fd-exec shim `/usr/local/sbin/muzzle-execd-shim` are gone, the socket
disappears with the service, and each exclave's
`muzzle-mcp` reports `sudo_unavailable` (secrets keep working). `/etc/muzzle`
and `/var/lib/muzzle-execd` survive unless `--purge`; keeping them is the safe
default, because `host.json` carries the `hostId` every future grant must be
bound to.
