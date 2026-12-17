# Study: how a binary MSP server updates itself automatically, without user intervention

## 0. Interpretation of the question

The repository has no literal identifier "MSP"; we interpret the term as a
**Muzzle server packaged as a compiled binary** ("binary MSP server" — binary
platform server). Two concrete objects in the repo correspond to this:

- **Muffle backend** (`server/src/index.ts`) — currently launched via
  `bun server/src/index.ts` (`Dockerfile` CMD), not a binary.
- **Muzzle client** (`clients/basic`) — an MCP binary compiled into an ELF executable
  via `bun build --compile` (`dist/muzzle-client-zig` — example of a compiled
  binary: `ELF 64-bit LSB executable, x86-64, statically linked, stripped`,
  635192 bytes).

"Updating itself" without user intervention = replacing the executable image and
restarting, initiated either by the process itself (polling, WS event) or by an
external trigger (systemd timer/cron/orchestrator).

## 1. How binaries are built today (muffler context)

- `server/src/index.ts` — `POST /build`: creates `token = crypto.randomUUID()`
  and calls `compileClient` (`server/src/builder/index.ts`).
- `compileClient` — `Bun.spawn(["sh", config.build.script], { env: { BASE_URL,
  TOKEN, OUTFILE, BUILD_TARGET } })`; defaults to `clients/basic/build.sh`.
- `build.sh` — `bun build --compile --define process.env.TOKEN="..." --outfile $OUTFILE`.
- Verification of "token embedded in binary": `docs/secretless-binary.md` (§0):
  `strings -a dist/muzzle-client | grep LEGACY_CANARY` →
  `token = "LEGACY_CANARY_TOKEN_7f3a9c"`.

Current model: the server builds a client **for a specific request** (a new token
for every `/build`). There is no native mechanism for updating a running binary
in the repo (grep: no `selfupdate`, `execve`, `rename(` — except `name?.replace()`
in `server/src/builder/index.ts:24`).

## 2. Catalog of unattended self-update mechanisms

### 2.1 Delivery channels

1. **Local release directory / static file server.** The "build a release —
   stage sits nearby" pattern. Exists both as the `self_update` crate (backends:
   GitHub/GitLab/Gitea/Gitee/S3/GCS/Spaces + `Manifest (any static file server)`)
   and as implementations delivering from an arbitrary directory.
2. **HTTP(S) self-fetch:** GitHub API/Releases/CDN (`akurai` CLI, `akurai update`;
   `tealstreet update`), GitHub API images (`expose`).
3. **Muffle-native:** Muzzle already has an HTTP client-server channel: `GET /_temp/secret[/:key]`
   with the `x-token` header (`server/src/index.ts`). Adding `GET /version`,
   `GET /releases/latest` (+ release signature) is the minimal Muffle-flavored
   update channel.
4. **WebSocket channel:** `muffler_mvp.md` already describes a "Persistent WebSocket connection
   between the MCP binary and the backend" (session management, kill-switch) — precedent:
   the server can push events to a live process.
5. **System managers:** systemd (unit, `ExecReload`, `Restart=always`,
   timer), cron/CI, Homebrew/Scoop/WinGet, Docker/Kubernetes, npm -g.
   "Without user intervention" here means: initiated by an external trigger,
   not by a human in a UI.

### 2.2 Update initiation

- **Built-in poller:** periodic version check (release endpoint,
  embedded version + manifest). Fits the Muffle client (it already has an
  HTTP client and a loop via standard MCP libraries).
- **WS event** from the backend (design from `muffler_mvp.md`).
- **External trigger** (systemd timer/cron/CI).

### 2.3 Versioning and comparison

- Version is embedded into the binary: `-D "SERVER_VERSION=N"` (test bench), Go
  `-ldflags -X main.version=...`, Rust `CARGO_PKG_VERSION`, Zig, etc.
- SemVer comparison; monotonicity — do not update to a lower/equal version; allow
  manual override (`--pin`).
- Release manifest: `latest.json` (tarve, Ed25519-signed), `manifest.json`
  (test bench), GitHub Release `tag_name` + assets (akurai), `version.json`
  (`experiments/obfuscation-bench`, `out/agents` — examples).

### 2.4 Verification and trust

- **Hash:** sha256 vs manifest — `expose` docs: "Signature verification is
  mandatory; there is no checksum-only fallback"; `goselfupdate`:
  "Verification precedes extraction"; `strongo/selfupdate`: wrapper around
  checksum verification of release artifacts.
- **Signature:** Ed25519/ECDSA over the release manifest — `tarve` (`latest.json`),
  `expose` (mandatory), `self_update` crate (`verify_archive`), OpenSSL
  `dgst -sha256 -verify`, `gh attestation verify`, `cosign verify-blob`.
- **TOFU** — tarve: key is published in the repo.
- **Pinning the public key in the binary:** Muzzle already uses this as a
  technique: "Broker pinning" — `docs/secretless-binary.md` §4.2
  ("broker URL, broker public key"), §4.4 ("DPoOP/tls-exporter",
  "channel pinning").

### 2.5 Switching (swap) on Linux/macOS

Confirmed by web research sources and the test bench (see §5):

- **Staging in the same directory** — `kibuild-mcp/setup.go`:
  `os.OpenFile(tmp, ..., 0755)` in the exe directory, avoiding `/tmp`.
- **Atomic `rename(2)` over a running file** —
  Stack Overflow "Replacing a running executable in linux": "Copy new
  executable to a local file. Verify local file. unlink() existing
  executable. rename() new executable to the correct name... the application
  will keep running after the unlink() — the kernel won't release the
  underlying data until all executing copies are finished. You can then even
  just use execve() to have the currently-running process replace itself
  with the newly uploaded version."
  (Modules: `self_replace` crate — "On Unix systems this is a simple feat";
  `expose`: atomic rename + exec.)
- **Cannot write via `O_TRUNC`:** `ETXTBSY` — Penguin Gym "Fixing 'Text file
  busy'": use `mv`/`install`, "Place the new file in the same directory,
  then rename".
- **`.old` backup:** TealStreet docs: "renames the running one to .old, renames
  the download into its place... The current process keeps running the old
  binary"; `kibuild-mcp`/`1995parham`: rollback —
  `if (err := os.Rename(tmp, exe); err != nil { _ = os.Rename(old, exe); ... }`.
  `1995parham-learning/auto-update-binary` (sketched in the test bench): two-binary +
  atomic replacement via `os.Rename` + `.old` + rollback on failure.
- **PID preservation via `execve`** — expose: "PID, arguments, and
  environment stay the same"; `expose` docs also: "stop the service, then
  use exec to replace the process image".
- **Windows:** renaming a running `.exe` to `.old` is allowed ("cannot be
  deleted or written over, but CAN be renamed"); `.old` is cleaned up after restart.

### 2.6 Self-update security

- **Fail closed:** all errors BEFORE rename leave the old binary intact:
  `strongo/selfupdate`: "Every write the package performs is staged... Every
  step that can fail — release lookup, download, checksum mismatch, staging,
  permission — fails before that rename, leaving the previous binary exactly
  as it was"; `gosefupdate`: "The release's binary is staged in the target's
  own directory, flushed to disk, and renamed into place. An interrupted
  update cannot leave a half-written executable".
- **Backup/rollback** (see 2.5).
- **Managed installs are never overwritten:** `strongo/selfupdate`:
  "A managed install is never overwritten directly"; "An unrecognized
  install is never treated as safe to overwrite... Ambiguity fails closed".
- **Symlink resolution:** `filepath.EvalSymlinks(exe)` — `kibuild-mcp`.
- **Permissions:** `chmod 0755` on the staging file; "try the install script with sudo"
  — `kibuild-mcp`; `canInstallUpdate()` — `tealstreet` (under `/usr/bin` — refuse).
- **Atomicity + fsync:** `gosefupdate`: staged same-dir + single rename.
- **No automatic `.old` cleanup** — `self_replace`: "It’s not recommended to run
  automatic cleanup..."; `nametag`/`1995parham`: cleanup in the second process.
- **Monotonicity + pin:** `gosefupdate`/`akurai`: version from release tag,
  semver comparison, `--check`/`--pin`.

### 2.7 Muffle specifics (specific to this repository)

- Muffle client: TOKEN is embedded in the binary → pinned publishing key (or TOFU) +
  manifest signature — instead of the current ad-hoc channel.
- Muffle backend: `POST /build` generates `crypto.randomUUID()` for each
  `/build` → the new binary can re-acquire the session; self-update of the token
  does not break sessions (PID is preserved across exec).
- Backend update "without user intervention" (though with admin involvement):
  Docker/Kubernetes — orchestrator restarts the pod/container
  (`systemd ExecReload` — admin). Client self-update — polling or WS.
- Muffle-native `/_temp/secret` — channel for "new binary + new token".

## 3. Test bench: `experiments/self-update`

### What is built

Binary server `muzzle-server` (C + gcc, `server.c`) — a "binary MSP server":

1. Version is embedded at build time (`-DSERVER_VERSION=N`, see `make_release.sh`).
2. Own path: `readlink("/proc/self/exe")` — repo precedent:
   `experiments/obfuscation-bench/lib.ts` (`exe_dir`, lines 351–361, `readlink`).
3. Checks `repo/manifest.json` once per second:
   `{"version": "N", "file": "server-vN", "sha256": "<hex>"}`.
4. If the manifest version is higher than its own:
   - copies the specified binary to `<self>.new` (staging, same fs);
   - verifies `sha256sum` against the manifest — **mismatch → "not updating"**
     (fail closed);
   - otherwise: `rename(self -> self.old)`; `rename(self.new -> self)`; `execl(self)` —
     new image with the same PID; `self.old` is the rollback image.
5. Dedup: does not retry the same (version, hash) target.

### Scenario and evidence (`run.sh`)

- [1] Build v1..v4, input hashes.
- [2] Manifest v2 published, v1 started.
- [3] Manifest v3 → expect transition v2→v3.
- [4] Negative: manifest v4 with wrong hash — update must be rejected.
- [5] Fix manifest v4 (correct hash) → expect transition v3→v4.
- [6] Checks: `sha256(out/muzzle-server) == sha256(repo/server-v4)`,
  `sha256(out/muzzle-server.old) == sha256(repo/server-v3)`.
- [7] Server log — evidence of every step.
- [8] `ls -l out/`.

### Results of running `./run.sh` (2026-11-24, evidence)

See `experiments/self-update/README.md` — the log and checks are shown in §Result.
Key observations:

- `phase A ok: v1 -> v2, pid=637939 (unchanged across exec)`
- `phase B ok: v2 -> v3, pid=637939 (unchanged)`
- `phase C ok: hash mismatch rejected, server still on v3 (fail closed)`
- `phase D ok: v3 -> v4, pid=637939 (unchanged)`
- Log: `v1 up, pid=637939` → `update available: v2` → `v2 verified (sha256 match)`
  → `swapped: .../out/muzzle-server -> .../out/muzzle-server.old; exec .../out/muzzle-server`
  → `v2 up, pid=637939` (hashes: `out/muzzle-server == repo/server-v4`,
  `out/muzzle-server.old == repo/server-v3`).
- `== RESULT: PASS — self-update works, PID preserved, fail-closed on bad hash ==`

Thus, the pattern [poll → compare version → verify hash → stage →
rename+exec (+ `.old` rollback)] works on Linux: `rename(2)` over a
running ELF is valid (the kernel keeps the old inode until the process exits),
and `execl` on the new path starts the new image with the same PID.

## 4. Conclusions

**How can a binary server update itself without user intervention?**
Pattern:

1. Version embedded in binary + pinned key/manifest (public part of the signature).
2. Version comparison (semver/monotonic).
3. Delivery (self-polling, WS event, external trigger).
4. Verification before swap (hash and/or signature).
5. Staging file alongside → atomic `rename(2)` of the executable → `execve`
   (PID preserved) or supervisor restart.
6. `.old` backup + rollback on errors before/during swap; fail closed.

**Muzzle specifics:**

- Muffle backend — via Docker/systemd (orchestrator, no user involvement).
- Muffle client — self-update: channel = `GET /_temp/secret` + new token,
  or the WS channel from `muffler_mvp`; verification = release manifest signature +
  pinned key; swap = rename+exec (PID preserved); feedback = logs/metrics.
- Specific risks: TOKEN in binary → release signature is mandatory
  (`expose`-style: "no checksum-only fallback"); updating during an active MCP session —
  PID is preserved across exec, muffler WS connections must be re-established
  (or made reconnect-tolerant) — plus graceful shutdown on `SIGTERM`.

## 5. References (research sources)

- Muzzle repo: `muzzle_mvp.md` (§2 "Target stack", §4.2–4.4),
  `server/src/index.ts`, `server/src/builder/index.ts`, `server/src/config.ts`,
  `clients/basic/build.sh`, `clients/basic/src/config.ts`, `Dockerfile`,
  `docs/secretless-binary.md` ("Broker pinning", "Channel pinning"),
  `experiments/obfuscation-bench/lib.ts` (`exe_dir`, lines 351–361),
  `dist/muzzle-client-zig` (ELF, 635192 bytes).
- Web: Stack Overflow "Replacing a running executable in linux";
  Penguin Gym "Fixing 'Text file busy'"; crate `self_replace` (mitsuhiko);
  crate `self_update` (jaemk); `kibuild-mcp/setup.go`; `1995parham-learning/auto-update-binary`;
  TealStreet docs; `expose` docs (auto-update); `gosefupdate`;
  `strongo/selfupdate`; `go-selfupdate` (go-update, checksum+signature);
  `tarve` docs (`latest.json` + Ed25519).
