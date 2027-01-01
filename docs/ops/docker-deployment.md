# Hub Docker deployment: non-root runtime and compose hardening (0.10.9 T25)

Operator runbook for the hardened Hub container introduced in 0.10.9: the
image now runs the server as the non-root `bun` user (uid/gid 1000) behind a
read-only rootfs, and the compose `muzzle` service carries the same
hardening model as the navigator (cap drop, no-new-privileges, resource
limits, tmpfs mounts). `scripts/generate-compose.ts` (`bun run check:compose`)
renders the compose values in CI from the shared constants in
`@muzzle/protocol/vocabulary` (`HUB_MEM_LIMIT_BYTES`, `HUB_PIDS_LIMIT`).

## What changed

- `server/Dockerfile`: the runtime stage copies `server/docker-entrypoint.sh`
  and sets it as `ENTRYPOINT`; the image pre-creates `/app/data` bun-owned
  0700, sets `HOME=/home/bun` and points `BUN_INSTALL_CACHE_DIR` at
  `/app/data/.bun-cache`. All of `/app` is normalized `a+rX` at build time so
  a restrictive host umask cannot lock the non-root user out of the code.
- `server/docker-entrypoint.sh`: starts as root **only** to migrate
  `/app/data` ownership, then `setpriv --reuid=bun --regid=bun
  --clear-groups --no-new-privs` drops to uid 1000 with an empty capability
  set and execs the server.
- `docker-compose.yml` (`muzzle` service): `read_only: true`,
  `cap_drop: ALL` with `cap_add` of exactly `CHOWN`/`SETUID`/`SETGID` (the
  entrypoint root phase), `security_opt no-new-privileges:true`,
  `mem_limit`/`memswap_limit`/`pids_limit`, and tmpfs mounts for `/tmp` and
  `/home/bun`.
- Startup gates in the server (`server/src/core/config.ts`,
  `server/src/app.ts`, `server/src/core/db.ts`): a production Hub running as
  uid 0 **refuses to start**; the artifact directory must be 0700 like the
  database directory.

## Upgrade path for existing root-owned `./data` volumes

Previous releases ran the container as root, so an existing `./data` bind
mount holds **root-owned** files (`muzzle.db`, `-wal`/`-shm`,
`server-key.pem`, sudo signing keys, artifacts — all 0600/0700). The new
server runs as uid 1000 and could neither open the database nor read old
artifacts, so the entrypoint performs a one-time migration at container
start, while still root:

1. If every file under the database directory (and the artifact directory,
   when it points outside it) is already owned by `bun`, the fix-up is a
   **fast no-op** — a single `find` that matches nothing, no chown, no
   writes.
2. Otherwise it runs `chown -R bun:bun` on those directories and logs
   `[muzzle-entrypoint] ... chowning to bun:bun (one-time 0.10.9 non-root
   migration)` once.

No manual step is required: `docker compose up -d --build` on an existing
deployment migrates the volume automatically. The migration is
**fail-closed** — if the chown fails (for example a read-only bind mount)
the container exits non-zero rather than starting a server that cannot open
its own database.

Manual equivalent (if you prefer to migrate before pulling the new image):

```sh
docker compose down
sudo chown -R 1000:1000 ./data     # 1000 = the container's bun user
docker compose up -d --build
```

Modes are unchanged by the migration (the data directory stays 0700, files
0600); only ownership moves. Backups taken before the migration keep their
original ownership metadata — restore them with the same `chown -R
1000:1000` if you ever roll back and forth.

## Compose hardening knobs

| Knob                    | Default | Meaning                                                                                                                                                                                                                                                                                                                            |
| ----------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `MUZZLE_HUB_MEM_LIMIT`  | `2g`    | Hub `mem_limit` (and `memswap_limit`, capped at the same value so a spike OOM-kills cleanly instead of swap-thrashing the host). Sized from the heaviest Hub workload: two concurrent cross-target `bun build --compile` runs (~350 MB RSS each) plus the server baseline, with headroom. Raise it if you raise build concurrency. |
| `MUZZLE_HUB_PIDS_LIMIT` | `256`   | Process-count cap (server + build + provider subprocesses; fork-bomb guard). The Hub never approaches it in normal operation.                                                                                                                                                                                                      |
| `MUZZLE_ALLOW_ROOT`     | off     | See "Startup gates" below. Never set in production.                                                                                                                                                                                                                                                                                |

Fixed hardening (not parameterized, kept literal in the compose template):

- `read_only: true` — the container rootfs is read-only; `/app` cannot be
  modified by the server or a compromised process.
- `cap_drop: ALL` + `cap_add: [CHOWN, SETUID, SETGID]` — the three
  capabilities exist only for the entrypoint root phase (ownership migration
  - the `setpriv` drop); `setpriv` clears them before the server starts, so
    the server process runs with `CapEff/CapPrm/CapInh/CapAmb` all zero and
    `NoNewPrivs=1`.
- `security_opt: no-new-privileges:true` — no setuid/file-capability
  privilege gain anywhere in the container.
- tmpfs mounts (container-local, lost on restart):
  - `/tmp` (uid 1000, mode 1777, 256m) — temp files of the server, the
    exclave build subprocess and provider CLIs.
  - `/home/bun` (uid 1000, mode 0700, 64m) — the runtime user's `HOME`
    (the image sets `HOME=/home/bun`); provider CLIs such as the
    Vaultwarden CLI write their config/state there.

## Runtime write paths (what stays writable on the read-only rootfs)

| Path                   | Backing                          | Contents                                                                                                                                                                                                              |
| ---------------------- | -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/app/data`            | `./data` bind mount (persistent) | Database + WAL, server cert/key, sudo signing keys, artifacts, execd download cache                                                                                                                                   |
| `/app/data/.bun-cache` | same bind mount (persistent)     | `BUN_INSTALL_CACHE_DIR`: cross-target compile cache — `bun build --compile --target=bun-darwin-arm64` & friends download the target bun runtime (~140 MB per target) here. **Regenerable — exclude it from backups.** |
| `/tmp`                 | tmpfs 256m                       | Build/provider temp files                                                                                                                                                                                             |
| `/home/bun`            | tmpfs 64m                        | `$HOME` of the runtime user (provider CLI state)                                                                                                                                                                      |

Everything else — including `/app` (code, `node_modules`, web console) — is
read-only. Note on exclave builds: `bun build --compile --target=<cross>`
stages the downloaded runtime as a temp file in the build process's working
directory before moving it into the cache, so the Hub spawns the build
script with the **artifact directory** as cwd (0.10.9 T25,
`server/src/features/exclaves/build.ts`); a relative `MUZZLE_BUILD_SCRIPT`
still resolves against the Hub's own cwd.

## Startup gates

**uid 0 (root).** Root reads through every 0600/0700 mode the data layer
enforces, so the file-permission posture is meaningless under root. The
gate (pure functions `rootRuntimeRefusal`/`rootRuntimeWarning` in
`server/src/core/config.ts`, wired in `startMuzzleServer`) follows the same
policy matrix as the shared insecure-knob gate:

| Runtime mode                             | uid 0, no opt-out                                        | uid 0 + `MUZZLE_ALLOW_ROOT=1`   |
| ---------------------------------------- | -------------------------------------------------------- | ------------------------------- |
| local dev (`NODE_ENV` unset/development) | loud warning                                             | loud warning                    |
| unit tests (`NODE_ENV=test`)             | loud warning                                             | loud warning                    |
| production (`NODE_ENV=production`)       | **refuses to start** (exit 1, before any listener binds) | loud warning (explicit opt-out) |

`MUZZLE_ALLOW_ROOT` is parsed as a `"0"/"1"` flag DTO — absent, blank or
junk reads as **unset** (fail-closed, never open). It exists only for a
disposable dev container that cannot drop privileges; the image's
entrypoint already drops to `bun`, so a correctly deployed Hub never needs
it. Platforms without `process.getuid` (Windows) cannot fire the gate.

**Artifact directory permissions.** Built exclave binaries embed the
exclave's client private key, so `assertPrivateArtifactDir`
(`server/src/core/db.ts`) applies the same fail-closed check as the
database directory: an existing group/world-accessible artifact directory
refuses startup with the `chmod 700` remediation named; a not-yet-existing
directory is skipped (the first build creates it 0700).

## Master key (KEK) interplay (0.10.9 T23)

The envelope-encryption key must reach the **non-root** container:

- `MUZZLE_MASTER_KEY` (env) works unchanged — env is readable by any uid.
- `MUZZLE_MASTER_KEY_FILE` must point at a file **readable by uid 1000**:
  mount the keyfile read-only (`:ro`) with owner uid 1000 (or gid 1000 with
  a group-read bit) and mode 0600 (the server refuses group/world-readable
  keyfiles, as before). A keyfile that is root-owned 0600 — readable only
  by root — now fails startup with a permission error instead of silently
  working as it did when the container ran as root.

The same applies to every other file the Hub reads at runtime
(`MUZZLE_TLS_CERT_PATH`/`_KEY_PATH`, `MUZZLE_SUDO_SIGNING_KEY_PATH`,
`VAULT_SEED_FILE_PATH`, the navigator CA cert): after the non-root switch
they must be readable by uid 1000.

## Pairing against a running container (0.10.13 T45)

The runtime image carries `scripts/pair.ts`, so a one-time web console
pairing code can be minted without exposing the password to the host shell:

```sh
docker exec -it muzzle bun run pair
```

The command reads the gateway password from the container's own environment
(`MUZZLE_WEB_PASSWORD`, set by compose) and targets the API port the Hub
actually binds: an explicit `MUZZLE_URL` wins, then `API_PORT` (the
production deployment publishes the API there), then the shared default
8081 for host runs with neither set. On the host, `bun run pair` behaves
the same way — set `MUZZLE_URL` (or `API_PORT`) when the Hub is not on the
default port. The printed code is valid 5 minutes, single use; the password
itself is never printed.

## Smoke test (manual, validated during the 0.10.9 T25 implementation)

```sh
# 1. Build and start with the full hardening posture:
docker build -f server/Dockerfile -t muzzle-smoke .
docker run -d --name muzzle-smoke --read-only \
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID \
  --security-opt no-new-privileges:true \
  --tmpfs /tmp:uid=1000,gid=1000,mode=1777,size=256m \
  --tmpfs /home/bun:uid=1000,gid=1000,mode=0700,size=64m \
  -v "$PWD/data:/app/data" -e MUZZLE_WEB_PASSWORD=smoke \
  -e MUZZLE_HTTP_HOST=0.0.0.0 -p 8081:8081 muzzle-smoke

# 2. The server runs as uid 1000 with no capabilities:
docker top muzzle-smoke -eo pid,user,comm
docker exec muzzle-smoke sh -c 'grep -E "CapEff|NoNewPrivs" /proc/self/status'

# 3. Migration: pre-fill ./data as root (simulating a pre-0.10.9 volume),
#    restart, and watch for the one-time chown log line; a second start is
#    a fast no-op.

# 4. Root refusal: bypassing the entrypoint as root must fail with exit 1:
docker run --rm --entrypoint bun -e MUZZLE_WEB_PASSWORD=x muzzle-smoke server/src/index.ts

# 5. Compose contract check (generator drift check + compose config render smoke, no starts):
bun run check:compose
```

## Residual risks (accepted, documented)

- The capability **bounding** set is unchanged by the drop (dropping it
  would need `CAP_SETPCAP`, deliberately not granted); with `NoNewPrivs=1`
  and no file capabilities on the exec'd binary, no capability can be
  regained — same accepted residual as the navigator.
- The Hub runs as PID 1 without a dedicated init reaper; build/provider
  subprocesses are short-lived and container stop kills the whole cgroup,
  so zombie accumulation is not expected in practice (the navigator, which
  spawns long-lived browser trees, uses tini for this reason).
- tmpfs mounts are RAM-backed and lost on restart; only regenerable state
  (temp files, provider CLI state) lives there. Persistent state is
  exclusively on the `./data` bind mount.
