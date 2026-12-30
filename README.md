# Muzzle

Self-hosted secrets gateway for AI agents. The agent gets a **compiled MCP binary**
with no `.env` next to it; the server enforces the per-secret modes `plain`,
`inject` and `browser` (the Hub-side browser fill — the value never leaves the
Hub) and one active mTLS session per exclave.

- Live wire protocol (v2): [`docs/design/muzzle-tunnel.md`](docs/design/muzzle-tunnel.md) (`@muzzle/wire` codec + `@muzzle/tunnel` kernel)
- Versioning and releases: [`docs/versioning.md`](docs/versioning.md) (`version.txt` is the single product version)
- Documentation index: [`docs/README.md`](docs/README.md)
- Server internals (architecture, REST, SQLite, build): [`server/README.md`](server/README.md)
- Web console: [`web/README.md`](web/README.md)

## Quick start

Requires **Bun 1.5.0** (pinned in [`.bun-version`](.bun-version)); no runtime
dependencies.

```bash
bun install --frozen-lockfile

# demo data goes into ./data/muzzle.db; --force resets the demo tables
bun run seed -- --force

# http://localhost:8081 (set MUZZLE_SEED_DEMO=1 to seed on first start instead)
MUZZLE_WEB_PASSWORD=change-me bun run start
```

Sign in to the web console with a one-time pairing code — `bun run pair` prints one
(valid 5 minutes, single use); see [`web/README.md`](web/README.md). Against a
running container: `docker exec -it muzzle bun run pair` (the image carries the
script; it targets `API_PORT`, or `MUZZLE_URL` when set — see
[`docs/ops/docker-deployment.md`](docs/ops/docker-deployment.md)).

**Docker:** `docker compose up` now _requires_ `MUZZLE_WEB_PASSWORD` — the
compose file fails fast (`${MUZZLE_WEB_PASSWORD:?…}`) instead of starting with
a random printed password; set it in `.env` or the shell. The optional
`secrets.json` vault seed (`VAULT_SEED_FILE_PATH`) is commented out by
default: copy `secrets.example.json` to `secrets.json` and uncomment both
lines to seed on first start (an active mount without the file makes Docker
create a directory at that path).

The UI is the `web/` workspace: build it (`bun run build:web`) and the server
serves `web/dist` on the same origin via `MUZZLE_STATIC_DIR`; without the build
output the API still runs. For development, `bun run dev:web` starts a Vite dev
server (HMR) that talks to the real server directly over CORS (`MUZZLE_CORS_ORIGIN`)
with the API origin injected as `VITE_API_BASE` (from `MUZZLE_URL`) — there is
deliberately no Vite proxy. See [`web/README.md`](web/README.md).

## Repository map

| Path                  | What it is                                                                                                                         |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `server/`             | Bun HTTP + WS server, SQLite, exclave build/download/revoke; owns the Hub image (`server/Dockerfile`)                              |
| `navigator/`          | `@muzzle/navigator` — navigator (Camoucat browser runtime); own image via filtered install, see [design](docs/design/navigator.md) |
| `clients/basic/`      | MCP exclave compiled to a single binary artifact (`bun build --compile`)                                                           |
| `clients/execd/`      | `muzzle-execd` — host root executor for the sudo gate (UDS, `SO_PEERCRED`, signed one-shot grants)                                 |
| `web/`                | React SPA console (Vite dev server; production bundles served by the server)                                                       |
| `packages/wire/`      | `@muzzle/wire` — v2 wire codec: frames, message registry, close-code table                                                         |
| `packages/tunnel/`    | `@muzzle/tunnel` — transport kernel (framing, atomic write, keepalive, close) + `/exclave` and `/hub` hosts                        |
| `packages/protocol/`  | `@muzzle/protocol` — shared vocabulary (enums, bounds, ops), admin contract, x509 helpers                                          |
| `packages/validator/` | `@muzzle/validator` — decorator DTO validation, compiled once per class                                                            |
| `scripts/`            | external contract bench, the coverage-manifest gate and the execd smoke scripts                                                    |
| `e2e/`                | compiled binary ↔ separate server process, the sudo root suite, and the browser compose suite (not part of `bun test`)             |
| `version.txt`         | the one product version (Hub, console, exclaves) — see [versioning](docs/versioning.md)                                            |

Bun workspaces (11): `server`, `navigator`, `clients/basic`,
`clients/execd`, `scripts`, `e2e`, `web`, `packages/protocol`,
`packages/tunnel`, `packages/wire`, `packages/validator`. Every Docker image installs with `bun install --filter`, so
each image links only its own workspaces — camoucat/playwright (brought in by
`navigator`) land only in the navigator image, never in the Hub or
e2e images.

## Commands

| Command                                            | What it does                                                                                                                                                                |
| -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `bun run dev:server`                               | server with `--watch`                                                                                                                                                       |
| `bun run dev:web`                                  | Vite dev server for the console (HMR), CORS + `VITE_API_BASE`                                                                                                               |
| `bun run seed -- --force`                          | reset + seed demo secrets/exclaves/sessions                                                                                                                                 |
| `bun test`                                         | unit + integration suite                                                                                                                                                    |
| `bun run test:e2e`                                 | compiled binaries ↔ real server; binary suite 15 s/test + 60 s setup, sudo suite 30 s/test + 90 s setup (root-gated; `MUZZLE_E2E_REQUIRE_ROOT=1` fails instead of skipping) |
| `bun run test:e2e:browser`                         | browser compose suite (Hub + navigator + exclave egress agent + login target; needs Docker + the host Camoucat cache) — see [design](docs/design/navigator.md)              |
| `bun run typecheck`                                | all eleven workspaces                                                                                                                                                       |
| `bun run check`                                    | Biome                                                                                                                                                                       |
| `bun run bench:server`                             | 30-check black-box contract bench + startup/latency/RSS metrics                                                                                                             |
| `bun run pair`                                     | issue a one-time web console pairing code                                                                                                                                   |
| `bun run build:client`                             | compile the exclave binary (`clients/basic`)                                                                                                                                |
| `bun run build:execd`                              | compile the host root executor (`clients/execd`) → `dist/muzzle-execd`                                                                                                      |
| `bun run smoke:execd-root`                         | root smoke of `muzzle-execd` (sudo; `SMOKE_USER` defaults to `SUDO_USER`)                                                                                                   |
| `bun run smoke:execd-client`                       | the smoke client half, driven directly (same arguments as the root script)                                                                                                  |
| `bun run build:web`                                | build the SPA production bundles                                                                                                                                            |
| `bun run test:coverage` + `bun run coverage:check` | lcov + file-presence manifest (no % threshold)                                                                                                                              |
| `bun run verify`                                   | check → typecheck → coverage gate → bench → e2e                                                                                                                             |

## Sudo gate

An exclave can run commands as root on its host through **`muzzle-execd`**
(`clients/execd`): one host-wide root daemon per Linux machine, reachable only
over a Unix socket (`SO_PEERCRED`; no network, no agent keys). The gate is
**allow-all** by design: the Hub is the only switch (`sudo_enabled`), and a
Hub-signed one-shot Ed25519 grant (TTL ≤ 60 s) authorizes the exact prepared
spec. `muzzle-execd` re-checks the signature, `hostId`, the caller uid, the
exclave binding and `jti`, then applies compiled-in invariants (root-owned
binary + sha256, interpreter denylist, systemd scope) and runs it.

There is no host-side command allowlist and no `/etc/muzzle/sudo-policy.json`.
A compromised agent or Hub gets root within those invariants; risk scoring and
approval are a separate Hub-side feature. Protocol 2.0.0 has no backward
compatibility: old exclave binaries get `protocol_mismatch` and must be rebuilt.

**Upgrade order across a fleet: the Hub first, then the exclave binaries and
the local MCP.** A 0.10 Hub stays backward-compatible with older clients — it
refuses approval-gated requests from clients that did not advertise the
`operations.v1` capability, fail-closed, with `approval_required_upgrade_client`.
A 0.10 client against a pre-0.10 Hub is not supported: since 0.10.3 it fails
fast with `muzzle: hub_upgrade_required` (naming the upgrade order) instead of
a generic malformed result. The full mixed-version matrix lives in
[`docs/versioning.md`](docs/versioning.md).

- Design: [`docs/design/sudo-gate.md`](docs/design/sudo-gate.md)
- Operator runbook (install, config, keys, diagnostics):
  [`docs/ops/sudo-execd.md`](docs/ops/sudo-execd.md)
- The unified operations plane behind the approval queue:
  [`docs/design/operations.md`](docs/design/operations.md); the capability
  policy decision that routes requests into it:
  [`docs/design/capability.md`](docs/design/capability.md)

## Terminology

One name per entity, across code, API, UI and docs:

| Term                 | Meaning                                                                                                                                                                     |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Hub** / server     | the Muzzle process: REST + admin WS on `:8081`, mTLS TCP on `:8443`, SQLite                                                                                                 |
| **host**             | a Linux machine where an agent runs an exclave artifact (and optionally `muzzle-execd`)                                                                                     |
| **exclave**          | a registered outpost: row in `exclaves`, REST `/api/exclaves/*`, id `ex_…` — a detached piece of the Hub running on an agent's host (the geopolitical meaning of "exclave") |
| **exclave artifact** | the compiled binary `muzzle-<name>-<tokenPrefix>` built for one exclave (`clients/basic`)                                                                                   |
| **execd**            | `muzzle-execd` (`clients/execd`) — the host-wide root executor daemon for the sudo gate                                                                                     |
| **session**          | one live mTLS connection of an exclave (max one active; conflict → close `4409`)                                                                                            |
| **agent**            | the LLM agent (Claude Code, …) that runs the artifact and calls its MCP tools                                                                                               |
| **secrets store**    | the `secrets` table (UI: "Vault inventory"); "vault" never means an external password manager here                                                                          |
| **frame**            | the v2 wire unit: 10-byte header (`MZ2\0`, version, type, body length) + body (not "binary file")                                                                           |

Legacy id/token prefixes `cl_` and `ag_live_` remain valid (they are baked into
existing certificates) but must not be used in new code/docs. Historical names
from before the rename — the `enclaves` table and REST `/api/enclaves` — are
**not** aliases: the table is renamed in place by the migration, and the REST
prefix no longer exists.

## How it fits together

1. An admin creates an exclave in the UI/API; the server compiles an exclave
   artifact with its mTLS client certificate and the pinned server certificate
   baked in; only the certificate fingerprint is stored server-side.
2. The artifact opens a mutual-TLS TCP connection to the exclave port
   (`MUZZLE_EXCLAVE_TCP_PORT`, default `8443`), completes the v2 handshake
   (`hello → welcome → attest → ready`) and serves MCP tools over stdio.
3. Tool calls become `op` frames (`secrets.list/get/inject`); every mode and
   `allowed_bins` check happens on the server. Valid ops never close the
   socket; codec/schema violations close `1002`, and the only close-code
   vocabulary is in `packages/wire/src/close.ts`.
4. A second connection with a fresh session is rejected (`4409`); a stale one
   is superseded (`4410`). Revocation closes the live session (`4403`).

`inject` is not a sandbox: the value reaches the binary and its child env, and
`allowed_bins` filters a filename, not behaviour. The `browser` mode keeps the
value on the Hub entirely — the Hub resolves it and types it into the navigator
itself; see `server/README.md` and `docs/design/navigator.md`.

### Registering the artifact in OpenCode

The artifact speaks both revisions (`server/discover` for `2026-07-28`,
`initialize` for `2024-11-05`), so a modern client is served without a pin:

```json
"muzzle": {
  "type": "local",
  "command": ["/path/to/muzzle-<exclave>-<tokenPrefix>"],
  "cwd": "~",
  "pool": true
}
```

`"pool"` and `"cwd"` are **OpenCode client behavior**, external to Muzzle: they
decide how many artifact processes the client spawns per directory. Muzzle's own
rule is exactly one admitted mTLS session per exclave — a second live connection is
closed with `4409` (`session_conflict`), no matter how many processes the client
started. With `"pool": true` and a pinned `"cwd"` the directories share one
process, and therefore one exclave session.

## License

MIT — see [`LICENSE`](LICENSE).
