# Muzzle

Self-hosted secrets gateway for AI agents. The agent gets a **compiled MCP binary**
with no `.env` next to it; the server enforces per-secret modes (`plain`, `inject`,
`rest`) and one active session per exclave.

- Frozen protocol contract v1 (admin WS + exclave TCP): [`docs/protocol-v1.md`](docs/protocol-v1.md)
- Server internals (architecture, REST, SQLite, build): [`server/README.md`](server/README.md)

## Quick start

Requires **Bun 1.4.5** (pinned in [`.bun-version`](.bun-version)); no runtime
dependencies.

```bash
bun install --frozen-lockfile

# demo data goes into ./data/muzzle.db; --force resets the demo tables
bun run seed -- --force

# http://localhost:8081 (set MUZZLE_SEED_DEMO=1 to seed on first start instead)
MUZZLE_WEB_PASSWORD=change-me bun run start
```

The UI is the `web/` workspace: build it (`bun run build:web`) and the server
serves `web/dist` on the same origin via `MUZZLE_STATIC_DIR`; without the build
output the API still runs. For development, `bun run dev:web` starts a Vite dev
server (HMR) that talks to the real server directly over CORS — see
[`web/README.md`](web/README.md).

## Repository map

| Path                  | What it is                                                                           |
| --------------------- | ------------------------------------------------------------------------------------ |
| `server/`             | Bun HTTP + WS server, SQLite, exclave build/download/revoke                          |
| `clients/basic/`      | MCP exclave compiled to a single binary artifact (`bun build --compile`)             |
| `scripts/`            | external contract bench and the coverage-manifest gate                               |
| `e2e/`                | compiled binary ↔ separate server process (not part of `bun test`)                   |
| `docs/protocol-v1.md` | HTTP API + admin WS + exclave TCP contract, shared by server, exclave binary and e2e |
| `web/`                | React SPA console (Vite dev server; built bundles served by server)                  |
| `packages/protocol/`  | `@muzzle/protocol` — wire vocabulary shared by server, client and e2e (frames, x509) |
| `packages/validator/` | `@muzzle/validator` — decorator DTO validation, compiled once per class              |

Bun workspaces: `server`, `clients/basic`, `scripts`, `e2e`, `web`, `packages/protocol`, `packages/validator`.

## Commands

| Command                                            | What it does                                    |
| -------------------------------------------------- | ----------------------------------------------- |
| `bun run dev:server`                               | server with `--watch`                           |
| `bun run dev:web`                                  | Vite dev server for the console (with HMR)      |
| `bun run seed -- --force`                          | reset + seed demo secrets/exclaves/sessions     |
| `bun test`                                         | unit + integration suite                        |
| `bun run test:e2e`                                 | compiled binary ↔ real server                   |
| `bun run typecheck`                                | all seven workspaces                            |
| `bun run check`                                    | Biome                                           |
| `bun run bench:server`                             | 30-check black-box contract bench               |
| `bun run pair`                                     | issue a one-time web console pairing code       |
| `bun run build:client`                             | compile the exclave binary (`clients/basic`)    |
| `bun run build:web`                                | build the SPA production bundles                |
| `bun run test:coverage` + `bun run coverage:check` | lcov + file-presence manifest (no % threshold)  |
| `bun run verify`                                   | check → typecheck → coverage gate → bench → e2e |

## Terminology

One name per entity, across code, API, UI and docs:

| Term                 | Meaning                                                                                                                                                                        |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **server** / gateway | the Muzzle process: REST + admin WS on `:8081`, mTLS TCP on `:8443`, SQLite                                                                                                    |
| **exclave**          | a registered outpost: row in `exclaves`, REST `/api/exclaves/*`, id `ex_…` — a detached piece of the server running on an agent's host (the geopolitical meaning of "exclave") |
| **exclave artifact** | the compiled binary `muzzle-<name>-<tokenPrefix>` built for one exclave (`clients/basic`)                                                                                      |
| **session**          | one live mTLS connection of an exclave (max one active; conflict → close `4409`)                                                                                               |
| **agent**            | the LLM agent (Hermes, Claude Code, …) that runs the artifact and calls its MCP tools                                                                                          |
| **secrets store**    | the `secrets` table (UI: "Vault inventory"); "vault" never means an external password manager here                                                                             |
| **frame**            | the binary length-prefixed protocol unit (not "binary file")                                                                                                                   |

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
   (`MUZZLE_EXCLAVE_TCP_PORT`, default `8443`), receives `welcome` (`limits`,
   `capabilities`) as a binary frame and serves MCP tools over stdio.
3. Tool calls become `op` frames (`secrets.list/get/inject`); every mode and
   `allowed_bins` check happens on the server. Ops never close the socket —
   only the frozen close-code table does.
4. A second connection with a fresh session is rejected (`4409`); a stale one
   is superseded (`4410`). Revocation closes the live session (`4403`).

`inject` is not a sandbox: the value reaches the binary and its child env, and
`allowed_bins` filters a filename, not behaviour. Real containment arrives with
the server-side `rest` proxy (M3); see `server/README.md` and
`docs/protocol-v1.md`.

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

- Keep `"protocol"` absent (or `"auto"`). `"protocol": "legacy"` disables the
  pool, so every directory spawns its own `muzzle` and the second connection is
  rejected with `4409`.
- Pin `"cwd"`. The pool key includes the resolved working directory; without it
  each directory gets its own key — and its own process.
- Keep `"pool": true` so the directories share one process, and therefore one
  exclave session.

## License

No license file is present in this repository yet.
