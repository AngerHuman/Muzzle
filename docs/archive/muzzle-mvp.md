# Muzzle — Zero-Exposure Secrets Gateway for AI Agents (MCP)

> **Project core:** Self-hosted proxy gateway and access policy matrix (IAM) on top of existing password managers (Bitwarden / Vaultwarden) for autonomous AI agents (an AI coding agent such as Claude Code or Cursor, etc.).

---

## 1. Problem and motivation

Modern autonomous AI agents operate under an insecure secret trust model:

1. All tokens and passwords are dumped in plaintext into `.env` or an MCP server config.
2. The agent has filesystem and shell access, and when parsing external sources (for example, forums like Tracker or GitHub Issues) it is vulnerable to **Prompt Injection** attacks.
3. Human password managers (Bitwarden / 1Password) work on an "all or nothing" principle and provide no way to monitor agent activity or instantly cut off access on anomalies.
4. Writing a separate custom MCP server for each external service (Media, DownloadClient, TMDB, Tracker) is labor-intensive and does not scale.

### How Muzzle solves this

- **Zero configs on the agent machine:** The MCP client is shipped as a single compiled static binary with a token or mTLS certificate embedded at build/patching time. No `.env` next to the agent.
- **Three secret handling modes (Zero-Exposure):**
  1. `plain` — returns the secret value into the agent's context (disabled by default, enabled only explicitly).
  2. `inject` — executes a shell command with the secret injected into the child process `env` and mandatory redaction (`[REDACTED]`) of the secret from `stdout`/`stderr` before returning the response to the LLM.
  3. `rest` — executes the HTTP request **on the backend** (the secret never leaves the server at all) with strict binding to a domain allowlist (Domain Pinning).
- **Stateful sessions and Kill-Switch:** Persistent WebSocket connection between the MCP binary and the backend. On an attempt to violate policy (for example, sending a media key to a third-party domain), auto-cutoff triggers: the connection is dropped and the agent is moved to `REVOKED` status.
- **Wrapper over existing vaults:** The backend does not force migrating passwords — it acts as a policy and audit layer on top of `secrets.json` (in MVP) and Bitwarden / Vaultwarden (in release).

---

## 2. Target tech stack

- **Monorepo:** Bun Workspaces (unified releases, shared protocol contract).
- **Backend (`server/`):** TypeScript + Bun (`Bun.serve`) + `MemoryVault`; Hono and SQLite are planned (for policies, agents, and audit logs).
- **WebUI (`web/`):** React / Svelte + Vite + Tailwind, built into static assets and served by the server from a single Docker container. Currently the directory is empty.
- **MCP clients (`clients/`):** the same protocol in five implementations, responses match byte-for-byte (see `clients/README.md`).
  - **`clients/basic`** — reference implementation in TypeScript/Bun, compiled into a single binary via `bun build --compile` (~104 MiB).
  - **`clients/zig`** — native binary in **Zig** (~620 KiB), zero dependencies, TLS and certificates from std, cross-compilation out of the box.
  - **`clients/rust`** — native binary (~1.7 MiB) using `ureq` + `serde_json`, fastest startup.
  - **`clients/go`** — native binary (~6.5 MiB), standard library only, cross-compilation via `GOOS`/`GOARCH`.
  - **`clients/cpp`** — C++20 binary (~335 KB), but with system `libcurl` and `OpenSSL`; cross-compilation requires a sysroot.
- **Transport:** JSON over WebSocket (WSS + mTLS). The MCP protocol between the agent (Agent) and the binary works over standard JSON-RPC 2.0 (`stdin`/`stdout`). Single-message limit is 16 MiB, as in the reference Go/Rust SDKs: a line over the limit is discarded with resynchronization on `\n`, rather than crashing the client.

---

## 3. Monorepo structure

```text
muzzle/
├── clients/                    # MCP clients (polyglot directory)
│   ├── README.md               # implementation comparison, benchmarks, message limit
│   ├── basic/                  # Bun: reference implementation
│   │   ├── src/
│   │   │   ├── index.ts        # JSON-RPC 2.0 over stdin/stdout
│   │   │   ├── framing.ts      # bounded line reading (16 MiB, resync)
│   │   │   ├── config.ts       # BASE_URL + TOKEN, embedded at build time
│   │   │   ├── api/            # HTTP client to server/
│   │   │   └── tools/          # plain / list / inject / rest
│   │   ├── build.sh
│   │   └── package.json
│   ├── zig/                    # ~620 KiB, std only, static musl
│   │   ├── src/                # main, api, tools, config, framing, json_util
│   │   ├── build.zig
│   │   └── build.sh
│   ├── rust/                   # ~1.7 MiB, ureq + serde_json
│   │   ├── src/                # main, api, tools, config, framing, util
│   │   ├── Cargo.toml
│   │   └── build.sh
│   ├── go/                     # ~6.5 MiB, stdlib only
│   │   ├── *.go                # main, api, tools, config, framing, util
│   │   ├── go.mod
│   │   └── build.sh
│   └── cpp/                    # ~335 KB, libcurl + nlohmann/json
│       ├── *.cpp / *.h         # main, api, tools, config, framing, util
│       ├── tools_json.h        # embedded tools/list (byte-exact)
│       └── build.sh
│
├── server/                     # Backend (Bun.serve)
│   ├── src/
│   │   ├── index.ts            # HTTP API: POST /build, GET /_temp/secret[/:key]
│   │   ├── config.ts           # port, seed file, path to client build.sh
│   │   ├── vault/              # Vault (abstraction) + MemoryVault (seed file)
│   │   └── builder/            # Building client binaries with embedded token
│   ├── package.json
│   └── tsconfig.json
│
├── web/                        # WebUI (empty for now)
│
├── Dockerfile                  # Multi-stage build of server and clients
├── docker-compose.yml
├── secrets.example.json        # Flat MVP format of secrets.json
├── biome.json                  # Unified linter and formatter config (Biome v2)
├── package.json                # Root workspace
├── tsconfig.base.json          # Base TypeScript settings
└── muzzle_mvp.md
```

Not yet implemented: `protocol/` (shared message contract), `server/src/engine/`
(policies, server-side `rest` proxy, kill-switch), `server/src/ws/` (stateful sessions),
Vaultwarden adapter, and WebUI in `web/`.

---

## 4. Base configuration files

### Root `package.json`

```json
{
  "name": "muzzle",
  "private": true,
  "workspaces": ["server", "clients/basic"],
  "scripts": {
    "dev:server": "bun --watch server/src/index.ts",
    "dev:web": "bun --cwd web dev",
    "build:client": "./clients/basic/build.sh",
    "build:client:zig": "./clients/zig/build.sh",
    "build:client:rust": "./clients/rust/build.sh",
    "build:client:go": "./clients/go/build.sh",
    "build:client:cpp": "./clients/cpp/build.sh",
    "check": "biome check .",
    "check:fix": "biome check --write .",
    "typecheck": "bun --filter '*' typecheck"
  },
  "devDependencies": {
    "@biomejs/biome": "latest",
    "@types/bun": "latest",
    "typescript": "^7.0.2"
  }
}
```

### Root `tsconfig.base.json`

```json
{
  "compilerOptions": {
    "target": "ESNext",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "lib": ["ESNext"],

    "strict": true,
    "noUncheckedIndexedAccess": true,
    "noImplicitOverride": true,
    "noFallthroughCasesInSwitch": true,
    "forceConsistentCasingInFileNames": true,

    "verbatimModuleSyntax": true,
    "isolatedModules": true,
    "esModuleInterop": true,
    "skipLibCheck": true,
    "noEmit": true
  }
}
```

### Root `biome.json` (current Biome v2 syntax)

```json
{
  "$schema": "https://biomejs.dev/schemas/2.6.8/schema.json",
  "vcs": {
    "enabled": true,
    "clientKind": "git",
    "useIgnoreFile": true
  },
  "files": {
    "ignoreUnknown": true,
    "includes": [
      "**",
      "!!**/dist",
      "!!clients/zig/src/tools.json",
      "!!clients/rust/src/tools.json",
      "!**/*.db"
    ]
  },
  "formatter": {
    "enabled": true,
    "indentStyle": "space",
    "indentWidth": 2,
    "lineWidth": 100
  },
  "linter": {
    "enabled": true,
    "rules": {
      "preset": "recommended",
      "style": {
        "useImportType": "off"
      }
    }
  },
  "javascript": {
    "parser": {
      "unsafeParameterDecoratorsEnabled": true
    },
    "formatter": {
      "quoteStyle": "double"
    }
  },
  "assist": {
    "enabled": true,
    "actions": {
      "source": {
        "organizeImports": "on"
      }
    }
  }
}
```

`tools.json` in clients is excluded from formatting: it is a byte-exact fixture
of the `tools/list` response, otherwise it would stop matching the other implementations.

---

## 5. `secrets.json` format

### Current format (stage 1)

`MemoryVault` reads a flat "key → value" map from a file whose path is
set via `VAULT_SEED_FILE_PATH`. Exactly such a file is in
`secrets.example.json`:

```json
{
  "media_key": "real_media_token_here",
  "tracker_cookie": "bb_session=123456",
  "worker_pass": "super_secret_pass"
}
```

### Target format (stage 2)

Policies and binding to domains and binaries. The `modes`, `allowed_domains`, and
`allowed_bins` fields are not read yet — they will be implemented by the policy engine.

```json
{
  "agents": {
    "ag_live_9f8a7b6c": {
      "name": "demo-media",
      "active": true
    }
  },
  "secrets": {
    "media_key": {
      "value": "real_media_token_here",
      "modes": ["rest"],
      "allowed_domains": ["192.0.2.50"]
    },
    "tracker_cookie": {
      "value": "bb_session=123456...",
      "modes": ["rest"],
      "allowed_domains": ["tracker.example.org"]
    },
    "worker_pass": {
      "value": "super_secret_pass",
      "modes": ["inject"],
      "allowed_bins": ["qbt-cli"]
    }
  }
}
```

---

## 6. Roadmap (from MVP to production)

### Stage 1: Prototype — done

- ✅ `server/`: HTTP API `POST /build` and `GET /_temp/secret[/:key]`, `MemoryVault`
  with seed file, client build via `clients/basic/build.sh` (or any other
  script via `CLIENT_BUILD_SCRIPT`).
- ✅ `clients/basic` (Bun), `clients/zig`, `clients/rust`, `clients/go`, and
  `clients/cpp`: one protocol, four tools, byte-identical responses.
  Comparison and benchmarks are in `clients/README.md`.
- ✅ Token is embedded at build time, no config on the agent machine:

  ```bash
  BASE_URL="http://192.0.2.100:8081" \
  TOKEN="ag_live_9f8a7b6c" \
  OUTFILE="dist/muzzle-agent" \
    ./clients/basic/build.sh
  ```

- ✅ Single-message limit — 16 MiB with resynchronization on `\n`.
- ⬜ Wire `dist/muzzle-agent` into an AI agent and run a live scenario
  (Tracker → DownloadClient → Media).
- ⬜ Lock down `POST /build`: currently it has no authentication, and `tokens` live in
  memory, so a server restart revokes all issued binaries.

### Stage 2: SQLite, WebUI, and Kill-Switch (planned)

- Move agents, policies, tokens, and audit logs to SQLite (persistent
  tokens and revocation instead of an in-memory `Set`).
- Policy engine: `plain` / `inject` / `rest`, domain and binary allowlists,
  server-side `rest` execution.
- Persistent WebSocket connection, stateful sessions, and kill-switch.
- WebUI in `web/`: live sessions, request logs, "Revoke agent" button.

### Stage 3: Vaultwarden and mTLS (planned)

- `server/src/vault/vaultwarden.ts` adapter (via `bw serve` or API) so secret
  values are not stored in Muzzle.
- mTLS between client and server, certificate patching at build time.
- Wiping keys in memory: `@memset` in Zig, `zeroize` in Rust.
- "Download agent binary" button directly from the WebUI.
