# Unprivileged MCP Multiplexer (`clients/basic`)

> **Status:** Design & implementation plan (v1)  
> **Branch:** `feat/mcp-multiplexer` (base `main@6ba1e13`)  
> **Scope:** `clients/basic` only (no server, hub, wire, or root changes)

---

## 1. TL;DR and Trust Model

Currently, each running instance of the MCP binary (`clients/basic`) opens its own mTLS session to the Muzzle hub (`clients/basic/src/index.ts:31-39`). The hub strictly allows exactly one admitted session per exclave: a second instance receives `4409`/`4410` (`README.md:95-96`). The workaround via `"pool": true` in OpenCode (`README.md:103-123`) does not guarantee a single process when working in different directories or during concurrent launches.

We propose a built-in unprivileged multiplexer in `clients/basic` following the `ssh-agent` / OpenSSH `ControlMaster` pattern:

- The first instance on `(host, UID, exclave)` claims a `0600` Unix socket (`$XDG_RUNTIME_DIR/muzzle-<fp16>.sock`) and becomes the **owner**: it holds the single mTLS tunnel, `TcpApi`, the tool catalog, and the UDS listener.
- Subsequent instances become **proxy**: they connect to the socket and relay NDJSON JSON-RPC between their `stdio` and the owner.
- `pool: true` is no longer required; spurious `4409` errors on the same machine disappear.

**Trust model:** the multiplexer is a coordination mechanism, **not** a security boundary. All processes run under the same UID and have access to the same binary with the embedded client key. A hostile agent under the same UID can change `XDG_RUNTIME_DIR`, delete the socket, or copy the binary. The hard invariant "one admitted mTLS per exclave" continues to be enforced by the hub (`4409`/`4410`); `0700`/`0600` permissions protect the socket only from other local users.

---

## 2. Architecture: Owner / Proxy

```
  Agent #1 (stdio)                    Agent #2 (stdio)          Agent #N (stdio)
        │                                    │                         │
        ▼                                    ▼                         ▼
┌─────────────────────────────────┐   ┌─────────────┐           ┌─────────────┐
│  muzzle-exclave (OWNER)         │   │   PROXY     │           │   PROXY     │
│  ┌───────────────────────────┐  │   │ stdio ↔ UDS │           │ stdio ↔ UDS │
│  │ McpHandler (local stdio)  │  │   │ LineSplitter│           │ LineSplitter│
│  └─────────────┬─────────────┘  │   │ BoundedWrtr │           │ BoundedWrtr │
│                │                │   └──────┬──────┘           └──────┬──────┘
│  ┌─────────────▼─────────────┐  │          │    UDS (0600)           │
│  │ UDS Listener              │◄─┼──────────┴─────────────────────────┘
│  │  ├─ Conn #1 → McpHandler  │  │
│  │  └─ Conn #2 → McpHandler  │  │
│  └─────────────┬─────────────┘  │
│                ▼                │
│  Shared: Tool[] → TcpApi        │
│                ▼                │
│  Shared: ExclaveSession (mTLS)  │
└────────────────┬────────────────┘
                 │ 1× mTLS (muzzle-tcp-v2)
                 ▼
            Muzzle Hub
```

### Owner serves its own stdio directly (no self-connect)

The owner reads its own `Bun.stdin.stream()` and passes requests directly into a local `createMcpHandler({ tools, log })`, without opening a UDS connection to itself.

- **Why:** simpler by an entire layer (no extra UDS hop, serialization, or self-backpressure); the behavior of the first instance matches the current `clients/basic/src/index.ts:54-65`.

### What is shared vs. per-connection

| Component                                                  | Lifetime Scope                                             | Reason                                                                                                     |
| ---------------------------------------------------------- | ---------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `ExclaveSession` (`clients/basic/src/channel/assemble.ts`) | Shared (1 per owner)                                       | Single mTLS tunnel to the hub                                                                              |
| `TcpApi` (`clients/basic/src/api/tcp.ts:35-198`)           | Shared (1 per owner)                                       | Shared `pending` Map, monotonic `nextOpId`, shared `limits.maxConcurrentOps`                               |
| `Tool[]` (`clients/basic/src/tools/*`)                     | Shared (1 per owner)                                       | All 3 tools (`list.ts`, `plain.ts`, `inject.ts`) are stateless and concurrency-safe                        |
| `McpHandler` (`clients/basic/src/mcp.ts:54`)               | **Per-connection** (1 for owner stdio + 1 per proxy)       | Stores `era` and `legacyInitialized` (`mcp.ts:37-40`) — different agents may speak different MCP revisions |
| `LineSplitter` + `BoundedSocketWriter`                     | **Per-connection**                                         | Isolated framing and backpressure buffers                                                                  |

### Concurrency & `notifications/cancelled`

- **Tools audited:** `ListSecretsTool` (`tools/list.ts:26`), `GetPlainSecretTool` (`tools/plain.ts:30`), and `InjectSecretTool` (`tools/inject.ts:71`) store no mutable state on the instance; `InjectSecretTool` creates a local `childEnv` and an independent `Bun.spawn`.
- **`TcpApi`:** concurrent `tools/call` requests from multiple proxies are safely multiplexed through a single `pending` Map. When `limits.maxConcurrentOps` (`api/tcp.ts:116`) is exceeded, the excess request receives an explicit `muzzle: too many concurrent ops` error.
- **`notifications/cancelled` (`mcp.ts:159-161`):** kept as a no-op in v1, as in `main` (wiring it to cancel pending ops is a separate task, see the TODO at `mcp.ts:137`).

---

## 3. Socket Path, Election, and Lifecycle

### 3.1 Socket Path and Exclave Identifier

`config.ts` (`clients/basic/src/config.ts:9-21`) does not contain `exclaveId`, and changing the server/build is not allowed. Therefore, the identifier is computed deterministically from `config.clientCert`:

- `exclaveKey = sha256(config.clientCert).slice(0, 16)` (16 hex characters, always `[0-9a-f]`, requires no sanitization).
- If `MUZZLE_SOCKET_PATH` is set — it is used directly (override for tests and debugging).
- Otherwise, a base directory is selected (the first available one owned by the current `uid`):
  1. `$XDG_RUNTIME_DIR` (verified via `statSync().uid === getuid()`),
  2. `/run/user/<uid>` (if it exists and is owned by `getuid()`),
  3. `${TMPDIR || "/tmp"}/muzzle-<uid>` (created with `0o700`, verified for `uid === getuid()` and no symlink via `lstatSync`).
- Filename: `muzzle-<exclaveKey>.sock` (28 bytes).
- **Unix path length limit:** conservative threshold of **104 bytes** (macOS `SUN_LEN = 104`, Linux `108`). If `Buffer.byteLength(socketPath, "utf8") > 104`, we try a short fallback `/tmp/mz-<uid>/<fp12>.sock`; if it is still > 104 — we pass the error to the fallback policy.
- **Permissions:** directory `0o700`, socket `0o600` (`chmodSync(socketPath, 0o600)` immediately after `Bun.listen`, with cleanup on error, as in the old `server.ts:291-306`).
- **Platforms:** Linux and macOS (`darwin`). On Windows (`process.platform === "win32"`), UDS/named pipes are not supported in v1 — the fallback policy applies immediately (in `auto` → direct mTLS with a warning; in `strict` → fail-closed).

### 3.2 Election / Race Algorithm

**Invariant:** a live socket is **never** deleted.

```ts
const MAX_ROUNDS = 3;
const CONNECT_TIMEOUT_MS = 500;
const BASE_BACKOFF_MS = 50; // + random jitter 0..100ms

for (let round = 0; round < MAX_ROUNDS; round++) {
  // 1. Try connecting to an existing owner
  const probe = await tryConnect(socketPath, CONNECT_TIMEOUT_MS);
  if (probe.ok) return { role: "proxy", socket: probe.socket };

  // 2. If the file exists, but ECONNREFUSED — this is a stale socket (owner died without unlink)
  if (probe.reason === "econnrefused") {
    try { unlinkSync(socketPath); } catch { /* may have been removed by a competitor */ }
  }
  // If reason === "timeout" (socket exists, but nobody is accepting / owner is hung):
  // Do NOT remove the socket — back off and retry; after MAX_ROUNDS → fallback policy.

  if (probe.reason === "enoent" || probe.reason === "econnrefused") {
    // 3. Try to become owner (atomic bind)
    const listen = tryListen(socketPath);
    if (listen.ok) {
      chmodSync(socketPath, 0o600);
      return { role: "owner", listener: listen.listener };
    }
    if (listen.code !== "EADDRINUSE") {
      // EACCES, EROFS, ENAMETOOLONG, etc. — fatal for UDS
      return { role: "unavailable", reason: listen.error };
    }
    // EADDRINUSE: another instance won the race — become proxy on the next iteration
  }

  await Bun.sleep(BASE_BACKOFF_MS * (round + 1) + Math.floor(Math.random() * 100));
}
return { role: "unavailable", reason: "election did not converge" };
```

Edge cases breakdown:

- **Two instances start simultaneously:** both see `ENOENT`, both call `Bun.listen`. The kernel guarantees `bind` atomicity: one gets `ok` (owner), the second gets `EADDRINUSE`, waits 50–150 ms, and connects as a proxy on the next round.
- **Stale socket (owner killed with `SIGKILL`):** `tryConnect` gets `ECONNREFUSED` → `unlinkSync` → `Bun.listen`. If two instances simultaneously do `unlinkSync` + `Bun.listen`, the second gets `EADDRINUSE` and becomes a proxy.
- **Socket exists, but nobody is accepting (`timeout` 500 ms):** the socket is not deleted (the process may be alive, just under load). After 3 rounds (~1.8 s), the fallback policy triggers.

### 3.3 Lifecycle, Backpressure, and Shutdown

- **Framing limits:** `MAX_MESSAGE_BYTES = 16 * 1024 * 1024` (`clients/basic/src/framing.ts:2`). An oversized line is dropped with resync up to the next `\n` and logged to stderr (without the line contents).
- **Backpressure:** `BoundedSocketWriter` with a `2 MiB` limit (adapted from the old `packages/protocol/src/socket-writer.ts`). If a slow proxy's queue overflows, `socket.terminate()` is called, disconnecting only that proxy without blocking the owner or other proxies.
- **Half-close (`allowHalfOpen: true`):**
  - **Proxy:** on `stdin` EOF, waits for the writer to drain, calls `socket.shutdown()`, and waits for responses to all sent requests via the `awaitingAnswers` set (JSON-RPC `id`, as in the old `bridge.ts:181-305`, but with a reasonable `MAX_INFLIGHT_WAIT_MS = 60_000` — since `TcpApi` timeout is 10 s while `inject_secret` may run longer; plus `EOF_DRAIN_MS = 5_000`).
  - **Owner:** maintains a `pending` counter and a `peerEnded` flag per UDS connection; closes the socket (`socket.end()`) only in `maybeClose()` when `peerEnded && pending === 0 && !writer.busy` (as in the old `server.ts:160-167`).
- **Owner received EOF on its `stdin`, but proxies are still alive:**
  - The owner does **not** disconnect active proxies. It finishes reading its own `stdin` and switches to headless mode: it keeps the listener and mTLS alive while `connections.size > 0`.
  - When the last proxy closes, a short `IDLE_EXIT_MS = 2_000` timer starts (reset on any new connection). Once the timer expires, the owner exits gracefully: stops the listener, removes the socket, calls `await session.stop()`, and calls `process.exit(0)`.
- **`SIGINT` / `SIGTERM`:**
  - **Owner:** single `stopPromise` (a repeated signal awaits the same promise): `end()` on all proxy sockets → `listener.stop(true)` → `unlinkSync(socketPath)` → `await session.stop()` (with a 3 s hard cap) → `process.exit(0)`.
  - **Proxy:** closes the UDS socket and calls `process.exit(0)`.

---

## 4. Failover / Fallback Policy and Env Toggles

### Env Toggles

- `MUZZLE_MULTIPLEX=auto|off|strict` (default: **`auto`**).
  - `auto`: attempts to multiplex; if UDS is unavailable (RO FS, path > 104, Windows, permission denied, election non-convergence), logs a warning to stderr and falls back to direct mTLS. Preserves backward compatibility in restricted containers/sandboxes.
  - `off`: always direct mTLS (`main` behavior); no socket is created or looked up.
  - `strict`: on any inability to multiplex — fail-closed (error to stderr, `process.exit(1)`); a second mTLS session is never opened.
- `MUZZLE_SOCKET_PATH` (optional): explicit socket path (for tests and debugging).

### Owner Death Policy (v1): Fail-Fast Without Takeover

If the owner dies (`SIGKILL`, crash, `SIGTERM`), all connected proxies receive `close` on UDS, log an error to stderr, and exit with `exit(1)`.

- **Why not transparent takeover in v1:** takeover requires buffering all in-flight JSON-RPC requests, storing `initialize`/`notifications/initialized` state for replay on the new owner, and preserving already-read `stdin`. Meanwhile, MCP hosts (OpenCode, Claude Code) restart a crashed MCP server automatically; on restart, the new process goes through election and becomes the new owner.
- **Honest trade-off:** in-flight `tools/call` requests at the moment of owner death fail with an error, and the MCP host must restart the proxy.

### Scenario Matrix

| Scenario                                     | `auto` (default)                                | `strict`                           | `off`                                         |
| -------------------------------------------- | ----------------------------------------------- | ---------------------------------- | --------------------------------------------- |
| First instance (Linux/macOS)                 | Becomes owner (UDS + mTLS)                      | Becomes owner (UDS + mTLS)         | Direct mTLS                                   |
| Second instance, owner alive                 | Becomes proxy (UDS)                             | Becomes proxy (UDS)                | Direct mTLS (4409 from hub)                   |
| Stale socket (`ECONNREFUSED`)                | `unlink` → becomes owner                        | `unlink` → becomes owner           | Ignored                                       |
| Race of 2 instances (`EADDRINUSE`)           | 1 owner, 1 proxy                                | 1 owner, 1 proxy                   | Both direct mTLS                              |
| UDS unavailable (RO FS, >104 B, Windows)     | Warning to stderr → direct mTLS                 | Error to stderr → `exit(1)`        | Direct mTLS                                   |
| Owner hung (`connect` timeout × 3)           | Warning to stderr → direct mTLS                 | Error to stderr → `exit(1)`        | Direct mTLS                                   |
| Owner died while proxy is running            | Proxy: error to stderr → `exit(1)`              | Proxy: error to stderr → `exit(1)` | N/A                                           |
| Owner received EOF on `stdin`, proxies alive | Owner waits for proxies to close + 2 s → exit 0 | Same                               | Owner immediately `session.stop()` → exit 0   |

### Observability

- The stderr log prefix includes the role and PID: `[muzzle-mcp:owner pid=1234]`, `[muzzle-mcp:proxy pid=5678]`, `[muzzle-mcp:direct pid=9012]`. JSON-RPC bodies and secret values are never logged (`index.ts:13-14`).
- Utility flag `--mux-status`: prints a single line of JSON to stdout (`{ mode, socketPath, alive }`) and exits `0` (if the owner is alive) or `1` (if not), without starting an mTLS session.

---

## 5. File-by-File Change Plan

### New Modules in `clients/basic/src/multiplex/`

1. **`clients/basic/src/multiplex/socket-writer.ts`**
   - Port `BoundedSocketWriter`, `MAX_OUTBOUND_BYTES`, and `BoundedSocket` from the old `packages/protocol/src/socket-writer.ts` without logic changes.
2. **`clients/basic/src/multiplex/path.ts`**
   - `export type MultiplexMode = "auto" | "off" | "strict";`
   - `export function getMultiplexMode(env?: NodeJS.ProcessEnv): MultiplexMode`
   - `export function deriveExclaveKey(clientCert: string): string` (SHA-256 → 16 hex)
   - `export function resolveSocketPath(clientCert: string, opts?: { env?: NodeJS.ProcessEnv; platform?: NodeJS.Platform; uid?: number }): { ok: true; path: string; dir: string } | { ok: false; reason: string }`
3. **`clients/basic/src/multiplex/election.ts`**
   - `export type ElectionResult = { role: "owner"; listener: Bun.UnixSocketListener<unknown>; socketPath: string } | { role: "proxy"; socket: Bun.Socket<unknown>; socketPath: string } | { role: "unavailable"; reason: string }`
   - `export async function probeSocket(socketPath: string, timeoutMs?: number): Promise<"alive" | "econnrefused" | "enoent" | "timeout" | "error">`
   - `export async function electRole(options: { socketPath: string; log: (msg: string) => void; maxRounds?: number; connectTimeoutMs?: number }): Promise<ElectionResult>`
4. **`clients/basic/src/multiplex/server.ts`** (adaptation of the old `daemon/server.ts` without `peercred`, `--allow-uid`, `chown`, `sudo`)
   - `export interface MuxServer { readonly socketPath: string; connections(): number; onEmpty(cb: () => void): void; stop(): Promise<void>; }`
   - `export function attachMuxServer(options: { listener: Bun.UnixSocketListener<ConnState>; socketPath: string; createHandler: () => McpHandler; log: (msg: string) => void }): MuxServer`
   - Reuse: `ConnState`, `maybeClose`, `handleLine`, `LineSplitter`, `BoundedSocketWriter`, `allowHalfOpen: true`.
5. **`clients/basic/src/multiplex/proxy.ts`** (adaptation of the old `daemon/bridge.ts` without daemon wording and without redundant `connectOnce`)
   - `export async function runProxy(options: { socket: Bun.Socket<unknown>; socketPath: string; log: (msg: string) => void; input?: AsyncIterable<Uint8Array>; output?: (text: string) => void }): Promise<{ closedBy: "stdin" | "socket" }>`
   - Reuse: `LineSplitter` (upstream/downstream), `BoundedSocketWriter`, `awaitingAnswers` + `readEnvelope`, `withDeadline`, half-close `closeWriteSide()`.

### Edits to Existing Files

- **`clients/basic/src/framing.ts`** (`:1-70`):
  - Add `LineSplitter` and `LineSplitterOptions` (port from the old `framing.ts`), rewrite `readLines` on top of `LineSplitter` (keeping 100% API compatibility).
- **`clients/basic/src/index.ts`** (`:1-71`):
  - Handle the `--mux-status` flag before starting a session.
  - Integrate `getMultiplexMode` → `resolveSocketPath` → `electRole`:
    - `owner`: create `ExclaveSession`/`TcpApi`/`Tool[]`, attach `attachMuxServer`, run the `readLines(Bun.stdin.stream())` loop with a local `createMcpHandler`, handle EOF-with-live-proxies (headless + `IDLE_EXIT_MS`) and `SIGINT`/`SIGTERM`.
    - `proxy`: run `runProxy`; exit with `1` on `closedBy === "socket"`, and `0` on `closedBy === "stdin"`.
    - `unavailable` / `off`: according to the fallback policy (`direct` or `exit(1)`).
  - Role-based logger `[muzzle-mcp:<role> pid=<pid>]`.
- **`clients/basic/src/config.ts`**: no required changes (the multiplexer reads `MUZZLE_MULTIPLEX` and `MUZZLE_SOCKET_PATH` in `multiplex/path.ts`, and takes `exclaveKey` from `config.clientCert`).
- **`clients/basic/src/mcp.ts`**: no changes (per-connection `createMcpHandler` is already ready).
- **`clients/basic/build.sh`**: no changes (`--env="MUZZLE_EMBED_*"` does not interfere with runtime env `MUZZLE_MULTIPLEX` / `MUZZLE_SOCKET_PATH`).
- **`README.md`** (`:103-124`): update the OpenCode section — state that `pool: true` and pinning `cwd` are no longer required thanks to the built-in multiplexer, and document `MUZZLE_MULTIPLEX` and `--mux-status`.

---

## 6. Test Plan

None of the tests below require `root`, a real Muzzle server, or an external network (they use local UDS in `/tmp` and mock `ExclaveSession`/`Tool`).

### Unit Tests

- **`clients/basic/src/framing.test.ts`** (extend existing):
  - `LineSplitter`: chunks splitting mid-UTF-8, `flush()` trailing tail, oversized > `maxBytes` + resync, `reset()`.
- **`clients/basic/src/multiplex/socket-writer.test.ts`**:
  - Full write, partial write + `drain()`, overflowing `maxOutboundBytes` → `terminate()` and `terminated === true`.
- **`clients/basic/src/multiplex/path.test.ts`**:
  - `getMultiplexMode` (`auto`/`off`/`strict`/invalid → `auto`).
  - `deriveExclaveKey` determinism and distinctness for different certificates.
  - `resolveSocketPath`: priority `MUZZLE_SOCKET_PATH` → `XDG_RUNTIME_DIR` → `/tmp/muzzle-<uid>`, 104-byte limit + short fallback, `win32` → `{ ok: false }`.
- **`clients/basic/src/multiplex/election.test.ts`**:
  - Clean start → `owner`, file permissions `0600`.
  - Second start → `proxy`.
  - Stale socket (created and closed without `unlink`) → `unlink` and `owner`.
  - A live socket is never deleted.
  - Concurrent start of 5 instances (`Promise.all`) → strictly 1 `owner` and 4 `proxy`.
- **`clients/basic/src/multiplex/server-proxy.test.ts`**:
  - Per-connection `McpHandler`: one proxy on legacy (`initialize` → `tools/call` before `notifications/initialized` yields `-32002`), the second on modern (`server/discover` → `tools/call` succeeds immediately).
  - Concurrent `tools/call` from 2+ proxies through a single mock `Tool` (responses arrive at their respective proxies by their `id`).
  - Half-close (`stdin` EOF immediately after a `tools/call` with a 100 ms delay) → response is not lost.
  - Oversized line (> cap) is dropped, the next valid line passes through.
  - Owner death (`server.stop()`) → proxy terminates with `closedBy: "socket"`.

### Integration / E2E Tests

- **`clients/basic/src/multiplex/integration.test.ts`**:
  - Spin up a fake mTLS/TCP server (or in-process mock `ExclaveSession` + 2 child `bun run clients/basic/src/index.ts` sharing `MUZZLE_SOCKET_PATH`):
    - Verify that both processes respond to `initialize`/`tools/list`, while there is strictly one mTLS connection.
    - Close the owner's `stdin` while the proxy is alive → owner stays alive and serves the proxy; close the proxy → owner exits and removes the socket.
    - Verify `--mux-status` (exit 0 while owner is alive, exit 1 after shutdown).
    - Verify `MUZZLE_MULTIPLEX=strict` with an invalid path → exit 1.
- **Compiled binary smoke (local/CI, optional):** build `clients/basic/build.sh` and run `--mux-status` + 2 instances against a local mock hub.
- **What requires a real server:** verify that with 2+ concurrent OpenCode sessions on the same machine, the hub sees strictly 1 admitted session and does not return `4409`.

---

## 7. Step-by-Step Implementation Order (Green Checkpoints)

Every step compiles (`bun run typecheck`) and passes `bun test`.

1. **Framing + BoundedSocketWriter:** add `LineSplitter` to `clients/basic/src/framing.ts`, create `clients/basic/src/multiplex/socket-writer.ts` + unit tests.
2. **Path & Config helpers:** create `clients/basic/src/multiplex/path.ts` + `path.test.ts`.
3. **Election:** create `clients/basic/src/multiplex/election.ts` + `election.test.ts` (including the race test).
4. **Mux Server & Proxy:** create `clients/basic/src/multiplex/server.ts` and `proxy.ts` + `server-proxy.test.ts`.
5. **Integration in `index.ts`:** wire up election, headless waiting for proxies, `SIGINT`/`SIGTERM`, `--mux-status`, fallback policy; add `integration.test.ts`.
6. **Documentation:** update `README.md` (`:103-124`), run the full `bun test` and `bun run typecheck` across the workspace.

---

## 8. Risks and Open Questions

1. **`inject_secret` and `cwd`:** `InjectSecretTool` (`tools/inject.ts:86`) accepts an optional `cwd` in its arguments; if the agent does not pass it, the command will run in the **owner** process's `cwd`, not the **proxy**'s.  
   _Recommendation:_ document this in the tool description / README (most agents pass `cwd` explicitly or do not depend on it); do not forward the proxy's `cwd` in the protocol in v1.
2. **Long-running `inject_secret` on proxy `stdin` EOF:** `MAX_INFLIGHT_WAIT_MS` in `proxy.ts` must be larger than typical command durations (for example, `60_000 ms` or `300_000 ms`).  
   _Recommendation:_ `300_000 ms` (5 min) with `withDeadline` (the timer is cleared in `finally`, does not hold the event loop open).
3. **Race between stale-socket `unlink` and a new owner:** theoretically, if process A sees `ECONNREFUSED`, sleeps, process B creates a new live socket, and A wakes up and performs `unlink`, B's live socket will be unlinked from the path.  
   _Recommendation:_ for v1 the window is microseconds wide and acceptable; if desired, close it completely in v2 using a lock file (`flock`) or `open(O_CREAT|O_EXCL)` next to the socket.

---

## 9. Non-Goals

- No `root`, `sudo`, `SO_PEERCRED`, `--allow-uid`, or `systemd`/`launchd` unit files.
- No changes to the server, hub, wire protocol, or build pipeline.
- Not a security boundary against a hostile process under the same UID.
- No transparent takeover on owner death in v1.
- No Windows UDS / named pipes in v1.
- No lease/priority/metrics and no rewriting of `TcpApi`/`ExclaveSession`.

## 10. Implementation deltas (after Tasks 1–5)

- **Election does not return a proxy socket.** `Bun.connect` fixes handlers at
  connect time, so `electRole` returns only
  `{ role: "proxy" }`, and `runProxy` opens the socket itself with the required handlers.
- **`LineSplitter` and `BoundedSocketWriter`** were ported from the old sudo
  worktree (`sudo-ux/pre-merge-pass@5b0672f`); `readLines` is now built
  on top of `LineSplitter`.
- **Exclave key** — `sha256(clientCert).slice(0, 16)`; short fallback
  `/tmp/mz-<uid>/<key.slice(0,12)>.sock`.
- **`index.ts`** uses a lazy `getState()`: a proxy does not create a session,
  the owner creates it only after winning election and serves its own stdio
  directly.
- **Verified:** `152 pass` in `clients/basic`, full `bun test` — `1191 pass`,
  typecheck of all workspaces — 0; manual owner+proxy smoke test (two processes, real
  openssl certificates, without a hub): both see `tools/list`, proxy exits 0,
  owner goes headless after stdin EOF and then idle-exits 0, socket removed.
