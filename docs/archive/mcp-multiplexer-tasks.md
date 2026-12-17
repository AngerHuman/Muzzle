# MCP multiplexer — execution breakdown

Source design: `docs/design/mcp-multiplexer.md` (Antigravity).
Branch: `feat/mcp-multiplexer`, base `main@6ba1e13`.

## Review corrections to the design

1. **`BoundedSocketWriter` is not in `main`.** It lives only in the old
   sudo worktree at
   `wt-sudo-ux-pre-merge-cleanliness-pass/packages/protocol/src/socket-writer.ts`.
   Port it into `clients/basic/src/multiplex/socket-writer.ts`.
2. **`LineSplitter` is also not in `main`.** The old `clients/basic/src/framing.ts`
   is a superset: same `readLines` semantics plus `LineSplitter`. Port it
   wholesale and keep the existing tests green; do not invent a new splitter.
3. **Election must not create the listener itself.** `Bun.listen` fixes its
   handlers at bind time, and the server needs those handlers. Give
   `electRole` an injected `listen(socketPath)` callback that the server
   module implements.
4. **`readLines` may be rewritten on top of `LineSplitter`** only if the
   existing `framing.test.ts` stays green. Otherwise add `LineSplitter`
   alongside and leave `readLines` untouched.
5. **Default mode stays `auto`.** Containers/sandboxes without a writable
   runtime dir must keep working. `strict` is the opt-in hard client-side
   guarantee; `off` is the old behavior.
6. **No transparent owner takeover in v1.** A proxy whose socket closes exits
   non-zero with a diagnostic. The hub still owns the hard `4409` invariant.
7. **Do not change `packages/*`, `server/*`, `web/*`, `e2e/*`.**

## Tasks

### Task 1 — framing + bounded writer (foundation)

Files:

- `clients/basic/src/framing.ts` (port `LineSplitter`, `LineSplitterOptions`;
  rewrite `readLines` over it)
- `clients/basic/src/framing.test.ts` (add `LineSplitter` cases)
- `clients/basic/src/multiplex/socket-writer.ts` (port `BoundedSocketWriter`,
  `MAX_OUTBOUND_BYTES`, `BoundedSocket`)
- `clients/basic/src/multiplex/socket-writer.test.ts`

Acceptance:

- `bun test clients/basic/src/framing.test.ts clients/basic/src/multiplex/socket-writer.test.ts`
- `bun --filter @muzzle/exclave typecheck`

### Task 2 — socket path + mode

Files:

- `clients/basic/src/multiplex/path.ts`
- `clients/basic/src/multiplex/path.test.ts`

API:

```ts
export type MultiplexMode = "auto" | "off" | "strict";
export function getMultiplexMode(env?: NodeJS.ProcessEnv): MultiplexMode;
export function deriveExclaveKey(clientCert: string): string;
export function resolveSocketPath(
  clientCert: string,
  opts?: { env?: NodeJS.ProcessEnv; platform?: NodeJS.Platform; uid?: number },
): { ok: true; path: string; dir: string } | { ok: false; reason: string };
```

Rules:

- `MUZZLE_SOCKET_PATH` wins; validate length and return it.
- `win32` → `{ ok: false }`.
- Base dir priority: `$XDG_RUNTIME_DIR` (owned by uid) → `/run/user/<uid>`
  (owned by uid) → `${TMPDIR:-/tmp}/muzzle-<uid>` (create `0700`, reject
  symlinks).
- File: `muzzle-<sha256(clientCert).hex.slice(0,16)>.sock`.
- Unix path cap: 104 bytes; short fallback
  `/tmp/mz-<uid>/<key.slice(0,12)>.sock`; still too long → `{ ok: false }`.

### Task 3 — election

Files:

- `clients/basic/src/multiplex/election.ts`
- `clients/basic/src/multiplex/election.test.ts`

API:

```ts
export type ElectionResult =
  | { role: "owner" }
  | { role: "proxy" }
  | { role: "unavailable"; reason: string };

export type ListenResult = { ok: true } | { ok: false; code: string; error: string };

export async function probeSocket(
  socketPath: string,
  timeoutMs?: number,
): Promise<"alive" | "econnrefused" | "enoent" | "timeout" | "error">;

export async function electRole(options: {
  socketPath: string;
  log: (msg: string) => void;
  listen: (socketPath: string) => ListenResult;
  maxRounds?: number;
  connectTimeoutMs?: number;
}): Promise<ElectionResult>;
```

Rules:

- Live socket is never unlinked.
- `ECONNREFUSED` → unlink only if `lstat().isSocket()`, then try `listen`.
- `ENOENT` → try `listen`.
- `EADDRINUSE` → backoff + retry connect.
- `timeout` → never unlink; backoff; after `maxRounds` → unavailable.
- On `alive`, return `{ role: "proxy" }`; `runProxy` opens the real socket
  with its handlers (Bun fixes handlers at `Bun.connect` time).

### Task 4 — server + proxy

Files:

- `clients/basic/src/multiplex/server.ts`
- `clients/basic/src/multiplex/proxy.ts`
- `clients/basic/src/multiplex/server-proxy.test.ts`

Server API:

```ts
export interface MuxServer {
  listen(socketPath: string): ListenResult;
  connections(): number;
  onEmpty(cb: () => void): void;
  stop(): Promise<void>;
}
export function createMuxServer(options: {
  createHandler: () => McpHandler;
  log: (msg: string) => void;
}): MuxServer;
```

Proxy API:

```ts
export async function runProxy(options: {
  socketPath: string;
  log: (msg: string) => void;
  input?: AsyncIterable<Uint8Array>;
  output?: (text: string) => void;
}): Promise<{ closedBy: "stdin" | "socket" }>;
```

Rules:

- Per-connection `McpHandler` (era/legacy state is per handler).
- `allowHalfOpen: true`; `maybeClose` on `pending === 0 && peerEnded &&
  !writer.busy`.
- 16 MiB line cap; `BoundedSocketWriter` 2 MiB; terminate only the slow
  connection.
- No peercred, no uid/gid, no root.
- Proxy waits for outstanding answers by JSON-RPC `id` before exiting on
  stdin EOF (cap 300 s).
- Proxy exits with `closedBy: "socket"` when the owner goes away.

### Task 5 — index integration + docs

Files:

- `clients/basic/src/index.ts`
- `README.md` (OpenCode section)
- optional `clients/basic/src/multiplex/integration.test.ts`

Rules:

- `--mux-status` prints one JSON line and exits 0/1 without starting mTLS.
- Mode/path/election; owner runs local stdio + server; proxy runs relay.
- Owner EOF with live proxies → headless, idle exit after 2 s.
- `SIGINT`/`SIGTERM` cleanup: stop listener, unlink socket, `session.stop()`.
- Role-prefixed stderr logs.
- `auto` fallback → direct mTLS with warning; `strict` → exit 1.

## Integration flow (Task 5 detail)

The session must **not** start before the election: a proxy that created an
`ExclaveSession` would open a second mTLS and defeat the whole feature.

```
config = getConfig()                    // no session
mode = getMultiplexMode()
resolved = resolveSocketPath(config.clientCert)
if mode === "off" or resolved.ok === false:
  direct(config)                        // current index.ts behavior
else:
  let ready: Promise<Tool[]> | undefined // deferred, owner-only
  const createHandler = () => {
    const handler = {
      async handle(req) {
        if (!ready) throw new Error("mux owner is not ready");
        const tools = await ready;
        return createMcpHandler({ tools, log }).handle(req)
      }
    }
    return handler
  }
  const mux = createMuxServer({ createHandler, log })
  const election = await electRole({ socketPath: resolved.path, log, listen: mux.listen })

  if election.role === "owner":
    ready = Promise.resolve(getState().tools)   // session starts only here
    runOwnerStdio(await ready, mux, config)
  else if election.role === "proxy":
    await runProxy({ socket: election.socket, log })
  else if mode === "strict":
    log("mux unavailable: ..."); process.exit(1)
  else:
    direct(config)                      // auto fallback
```

The deferred handler covers the tiny window between `listen` and `getState()`:
a proxy that connects immediately waits for `ready` instead of failing.

Owner stdio EOF rule:

- no live proxies → `await session.stop()`, exit 0 (current behavior);
- live proxies → stay alive headless; `mux.onEmpty` starts a 2 s timer only
  when stdin already ended; a new connection cancels it.

Proxy signal handling: `SIGINT`/`SIGTERM` → `socket.end()`, exit 0.

## Checkpoints

1. Task 1 green.
2. Task 2 green.
3. Task 3 green.
4. Task 4 green.
5. Task 5 green + full `bun test` + `bun --filter @muzzle/exclave typecheck`
   - `bun run check`.
