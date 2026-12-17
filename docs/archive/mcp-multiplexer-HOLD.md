# MCP multiplexer — ON HOLD / under question

**Status:** parked, not merged. Branch `feat/mcp-multiplexer`, worktree
`wt-mcp-multiplexer`, base
`main@6ba1e13`. Work is uncommitted on purpose; do not delete the worktree
without saving it.

## Decision

The multiplexer is **paused**. The project returns to the sudo feature with the
principle **one exclave = one agent** (one admitted mTLS session per exclave;
duplicates get `4409`, as before). The sudo design must not rely on the
multiplexer or on multiple agent instances sharing a session.

## Why

The design is mechanically sound and tested, but it changes the identity
boundary from "the process that holds the binary/key" to "any process under the
same UID that can reach the `0600` Unix socket". Under one Linux UID nothing
stops another agent (e.g. Agent) from running OpenCode's binary, reading its
key, or connecting to its socket. `4409` only prevents a second *simultaneous
session*; it is not an authorization boundary between same-UID processes.

That is acceptable for a cooperative single-user host, but it weakens the
"binary = agent" promise and is the wrong default for separate trust domains.
Real isolation needs separate UIDs/containers/VMs, not a local multiplexer.
The sudo design should keep the simpler, stricter invariant.

## What was built (for the record)

- `clients/basic/src/framing.ts` — `LineSplitter` (ported from the old sudo
  worktree; `readLines` built on it).
- `clients/basic/src/multiplex/`
  - `socket-writer.ts` — `BoundedSocketWriter` (ported).
  - `path.ts` — `MUZZLE_MULTIPLEX`, `deriveExclaveKey` (`sha256(cert)[:16]`),
    socket path with `$XDG_RUNTIME_DIR` → `/run/user/<uid>` →
    `${TMPDIR:-/tmp}/muzzle-<uid>` fallback, 104-byte cap.
  - `election.ts` — probe/election, stale vs live, `EADDRINUSE` race.
  - `server.ts` — owner UDS listener, per-connection `McpHandler`, half-close,
    bounded writer.
  - `proxy.ts` — stdio ↔ UDS relay, in-flight answer wait, half-close.
  - tests (`path`, `election`, `server-proxy`, `integration` smoke).
- `clients/basic/src/index.ts` — owner/proxy/direct roles, lazy `getState()`,
  `--mux-status`, headless owner, SIGINT/SIGTERM.
- `README.md` — `pool: true` optional, env knobs, threat-model caveat.

## Verification

- `bun test` — 1191 pass, 0 fail.
- `bun test clients/basic` — 152 pass.
- typecheck all workspaces — 0.
- biome — 0 errors.
- manual owner+proxy smoke with real openssl certs (no hub): both see
  `tools/list`, proxy exit 0, owner headless then idle-exit 0, socket removed.

## If resumed

1. Decide the threat model first: same-UID = trusted, or not.
2. If same-UID must be isolated: separate UIDs/containers/VMs or workload
   attestation; the socket multiplexer cannot provide it.
3. If kept as coordination: make it opt-in (`MUZZLE_MULTIPLEX=off` default),
   document "not a security boundary", and add a peer policy only as a speed
   bump.
4. Re-check `inject_secret` cwd (owner's cwd) and the stale-socket `unlink`
   race from the design doc.
