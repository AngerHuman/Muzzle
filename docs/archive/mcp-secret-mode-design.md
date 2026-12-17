# MCP Secret Mode Design (`secrets.reveal`)

## Summary

`feat(secrets,client): mcp mode releases a value to a pinned MCP target, not to the agent`

A fourth per-secret mode next to plain/inject/rest. The value leaves the
gateway into a target the *server* pinned, so SSH keys stop being copied by
hand into third-party MCP envs where they cannot be revoked.

Server:
- `secrets.mcp` (DEFAULT 0, added in place by the migration: existing rows stay
  off) and `secrets.allowed_mcps` — a JSON list of pinned targets
  `{server, tool, command, argPaths, description?}`.
- `features/secrets/mcp-targets.ts`: enforcement-grade parser. An empty policy
  denies every target, an unreadable one denies too (scope_corrupt/mcps) — this
  mode has no allow-all state.
- New op `secrets.reveal {key, target:{server, tool}, field?}` in the
  capabilities: the answer carries the value plus the pinned argv and argument
  paths. `argPaths` in the request is never read — injection points are policy,
  otherwise the op would be an exfiltration channel. A pair the policy does not
  carry is `mode_forbidden {reason:"scope",scope:"mcps"}`.
- `secrets.list` gains `mcps: [{server, tool, description?}]` (the agent must
  know what it may call); argv and argPaths never reach an ops answer. The admin
  REST record carries the whole target so a console edit cannot drop it.

Client (`clients/basic`):
- `TcpApi.revealForMcp` validates the answer field by field.
- New `mcp_call` tool: spawns the pinned argv (PATH/HOME only), initialize +
  tools/call over stdio with a 30 s deadline, writes the value into the pinned
  argument paths of a copy of the agent's arguments, redacts it from the result
  and from errors/stderr in raw, JSON-escaped, url-encoded, base64, base64url
  and hex forms, and kills the child in `finally`. A path whose containers are
  missing in the arguments is a refusal, never an invented slot.

Console: fourth mode chip in the form/legend/filter, an MCP column, server/tool
chips in Scope, and a JSON `MCP targets` field with local shape validation.

Docs: `docs/protocol-v1.md` §"`mcp` mode" states the invariants and, just as
explicitly, what the mode does not solve (the value does reach the target's
memory and arguments; response redaction is a blocklist; revoke lands on the
next call; encrypt-at-rest, TTL and canaries stay open).

Tests: 7 contract vectors (ok, request argPaths ignored, foreign target, empty
policy, mode off, corrupt scope, bad target), `mcp-targets.test.ts`,
`mcp-call.test.ts` against a fake MCP target, `revealForMcp` in session.test.ts,
`parseMcpTargets` in the web. `bun run verify` passes: 713 tests, coverage
manifest, contract bench, 8 e2e scenarios.

---

### mcp mode — secrets.reveal (implemented)

A fourth mode alongside `plain`/`inject`/`rest`: the value leaves **from** the
gateway **to** an MCP target, rather than to the agent or into the env of an
arbitrary process. Why: SSH keys and API keys are currently copied by hand into
the env of third-party MCPs, where they cannot be revoked. Here the key stays in
the vault, and Muzzle authorizes a single call with it.

The target is **policy**, not request input:

```json
// allowed_mcps (per-secret, server-side)
[
  {
    "server": "ssh",
    "tool": "ssh_exec",
    "command": ["/usr/bin/ssh-mcp", "--strict"],
    "argPaths": ["/privateKey"],
    "description": "host ssh"
  }
]
```

| Field         | Rule                                                                                               |
| ------------- | -------------------------------------------------------------------------------------------------- |
| `server`      | `^[A-Za-z0-9_.-]{1,64}$` — stable id by which the agent addresses the target                       |
| `tool`        | `^[A-Za-z0-9_.-]{1,128}$` — the single tool allowed to be called on this target                    |
| `command`     | argv of 1..32 elements, each ≤1024 characters; spawned by the **exclave**, chosen by the **operator** |
| `argPaths`    | 1..8 paths `\/seg(/seg){0,7}`; the value is written there, intermediate containers must exist in args |
| `description` | optional non-secret annotation, sent to the agent in `secrets.list`                                |

Request and response:

```json
// exclave → server
{ "type": "op", "opId": 7, "method": "secrets.reveal",
  "params": { "key": "deploy_ssh_key", "target": { "server": "ssh", "tool": "ssh_exec" } } }

// server → exclave
{ "type": "ok", "opId": 7, "result": {
    "value": "-----BEGIN OPENSSH PRIVATE KEY-----…",
    "target": { "server": "ssh", "tool": "ssh_exec" },
    "command": ["/usr/bin/ssh-mcp", "--strict"],
    "argPaths": ["/privateKey"],
    "description": "host ssh" } }
```

Invariants:

- `argPaths` in the request is **never read**: injection paths are part of the
  policy. The request only carries the `(server, tool)` pair, which the agent
  already knows from `secrets.list`. Otherwise `secrets.reveal` would be an
  exfiltration channel (the agent could substitute its own path and receive the
  value in an arbitrary argument).
- The pair must match **exactly**: the same `server`, the same `tool`. A mismatch
  returns `mode_forbidden` with `details {reason:"scope", scope:"mcps", server, tool}`.
- An empty `allowed_mcps` = deny-all, an unreadable one (`scope_corrupt`) = deny-all:
  this mode has no allow-all state. `mcp=0` returns `mode_forbidden` with
  `details {reason:"mode", mode:"mcp"}`.
- `field` works the same as in `get`/`inject`: for `text`/`note` the default field
  is `value`, while for `login`/`card` it must be named (`field_required`).
- `secrets.list` shows only `(server, tool, description?)` pairs: argv and
  injection paths never appear in an ops response.
- Audit: `ops_log` records `method` and `params` as-is — containing the key and
  the `(server, tool)` pair; the value is not and cannot be there (the value
  only comes back in `result`, which is not logged).

Client (`clients/basic`, `mcp_call` tool):

1. `secrets.reveal` → value + pinned argv and paths;
2. spawn `command` with env containing only `PATH`/`HOME` (gateway environment is
   not inherited);
3. `initialize` → `notifications/initialized` → `tools/call` over stdio, one
   in-flight request at a time, 30 s deadline per request;
4. the value is substituted into `argPaths` of a copy of the agent's arguments;
   a path missing from the arguments is a refusal, not "create on the fly"
   (otherwise the value would go into a slot the target ignores);
5. the value is redacted from the result and from error text (including target
   stderr) in raw, JSON-escaped, url-encoded, base64, base64url, and hex forms;
   the result is capped at 1 MiB;
6. the child process is killed in `finally` (stdin close → SIGTERM → SIGKILL), so
   a "hanging" target does not outlive the call, and session loss aborts the call.

What this mode does **not** solve (honestly, so it is not read as containment):

- The value still reaches the memory of the process chosen by the server and the
  target's arguments. The blast radius is smaller than `inject` (the binary is
  chosen by policy, not by the agent), but not zero: a malicious/compromised
  target sees the key.
- Response redaction is a blocklist over the listed encodings. Compression,
  byte-splitting, character substitution, and any other transformations bypass it.
- Revocation (`4403`, `mode_forbidden`) takes effect on the **next** call: an
  already-running target lives until the end of the call (bounded by the deadline).
- Encryption at rest, TTL/one-time reveal, and per-call canary tokens remain open
  tasks; they are not "done along the way" with this mode.

## Patch scope

The archive patch `patches/mcp-secret-mode.patch` mirrors the original commit's
code, tests, and UI changes (36 of 39 files). It intentionally omits
`CHANGELOG.md`, `docs/protocol-v1.md`, and `server/README.md`: on the source
branch those were Russian-language prose files. The protocol invariants from
the `mcp` mode section are translated in full in this design note.
