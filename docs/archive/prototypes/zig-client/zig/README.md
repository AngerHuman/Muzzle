# Muzzle Zig client

A native MCP client in Zig replicating the functionality of `clients/basic` (Bun) one-to-one.
Built to compare size, startup speed, and memory consumption.

## Build

```bash
# plain binary (no embedded BASE_URL/TOKEN — reads them from environment)
./clients/zig/build.sh

# production binary with embedded token, same as in clients/basic
BASE_URL="http://192.0.2.100:8081" \
TOKEN="ag_live_9f8a7b6c" \
OUTFILE="dist/muzzle-agent" \
  ./clients/zig/build.sh
```

`build.sh` accepts the same environment contract as `clients/basic/build.sh`
(`BASE_URL`, `TOKEN`, `OUTFILE`, `BUILD_TARGET`), so the client can be built
by the server itself via `CLIENT_BUILD_SCRIPT=clients/zig/build.sh`.
Bun target names (`bun-linux-x64`, `bun-darwin-arm64`, …) are mapped to Zig triples;
any other `BUILD_TARGET` is passed to `-Dtarget` as-is.

Requires Zig 0.17.1. The `zig` directory does not have to be in `PATH`: the script searches there,
then `~/.local/bin/zig`; `ZIG_BIN` can also be set.

```bash
cd clients/zig
zig build test   # unit tests (JSON escaping, redaction)
```

## What is implemented

The exact same 4 MCP tools and JSON-RPC methods as in the Bun client:

- `get_plain_secret` — secret value as-is;
- `list_secrets` — list of keys;
- `inject_secret` — run a command with the secret in `env` and redact the secret from
  `stdout`/`stderr`;
- `rest_request` — substitute `{{SECRET}}` into url/headers/body and make an HTTP request.

Plus `initialize`, `notifications/initialized`, `tools/list`, `ping`,
`resources/list`, `prompts/list`, `notifications/cancelled`, and the same error codes
(`-32002` before initialization, `-32600`/`-32601`/`-32000`).

`src/tools.json` is an exact copy of `tools/list` from the Bun client, embedded via
`@embedFile` so responses match byte-for-byte.

## Parity with the Bun client

The same input was run through all three binaries (10 normal requests + 12 edge cases:
call before `initialize`, unknown method/tool, malformed JSON, missing arguments,
nonexistent secret, closed port, nonexistent command, lowercase `POST`,
`GET` with a body). `stdout` and `stderr` matched byte-for-byte.

## Benchmarks

Comparison of Bun / Zig / Rust, methodology, and numbers — in [`clients/README.md`](../benchmarks.md).

## Differences from the Bun version

Everything listed below is a deliberate trade-off, not an omission:

- **Config.** `BASE_URL`/`TOKEN` are embedded via `-D` (analogous to `--define`). If
  the binary is built without them, values are read from the environment — convenient for debugging;
  in a production build, the environment is not read.
- **`statusText`.** Bun returns the reason phrase from the server response. Zig wraps
  `std.http.Client` via `fetch`, which does not expose headers, so the standard
  phrase from the `std.http.Status` table is used. Matches for standard codes,
  not for custom ones.
- **Transport errors.** Wording is normalized to match Bun
  (`ECONNREFUSED: Unable to connect…`), though for rare errors it may differ.
- **Message limit.** 16 MiB, as in the official Go and Rust SDKs. A line over the
  limit is discarded, reading resynchronizes at `\n`, a warning is written to stderr,
  and the session continues working (this is how the Rust SDK behaves; the TS SDK
  drops the connection instead).
- **`inject_secret` exit code** when killed by a signal: `128 + signal`
  (Bun returns the value from `waitpid` as-is).
- **`GET`/`HEAD` with a body** are rejected with the same error as Bun
  (`fetch() request with GET/HEAD method cannot have body.`).

## What is not done yet (same as in the Bun client)

Policies, domains, WebSocket, kill-switch, mTLS, zeroing secrets in memory —
that is the next stage; the goal here was strictly feature parity.
