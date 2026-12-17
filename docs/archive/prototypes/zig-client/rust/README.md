# Muzzle Rust client

A Rust MCP client replicating the functionality of `clients/basic` (Bun) and `clients/zig`.
For an overall comparison of the three implementations, see [`clients/README.md`](../benchmarks.md).

## Build

```bash
# standard build (BASE_URL/TOKEN read from environment)
./clients/rust/build.sh

# production binary with embedded token
BASE_URL="http://192.0.2.100:8081" \
TOKEN="ag_live_9f8a7b6c" \
OUTFILE="dist/muzzle-agent" \
  ./clients/rust/build.sh

# static musl binary (requires musl-gcc)
BUILD_TARGET=bun-linux-x64 OUTFILE=dist/muzzle-static ./clients/rust/build.sh
```

`build.sh` accepts the same environment contract as `clients/basic/build.sh`
(`BASE_URL`, `TOKEN`, `OUTFILE`, `BUILD_TARGET`), so the client can be built
by the server itself via `CLIENT_BUILD_SCRIPT=clients/rust/build.sh`.
Bun target names (`bun-linux-x64`, `bun-darwin-arm64`, …) are mapped to Rust triples;
any other `BUILD_TARGET` is passed to `cargo build --target` as-is.
A static build requires the target toolchain to be installed (`rustup target add` and,
because of `ring` in rustls, `musl-gcc` for musl).

```bash
cd clients/rust
cargo test
```

## Dependencies

- `serde_json` with the `preserve_order` feature — key order in responses matches
  `JSON.stringify`, so `to_string_pretty` produces the same text as the Bun client.
- `ureq` 3 (rustls + gzip) — blocking HTTP client; `http_status_as_error(false)`,
  so `rest_request` returns the status rather than an error.

`src/tools.json` is embedded via `include_str!` and must match
`clients/zig/src/tools.json` byte-for-byte — it is the `tools/list` response.

## Differences from the Bun version

- **Config.** `BASE_URL`/`TOKEN` are embedded at build time via `build.rs`
  (`cargo:rustc-env`), with fallback to the environment, like the Zig client.
- **`statusText`.** ureq does not expose the server's reason phrase, so
  `StatusCode::canonical_reason()` is used. Matches for standard status codes.
- **Transport errors.** Normalized to match Bun's wording
  (`ECONNREFUSED: Unable to connect…`); for rare errors the text may differ.
- **Message limit.** 16 MiB, as in the official Go and Rust SDKs. A line over the
  limit is discarded, reading resynchronizes at `\n`, a warning is written to stderr,
  and the session continues working (this is how the Rust SDK behaves; the TS SDK
  drops the connection instead).
- **`inject_secret` exit code** when killed by a signal is `128 + signal`.
- **`GET`/`HEAD` with a body** are rejected with the same error as Bun.
- **Invalid UTF-8** in command output is replaced with U+FFFD (`from_utf8_lossy`),
  just as Bun does when reading text.

## What is not done yet (same as in the other clients)

Policies, domains, WebSocket, kill-switch, mTLS, zeroing secrets in memory —
next stage. The goal here was feature parity and a fair comparison.
