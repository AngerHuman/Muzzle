# Muzzle C++ client

A C++20 MCP client replicating the functionality of the other implementations. For an overall
comparison, see [`clients/README.md`](../benchmarks.md).

## Dependencies

- a C++20 compiler (`g++` 15 or newer);
- `libcurl4-openssl-dev` — HTTP and TLS;
- `nlohmann-json3-dev` — JSON, header-only (`nlohmann::ordered_json`);
- `pkg-config`.

```bash
sudo apt-get install libcurl4-openssl-dev nlohmann-json3-dev pkg-config
```

## Build

```bash
# standard build (BASE_URL/TOKEN read from environment)
./clients/cpp/build.sh

# production binary with embedded token
BASE_URL="http://192.0.2.100:8081" \
TOKEN="ag_live_9f8a7b6c" \
OUTFILE="dist/muzzle-agent" \
  ./clients/cpp/build.sh

cd clients/cpp && ./test.sh
```

`build.sh` accepts the same environment contract as `clients/basic/build.sh`
(`BASE_URL`, `TOKEN`, `OUTFILE`), but **does not support `BUILD_TARGET`**:
cross-compilation requires a separate toolchain and sysroot, so the script honestly
exits with an error instead of silently building for the host.

The config is written to a generated `.build/config_build.h` and embedded at
compile time; if it is empty, values are taken from the environment.

The `src/tools.json` fixture is embedded as `tools_json.h` (raw string literal). The file
sits alongside it and must match `clients/zig/src/tools.json` byte-for-byte.

## Important note about the binary

The binary comes out small (~335 KB), but is **not self-contained**: it
links dynamically against `libcurl` and `OpenSSL` (and transitive `nghttp2`,
`brotli`, `zstd`, `libidn2`, …). For the "binary size" comparison, this means
335 KB is not the full cost: those libraries must be present on the agent machine.

A static build is technically possible (`curl-config --static-libs`), but requires
all transitive `-dev` packages and produces a binary an order of magnitude larger. It is
not configured in this client.

## Differences from the Bun version

- **`statusText`** is taken from the response status line (`HTTP/1.1 200 OK` → `OK`),
  just like Bun. HTTP/2 has no reason phrase, so it will be an empty string there.
- **Transport errors** are normalized to match Bun's wording
  (`ECONNREFUSED: Unable to connect…`); for rare errors the text may differ.
- **Message limit.** 16 MiB, as in the official Go and Rust SDKs: a line over the
  limit is discarded, reading resynchronizes at `\n`, a warning is written to stderr,
  and the session continues working.
- **`inject_secret` exit code** when killed by a signal is `128 + signal`
  (`waitpid` + `WIFSIGNALED`).
- **`GET`/`HEAD` with a body** are rejected with the same error as Bun.
- **Invalid UTF-8** in output is replaced with U+FFFD during serialization
  (`error_handler_t::replace`), as in the other clients.

## What is not done yet (same as in the other clients)

Policies, domains, WebSocket, kill-switch, mTLS, zeroing secrets in memory —
next stage. The goal here was feature parity and a fair comparison.
