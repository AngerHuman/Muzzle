# Muzzle MCP Clients

Five independent implementations of the same client: the same protocol
(JSON-RPC 2.0 over stdin/stdout), the same 4 tools (`get_plain_secret`, `list_secrets`,
`inject_secret`, `rest_request`), and the same build contract (`BASE_URL`, `TOKEN`,
`OUTFILE`, `BUILD_TARGET`).

|                                             | Bun — `clients/basic` (main repo) | Zig — [`clients/zig`](zig/README.md) | Rust — [`clients/rust`](rust/README.md) | Go — [`clients/go`](go/README.md)      | C++ — [`clients/cpp`](cpp/README.md)     |
| ------------------------------------------- | ------------------------------ | -------------------------- | ----------------------------- | ---------------------------- | ------------------------------ |
| Binary (Linux x86_64)                       | 104 MiB, dynamic               | **620 KiB**, static        | 1.74 MiB, static-pie          | 6.5 MiB, static              | 335 KB, dynamic                |
| Cold start to `initialize`, median          | 7.59 ms                        | 0.83 ms                    | **0.30 ms**                   | 2.28 ms                      | 7.17 ms                        |
| `list_secrets`, per call (200 in a row)     | 0.148 ms                       | **0.080 ms**               | 0.111 ms                      | 0.180 ms                     | 0.110 ms                       |
| `inject_secret` (`sh -c true`), per call    | 1.55 ms                        | 1.35 ms                    | **0.88 ms**                   | 1.41 ms                      | 1.84 ms                        |
| Working RSS                                 | 27 MB                          | **1.8 MB**                 | 1.7 MB                        | 8.8 MB                       | 14.2 MB                        |
| Peak RSS on a full session                  | 20.7 MB                        | **1.9 MB**                 | **1.9 MB**                    | 7.0 MB                       | 14.6 MB                        |
| External dependencies                       | — (Bun runtime embedded)       | — (std only)               | `serde_json`, `ureq` (rustls) | — (std only)                 | libcurl + OpenSSL at runtime   |
| Cross-compilation                           | `bun build --target`           | out of the box             | target toolchain required     | out of the box (`GOOS/GOARCH`) | toolchain + sysroot required |

Measurements on Linux x86_64 (8 vCPU), Zig 0.17.1, Rust 1.100.0, Go 1.27.4,
GCC 15.2, Bun 1.4.4, server on loopback. Cold start — 25 runs;
`list_secrets` — 5 sessions of 200 calls; `inject_secret` — 3 sessions of
50 calls; RSS — `VmRSS`, peak — `/usr/bin/time -v`. Latencies include server
time, so the actual difference between clients is slightly larger.

The C++ binary size cannot be compared directly with the others: it is small
only because `libcurl` and `OpenSSL` remain system libraries.
In the others, everything needed is already bundled inside.

## Parity

All five clients were run through the same set of 22 requests, including
edge cases: calling a tool before `initialize`, unknown method and tool, malformed JSON,
non-object JSON, missing arguments, nonexistent secret, closed port,
nonexistent command, lowercase `POST`, `GET` with a body.
`stdout` and `stderr` matched **byte-for-byte** across all five.

## Message Limit

All clients read stdin as newline-delimited JSON-RPC and buffer no more than
**16 MiB** per message — this is the default of the official Go and Rust SDKs
(`DefaultMaxLineLength` / `DEFAULT_MAX_LINE_LENGTH`); the TS SDK uses 10 MiB
(`STDIO_DEFAULT_MAX_BUFFER_SIZE`).

The behavior on overflow is identical: the line is discarded, reading
resynchronizes at the next `\n`, a warning is written to stderr, and the session
stays alive. This is the Rust SDK policy; the TS SDK instead closes the
transport in this situation, while the Python SDK and mark3labs/mcp-go set no limit at all.

The reason a limit is needed: `read_until` / `readLine` / `for await (const line)`
cannot be bounded after the fact — by the time length is checked, the memory has already been allocated.
Therefore, all implementations read in chunks and check the limit before each append.

## Build Speed

Eight vCPUs, warm page cache, measured via each client's `build.sh` unless
stated otherwise. Cold numbers are two runs, ~5% variance.

|      | Toolchain bootstrap (one-time) | Clean project build | No changes | Single-file edit                | Binary          |
| ---- | ------------------------------ | ------------------- | ---------- | ------------------------------- | --------------- |
| Bun  | —                              | 0.20 s              | 0.20 s     | 0.20 s                          | 104 MiB         |
| Zig  | ~97 s                          | 18.5 s              | 0.02 s     | 17 s (`small`), 2.0 s (`debug`) | 620 KiB         |
| Rust | — (crate registry)             | 22 s                | 0.06 s     | 9.0 s                           | 1.74 MiB        |
| Go   | —                              | 9–10 s              | 0.12 s     | 0.32 s                          | 6.5 MiB         |
| C++  | —                              | 13 s                | 13 s       | 13 s                            | 335 KB, dynamic |

- **Bootstrap** — a one-time cost of the toolchain, not the project. For Zig, this is compiling
  the build-runner (`std.Build`) into `~/.cache/zig`: an empty `build.zig` with a clean cache
  builds in 97 s, and with a warm cache in 0.85 s. In CI with a cached `~/.cache/zig`, this
  cost is already paid. For Rust, the crate registry plays a similar role (a completely
  empty `CARGO_HOME` will also add download time).
- **Clean build** — project artifacts deleted, compiler caches and registry
  warm. This is what CI sees on a clean checkout.
- **No changes** — re-running without edits. Bun and C++ always rebuild
  everything: Bun has no intermediate artifacts, and C++ has no build graph.
- **Edit** — an actual change to the contents of `main.*`. `touch` does not count:
  Zig and Go cache by content and rebuild nothing in that case.

Details:

- **Bun** does not generate machine code: it transpiles TypeScript, bundles, and
  embeds the JavaScriptCore runtime. Hence a steady 0.2 s — and 104 MiB on
  output.
- **Zig**: clean build 18.5 s, edit in release — 17 s. In `debug`, the same edit
  costs 2.0 s, so use `-Doptimize=debug` for iteration; `safe` mode, on the other hand,
  is slower than `small` (26 s). The difference is the LLVM optimizer working over the whole build:
  a stripped debug binary weighs 15.3 MB vs 0.63 MB for `small`, and in release
  the entire compilation unit is rebuilt along with std.
- **Rust**: 22 s from scratch; edit 9.0 s, of which ~8.5 s is LTO and
  `codegen-units = 1`. Checked separately: with `lto=false, codegen-units=8` the same
  edit takes ~0.5 s. This is the cost of the `opt-level="z"` profile, not the language.
- **Go**: clean 9–10 s — almost entirely stdlib. A hello-world importing
  `net/http`, `encoding/json`, and `os/exec` with an empty `GOCACHE` builds in 10.5 s,
  meaning our code adds virtually nothing. Edit — 0.32 s (an earlier 0.1 s figure
  was `touch`, which Go ignored).
- **C++**: 13 s — this is `nlohmann/json` template instantiation across four TUs
  (main 4.6 s, tools 4.5 s, util 2.3 s, api 0.8 s, framing 0.4 s, config 0.05 s);
  linking is negligible against this. With `-O0`, the same TUs build roughly twice
  as fast. There is no incremental build, and ccache is not configured.

## What to Choose

- **Bun** — prototyping and fast iteration: zero external dependencies, but 100+ MiB per
  agent and the slowest startup.
- **Zig** — minimal size, predictable memory, single-command cross-compilation,
  with TLS and certificates already in std.
- **Rust** — fastest startup, familiar toolchain and ecosystem; the cost is 2–3
  dependencies and a slightly larger binary than Zig.
- **Go** — easiest to maintain and read, stdlib only, out-of-the-box
  cross-compilation; the cost is the largest native binary (6.5 MiB) and more modest
  speed than Zig and Rust.
- **C++** — smallest file on disk and familiar language, but not self-contained:
  requires system `libcurl` and `OpenSSL`, has the slowest startup due to dynamic linking
  (same as Bun), and no cross-compilation without a sysroot.
