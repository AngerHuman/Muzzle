# Muzzle Go client

A Go MCP client replicating the functionality of `clients/basic` (Bun), `clients/zig`, and
`clients/rust`. For an overall comparison, see [`clients/README.md`](../benchmarks.md).

## Build

```bash
# standard build (BASE_URL/TOKEN read from environment)
./clients/go/build.sh

# production binary with embedded token
BASE_URL="http://192.0.2.100:8081" \
TOKEN="ag_live_9f8a7b6c" \
OUTFILE="dist/muzzle-agent" \
  ./clients/go/build.sh

# cross-compilation
BUILD_TARGET=bun-darwin-arm64 OUTFILE=dist/muzzle-macos ./clients/go/build.sh

cd clients/go && go test ./...
```

`build.sh` accepts the same environment contract as `clients/basic/build.sh`
(`BASE_URL`, `TOKEN`, `OUTFILE`, `BUILD_TARGET`), so the client can be built
by the server itself via `CLIENT_BUILD_SCRIPT=clients/go/build.sh`.
Bun target names (`bun-linux-x64`, `bun-darwin-arm64`, …) are mapped to
`GOOS`/`GOARCH`; you can also pass them directly, e.g. `BUILD_TARGET=linux/arm64`.
The build uses `CGO_ENABLED=0`, so the binary is static.

## Dependencies

Standard library only: `net/http`, `encoding/json`, `os/exec`.

- Config is embedded via `-ldflags "-X main.embeddedBaseURL=… -X main.embeddedToken=…"`
  with fallback to the environment, as in the other clients.
- `src/tools.json` is embedded via `//go:embed`.
- `encoding/json` escapes `<`, `>`, `&` by default and sorts keys in
  `map`. Therefore all responses are built with structs (field order matching
  `JSON.stringify`) and serialized via `json.Encoder` with `SetEscapeHTML(false)`; otherwise
  parity with the other clients would break on any `<` in output.

## Differences from the Bun version

- **`statusText`.** Taken from the response status line (`200 OK` → `OK`), just like Bun.
- **Transport errors.** Normalized to match Bun's wording
  (`ECONNREFUSED: Unable to connect…`); for rare errors the text may differ.
- **Message limit.** 16 MiB, as in the official Go and Rust SDKs. A line over the
  limit is discarded, reading resynchronizes at `\n`, a warning is written to stderr,
  and the session continues working.
- **`inject_secret` exit code** when killed by a signal is `128` without the signal number
  (`os/exec` returns `-1`; getting the number requires `syscall.WaitStatus` and breaks
  cross-compilation for Windows).
- **`GET`/`HEAD` with a body** are rejected with the same error as Bun.
- **Valid JSON that is not an object** (`123`, `"str"`) is silently ignored —
  the other clients behave the same way.

## Binary size

The baseline binary is 6.5 MiB (6,815,904 B) with `-s -w`, `-trimpath`, and
`CGO_ENABLED=0`. Almost all of it is the Go runtime (~1.5 MB) and `net/http` + TLS + X.509.

What was tested:

| Variant                  | Size     | Startup to `initialize` | Peak RSS |
| ------------------------ | -------- | ----------------------- | -------- |
| baseline                 | 6.5 MiB  | 2.0 ms                  | 6.7 MB   |
| `-tags nethttpomithttp2` | 6.14 MiB | 2.0 ms                  | 6.7 MB   |
| UPX `--best`             | 2.64 MiB | 42.9 ms                 | —        |
| UPX `--best --lzma`      | 2.09 MiB | 157 ms                  | 8.7 MB   |

- `-tags nethttpomithttp2` removes built-in HTTP/2 and saves 381 KB; for
  HTTP/1.1 it breaks nothing. This is the only reduction without side effects.
- UPX compresses 2.5–3x, but decompression at startup costs 40–157 ms. That is slower
  than Bun's startup (7.6 ms) and kills Go's main advantage; plus false
  antivirus positives and broken debugging. Not recommended for an MCP client.
- Dropping `net/http` and writing HTTP/1.1 on top of `net` + `crypto/tls`
  would save ~2.5–3 MB, but redirects, gzip, certificate verification, and proxies
  would have to be implemented by hand. Not worth it for parity.
- TinyGo builds and produces 1.65 MB with `-no-debug -opt=z`, but breaks
  `inject_secret` and sends `https://` in plaintext — details below.

### Obfuscation

`-s -w` hides almost nothing: `.gopclntab` retains function names
(`main.handleLine` is visible in `strings`), `go version -m` shows the module and
build settings, and values from `-X` sit in `.rodata` in plaintext.
GoReSym, Ghidra, IDA, and Binary Ninja recover functions and types from a
stripped binary.

`garble` is the de-facto ecosystem tool: it renames packages and
identifiers, strips build info, and with `-literals` encrypts string
literals. Measurements on our client:

| Variant                             | Size     | Token in `strings` | Function names | Startup | RSS     |
| ----------------------------------- | -------- | ------------------ | -------------- | ------- | ------- |
| baseline                            | 6.82 MB  | yes                | yes            | 2.0 ms  | 7.9 MB  |
| `garble`                            | 7.82 MB  | yes                | no             | —       | —       |
| `garble -tiny`                      | 6.50 MB  | yes                | no             | —       | —       |
| `garble -literals`                  | 19.85 MB | yes                | no             | —       | —       |
| `garble -literals`, literal token   | 18.0 MB  | **no**             | no             | 6.3 ms  | 18.6 MB |

Important: `-literals` does not touch `-X` values — they remain in plaintext.
To hide the token, it must be embedded as a string literal (generated
file) rather than via `-ldflags -X`. The cost: ~3x size, +4 ms startup, +11 MB RSS,
and it still does not protect against a memory dump or intercepting the HTTP header.

### TinyGo

Tested on TinyGo 0.44 (LLVM 22) with Go 1.27: the client **builds**, but parity
breaks on two of the four tools.

|                         | TinyGo (default) | TinyGo `-no-debug -opt=z` | Go      |
| ----------------------- | ---------------- | ------------------------- | ------- |
| Size                    | 5.22 MB          | **1.65 MB**               | 6.82 MB |
| Startup to `initialize` | **0.57 ms**      | 0.69 ms                   | 1.84 ms |
| Peak RSS                | 7.8 MB           | 8.0 MB                    | 8.6 MB  |

What specifically is "incomplete":

- **`os/exec`.** TinyGo intentionally does not support `ProcAttr.Files`
  (`src/os/exec_linux.go` returns `ErrNotImplementedFiles`), so
  `exec.Command` with pipes fails with `files setting not implemented`. Without pipes,
  `inject_secret` can neither capture stdout/stderr nor redact the secret.
  In addition, `ProcessState.ExitCode()` in TinyGo is a stub, always `-1`.
- **`crypto/tls`.** On host targets this is a wrapper that delegates TLS to the network
  device (`net.TLSConn`), and `Handshake()` is a no-op. On a regular Linux netdev
  there is no offload, so `https://` goes out **in plaintext**: a local
  TCP listener received `GET /x HTTP/1.1`, and `https://example.com` replied
  `400 The plain HTTP request was sent to HTTPS port`. Standard Go in the same
  check sends a TLS ClientHello.
- **`crypto/x509`.** Only `internal/` is in the overlay; in TinyGo's support table —
  "importable yes, passes tests no".
- **`encoding/json`, `reflect`.** Also "importable, tests no": our set of
  22 requests passed, but that is no guarantee for edge cases.

Bottom line: TinyGo is not suitable for this client — it breaks `inject_secret` and silently
disables TLS in `rest_request`. The size savings (1.65 MB with flags) are not worth it.

Conclusion: 6.5 MiB is the practical minimum for a stdlib client with HTTPS.

## What is not done yet (same as in the other clients)

Policies, domains, WebSocket, kill-switch, mTLS, zeroing secrets in memory —
next stage. The goal here was feature parity and a fair comparison.
