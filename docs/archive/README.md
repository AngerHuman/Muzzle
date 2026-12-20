# Archive — superseded plans and historical documents

Nothing in this directory describes current behavior. The live docs are indexed in
[`../README.md`](../README.md).

This archive preserves design records, research notes, patches, and prototypes
from removed or superseded work. Materials imported from development branches
were translated to English; personal identifiers, homelab hostnames/IPs, and
local paths were removed before publication.

## Plans and design records

| Path | What it is |
| ---- | ---------- |
| [`plan-admin-live.md`](plan-admin-live.md) | Superseded admin live-update plan |
| [`plan-admin-live-rethink.md`](plan-admin-live-rethink.md) | M2.5 admin live-update rethink; shipped behavior differs |
| [`muzzle-mvp.md`](muzzle-mvp.md) | Original MVP motivation and architecture |
| [`mcp-multiplexer-HOLD.md`](mcp-multiplexer-HOLD.md) | Decision memo parking the unprivileged MCP multiplexer |
| [`mcp-multiplexer.md`](mcp-multiplexer.md) | Multiplexer v1 design (owner/proxy over a Unix socket) |
| [`mcp-multiplexer-tasks.md`](mcp-multiplexer-tasks.md) | Multiplexer execution breakdown and review notes |
| [`dynamic-keys.md`](dynamic-keys.md) | Research notes on dynamic key delivery |
| [`open-source-options.md`](open-source-options.md) | Open-source landscape / alternatives research |
| [`secretless-binary.md`](secretless-binary.md) | Research notes on secretless binaries |
| [`spike-fexecve-result.md`](spike-fexecve-result.md) | Historical record of the `fexecve`/`systemd-run` spike |

## Patches and implementation notes

| Path | What it is |
| ---- | ---------- |
| [`patches/at-rest-secrets.patch`](patches/at-rest-secrets.patch) | Unmerged patch: AES-256-GCM encryption of secret values at rest |
| [`at-rest-secrets.md`](at-rest-secrets.md) | Design and porting notes for the at-rest encryption patch |
| [`patches/mcp-secret-mode.patch`](patches/mcp-secret-mode.patch) | Unmerged patch: `mcp` secret mode with pinned MCP targets |
| [`mcp-secret-mode-design.md`](mcp-secret-mode-design.md) | Design note for the `mcp` secret mode and `secrets.reveal` |

## Framework comparison (historical server implementations)

These are the five server READMEs from the 2026-11 architecture comparison:

| Path | Variant |
| ---- | ------- |
| [`framework-comparison/bun-canary.md`](framework-comparison/bun-canary.md) | Pure-Bun baseline |
| [`framework-comparison/bun-layered.md`](framework-comparison/bun-layered.md) | Layered / ports-and-adapters Bun variant |
| [`framework-comparison/bun-plugin.md`](framework-comparison/bun-plugin.md) | Kernel + module-registry plugin Bun variant |
| [`framework-comparison/hono.md`](framework-comparison/hono.md) | Hono implementation |
| [`framework-comparison/nest.md`](framework-comparison/nest.md) | NestJS implementation |

## Experiments

[`experiments/`](experiments/) holds self-contained prototypes and benchmarks:

- [`experiments/agent-canary/`](experiments/agent-canary/) — canary-token experiment
- [`experiments/agent-deception/`](experiments/agent-deception/) — agent deception ladder
- [`experiments/obfuscation-bench/`](experiments/obfuscation-bench/) — binary obfuscation benchmarks
- [`experiments/secretless/`](experiments/secretless/) — secretless prototype
- [`experiments/self-update/`](experiments/self-update/) — self-update study
- [`experiments/signaling/`](experiments/signaling/) — signaling experiment

## Prototypes

| Path | What it is |
| ---- | ---------- |
| [`prototypes/zig-client/`](prototypes/zig-client/) | Historical polyglot MCP clients (Zig/Rust/Go/C++) with benchmarks |
| [`prototypes/mcp-multiplexer/`](prototypes/mcp-multiplexer/) | Unmerged multiplexer kernel/prototype files |
