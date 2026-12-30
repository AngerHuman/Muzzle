/**
 * Where an exclave keeps its own binary (`docs/design/self-update.md`).
 *
 * The running MCP binary is user-owned: `~/.local/share/muzzle/<exclaveId>/`
 * (`0700`, owned by the agent uid), with the executable itself at `muzzle-mcp`.
 * It has to be writable by the process that updates it — the agent — which is
 * exactly what the old root-owned `/opt/muzzle/agents/<id>/muzzle-mcp` was not.
 * The trade-off is accepted deliberately: the identity is baked into the
 * artifact, so an agent that can swap its own binary gains nothing it did not
 * already have (its certificate, its secrets), while root-owned state
 * (`/etc/muzzle`, `host.json`, the unit) stays out of reach.
 *
 * Layout:
 *
 * - `muzzle-mcp` — the running binary, mode 0700;
 * - `muzzle-mcp.prev` — the release it replaced, kept for one-step rollback;
 * - `muzzle-mcp.staged` — a verified download waiting for activation; staging
 *   never touches the live binary or `.prev` (0.10.5 T2);
 * - `staged.json` — the atomic marker (version + sha256) that pins the staged
 *   file; written temp+fsync+rename, verified before every swap;
 * - `activate.json` — the crash-loop guard written right before an exec, erased
 *   once the new binary completes a handshake.
 */

import { join } from "node:path";

/** `$XDG_DATA_HOME`, or `~/.local/share` — the same default as every XDG tool. */
export function defaultDataHome(env: Record<string, string | undefined> = process.env): string {
  const xdg = env.XDG_DATA_HOME?.trim();
  if (xdg) return xdg;
  const home = env.HOME?.trim();
  return home ? join(home, ".local", "share") : "";
}

export interface RuntimePaths {
  /** `~/.local/share/muzzle/<exclaveId>`, mode 0700. */
  dir: string;
  /** The running binary: `<dir>/muzzle-mcp`. */
  binary: string;
  /** The release this binary replaced: `<dir>/muzzle-mcp.prev`. */
  previous: string;
  /** A verified download waiting for activation: `<dir>/muzzle-mcp.staged`. */
  staged: string;
  /** The marker pinning the staged file (version + sha256): `<dir>/staged.json`. */
  stagedMarker: string;
  /** Crash-loop guard written before an exec: `<dir>/activate.json`. */
  marker: string;
}

/**
 * Resolves the runtime layout for `exclaveId`.
 *
 * `MUZZLE_RUNTIME_DIR` overrides the directory wholesale — the e2e suite and a
 * one-off migration need it — and is otherwise unset in production.
 */
export function runtimePaths(
  exclaveId: string,
  env: Record<string, string | undefined> = process.env,
): RuntimePaths {
  const id = exclaveId.trim();
  if (id === "") {
    throw new Error("muzzle: the runtime directory needs an embedded exclave id");
  }
  const override = env.MUZZLE_RUNTIME_DIR?.trim();
  const dir = override
    ? join(override, id)
    : join(defaultDataHome(env) || join(".", ".local", "share"), "muzzle", id);
  return {
    dir,
    binary: join(dir, "muzzle-mcp"),
    previous: join(dir, "muzzle-mcp.prev"),
    staged: join(dir, "muzzle-mcp.staged"),
    stagedMarker: join(dir, "staged.json"),
    marker: join(dir, "activate.json"),
  };
}
