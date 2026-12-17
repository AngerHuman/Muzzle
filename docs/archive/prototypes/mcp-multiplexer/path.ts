/**
 * Socket-path and mode computation for the unprivileged MCP multiplexer
 * (design: docs/design/mcp-multiplexer.md §3.1 and §4).
 *
 * Pure path/dir math plus the small runtime-dir preparation it needs — no
 * socket is bound and no listener is started here (that belongs to the
 * election and server modules). The exclave identifier is derived from
 * `config.clientCert` because `Config` carries no `exclaveId` and the
 * server/build must not change.
 */

import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, type Stats, statSync } from "node:fs";
import { dirname, join } from "node:path";

/**
 * `MUZZLE_MULTIPLEX`: `auto` (default) degrades to direct mTLS when UDS is
 * unavailable, `off` skips multiplexing entirely, `strict` fails closed.
 */
export type MultiplexMode = "auto" | "off" | "strict";

type Resolved = { ok: true; path: string; dir: string } | { ok: false; reason: string };

/** Conservative Unix socket-path cap: macOS `SUN_LEN` is 104, Linux 108. */
const MAX_PATH_BYTES = 104;

function byteLength(path: string): number {
  return Buffer.byteLength(path, "utf8");
}

function errnoCode(err: unknown): string {
  if (err instanceof Error && "code" in err) return String(err.code);
  return String(err);
}

/** True when `dir` exists, is a directory and belongs to `uid` (follows symlinks). */
function isOwnedDirectory(dir: string, uid: number): boolean {
  try {
    const st = statSync(dir);
    return st.isDirectory() && st.uid === uid;
  } catch {
    return false;
  }
}

/**
 * Creates `dir` with mode 0700 when missing, then verifies it with
 * `lstatSync`: not a symlink, a directory, owned by `uid`.
 */
function ensureRuntimeDir(dir: string, uid: number): { ok: true } | { ok: false; reason: string } {
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  } catch (err) {
    return { ok: false, reason: `cannot create runtime directory: ${errnoCode(err)}` };
  }

  let st: Stats;
  try {
    st = lstatSync(dir);
  } catch (err) {
    return { ok: false, reason: `cannot inspect runtime directory: ${errnoCode(err)}` };
  }

  if (st.isSymbolicLink()) {
    return { ok: false, reason: `runtime directory is a symlink: ${dir}` };
  }
  if (!st.isDirectory()) {
    return { ok: false, reason: `runtime directory is not a directory: ${dir}` };
  }
  if (st.uid !== uid) {
    return { ok: false, reason: `runtime directory is not owned by uid ${uid}: ${dir}` };
  }
  return { ok: true };
}

/**
 * Applies the 104-byte cap: a full path over the cap falls back to the short
 * `/tmp/mz-<uid>/<fp12>.sock` (same 0700 + ownership checks); if that is
 * still too long, the caller gets `{ ok: false }` and applies its policy.
 */
function withLengthCheck(fullPath: string, dir: string, uid: number, key: string): Resolved {
  if (byteLength(fullPath) <= MAX_PATH_BYTES) return { ok: true, path: fullPath, dir };

  const shortDir = join("/tmp", `mz-${uid}`);
  const shortPath = join(shortDir, `${key.slice(0, 12)}.sock`);
  if (byteLength(shortPath) > MAX_PATH_BYTES) {
    return { ok: false, reason: "socket path too long" };
  }

  const ensured = ensureRuntimeDir(shortDir, uid);
  if (!ensured.ok) return { ok: false, reason: ensured.reason };
  return { ok: true, path: shortPath, dir: shortDir };
}

/** Reads `MUZZLE_MULTIPLEX`; absent or unknown values mean `auto`. */
export function getMultiplexMode(env: NodeJS.ProcessEnv = process.env): MultiplexMode {
  const raw = env.MUZZLE_MULTIPLEX;
  if (raw === "auto" || raw === "off" || raw === "strict") return raw;
  return "auto";
}

/**
 * Deterministic exclave identifier: the first 16 hex chars of
 * `sha256(clientCert)`. Always `[0-9a-f]`, so the socket filename needs no
 * sanitizing.
 */
export function deriveExclaveKey(clientCert: string): string {
  return createHash("sha256").update(clientCert).digest("hex").slice(0, 16);
}

/**
 * Computes the multiplexer socket path (and its directory) without touching
 * the filesystem beyond preparing a candidate base directory:
 *
 * - `win32` is unsupported in v1 (no UDS/named pipes).
 * - A non-empty `MUZZLE_SOCKET_PATH` is used verbatim (test/debug override);
 *   `dir` is then its `dirname`.
 * - Otherwise the first base directory owned by `uid` wins:
 *   `$XDG_RUNTIME_DIR` → `/run/user/<uid>` → `${TMPDIR:-/tmp}/muzzle-<uid>`
 *   (created 0700, symlink-free). The filename is `muzzle-<key>.sock`.
 */
export function resolveSocketPath(
  clientCert: string,
  opts?: { env?: NodeJS.ProcessEnv; platform?: NodeJS.Platform; uid?: number },
): { ok: true; path: string; dir: string } | { ok: false; reason: string } {
  const env = opts?.env ?? process.env;
  const platform = opts?.platform ?? process.platform;
  const uid = opts?.uid ?? process.getuid?.() ?? 0;

  if (platform === "win32") return { ok: false, reason: "unsupported platform" };

  const key = deriveExclaveKey(clientCert);

  const override = env.MUZZLE_SOCKET_PATH;
  if (override) {
    if (byteLength(override) > MAX_PATH_BYTES) {
      return { ok: false, reason: "socket path too long" };
    }
    return { ok: true, path: override, dir: dirname(override) };
  }

  const socketName = `muzzle-${key}.sock`;

  const xdg = env.XDG_RUNTIME_DIR;
  if (xdg && isOwnedDirectory(xdg, uid)) {
    return withLengthCheck(join(xdg, socketName), xdg, uid, key);
  }

  const runUser = `/run/user/${uid}`;
  if (isOwnedDirectory(runUser, uid)) {
    return withLengthCheck(join(runUser, socketName), runUser, uid, key);
  }

  const tmpRoot = env.TMPDIR || "/tmp";
  const dir = join(tmpRoot, `muzzle-${uid}`);
  const ensured = ensureRuntimeDir(dir, uid);
  if (!ensured.ok) return { ok: false, reason: ensured.reason };
  return withLengthCheck(join(dir, socketName), dir, uid, key);
}
