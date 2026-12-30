/**
 * The safe download root of `browser_download_save` (0.10.4 T26a).
 *
 * Before this module existed, `browser_download_save` wrote the fetched
 * bytes to ANY absolute, `..`-free `destPath` the agent asked for — an
 * arbitrary host file write primitive (overwrite `~/.bashrc`,
 * `~/.ssh/authorized_keys`, the running `muzzle-mcp` binary, the
 * `activate.json` crash-loop guard, …). This module confines every save to
 * ONE allowlisted root and refuses the sensitive targets outright:
 *
 * - the root is `MUZZLE_DOWNLOAD_DIR` when set (validated here as an
 *   absolute, `..`-free, control-character-free path), otherwise the
 *   workspace-scoped subdir `<cwd>/muzzle-downloads`;
 * - dotfile components (`.ssh`, `.bashrc`, …) and the muzzle-internal file
 *   names (`muzzle-mcp`, `muzzle-mcp.prev`, `activate.json`) are refused at
 *   the DTO shape level AND again here (defense in depth);
 * - the muzzle data tree (`$XDG_DATA_HOME`/`~/.local/share/muzzle` — the
 *   runtime dir, the binary, the activate marker), `MUZZLE_RUNTIME_DIR`
 *   and `MUZZLE_DATA_DIR` (when set) are forbidden zones: neither the root
 *   nor the destination may live inside them, lexically or after symlink
 *   resolution;
 * - intermediate symbolic links are resolved with realpath(3) and the
 *   resolved destination must still sit inside the resolved root — a link
 *   planted inside the root cannot smuggle a write out of it;
 * - an existing destination that carries any execute bit is refused even
 *   with `overwrite: true` — a download never replaces an executable (the
 *   atomic write would silently strip `+x` from e.g. `muzzle-mcp`).
 *
 * The destPath SHAPE is validated by the tool's DTO (@muzzle/validator);
 * the live filesystem state (symlinks, existing files, execute bits) is
 * domain logic here — AGENTS.md documented exception: live filesystem
 * state cannot be declared in a DTO. All env parsing goes through
 * @muzzle/validator DTOs (AGENTS.md).
 */
import { randomUUID } from "node:crypto";
import {
  linkSync,
  lstatSync,
  mkdirSync,
  realpathSync,
  renameSync,
  rmSync,
  type Stats,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, normalize, sep } from "node:path";
import {
  type CompileOptions,
  Custom,
  IsBlankAsAbsent,
  IsOptional,
  IsString,
  isAbsolutePath,
  Matches,
  MaxLength,
  STRICT_VALIDATE_OPTIONS,
  Trim,
  Validator,
} from "@muzzle/validator";
import { defaultDataHome } from "../update/paths";

/**
 * Client-local error codes for browser_download_save (the save is purely
 * exclave-local — no Hub op exists for it). Exported so callers can match on
 * the code instead of parsing message strings.
 */
export const DOWNLOAD_SAVE_ERROR_CODES = {
  notFound: "download_not_found",
  exists: "download_exists",
  saveRefused: "download_save_refused",
} as const;

/** The workspace-scoped default root, relative to the process cwd. */
export const DEFAULT_DOWNLOAD_ROOT_DIRNAME = "muzzle-downloads";

/** File names a download may never take, anywhere on the host. */
export const FORBIDDEN_DOWNLOAD_BASENAMES = [
  "muzzle-mcp",
  "muzzle-mcp.prev",
  "activate.json",
] as const;

/**
 * Download destination shape constants (0.10.14 T44): the length cap and the
 * control-character ban are the shared rule for every destPath surface — the
 * env-supplied download root here and the MCP browser download tool
 * (clients/basic/src/tools/browser.ts), which imports them so the two cannot
 * drift.
 */
export const DEST_PATH_MAX_LENGTH = 4096;
// biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the point — they must be rejected
export const NO_CONTROL_RE = /^[^\x00-\x1f\x7f]+$/;

const ENV_PATH_MESSAGE =
  "must be an absolute path without .. segments or control characters " +
  `(at most ${DEST_PATH_MAX_LENGTH} chars)`;

/** One env-supplied directory path (MUZZLE_DOWNLOAD_DIR / MUZZLE_DATA_DIR / MUZZLE_RUNTIME_DIR). */
class DownloadDirEnvDto extends Validator {
  // TC39 bottom-up: @IsOptional ends an unset variable first, then
  // @IsString, @Trim, @IsBlankAsAbsent (blank means unset), the length cap,
  // the control-char ban and finally the absolute/`..`-free predicate.
  @Custom(isAbsolutePath, ENV_PATH_MESSAGE)
  @Matches(NO_CONTROL_RE, ENV_PATH_MESSAGE)
  @MaxLength(DEST_PATH_MAX_LENGTH, ENV_PATH_MESSAGE)
  @IsBlankAsAbsent()
  @Trim()
  @IsString(ENV_PATH_MESSAGE)
  @IsOptional()
  value?: string;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: "environment value must be an object",
  };
}

/**
 * The shape-level confinement predicate shared with the tool's
 * `BrowserDownloadSaveDto` (one contract, two enforcement points): no
 * dotfile path component (`.ssh`, `.bashrc`, …) and no muzzle-internal
 * basename (`muzzle-mcp`, `muzzle-mcp.prev`, `activate.json`). Assumes the
 * absolute/`..`-free shape was already validated; total on any input.
 */
export function isConfinedDownloadDestShape(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const parts = value.split("/").filter((part) => part !== "");
  if (parts.some((part) => part.startsWith("."))) return false;
  const base = parts[parts.length - 1] ?? "";
  return !(FORBIDDEN_DOWNLOAD_BASENAMES as readonly string[]).includes(base);
}

/** The resolved download confinement: one allowed root plus forbidden zone prefixes. */
export interface DownloadRootOptions {
  /** The single allowed root (absolute, normalized). */
  root: string;
  /** Absolute prefixes a download may never touch (normalized). */
  forbidden: string[];
}

function readEnvDir(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const parsed = DownloadDirEnvDto.validate({ value: env[name] });
  if (!parsed.ok) {
    throw new Error(
      `muzzle: browser.download_save: ${name} ${parsed.issues?.[0]?.message ?? "is invalid"}`,
    );
  }
  const value = parsed.value.value;
  return value === undefined ? undefined : normalize(value);
}

/**
 * The download root and forbidden zones from the process env.
 *
 * - `MUZZLE_DOWNLOAD_DIR` (optional): the allowlisted root. Unset → the
 *   workspace-scoped `<cwd>/muzzle-downloads`.
 * - `MUZZLE_DATA_DIR` (optional): an operator-declared data tree that
 *   downloads must never touch.
 * - the muzzle data tree (`defaultDataHome(env)/muzzle` — the runtime dir
 *   with the `muzzle-mcp` binary and the `activate.json` marker) and
 *   `MUZZLE_RUNTIME_DIR` (when set) are ALWAYS forbidden, independent of
 *   the configured root.
 *
 * A malformed env value fails closed (throws) rather than silently
 * widening the root.
 */
export function downloadRootFromEnv(env: NodeJS.ProcessEnv = process.env): DownloadRootOptions {
  const root =
    readEnvDir(env, "MUZZLE_DOWNLOAD_DIR") ?? join(process.cwd(), DEFAULT_DOWNLOAD_ROOT_DIRNAME);
  const forbidden: string[] = [];
  const dataDir = readEnvDir(env, "MUZZLE_DATA_DIR");
  if (dataDir !== undefined) forbidden.push(dataDir);
  const runtimeOverride = readEnvDir(env, "MUZZLE_RUNTIME_DIR");
  if (runtimeOverride !== undefined) forbidden.push(runtimeOverride);
  const dataHome = defaultDataHome(env);
  if (dataHome !== "") forbidden.push(join(dataHome, "muzzle"));
  return { root: normalize(root), forbidden: forbidden.map((zone) => normalize(zone)) };
}

function isWithin(candidate: string, prefix: string): boolean {
  return candidate === prefix || candidate.startsWith(prefix + sep);
}

function refuse(message: string): never {
  throw new Error(`muzzle: ${DOWNLOAD_SAVE_ERROR_CODES.saveRefused}: ${message}`);
}

/**
 * Lexical (no filesystem) confinement of one destination: strictly inside
 * the root, outside every forbidden zone (the root itself included), and
 * matching the confined shape (no dotfile components, no muzzle-internal
 * basenames) — the same contract the tool DTO enforces, re-checked here so
 * a caller that skipped the DTO still cannot escape.
 */
export function assertDownloadDestAllowed(destPath: string, options: DownloadRootOptions): void {
  const normalized = normalize(destPath);
  const root = normalize(options.root);
  if (!isWithin(normalized, root) || normalized === root) {
    refuse(
      `destination "${destPath}" is outside the download root "${root}" ` +
        `(set MUZZLE_DOWNLOAD_DIR to allowlist a different root)`,
    );
  }
  for (const zone of options.forbidden) {
    const prefix = normalize(zone);
    if (isWithin(normalized, prefix) || isWithin(root, prefix)) {
      refuse(`destination "${destPath}" is inside the forbidden muzzle data tree "${prefix}"`);
    }
  }
  if (!isConfinedDownloadDestShape(normalized)) {
    refuse(
      `destination "${destPath}" contains a dotfile component or a muzzle-internal file name ` +
        `(${FORBIDDEN_DOWNLOAD_BASENAMES.join(", ")})`,
    );
  }
}

/**
 * Filesystem confinement of one destination (run after
 * {@link assertDownloadDestAllowed}):
 *
 * - the root is created on demand (recursive, mode 0700) so the default
 *   workspace root works without operator setup;
 * - the destination's parent directory must exist and, after realpath(3)
 *   resolution of EVERY intermediate component, still sit inside the
 *   resolved root — an intermediate symlink that points out of the root is
 *   refused;
 * - the resolved destination must satisfy the confined shape and stay out
 *   of every forbidden zone that exists on disk (a root that is itself a
 *   symlink into the muzzle data tree is refused).
 */
export function assertDownloadDestFilesystem(destPath: string, options: DownloadRootOptions): void {
  const normalized = normalize(destPath);
  const root = normalize(options.root);
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const rootReal = realpathSync(root);
  let dirReal: string;
  try {
    dirReal = realpathSync(dirname(normalized));
  } catch {
    refuse(`destination directory "${dirname(normalized)}" does not exist`);
  }
  const realDest = join(dirReal, basename(normalized));
  if (!isWithin(realDest, rootReal)) {
    refuse(
      `destination "${destPath}" resolves outside the download root "${root}" ` +
        "(an intermediate symbolic link escapes the root)",
    );
  }
  if (!isConfinedDownloadDestShape(realDest)) {
    refuse(
      `destination "${destPath}" resolves to a dotfile component or a muzzle-internal file name ` +
        `(${FORBIDDEN_DOWNLOAD_BASENAMES.join(", ")})`,
    );
  }
  for (const zone of options.forbidden) {
    let zoneReal: string;
    try {
      zoneReal = realpathSync(normalize(zone));
    } catch {
      continue; // The zone does not exist on disk — nothing to resolve into.
    }
    if (isWithin(rootReal, zoneReal) || isWithin(realDest, zoneReal)) {
      refuse(`destination "${destPath}" resolves into the forbidden muzzle data tree "${zone}"`);
    }
  }
}

/**
 * Atomic local write of one downloaded file (navigator file download
 * support), confined to the safe download root (0.10.4 T26a) — see the
 * module header for the full confinement contract.
 *
 * - the destination must pass the lexical AND the filesystem confinement
 *   above (root allowlist, forbidden zones, dotfile/muzzle-internal names,
 *   intermediate-symlink resolution);
 * - a symbolic-link destination is refused ALWAYS, even with overwrite
 *   (lstat, never stat, so a link is seen as a link; the temp+rename below
 *   would replace the link itself rather than follow it, and this check
 *   makes the refusal explicit);
 * - an existing destination is refused unless overwrite is true, must be a
 *   regular file, and must NOT carry any execute bit — a download never
 *   replaces an executable (the atomic write would strip `+x`);
 * - the bytes go to a unique temp file in the SAME directory (same
 *   filesystem, so the rename is atomic) which is then renamed over the
 *   destination; the temp file is removed on any failure.
 */
export function writeDownloadFile(
  destPath: string,
  bytes: Buffer,
  overwrite: boolean,
  options: DownloadRootOptions = downloadRootFromEnv(),
): string {
  const normalized = normalize(destPath);
  assertDownloadDestAllowed(normalized, options);
  assertDownloadDestFilesystem(normalized, options);
  let existing: Stats | undefined;
  try {
    existing = lstatSync(normalized);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  if (existing !== undefined) {
    if (existing.isSymbolicLink()) {
      refuse(`destination "${destPath}" is a symbolic link`);
    }
    if (!existing.isFile()) {
      refuse(`destination "${destPath}" is not a regular file`);
    }
    if ((existing.mode & 0o111) !== 0) {
      refuse(
        `destination "${destPath}" is executable; a download never replaces an executable file ` +
          "(save under a new name and chmod it explicitly instead)",
      );
    }
    if (!overwrite) {
      throw new Error(
        `muzzle: ${DOWNLOAD_SAVE_ERROR_CODES.exists}: destination "${destPath}" already exists ` +
          "(pass overwrite: true to replace it)",
      );
    }
  }
  const tempPath = join(dirname(normalized), `.muzzle-download-${randomUUID()}.tmp`);
  try {
    writeFileSync(tempPath, bytes, { mode: 0o600, flag: "wx" });
    if (overwrite) {
      // Atomic replace. rename(2) over a symlink replaces the LINK itself
      // (never the target), so the symlink refusal above cannot be bypassed
      // by a link planted between the lstat and the rename.
      renameSync(tempPath, normalized);
    } else {
      // Atomic no-clobber: link(2) fails with EEXIST if destPath appeared
      // between the lstat above and now — as a file OR a symlink — so the
      // OS enforces the refusal and the check-then-act race is closed. The
      // temp file is the same inode, so the mode (0600) is preserved.
      try {
        linkSync(tempPath, normalized);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "EEXIST") {
          throw new Error(
            `muzzle: ${DOWNLOAD_SAVE_ERROR_CODES.exists}: destination "${destPath}" already exists ` +
              "(pass overwrite: true to replace it)",
          );
        }
        throw error;
      }
      rmSync(tempPath, { force: true });
    }
  } catch (error) {
    try {
      rmSync(tempPath, { force: true });
    } catch {
      // Best-effort: the temp file may never have been created.
    }
    throw error;
  }
  return normalized;
}
