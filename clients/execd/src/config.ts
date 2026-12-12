import { createHash, createPublicKey, type KeyObject } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { SUDO_GRANT_ALGS, type SudoGrantAlg } from "@muzzle/protocol/sudo";

/**
 * Loading of the two root-owned files `muzzle-execd` cannot boot without:
 * `executor.json` (host identity, socket, resource ceilings) and
 * `grant-keys.json` (the pinned grant-signing public keys). Both are
 * validated by hand — no schema library — because every violation is a
 * startup failure the operator must read in journald: each error names the
 * file and the field that broke the contract.
 *
 * The file rule (`readRootOwnedConfigFile`) is shared with `policy.ts`: the
 * file is opened `O_NOFOLLOW` and checked through the read descriptor —
 * regular file, root-owned, not group/world writable. Unit tests run as a
 * non-root user and cannot produce root-owned files, so the ownership half is
 * switchable via `enforcePermissions` — the regular-file half never is.
 */

/** Every configuration problem that stops the executor at startup. */
export class ExecdStartupError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ExecdStartupError";
  }
}

/**
 * Shared by both loaders and `policy.ts`. `true` (the default — production)
 * enforces root ownership and the no-group/world-write bits; `false` exists
 * only for unit tests under a non-root user. The regular-file check always
 * applies.
 */
export interface ConfigLoadOptions {
  enforcePermissions?: boolean;
}

/** `hostId`: operator-generated identity, pinned in every exclave posture. */
const HOST_ID_RE = /^[A-Za-z0-9_.-]{8,128}$/;

/** `kid`: first 16 hex chars of `sha256(spkiDer)`, lowercase. */
const KID_RE = /^[0-9a-f]{16}$/;

const MAX_PATH_LENGTH = 1024;

// --- defaults for the optional executor.json knobs ------------------------------------
//
// The core ceilings have no defaults (a missing one is an operator decision),
// but these three were added after the v1 config froze: an existing
// `executor.json` must keep loading, so the loader fills them in. Exported so
// `runner.ts` resolves the same values for config literals built in tests.

/** Default `TasksMax` for a systemd scope when `executor.json` omits it. */
export const DEFAULT_MAX_TASKS_PER_EXEC = 256;

/** Default per-scope memory ceiling (512 MiB) when `executor.json` omits it. */
export const DEFAULT_MAX_MEMORY_BYTES_PER_EXEC = 512 * 1024 * 1024;

/** Root profiles demand a systemd scope unless the operator opts out. */
export const DEFAULT_REQUIRE_SYSTEMD_SCOPE_FOR_ROOT = true;

/**
 * Default global cap on concurrently served UDS connections (F23). The MCP
 * side admits 32 concurrent `tools/call`s and every op opens its own
 * connection (plus the cancel side channel), so the default keeps headroom
 * over `32 × 2`; a saturated daemon answers `executor_busy` instead of
 * dropping the socket silently. Exported so `server.ts` resolves the same
 * value for config literals built in tests.
 */
export const DEFAULT_MAX_CONNECTIONS = 128;

/**
 * The rule every `/etc/muzzle/` file must satisfy, applied through the open
 * descriptor (F09): `openSync(O_RDONLY | O_NOFOLLOW)` — the kernel refuses a
 * symlinked final component instead of a `lstatSync` that a swap could sneak
 * between — then `fstatSync(fd)` checks the file type, ownership and write
 * bits on the very descriptor the bytes are read from, so there is no
 * lstat/read TOCTOU left. A symlink could point outside the directory the
 * operator pinned; a writable config would let a non-root local user rewrite
 * what root trusts. The ownership and write-bit checks only run when
 * `enforcePermissions` is set; the file-type rule holds either way.
 */
export function readRootOwnedConfigFile(path: string, enforcePermissions: boolean): Buffer {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ELOOP") {
      throw new ExecdStartupError(`[muzzle-execd] ${path} must be a regular file, not a symlink.`);
    }
    if (code === "ENOENT") {
      throw new ExecdStartupError(`[muzzle-execd] ${path} does not exist.`);
    }
    throw new ExecdStartupError(
      `[muzzle-execd] ${path} could not be read: ` +
        `${error instanceof Error ? error.message : String(error)}.`,
    );
  }
  try {
    const stats = fstatSync(fd);
    if (!stats.isFile()) {
      throw new ExecdStartupError(`[muzzle-execd] ${path} must be a regular file, not a non-file.`);
    }
    if (enforcePermissions) {
      if (stats.uid !== 0) {
        throw new ExecdStartupError(
          `[muzzle-execd] ${path} must be owned by root (uid ${stats.uid}).`,
        );
      }
      if ((stats.mode & 0o022) !== 0) {
        throw new ExecdStartupError(
          `[muzzle-execd] ${path} must not be group/world writable ` +
            `(mode 0${(stats.mode & 0o777).toString(8)}).`,
        );
      }
    }
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

/** The shared prologue: permissions, read, JSON.parse, object shape. */
function readConfigObject(path: string, options?: ConfigLoadOptions): Record<string, unknown> {
  const raw = readRootOwnedConfigFile(path, options?.enforcePermissions ?? true).toString("utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new ExecdStartupError(`[muzzle-execd] ${path} is not valid JSON.`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new ExecdStartupError(`[muzzle-execd] ${path} must contain a JSON object.`);
  }
  return parsed as Record<string, unknown>;
}

function requireVersionOne(record: Record<string, unknown>, path: string): void {
  if (record.v !== 1) {
    throw new ExecdStartupError(`[muzzle-execd] ${path}: v must be 1.`);
  }
}

/**
 * One string field. `where` is the message locator — the file path plus the
 * field name for the flat `executor.json`, or the indexed entry path for
 * `grant-keys.json` — so every error names where the value was expected.
 */
function requireString(
  value: unknown,
  where: string,
  requirement: string,
  isValid: (value: string) => boolean,
): string {
  if (typeof value !== "string" || !isValid(value)) {
    throw new ExecdStartupError(`[muzzle-execd] ${where} must be ${requirement}.`);
  }
  return value;
}

function requireInt(
  record: Record<string, unknown>,
  path: string,
  field: string,
  min: number,
  max: number,
): number {
  const value = record[field];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min || value > max) {
    throw new ExecdStartupError(
      `[muzzle-execd] ${path}: ${field} must be a whole number between ${min} and ${max}.`,
    );
  }
  return value;
}

function requireBoolean(record: Record<string, unknown>, path: string, field: string): boolean {
  const value = record[field];
  if (typeof value !== "boolean") {
    throw new ExecdStartupError(`[muzzle-execd] ${path}: ${field} must be a boolean.`);
  }
  return value;
}

// --- executor.json -----------------------------------------------------------------

/** One validated `executor.json` — everything the server needs to boot. */
export interface ExecdConfig {
  v: 1;
  hostId: string;
  socketPath: string;
  socketGroup: string;
  jtiDbPath: string;
  allowedUids: number[];
  maxGrantTtlSec: number;
  clockSkewSec: number;
  maxConcurrentExecs: number;
  maxConcurrentPerUid: number;
  /**
   * Global cap on concurrently served UDS connections; default
   * `DEFAULT_MAX_CONNECTIONS` (128, F23). An over-cap peer is answered with
   * `executor_busy` instead of being dropped silently.
   */
  maxConnections?: number;
  defaultTimeoutMs: number;
  maxTimeoutMs: number;
  maxOutputBytes: number;
  useSystemdScope: boolean;
  /**
   * `TasksMax` for every systemd scope. Default 256, range 16..4096; the
   * loader always fills a value in, so the runner can read it unconditionally.
   */
  maxTasksPerExec?: number;
  /**
   * `MemoryMax` for every systemd scope. Default 512 MiB, range 64 MiB..16 GiB.
   */
  maxMemoryBytesPerExec?: number;
  /**
   * Fail-closed switch: a `runAsUid: 0` profile refuses (`exec_failed`,
   * `scope_required`) when no systemd scope is available. Default true.
   */
  requireSystemdScopeForRoot?: boolean;
}

/**
 * The SO_PEERCRED uids the socket accepts. Non-empty, unique, whole numbers
 * `>= 1`: uid 0 is the executor itself and never a caller, so a `0` in the
 * list is a configuration mistake rather than a privilege grant.
 */
function requireAllowedUids(record: Record<string, unknown>, path: string): number[] {
  const value = record.allowedUids;
  if (!Array.isArray(value) || value.length === 0) {
    throw new ExecdStartupError(`[muzzle-execd] ${path}: allowedUids must be a non-empty array.`);
  }
  const uids: number[] = [];
  const seen = new Set<number>();
  for (const entry of value as unknown[]) {
    if (typeof entry !== "number" || !Number.isSafeInteger(entry) || entry < 1) {
      throw new ExecdStartupError(
        `[muzzle-execd] ${path}: allowedUids entries must be whole numbers >= 1 ` +
          `(uid 0 is the executor, never a caller).`,
      );
    }
    if (seen.has(entry)) {
      throw new ExecdStartupError(
        `[muzzle-execd] ${path}: allowedUids contains the duplicate uid ${entry}.`,
      );
    }
    seen.add(entry);
    uids.push(entry);
  }
  return uids;
}

/**
 * Loads and validates `/etc/muzzle/executor.json`. The core fields are all
 * required — a missing ceiling is a decision the operator must make, not one
 * the daemon takes silently; the optional knobs (`maxConnections`,
 * `maxTasksPerExec`, `maxMemoryBytesPerExec`, `requireSystemdScopeForRoot`)
 * fall back to the exported defaults when absent and are range-checked when
 * present. The cross-field ceilings
 * (`maxConcurrentPerUid <= maxConcurrentExecs`, `maxTimeoutMs >=
 * defaultTimeoutMs`) are checked after the ranges, since both values have to
 * exist for them to mean anything. Unknown fields are ignored, so a future
 * schema can add keys without breaking an older binary.
 */
export function loadExecutorConfig(path: string, options?: ConfigLoadOptions): ExecdConfig {
  const record = readConfigObject(path, options);
  requireVersionOne(record, path);

  const hostId = requireString(
    record.hostId,
    `${path}: hostId`,
    '8..128 chars of letters, digits, ".", "_" or "-"',
    (value) => HOST_ID_RE.test(value),
  );
  const socketPath = requireString(
    record.socketPath,
    `${path}: socketPath`,
    `an absolute path of at most ${MAX_PATH_LENGTH} chars`,
    (value) => value.startsWith("/") && value.length <= MAX_PATH_LENGTH,
  );
  const socketGroup = requireString(
    record.socketGroup,
    `${path}: socketGroup`,
    "a non-empty string",
    (value) => value.length > 0,
  );
  const jtiDbPath = requireString(
    record.jtiDbPath,
    `${path}: jtiDbPath`,
    "an absolute path",
    (value) => value.startsWith("/"),
  );
  const allowedUids = requireAllowedUids(record, path);
  const maxGrantTtlSec = requireInt(record, path, "maxGrantTtlSec", 5, 60);
  const clockSkewSec = requireInt(record, path, "clockSkewSec", 0, 60);
  const maxConcurrentExecs = requireInt(record, path, "maxConcurrentExecs", 1, 64);
  const maxConcurrentPerUid = requireInt(record, path, "maxConcurrentPerUid", 1, 64);
  const maxConnections =
    record.maxConnections === undefined
      ? DEFAULT_MAX_CONNECTIONS
      : requireInt(record, path, "maxConnections", 1, 1_024);
  const defaultTimeoutMs = requireInt(record, path, "defaultTimeoutMs", 1_000, 600_000);
  const maxTimeoutMs = requireInt(record, path, "maxTimeoutMs", 1_000, 600_000);
  const maxOutputBytes = requireInt(record, path, "maxOutputBytes", 1_024, 1_048_576);
  const useSystemdScope = requireBoolean(record, path, "useSystemdScope");
  const maxTasksPerExec =
    record.maxTasksPerExec === undefined
      ? DEFAULT_MAX_TASKS_PER_EXEC
      : requireInt(record, path, "maxTasksPerExec", 16, 4_096);
  const maxMemoryBytesPerExec =
    record.maxMemoryBytesPerExec === undefined
      ? DEFAULT_MAX_MEMORY_BYTES_PER_EXEC
      : requireInt(
          record,
          path,
          "maxMemoryBytesPerExec",
          64 * 1024 * 1024,
          16 * 1024 * 1024 * 1024,
        );
  const requireSystemdScopeForRoot =
    record.requireSystemdScopeForRoot === undefined
      ? DEFAULT_REQUIRE_SYSTEMD_SCOPE_FOR_ROOT
      : requireBoolean(record, path, "requireSystemdScopeForRoot");

  if (maxConcurrentPerUid > maxConcurrentExecs) {
    throw new ExecdStartupError(
      `[muzzle-execd] ${path}: maxConcurrentPerUid (${maxConcurrentPerUid}) must not exceed ` +
        `maxConcurrentExecs (${maxConcurrentExecs}).`,
    );
  }
  if (maxTimeoutMs < defaultTimeoutMs) {
    throw new ExecdStartupError(
      `[muzzle-execd] ${path}: maxTimeoutMs (${maxTimeoutMs}) must not be below ` +
        `defaultTimeoutMs (${defaultTimeoutMs}).`,
    );
  }

  return {
    v: 1,
    hostId,
    socketPath,
    socketGroup,
    jtiDbPath,
    allowedUids,
    maxGrantTtlSec,
    clockSkewSec,
    maxConcurrentExecs,
    maxConcurrentPerUid,
    maxConnections,
    defaultTimeoutMs,
    maxTimeoutMs,
    maxOutputBytes,
    useSystemdScope,
    maxTasksPerExec,
    maxMemoryBytesPerExec,
    requireSystemdScopeForRoot,
  };
}

// --- grant-keys.json -----------------------------------------------------------------

/** One pinned grant-signing public key, derived from `grant-keys.json`. */
export interface GrantPublicKey {
  /** First 16 hex chars of `sha256(spkiDer)` — what exclave postures pin. */
  kid: string;
  alg: SudoGrantAlg;
  /** SPKI PEM, kept verbatim so the operator can diff it against the Hub. */
  pubPem: string;
  /** Full 64-hex `sha256` of the SPKI DER. */
  spkiSha256: string;
  /** Parsed once at load: verification must not re-parse a PEM per `exec`. */
  key: KeyObject;
}

/** The loaded key set: the ordered list plus the kid lookup `verify.ts` uses. */
export interface GrantKeySet {
  keys: GrantPublicKey[];
  byKid: Map<string, GrantPublicKey>;
}

/**
 * Loads and validates `/etc/muzzle/grant-keys.json`. An empty `keys` array is
 * valid — the executor boots and refuses every grant (deny-all): rotation can
 * temporarily leave the host keyless, and that is a posture, not a
 * corruption. Each entry is checked three ways: the `kid` shape and the
 * `alg` membership up front, then — after importing the PEM — that the key's
 * actual algorithm and `sha256(spkiDer)` agree with the declared `alg`/`kid`,
 * so a copy-pasted PEM cannot silently pin the wrong identity.
 */
export function loadGrantKeys(path: string, options?: ConfigLoadOptions): GrantKeySet {
  const record = readConfigObject(path, options);
  requireVersionOne(record, path);

  const rawKeys = record.keys;
  if (!Array.isArray(rawKeys)) {
    throw new ExecdStartupError(`[muzzle-execd] ${path}: keys must be an array.`);
  }

  const keys: GrantPublicKey[] = [];
  const byKid = new Map<string, GrantPublicKey>();
  for (const [index, entry] of (rawKeys as unknown[]).entries()) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new ExecdStartupError(`[muzzle-execd] ${path}: keys[${index}] must be an object.`);
    }
    const key = entry as Record<string, unknown>;
    const where = `keys[${index}]`;

    const kid = requireString(key.kid, `${path}: ${where}.kid`, "16 lowercase hex chars", (value) =>
      KID_RE.test(value),
    );

    const algValue = key.alg;
    if (
      typeof algValue !== "string" ||
      !(SUDO_GRANT_ALGS as readonly string[]).includes(algValue)
    ) {
      throw new ExecdStartupError(
        `[muzzle-execd] ${path}: ${where}.alg must be one of: ${SUDO_GRANT_ALGS.join(", ")}.`,
      );
    }
    const alg = algValue as SudoGrantAlg;

    const pubPem = requireString(
      key.pubPem,
      `${path}: ${where}.pubPem`,
      "a non-empty PEM public key",
      (value) => value.length > 0,
    );

    let publicKey: KeyObject;
    try {
      publicKey = createPublicKey({ key: pubPem, format: "pem" });
    } catch {
      throw new ExecdStartupError(
        `[muzzle-execd] ${path}: ${where}.pubPem is not a parseable PEM public key.`,
      );
    }

    const keyType = publicKey.asymmetricKeyType;
    if (keyType !== alg) {
      throw new ExecdStartupError(
        `[muzzle-execd] ${path}: ${where} declares alg "${alg}" but the PEM carries a ` +
          `"${keyType ?? "unknown"}" key.`,
      );
    }

    const spkiSha256 = createHash("sha256")
      .update(Buffer.from(publicKey.export({ type: "spki", format: "der" })))
      .digest("hex");
    if (spkiSha256.slice(0, 16) !== kid) {
      throw new ExecdStartupError(
        `[muzzle-execd] ${path}: ${where}.kid "${kid}" does not match the PEM ` +
          `("${spkiSha256.slice(0, 16)}").`,
      );
    }
    if (byKid.has(kid)) {
      throw new ExecdStartupError(`[muzzle-execd] ${path}: duplicate grant key kid "${kid}".`);
    }

    const grantKey: GrantPublicKey = { kid, alg, pubPem, spkiSha256, key: publicKey };
    byKid.set(kid, grantKey);
    keys.push(grantKey);
  }

  return { keys, byKid };
}
