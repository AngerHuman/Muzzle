import { createHash, createPublicKey, type KeyObject } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { GRANT_KEYS_VERSION } from "@muzzle/protocol/daemon-unit";
import { DEFAULT_EXECD_SOCKET_PATH } from "@muzzle/protocol/execd";
import { type HostState, validateHostState } from "@muzzle/protocol/host-state";
import { SUDO_GRANT_ALGS, SUDO_REQUEST_LIMITS, type SudoGrantAlg } from "@muzzle/protocol/sudo";
import { SPKI_PIN_RE } from "@muzzle/protocol/wire-shapes";

/**
 * The two root-owned inputs of `muzzle-execd` and the compiled-in ceilings it
 * enforces:
 *
 * - `host.json` (`loadHostState`) — the single host state file: `hostId` plus
 *   the `allowedUids` / `allowedExclaves` allow lists. Its shape and validator
 *   live in `@muzzle/protocol/host-state` because the installer in
 *   `clients/basic` writes the very same file: writer and reader cannot drift.
 * - `grant-keys.json` (`loadGrantKeys`) — the pinned grant-signing public keys.
 * - `EXECD_DEFAULTS` — every resource/time ceiling. There is no config file for
 *   them any more: the allow-all gate has no policy to parse, so the ceilings
 *   are compiled in and a host cannot be talked into widening them. Tests
 *   override them through `ExecdRuntimeConfig` literals.
 *
 * Both files are validated by hand — no schema library — because every
 * violation is a startup failure the operator must read in journald: each
 * error names the file and the field that broke the contract.
 *
 * Documented exception to the AGENTS.md validator rule (T15): these startup
 * loaders parse root-owned operator configuration files where every violation
 * is a startup failure that must name the file and the field in journald, so
 * the field checks stay handwritten next to the loader that reports them —
 * the error texts and their file/field locators cannot drift apart. The
 * unknown-key policy below is enforced the same way: fail closed, loudly.
 *
 * The file rule (`readRootOwnedConfigFile`) is the one from the policy era: the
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
 * `true` (the default — production) enforces root ownership and the
 * no-group/world-write bits; `false` exists only for unit tests under a
 * non-root user. The regular-file check always applies.
 */
export interface ConfigLoadOptions {
  enforcePermissions?: boolean;
}

/** `kid`: first 16 hex chars of `sha256(spkiDer)`, lowercase. */
const KID_RE = /^[0-9a-f]{16}$/;

// --- the compiled-in runtime ceilings -------------------------------------------------

/**
 * Everything the executor no longer reads from a file. `socketPath`/`jtiDbPath`
 * are the systemd unit's paths (`RuntimeDirectory=muzzle`, `StateDirectory=
 * muzzle-execd`); the limits are the frozen defaults, one object with no
 * override path on a real host. A test
 * builds an `ExecdRuntimeConfig` literal instead of editing the file.
 */
export interface ExecdRuntimeConfig {
  /** UDS the executor listens on (`--socket` overrides it at the CLI). */
  socketPath: string;
  /** Group that owns the socket (`0660`), i.e. who can connect at all. */
  socketGroup: string;
  /** `jti.db`: the replay ledger; survives restarts on purpose. */
  jtiDbPath: string;
  /** Ceiling on a signed grant's `exp - iat`. */
  maxGrantTtlSec: number;
  /** Tolerated `iat` clock skew into the future. */
  clockSkewSec: number;
  /** Global concurrent exec slots. */
  maxConcurrentExecs: number;
  /** Concurrent exec slots per caller uid (`<= maxConcurrentExecs`). */
  maxConcurrentPerUid: number;
  /** Global cap on concurrently served UDS connections. */
  maxConnections: number;
  /** Ceiling on a grant's `timeoutMs`. */
  maxTimeoutMs: number;
  /** Ceiling on a grant's `maxOutputBytes`. */
  maxOutputBytes: number;
  /** Run every exec inside `systemd-run --scope` when a real systemd is present. */
  useSystemdScope: boolean;
  /** `TasksMax` for every systemd scope. */
  maxTasksPerExec: number;
  /** `MemoryMax` for every systemd scope (bytes). */
  maxMemoryBytesPerExec: number;
  /** Fail closed instead of demoting when a root run has no scope available. */
  requireSystemdScopeForRoot: boolean;
}

/** The one source of the compiled-in ceilings (`maxConcurrentPerUid <= maxConcurrentExecs`). */
export const EXECD_DEFAULTS: ExecdRuntimeConfig = {
  socketPath: DEFAULT_EXECD_SOCKET_PATH,
  socketGroup: "muzzle-sudo",
  jtiDbPath: "/var/lib/muzzle-execd/jti.db",
  // The grant ceilings are the shared SUDO_REQUEST_LIMITS contract
  // (@muzzle/protocol/sudo) — the Hub validates against the same numbers, so
  // an executor ceiling can never drift past what a grant can carry.
  maxGrantTtlSec: SUDO_REQUEST_LIMITS.maxGrantTtlSec,
  clockSkewSec: 5,
  maxConcurrentExecs: 2,
  maxConcurrentPerUid: 2,
  maxConnections: 128,
  maxTimeoutMs: SUDO_REQUEST_LIMITS.maxTimeoutMs,
  maxOutputBytes: SUDO_REQUEST_LIMITS.maxOutputBytes,
  useSystemdScope: true,
  maxTasksPerExec: 256,
  maxMemoryBytesPerExec: 512 * 1024 * 1024,
  requireSystemdScopeForRoot: true,
};

/**
 * The rule every root-owned file must satisfy, applied through the open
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

/**
 * The `v` field must be the one format version the writer owns
 * (`GRANT_KEYS_VERSION` in @muzzle/protocol/daemon-unit, the same constant
 * `grantKeysJson` serializes) — reader and writer cannot drift.
 */
function requireVersionOne(record: Record<string, unknown>, path: string): void {
  if (record.v !== GRANT_KEYS_VERSION) {
    throw new ExecdStartupError(`[muzzle-execd] ${path}: v must be ${GRANT_KEYS_VERSION}.`);
  }
}

/**
 * One string field. `where` is the message locator — the file path plus the
 * field name for a flat file, or the indexed entry path for `grant-keys.json` —
 * so every error names where the value was expected.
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

// --- the fail-closed unknown-key policy (T15) -------------------------------------------

/** The only keys `host.json` may carry. */
const HOST_STATE_KEYS: ReadonlySet<string> = new Set([
  "v",
  "hostId",
  "allowedUids",
  "allowedExclaves",
]);
/** The only keys `grant-keys.json` may carry at the top level. */
const GRANT_KEYS_TOP_LEVEL_KEYS: ReadonlySet<string> = new Set(["v", "keys"]);
/** The only keys one `grant-keys.json` entry may carry. */
const GRANT_KEY_ENTRY_KEYS: ReadonlySet<string> = new Set(["kid", "alg", "pubPem", "spkiSha256"]);

/**
 * Fail-closed unknown-key policy (T15): a config file carrying a key this
 * version does not know is REFUSED at startup, never silently ignored — a
 * typo'd or future field must not look like it took effect while the daemon
 * runs with a different contract than the operator wrote.
 */
function refuseUnknownKeys(
  record: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  path: string,
  where: string,
): void {
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) {
      throw new ExecdStartupError(
        `[muzzle-execd] ${path}: ${where} carries an unknown key "${key}".`,
      );
    }
  }
}

// --- host.json -----------------------------------------------------------------------

/**
 * Loads and validates `/var/lib/muzzle-execd/host.json` through the shared
 * `@muzzle/protocol/host-state` validator, so the installer that writes the
 * file and the daemon that reads it agree on every field. A broken file is a
 * startup failure, never a silent deny-all: an executor that boots with an
 * empty `allowedUids` looks healthy in `systemctl status` while refusing every
 * agent, which is worse than a loud refusal to start.
 */
export function loadHostState(path: string, options?: ConfigLoadOptions): HostState {
  const record = readConfigObject(path, options);
  refuseUnknownKeys(record, HOST_STATE_KEYS, path, "the top level");
  const result = validateHostState(record);
  if (!result.ok) {
    throw new ExecdStartupError(`[muzzle-execd] ${result.message}`);
  }
  return result.state;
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

/** The loaded key set: one ordered array; the kid lookup is a linear `find`. */
export interface GrantKeySet {
  keys: GrantPublicKey[];
}

/**
 * Loads and validates `/etc/muzzle/grant-keys.json`. An empty `keys` array is
 * valid — the executor boots and refuses every grant (deny-all): rotation can
 * temporarily leave the host keyless, and that is a posture, not a
 * corruption. Each entry is checked three ways: the `kid` shape and the
 * `alg` membership up front, then — after importing the PEM — that the key's
 * actual algorithm and `sha256(spkiDer)` agree with the declared `alg`/`kid`,
 * so a copy-pasted PEM cannot silently pin the wrong identity. An entry may
 * also carry an optional `spkiSha256` pin (T15): when present it must be the
 * CANONICAL RFC 7469 pin of this key's SPKI digest (`sha256/` + the base64 of
 * exactly 32 bytes — 43 chars + one `=` pad, the shared `SPKI_PIN_RE` shape)
 * and must agree with the PEM, so a copy-pasted pin cannot silently pin the
 * wrong identity either. Unknown keys — at the top level or inside an
 * entry — fail startup closed (T15).
 */
export function loadGrantKeys(path: string, options?: ConfigLoadOptions): GrantKeySet {
  const record = readConfigObject(path, options);
  refuseUnknownKeys(record, GRANT_KEYS_TOP_LEVEL_KEYS, path, "the top level");
  requireVersionOne(record, path);

  const rawKeys = record.keys;
  if (!Array.isArray(rawKeys)) {
    throw new ExecdStartupError(`[muzzle-execd] ${path}: keys must be an array.`);
  }

  const keys: GrantPublicKey[] = [];
  const seenKids = new Set<string>();
  for (const [index, entry] of (rawKeys as unknown[]).entries()) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new ExecdStartupError(`[muzzle-execd] ${path}: keys[${index}] must be an object.`);
    }
    const key = entry as Record<string, unknown>;
    const where = `keys[${index}]`;
    refuseUnknownKeys(key, GRANT_KEY_ENTRY_KEYS, path, where);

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

    const spkiDer = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
    const spkiSha256 = createHash("sha256").update(spkiDer).digest("hex");
    if (spkiSha256.slice(0, 16) !== kid) {
      throw new ExecdStartupError(
        `[muzzle-execd] ${path}: ${where}.kid "${kid}" does not match the PEM ` +
          `("${spkiSha256.slice(0, 16)}").`,
      );
    }
    // The optional operator-supplied pin (T15): when present it must be the
    // canonical RFC 7469 pin of THIS key's SPKI digest — shape-checked against
    // the shared SPKI_PIN_RE, then cross-checked against the PEM — so a
    // copy-pasted pin cannot silently pin the wrong identity (the same rule
    // the kid check applies).
    const declaredPin = key.spkiSha256;
    if (declaredPin !== undefined) {
      if (typeof declaredPin !== "string" || !SPKI_PIN_RE.test(declaredPin)) {
        throw new ExecdStartupError(
          `[muzzle-execd] ${path}: ${where}.spkiSha256 must be a canonical ` +
            "sha256/<base64> pin of exactly 32 bytes (43 base64 chars + one '=' pad).",
        );
      }
      const derivedPin = `sha256/${createHash("sha256").update(spkiDer).digest("base64")}`;
      if (declaredPin !== derivedPin) {
        throw new ExecdStartupError(
          `[muzzle-execd] ${path}: ${where}.spkiSha256 "${declaredPin}" does not match the PEM ` +
            `("${derivedPin}").`,
        );
      }
    }
    if (seenKids.has(kid)) {
      throw new ExecdStartupError(`[muzzle-execd] ${path}: duplicate grant key kid "${kid}".`);
    }
    seenKids.add(kid);

    keys.push({ kid, alg, pubPem, spkiSha256, key: publicKey });
  }

  return { keys };
}
