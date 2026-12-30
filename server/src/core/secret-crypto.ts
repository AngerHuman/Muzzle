import type { Database } from "bun:sqlite";
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { isRecord } from "./validation";

/**
 * Envelope encryption for secrets at rest (0.10.9 T23, fail-closed).
 *
 * WHAT is encrypted: `secret_values.data` (every locally stored secret
 * payload) and `secret_sources.config_json` (provider credentials — the
 * Vaultwarden masterPassword/clientSecret live there). The KEK never lives in
 * the database: it comes from MUZZLE_MASTER_KEY / MUZZLE_MASTER_KEY_FILE (see
 * `core/config.ts` and docs/design/secret-encryption-at-rest.md).
 *
 * HOW (a real envelope scheme, one format defined in exactly this file):
 *
 * - every value gets a random per-row 32-byte DEK;
 * - the plaintext is encrypted with AES-256-GCM under the DEK (random 96-bit
 *   nonce, random tag);
 * - the DEK is wrapped with AES-256-GCM under a wrapping key derived from the
 *   KEK via HKDF-SHA256 (domain-separated salt/info), again with a random
 *   nonce — so the KEK itself never touches a row directly;
 * - the stored text is self-describing:
 *
 *     muzenc:v1:<wrapNonce>:<wrappedDek>:<dataNonce>:<ciphertext+tag>
 *
 *   all segments base64url. The magic/version prefix makes plaintext and
 *   ciphertext rows distinguishable at a glance, which is what makes the
 *   plaintext→encrypted migration idempotent (a re-run skips rows that
 *   already carry the prefix) and lets a future v2 format coexist.
 *
 * WHY node:crypto and not crypto.subtle: the entire data layer (bun:sqlite,
 * the repositories, the services) is synchronous, and WebCrypto is
 * async-only — routing every read/write through crypto.subtle would force an
 * async conversion of the whole feature stack for no security gain.
 * node:crypto is built into the Bun runtime (no new dependency) and provides
 * the same AES-256-GCM/HKDF primitives synchronously.
 *
 * FAIL-CLOSED contract:
 *
 * - an encrypted row read without a configured KEK throws (never served as
 *   plaintext garbage, never silently skipped);
 * - an encrypted row that does not authenticate under the current or the
 *   previous KEK throws (wrong key or corrupt row — GCM cannot distinguish
 *   them, and neither do we);
 * - a plaintext row passes through untouched (backward compatibility for
 *   pre-0.10.9 databases; the startup migration in `core/db.ts` re-encrypts
 *   them when a KEK is configured and warns loudly when it is not).
 *
 * The per-database KEK ring lives in a WeakMap keyed by the `Database`
 * handle: `openDatabase` registers the ring it verified the database against,
 * and every repository read/write looks it up through the helpers below. No
 * process-global mutable key state, so two databases (or two tests) never
 * share key material implicitly.
 */

/** The self-describing prefix of every encrypted value this build writes. */
export const SECRET_VALUE_MAGIC = "muzenc:v1";

/** Any `muzenc:`-prefixed value is treated as encrypted (unknown versions fail closed). */
const MAGIC_PREFIX = "muzenc:";

/** HKDF domain separation for the KEK → wrapping-key derivation. */
const WRAP_SALT = "muzzle/secret-kek/v1";
const WRAP_INFO = "secret-value-dek-wrap";

/** AAD binding both GCM layers to this format/version (domain separation). */
const AAD = Buffer.from("muzzle/secret-value/v1", "utf8");

const DEK_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;

/**
 * The KEK ring of one database. `current` encrypts every new write;
 * `previous` is decryption-only during a rotation window (set
 * MUZZLE_MASTER_KEY_PREVIOUS / _FILE to the old key, start once — the startup
 * migration re-encrypts those rows under `current` — then remove it).
 */
export interface SecretKeyRing {
  current: Uint8Array;
  previous?: Uint8Array;
}

/** The result of a successful decrypt: the plaintext and which ring key opened it. */
export interface DecryptedSecretValue {
  plaintext: string;
  under: "current" | "previous";
}

// --- key text codec (MUZZLE_MASTER_KEY parsing) --------------------------------

/**
 * Decodes master-key text (64 hex chars, or base64/base64url of exactly 32
 * bytes) to the raw key bytes, or returns null when the text is not a valid
 * encoding. Documented domain exception (AGENTS.md): this is a byte-format
 * codec, not field-shape validation — the shape check itself lives in the
 * MasterKeyEnvDto in `core/config.ts`, which runs this codec inside
 * `@Transform` and asserts the 32-byte length in `@Custom`.
 */
export function decodeMasterKeyText(raw: string): Uint8Array | null {
  const text = raw.trim();
  let bytes: Buffer | null = null;
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    bytes = Buffer.from(text, "hex");
  } else if (/^[A-Za-z0-9+/_-]{43}=?$/.test(text)) {
    // 32 bytes encode to 43 base64 characters plus at most one "=" pad.
    bytes = Buffer.from(text.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  }
  if (bytes === null || bytes.length !== DEK_BYTES) return null;
  return new Uint8Array(bytes);
}

// --- low-level AES-256-GCM helpers ---------------------------------------------

/** HKDF-SHA256 derivation of the DEK-wrapping key from a KEK. */
function deriveWrappingKey(kek: Uint8Array): Buffer {
  return Buffer.from(hkdfSync("sha256", kek, WRAP_SALT, WRAP_INFO, DEK_BYTES));
}

/** AES-256-GCM encrypt; the auth tag is appended to the ciphertext. */
function aesGcmEncrypt(key: Buffer, nonce: Buffer, plaintext: Buffer): Buffer {
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(AAD);
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

/** AES-256-GCM decrypt of a ciphertext with the tag appended; throws on auth failure. */
function aesGcmDecrypt(key: Buffer, nonce: Buffer, data: Buffer): Buffer {
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAAD(AAD);
  decipher.setAuthTag(data.subarray(data.length - TAG_BYTES));
  return Buffer.concat([
    decipher.update(data.subarray(0, data.length - TAG_BYTES)),
    decipher.final(),
  ]);
}

// --- the stored format ----------------------------------------------------------

/** True when a stored value carries the encrypted-format prefix. */
export function isEncryptedSecretValue(raw: string): boolean {
  return raw.startsWith(MAGIC_PREFIX);
}

interface ParsedEncryptedValue {
  wrapNonce: Buffer;
  wrappedDek: Buffer;
  dataNonce: Buffer;
  ciphertext: Buffer;
}

const BASE64URL_SEGMENT_RE = /^[A-Za-z0-9_-]+$/;

/**
 * Strict base64url segment decode. Buffer's own decoder silently drops
 * invalid characters, which would turn a corrupted row into a different
 * (still authenticating? no — GCM would catch it) value; fail closed on the
 * shape first so a hand-edited row produces a clear format error.
 */
function decodeSegment(segment: string, what: string): Buffer {
  if (!BASE64URL_SEGMENT_RE.test(segment) || segment.length % 4 === 1) {
    throw new Error(`[muzzle-server] malformed encrypted secret: bad ${what} segment`);
  }
  return Buffer.from(segment, "base64url");
}

/** Parses and shape-checks a `muzenc:v1:...` value; throws on anything else. */
function parseEncryptedValue(stored: string): ParsedEncryptedValue {
  const parts = stored.split(":");
  const [magic, version, wrapNonceRaw, wrappedDekRaw, dataNonceRaw, ciphertextRaw, ...rest] = parts;
  if (
    magic !== "muzenc" ||
    version !== "v1" ||
    wrapNonceRaw === undefined ||
    wrappedDekRaw === undefined ||
    dataNonceRaw === undefined ||
    ciphertextRaw === undefined ||
    rest.length > 0
  ) {
    throw new Error(
      `[muzzle-server] unrecognized encrypted secret format; expected ` +
        `"${SECRET_VALUE_MAGIC}:<wrapNonce>:<wrappedDek>:<dataNonce>:<ciphertext>" ` +
        `with base64url segments`,
    );
  }
  const wrapNonce = decodeSegment(wrapNonceRaw, "wrap nonce");
  const wrappedDek = decodeSegment(wrappedDekRaw, "wrapped DEK");
  const dataNonce = decodeSegment(dataNonceRaw, "data nonce");
  const ciphertext = decodeSegment(ciphertextRaw, "ciphertext");
  if (wrapNonce.length !== NONCE_BYTES || dataNonce.length !== NONCE_BYTES) {
    throw new Error("[muzzle-server] malformed encrypted secret: bad nonce length");
  }
  if (wrappedDek.length !== DEK_BYTES + TAG_BYTES || ciphertext.length < TAG_BYTES) {
    throw new Error("[muzzle-server] malformed encrypted secret: bad segment length");
  }
  return { wrapNonce, wrappedDek, dataNonce, ciphertext };
}

/**
 * Encrypts one plaintext value under a KEK: random per-row DEK, AES-256-GCM
 * payload, DEK wrapped under the HKDF-derived wrapping key. Two calls on the
 * same plaintext never produce the same ciphertext (random DEK + nonces).
 */
export function encryptSecretValue(plaintext: string, kek: Uint8Array): string {
  const dek = randomBytes(DEK_BYTES);
  try {
    const wrapNonce = randomBytes(NONCE_BYTES);
    const dataNonce = randomBytes(NONCE_BYTES);
    const wrappedDek = aesGcmEncrypt(deriveWrappingKey(kek), wrapNonce, dek);
    const ciphertext = aesGcmEncrypt(dek, dataNonce, Buffer.from(plaintext, "utf8"));
    return [
      SECRET_VALUE_MAGIC,
      wrapNonce.toString("base64url"),
      wrappedDek.toString("base64url"),
      dataNonce.toString("base64url"),
      ciphertext.toString("base64url"),
    ].join(":");
  } finally {
    dek.fill(0);
  }
}

/** One decrypt attempt under a single KEK; null when authentication fails. */
function tryDecryptWithKey(parsed: ParsedEncryptedValue, kek: Uint8Array): string | null {
  try {
    const dek = aesGcmDecrypt(deriveWrappingKey(kek), parsed.wrapNonce, parsed.wrappedDek);
    try {
      return aesGcmDecrypt(dek, parsed.dataNonce, parsed.ciphertext).toString("utf8");
    } finally {
      dek.fill(0);
    }
  } catch {
    return null;
  }
}

/**
 * Decrypts an encrypted value, trying the current KEK first and the previous
 * KEK second (rotation window). Fail-closed: a value that authenticates under
 * neither key — wrong key or corrupt row, GCM cannot tell them apart — throws
 * a clear error instead of returning garbage.
 */
export function decryptSecretValue(stored: string, ring: SecretKeyRing): DecryptedSecretValue {
  const parsed = parseEncryptedValue(stored);
  const current = tryDecryptWithKey(parsed, ring.current);
  if (current !== null) return { plaintext: current, under: "current" };
  if (ring.previous !== undefined) {
    const previous = tryDecryptWithKey(parsed, ring.previous);
    if (previous !== null) return { plaintext: previous, under: "previous" };
  }
  throw new Error(
    "[muzzle-server] cannot decrypt an encrypted secret row: the configured master key " +
      "does not match (wrong MUZZLE_MASTER_KEY, or a rotated key without " +
      "MUZZLE_MASTER_KEY_PREVIOUS) or the row is corrupt; refusing to serve it",
  );
}

// --- per-database key ring registry ---------------------------------------------

const keyRings = new WeakMap<Database, SecretKeyRing>();

/**
 * Registers the KEK ring `openDatabase` verified this database against (or
 * clears it with null). Repositories look the ring up through the storage
 * helpers below; the WeakMap keeps key material scoped to the database handle
 * so independently opened databases never share state implicitly.
 */
export function registerSecretKeyRing(db: Database, ring: SecretKeyRing | null): void {
  if (ring === null) {
    keyRings.delete(db);
  } else {
    keyRings.set(db, ring);
  }
}

/** The ring registered for this database, if any. */
export function secretKeyRingFor(db: Database): SecretKeyRing | undefined {
  return keyRings.get(db);
}

// --- storage helpers (the only way repositories read/write payloads) -------------

/**
 * The stored form of a plaintext payload: encrypted under the database's
 * current KEK when one is configured, plaintext otherwise (backward
 * compatibility — the startup migration re-encrypts existing rows once a KEK
 * is configured, and the startup warning names the unencrypted state).
 */
export function encryptSecretForStorage(db: Database, plaintext: string): string {
  const ring = keyRings.get(db);
  if (ring === undefined) return plaintext;
  return encryptSecretValue(plaintext, ring.current);
}

/**
 * The plaintext form of a stored payload. Plaintext rows pass through
 * untouched (legacy databases); encrypted rows decrypt through the registered
 * ring and throw — fail-closed — when no ring is registered or no key
 * authenticates the row.
 */
export function decryptSecretFromStorage(db: Database, stored: string): string {
  if (!isEncryptedSecretValue(stored)) return stored;
  const ring = keyRings.get(db);
  if (ring === undefined) {
    throw new Error(
      "[muzzle-server] encrypted secret row encountered but no master key is configured " +
        "(set MUZZLE_MASTER_KEY or MUZZLE_MASTER_KEY_FILE); refusing to read it",
    );
  }
  return decryptSecretValue(stored, ring).plaintext;
}

// --- non-secret summary projection ------------------------------------------------

/** The non-secret summary columns of one `secret_values` row. */
export interface SecretSummaryProjection {
  /**
   * `{"type": <payload type discriminator or null>, "fields": {<name>: 1|0}}`.
   * A field marker is 1 only for a non-empty string (the same semantics the
   * pre-T23 SQL json_each projection had); `type: null` marks an unreadable
   * blob and never matches the declared column type, so the row lists as
   * corrupt. Contains no payload values.
   */
  presenceJson: string;
  /** The payload's `uris` array verbatim, or `[]`. Listing metadata, not a secret. */
  urisJson: string;
}

/**
 * Projects the non-secret summary of a plaintext payload JSON. Runs at write
 * time (repositories, seeds) and at startup migration time (db.ts), so the
 * list/count endpoints can answer from the summary columns without ever
 * decrypting `data`. An unparseable or non-object blob projects as
 * `{type: null, fields: {}}` — the corrupt marker, never a guess.
 */
export function projectSecretSummary(plaintextJson: string): SecretSummaryProjection {
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(plaintextJson);
  } catch {
    parsed = null;
  }
  if (!isRecord(parsed)) {
    return { presenceJson: '{"type":null,"fields":{}}', urisJson: "[]" };
  }
  // Null prototype: a hand-edited payload key like "__proto__" must become a
  // plain own entry of the projection, never a prototype mutation.
  const fields: Record<string, number> = Object.create(null);
  for (const [key, value] of Object.entries(parsed)) {
    if (key === "type") continue;
    fields[key] = typeof value === "string" && value !== "" ? 1 : 0;
  }
  const type = typeof parsed.type === "string" ? parsed.type : null;
  const uris = Array.isArray(parsed.uris) ? JSON.stringify(parsed.uris) : "[]";
  return { presenceJson: JSON.stringify({ type, fields }), urisJson: uris };
}
