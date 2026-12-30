import {
  constants,
  createDecipheriv,
  createHmac,
  createPrivateKey,
  pbkdf2,
  pbkdf2Sync,
  privateDecrypt,
  timingSafeEqual,
} from "node:crypto";

/**
 * Pure `node:crypto` implementation of Bitwarden / Vaultwarden client-side E2EE:
 * - PBKDF2-SHA256 Master Key derivation (`kdf = 0`), async and bounded (T14)
 * - HKDF-Expand-SHA256 Master Key stretching (`"enc"` / `"mac"`)
 * - Type 2 (`AesCbc256_HmacSha256_B64`) decryption; Type 0 (`AesCbc256_B64`)
 *   is REFUSED (T14: unauthenticated CBC without a MAC)
 * - Type 3/4 (RSA-OAEP-SHA256/SHA1) organization key decryption; the hybrid
 *   RSA+HMAC types are refused because this build does not verify their MAC
 */

/**
 * T14: hard cap on the PBKDF2 iteration count. The count arrives from the
 * upstream prelogin response, so it is untrusted input: an absurd value
 * would otherwise burn CPU for hours (a denial of service against the Hub).
 * 10M SHA-256 iterations is already seconds of work; anything above is
 * refused fail-closed.
 */
export const MAX_KDF_ITERATIONS = 10_000_000;

export interface SymmetricKey {
  encKey: Buffer;
  macKey: Buffer;
}

export interface KdfParams {
  kdf: number;
  kdfIterations: number;
  kdfMemory?: number | null;
  kdfParallelism?: number | null;
}

/** HKDF-Expand (RFC 5869) with SHA-256 for a single 32-byte block (`info || 0x01`). */
function hkdfExpandSha256(prk: Buffer, info: string): Buffer {
  const hmac = createHmac("sha256", prk);
  hmac.update(Buffer.from(info, "utf8"));
  hmac.update(Buffer.from([1]));
  return hmac.digest();
}

/** The bounded async PBKDF2-SHA256 primitive (never blocks the event loop). */
function pbkdf2Bounded(password: Buffer, salt: Buffer, iterations: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    pbkdf2(password, salt, iterations, 32, "sha256", (error, derivedKey) => {
      if (error) reject(error);
      else resolve(derivedKey);
    });
  });
}

/**
 * Derives the 32-byte Master Key from email + master password.
 *
 * T14: ASYNC and BOUNDED. The iteration count comes from the upstream
 * prelogin response, so it is validated here at the crypto boundary —
 * non-integer, non-positive or above MAX_KDF_ITERATIONS counts are refused
 * fail-closed instead of being clamped or run.
 */
export async function deriveMasterKey(
  password: string,
  email: string,
  params: KdfParams,
): Promise<Buffer> {
  if (params.kdf !== 0) {
    throw new Error(
      `Unsupported Bitwarden KDF type ${params.kdf} (only PBKDF2-SHA256 kdf=0 is supported in this build).`,
    );
  }
  if (
    !Number.isSafeInteger(params.kdfIterations) ||
    params.kdfIterations < 1 ||
    params.kdfIterations > MAX_KDF_ITERATIONS
  ) {
    throw new Error(
      `Refusing Bitwarden KDF with kdfIterations=${params.kdfIterations} (allowed: 1..${MAX_KDF_ITERATIONS}).`,
    );
  }
  const salt = email.trim().toLowerCase();
  return pbkdf2Bounded(
    Buffer.from(password, "utf8"),
    Buffer.from(salt, "utf8"),
    params.kdfIterations,
  );
}

/** Derives the Base64 Master Password Hash used by Bitwarden's password grant. */
export function deriveMasterPasswordHash(masterKey: Buffer, password: string): string {
  return pbkdf2Sync(masterKey, Buffer.from(password, "utf8"), 1, 32, "sha256").toString("base64");
}

/** Stretches a 32-byte Master Key into a 64-byte SymmetricKey (32B enc + 32B mac). */
export function stretchMasterKey(masterKey: Buffer): SymmetricKey {
  return {
    encKey: hkdfExpandSha256(masterKey, "enc"),
    macKey: hkdfExpandSha256(masterKey, "mac"),
  };
}

/** Decrypts a Bitwarden CipherString (`2.iv|ct|mac`) into raw bytes. */
export function decryptCipherBytes(cipherString: string, key: SymmetricKey): Buffer {
  const dot = cipherString.indexOf(".");
  if (dot < 1) throw new Error("Malformed Bitwarden CipherString (missing type prefix).");

  const encType = Number(cipherString.slice(0, dot));
  if (!Number.isInteger(encType)) {
    throw new Error("Malformed Bitwarden CipherString (non-integer type prefix).");
  }
  const parts = cipherString.slice(dot + 1).split("|");

  if (encType === 2) {
    if (parts.length !== 3) throw new Error("Malformed Type 2 CipherString.");
    const iv = Buffer.from(parts[0] as string, "base64");
    const ct = Buffer.from(parts[1] as string, "base64");
    const mac = Buffer.from(parts[2] as string, "base64");

    const expectedMac = createHmac("sha256", key.macKey).update(iv).update(ct).digest();
    if (mac.length !== expectedMac.length || !timingSafeEqual(mac, expectedMac)) {
      throw new Error("MAC validation failed (wrong master password or corrupted cipher).");
    }

    const decipher = createDecipheriv("aes-256-cbc", key.encKey, iv);
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  }

  if (encType === 0) {
    // T14: Type 0 is unauthenticated CBC with NO MAC — decrypting it would
    // accept tampered ciphertext silently. Refused fail-closed.
    throw new Error(
      "Refusing Type 0 CipherString (AesCbc256_B64): unauthenticated CBC without a MAC.",
    );
  }

  throw new Error(`Unsupported symmetric CipherString type ${encType}.`);
}

/** Decrypts a Bitwarden CipherString into a UTF-8 string. */
export function decryptCipherString(cipherString: string, key: SymmetricKey): string {
  return decryptCipherBytes(cipherString, key).toString("utf8");
}

/** Unlocks the user's 64-byte SymmetricKey from `profile.key` (`ProtectedSymmetricKey`). */
export function unlockUserKey(
  protectedKey: string,
  stretchedMasterKey: SymmetricKey,
): SymmetricKey {
  const raw = decryptCipherBytes(protectedKey, stretchedMasterKey);
  if (raw.length !== 64) {
    throw new Error(`Unexpected unlocked symmetric key length: ${raw.length} (expected 64).`);
  }
  return {
    encKey: raw.subarray(0, 32),
    macKey: raw.subarray(32, 64),
  };
}

/**
 * The pure RSA-OAEP organization-key types this build accepts, with their
 * OAEP hash (Bitwarden `encryptionType`: 3 = Rsa2048_OaepSha256_B64,
 * 4 = Rsa2048_OaepSha1_B64).
 */
const RSA_OAEP_HASH: Readonly<Record<number, "sha1" | "sha256">> = {
  3: "sha256",
  4: "sha1",
};

/**
 * Decrypts an RSA-OAEP organization key (`3.<b64>` / `4.<b64>`).
 *
 * T14: the encType is checked against an explicit allow-list instead of
 * being mapped to a guessed hash. The hybrid types (5/6, RSA + HmacSha256)
 * carry a MAC this build does not verify, and any other type is not an
 * organization key at all — both are refused fail-closed.
 */
export function unlockOrgKey(encryptedOrgKey: string, privateKeyDer: Buffer): SymmetricKey {
  const dot = encryptedOrgKey.indexOf(".");
  if (dot < 1) throw new Error("Malformed RSA CipherString.");

  const encType = Number(encryptedOrgKey.slice(0, dot));
  const oaepHash = RSA_OAEP_HASH[encType];
  if (oaepHash === undefined) {
    throw new Error(
      `Refusing organization key CipherString type ${encType} (only RSA-OAEP types 3 and 4 are accepted).`,
    );
  }
  const parts = encryptedOrgKey.slice(dot + 1).split("|");
  if (parts.length !== 1) {
    throw new Error("Malformed RSA CipherString (unexpected extra parts).");
  }
  const ct = Buffer.from(parts[0] as string, "base64");

  const keyObj = createPrivateKey({ key: privateKeyDer, format: "der", type: "pkcs8" });
  const raw = privateDecrypt(
    {
      key: keyObj,
      padding: constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash,
    },
    ct,
  );
  if (raw.length !== 64) {
    throw new Error(`Unexpected org symmetric key length: ${raw.length} (expected 64).`);
  }
  return {
    encKey: raw.subarray(0, 32),
    macKey: raw.subarray(32, 64),
  };
}

/** Zeroes out a SymmetricKey's buffers in memory. */
export function zeroSymmetricKey(key: SymmetricKey): void {
  key.encKey.fill(0);
  key.macKey.fill(0);
}
