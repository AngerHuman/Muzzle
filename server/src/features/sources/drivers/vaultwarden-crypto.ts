import {
  constants,
  createDecipheriv,
  createHmac,
  createPrivateKey,
  pbkdf2Sync,
  privateDecrypt,
  timingSafeEqual,
} from "node:crypto";

/**
 * Pure `node:crypto` implementation of Bitwarden / Vaultwarden client-side E2EE:
 * - PBKDF2-SHA256 Master Key derivation (`kdf = 0`)
 * - HKDF-Expand-SHA256 Master Key stretching (`"enc"` / `"mac"`)
 * - Type 2 (`AesCbc256_HmacSha256_B64`) and Type 0 (`AesCbc256_B64`) decryption
 * - Type 4 (`Rsa2048_OaepSha1_B64`) organization key decryption
 */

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

/** Derives the 32-byte Master Key from email + master password. */
export function deriveMasterKey(password: string, email: string, params: KdfParams): Buffer {
  if (params.kdf !== 0) {
    throw new Error(
      `Unsupported Bitwarden KDF type ${params.kdf} (only PBKDF2-SHA256 kdf=0 is supported in this build).`,
    );
  }
  const salt = email.trim().toLowerCase();
  const iterations = Math.max(1, params.kdfIterations);
  return pbkdf2Sync(
    Buffer.from(password, "utf8"),
    Buffer.from(salt, "utf8"),
    iterations,
    32,
    "sha256",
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

/** Decrypts a Bitwarden CipherString (`0.iv|ct` or `2.iv|ct|mac`) into raw bytes. */
export function decryptCipherBytes(cipherString: string, key: SymmetricKey): Buffer {
  const dot = cipherString.indexOf(".");
  if (dot < 1) throw new Error("Malformed Bitwarden CipherString (missing type prefix).");

  const encType = Number(cipherString.slice(0, dot));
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
    if (parts.length !== 2) throw new Error("Malformed Type 0 CipherString.");
    const iv = Buffer.from(parts[0] as string, "base64");
    const ct = Buffer.from(parts[1] as string, "base64");
    const decipher = createDecipheriv("aes-256-cbc", key.encKey, iv);
    return Buffer.concat([decipher.update(ct), decipher.final()]);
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

/** Decrypts an RSA-OAEP-SHA1 (`4.<b64>`) or RSA-OAEP-SHA256 (`3.<b64>`) organization key. */
export function unlockOrgKey(encryptedOrgKey: string, privateKeyDer: Buffer): SymmetricKey {
  const dot = encryptedOrgKey.indexOf(".");
  if (dot < 1) throw new Error("Malformed RSA CipherString.");

  const encType = Number(encryptedOrgKey.slice(0, dot));
  const ct = Buffer.from(encryptedOrgKey.slice(dot + 1).split("|")[0] as string, "base64");
  const oaepHash = encType === 4 || encType === 6 ? "sha1" : "sha256";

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
