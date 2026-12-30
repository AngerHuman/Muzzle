import { describe, expect, test } from "bun:test";
import {
  constants,
  createCipheriv,
  createHmac,
  generateKeyPairSync,
  pbkdf2Sync,
  publicEncrypt,
  randomBytes,
} from "node:crypto";
import {
  decryptCipherBytes,
  deriveMasterKey,
  MAX_KDF_ITERATIONS,
  type SymmetricKey,
  stretchMasterKey,
  unlockOrgKey,
} from "./vaultwarden-crypto";

/**
 * T14: Vaultwarden crypto hardening — the async bounded KDF (absurd
 * iteration counts refused fail-closed), the Type 0 refusal, MAC/encType
 * fail-closed behavior, and the unlockOrgKey encType allow-list.
 */

function encryptType2(plaintext: Buffer | string, key: SymmetricKey): string {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", key.encKey, iv);
  const ct = Buffer.concat([
    cipher.update(typeof plaintext === "string" ? Buffer.from(plaintext, "utf8") : plaintext),
    cipher.final(),
  ]);
  const mac = createHmac("sha256", key.macKey).update(iv).update(ct).digest();
  return `2.${iv.toString("base64")}|${ct.toString("base64")}|${mac.toString("base64")}`;
}

function testKey(): SymmetricKey {
  const raw = randomBytes(64);
  return { encKey: raw.subarray(0, 32), macKey: raw.subarray(32, 64) };
}

describe("deriveMasterKey (T14 async bounded KDF)", () => {
  test("derives the same key as PBKDF2-SHA256 for a sane iteration count", async () => {
    const derived = await deriveMasterKey("pw", "User@Example.com", {
      kdf: 0,
      kdfIterations: 1_000,
    });
    const expected = pbkdf2Sync(
      Buffer.from("pw", "utf8"),
      Buffer.from("user@example.com", "utf8"),
      1_000,
      32,
      "sha256",
    );
    expect(derived.equals(expected)).toBe(true);
  });

  test("an absurdly huge iteration count is refused fail-closed", async () => {
    await expect(
      deriveMasterKey("pw", "u@example.com", { kdf: 0, kdfIterations: 2 ** 31 }),
    ).rejects.toThrow(/kdfIterations/u);
    await expect(
      deriveMasterKey("pw", "u@example.com", {
        kdf: 0,
        kdfIterations: MAX_KDF_ITERATIONS + 1,
      }),
    ).rejects.toThrow(/kdfIterations/u);
  });

  test("zero, negative and non-integer counts are refused", async () => {
    for (const kdfIterations of [0, -5, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      await expect(
        deriveMasterKey("pw", "u@example.com", { kdf: 0, kdfIterations }),
      ).rejects.toThrow(/kdfIterations/u);
    }
  });

  test("an unsupported KDF type is refused", async () => {
    await expect(
      deriveMasterKey("pw", "u@example.com", { kdf: 1, kdfIterations: 1_000 }),
    ).rejects.toThrow(/KDF type/u);
  });
});

describe("decryptCipherBytes (T14 authenticated encryption only)", () => {
  test("a Type 2 cipher decrypts when the MAC verifies", () => {
    const key = testKey();
    const cipherString = encryptType2("vault-secret", key);
    expect(decryptCipherBytes(cipherString, key).toString("utf8")).toBe("vault-secret");
  });

  test("a MAC mismatch fails closed", () => {
    const key = testKey();
    const cipherString = encryptType2("vault-secret", key);
    const parts = cipherString.split("|");
    const mac = Buffer.from(parts[2] as string, "base64");
    mac[0] = (mac[0] ?? 0) ^ 0xff;
    const tampered = `${parts[0]}|${parts[1]}|${mac.toString("base64")}`;
    expect(() => decryptCipherBytes(tampered, key)).toThrow(/MAC validation failed/u);
  });

  test("a ciphertext tamper fails closed via the MAC", () => {
    const key = testKey();
    const cipherString = encryptType2("vault-secret", key);
    const parts = cipherString.split("|");
    const ct = Buffer.from(parts[1] as string, "base64");
    ct[0] = (ct[0] ?? 0) ^ 0xff;
    const tampered = `${parts[0]}|${ct.toString("base64")}|${parts[2]}`;
    expect(() => decryptCipherBytes(tampered, key)).toThrow(/MAC validation failed/u);
  });

  test("Type 0 (unauthenticated CBC, no MAC) is refused", () => {
    const key = testKey();
    const iv = randomBytes(16);
    const cipher = createCipheriv("aes-256-cbc", key.encKey, iv);
    const ct = Buffer.concat([cipher.update(Buffer.from("vault-secret", "utf8")), cipher.final()]);
    const type0 = `0.${iv.toString("base64")}|${ct.toString("base64")}`;
    expect(() => decryptCipherBytes(type0, key)).toThrow(/Type 0/u);
  });

  test("unknown and malformed types are refused", () => {
    const key = testKey();
    expect(() => decryptCipherBytes("9.aa|bb|cc", key)).toThrow(/Unsupported/u);
    expect(() => decryptCipherBytes("no-dot", key)).toThrow(/Malformed/u);
    expect(() => decryptCipherBytes("x.aa|bb|cc", key)).toThrow(/Malformed/u);
  });
});

describe("unlockOrgKey (T14 encType allow-list)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const privateKeyDer = privateKey.export({ format: "der", type: "pkcs8" }) as Buffer;
  const orgKeyRaw = randomBytes(64);

  function encryptOrgKey(oaepHash: "sha1" | "sha256", encType: number): string {
    const ct = publicEncrypt(
      {
        key: publicKey,
        padding: constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash,
      },
      orgKeyRaw,
    );
    return `${encType}.${ct.toString("base64")}`;
  }

  test("a Type 3 (RSA-OAEP-SHA256) org key unlocks", () => {
    const key = unlockOrgKey(encryptOrgKey("sha256", 3), privateKeyDer);
    expect(Buffer.concat([key.encKey, key.macKey]).equals(orgKeyRaw)).toBe(true);
  });

  test("a Type 4 (RSA-OAEP-SHA1) org key unlocks", () => {
    const key = unlockOrgKey(encryptOrgKey("sha1", 4), privateKeyDer);
    expect(Buffer.concat([key.encKey, key.macKey]).equals(orgKeyRaw)).toBe(true);
  });

  test("the hybrid RSA+HMAC types are refused (their MAC is not verified here)", () => {
    for (const encType of [5, 6]) {
      const hybrid = `${encryptOrgKey("sha256", encType)}|${randomBytes(32).toString("base64")}`;
      expect(() => unlockOrgKey(hybrid, privateKeyDer)).toThrow(/Refusing organization key/u);
    }
  });

  test("any other encType is refused fail-closed instead of guess-decrypted", () => {
    for (const encType of [0, 1, 2, 7, 42]) {
      expect(() =>
        unlockOrgKey(`${encType}.${randomBytes(256).toString("base64")}`, privateKeyDer),
      ).toThrow(/Refusing organization key/u);
    }
  });

  test("a wrong-key decrypt fails closed", () => {
    const other = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const otherDer = other.privateKey.export({ format: "der", type: "pkcs8" }) as Buffer;
    expect(() => unlockOrgKey(encryptOrgKey("sha256", 3), otherDer)).toThrow();
  });

  test("stretchMasterKey still derives enc/mac halves", () => {
    const masterKey = randomBytes(32);
    const stretched = stretchMasterKey(masterKey);
    expect(stretched.encKey.length).toBe(32);
    expect(stretched.macKey.length).toBe(32);
    expect(stretched.encKey.equals(stretched.macKey)).toBe(false);
  });
});
