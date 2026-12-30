import { describe, expect, test } from "bun:test";
import { openDatabase } from "./db";
import {
  decodeMasterKeyText,
  decryptSecretFromStorage,
  decryptSecretValue,
  encryptSecretForStorage,
  encryptSecretValue,
  isEncryptedSecretValue,
  projectSecretSummary,
  registerSecretKeyRing,
  type SecretKeyRing,
} from "./secret-crypto";

/**
 * Tests for the 0.10.9 T23 envelope encryption of secrets at rest
 * (core/secret-crypto.ts). All key material and payloads here are SYNTHETIC
 * (fixed byte patterns and fake values) — no real secrets in tests.
 */

/** Synthetic KEKs: deterministic byte patterns, never real key material. */
const KEK_A = new Uint8Array(32).fill(0xaa);
const KEK_B = new Uint8Array(32).fill(0xbb);
const KEK_C = new Uint8Array(32).fill(0xcc);

const ringA: SecretKeyRing = { current: KEK_A };
const ringB: SecretKeyRing = { current: KEK_B };

describe("envelope encryption roundtrip", () => {
  test("encrypt/decrypt roundtrips a synthetic payload under the current KEK", () => {
    const plaintext = JSON.stringify({ type: "login", username: "alice", password: "s3cret" });
    const stored = encryptSecretValue(plaintext, KEK_A);
    expect(isEncryptedSecretValue(stored)).toBe(true);
    expect(stored.startsWith("muzenc:v1:")).toBe(true);
    const decrypted = decryptSecretValue(stored, ringA);
    expect(decrypted.plaintext).toBe(plaintext);
    expect(decrypted.under).toBe("current");
  });

  test("the format is self-describing: magic, version and four base64url segments", () => {
    const stored = encryptSecretValue("hello", KEK_A);
    const parts = stored.split(":");
    expect(parts[0]).toBe("muzenc");
    expect(parts[1]).toBe("v1");
    expect(parts).toHaveLength(6);
    for (const segment of parts.slice(2)) {
      expect(segment).toMatch(/^[A-Za-z0-9_-]+$/);
    }
  });

  test("two encryptions of the same plaintext differ (random per-row DEK and nonces)", () => {
    const first = encryptSecretValue("same-payload", KEK_A);
    const second = encryptSecretValue("same-payload", KEK_A);
    expect(first).not.toBe(second);
    expect(decryptSecretValue(first, ringA).plaintext).toBe("same-payload");
    expect(decryptSecretValue(second, ringA).plaintext).toBe("same-payload");
  });

  test("a different KEK cannot decrypt the row (wrong key fails closed)", () => {
    const stored = encryptSecretValue("payload", KEK_A);
    expect(() => decryptSecretValue(stored, ringB)).toThrow(/cannot decrypt/);
    expect(() => decryptSecretValue(stored, { current: KEK_C })).toThrow(/cannot decrypt/);
  });

  test("a tampered ciphertext fails authentication instead of returning garbage", () => {
    const stored = encryptSecretValue("payload", KEK_A);
    const parts = stored.split(":");
    const ciphertext = parts[5] ?? "";
    // Flip the FIRST character (a significant base64url digit — the trailing
    // character can carry unused bits and decode to the same bytes).
    parts[5] = `${ciphertext.startsWith("A") ? "B" : "A"}${ciphertext.slice(1)}`;
    expect(() => decryptSecretValue(parts.join(":"), ringA)).toThrow();
  });

  test("malformed and unknown-version values fail closed with a format error", () => {
    expect(() => decryptSecretValue("muzenc:v9:aaaa:bbbb:cccc:dddd", ringA)).toThrow(
      /unrecognized encrypted secret format/,
    );
    expect(() => decryptSecretValue("muzenc:v1:short", ringA)).toThrow(
      /unrecognized encrypted secret format/,
    );
    expect(() => decryptSecretValue("muzenc:v1:!!!!:aaaa:cccc:dddd", ringA)).toThrow(
      /malformed encrypted secret/,
    );
  });
});

describe("key rotation (previous KEK)", () => {
  test("a row encrypted under the old KEK decrypts through the previous slot", () => {
    const stored = encryptSecretValue("payload", KEK_A);
    const rotated: SecretKeyRing = { current: KEK_B, previous: KEK_A };
    const decrypted = decryptSecretValue(stored, rotated);
    expect(decrypted.plaintext).toBe("payload");
    expect(decrypted.under).toBe("previous");
  });

  test("without the previous slot the old row refuses to decrypt", () => {
    const stored = encryptSecretValue("payload", KEK_A);
    expect(() => decryptSecretValue(stored, ringB)).toThrow(/cannot decrypt/);
  });

  test("re-encrypting under the new KEK produces a row only the new key opens", () => {
    const oldStored = encryptSecretValue("payload", KEK_A);
    const rotated: SecretKeyRing = { current: KEK_B, previous: KEK_A };
    const plaintext = decryptSecretValue(oldStored, rotated).plaintext;
    const newStored = encryptSecretValue(plaintext, KEK_B);
    expect(decryptSecretValue(newStored, ringB).plaintext).toBe("payload");
    expect(() => decryptSecretValue(newStored, ringA)).toThrow(/cannot decrypt/);
  });
});

describe("per-database storage helpers (fail-closed reads/writes)", () => {
  test("without a registered ring, writes stay plaintext and plaintext reads pass through", () => {
    const db = openDatabase(":memory:");
    try {
      expect(encryptSecretForStorage(db, "plaintext-json")).toBe("plaintext-json");
      expect(decryptSecretFromStorage(db, "plaintext-json")).toBe("plaintext-json");
    } finally {
      db.close();
    }
  });

  test("an encrypted row read without a ring throws (missing KEK fails closed)", () => {
    const db = openDatabase(":memory:");
    try {
      const stored = encryptSecretValue("payload", KEK_A);
      expect(() => decryptSecretFromStorage(db, stored)).toThrow(/no master key is configured/);
    } finally {
      db.close();
    }
  });

  test("with a registered ring, writes are encrypted and reads roundtrip", () => {
    const db = openDatabase(":memory:");
    try {
      registerSecretKeyRing(db, ringA);
      const stored = encryptSecretForStorage(db, "payload-json");
      expect(isEncryptedSecretValue(stored)).toBe(true);
      expect(decryptSecretFromStorage(db, stored)).toBe("payload-json");
      // A row under a different key still fails closed on this handle.
      const foreign = encryptSecretValue("payload-json", KEK_B);
      expect(() => decryptSecretFromStorage(db, foreign)).toThrow(/cannot decrypt/);
    } finally {
      db.close();
    }
  });

  test("the ring is scoped to the database handle (WeakMap), not process-global", () => {
    const dbA = openDatabase(":memory:");
    const dbB = openDatabase(":memory:");
    try {
      registerSecretKeyRing(dbA, ringA);
      const stored = encryptSecretForStorage(dbA, "payload");
      expect(isEncryptedSecretValue(stored)).toBe(true);
      // dbB never had a ring registered: plaintext passthrough, and an
      // encrypted value refuses to read there.
      expect(encryptSecretForStorage(dbB, "payload")).toBe("payload");
      expect(() => decryptSecretFromStorage(dbB, stored)).toThrow(/no master key is configured/);
    } finally {
      dbA.close();
      dbB.close();
    }
  });
});

describe("non-secret summary projection", () => {
  test("projects field presence markers and the uris array without values", () => {
    const projection = projectSecretSummary(
      JSON.stringify({
        type: "login",
        username: "alice",
        password: "pw",
        totp: "",
        uris: [{ uri: "https://example.com", match: "host" }],
      }),
    );
    const presence = JSON.parse(projection.presenceJson) as {
      type: string;
      fields: Record<string, number>;
    };
    expect(presence.type).toBe("login");
    expect(presence.fields).toEqual({ username: 1, password: 1, totp: 0, uris: 0 });
    // No payload values leak into the projection.
    expect(projection.presenceJson).not.toContain("alice");
    expect(projection.presenceJson).not.toContain("pw");
    expect(JSON.parse(projection.urisJson)).toEqual([
      { uri: "https://example.com", match: "host" },
    ]);
  });

  test("an unreadable blob projects as the corrupt marker (type null, no fields)", () => {
    const projection = projectSecretSummary("not-json");
    expect(projection.presenceJson).toBe('{"type":null,"fields":{}}');
    expect(projection.urisJson).toBe("[]");
  });

  test("a non-object blob projects as the corrupt marker", () => {
    expect(projectSecretSummary('["array"]').presenceJson).toBe('{"type":null,"fields":{}}');
    expect(projectSecretSummary('"text"').presenceJson).toBe('{"type":null,"fields":{}}');
  });

  test("prototype-dangerous keys become plain own entries, never a prototype mutation", () => {
    const projection = projectSecretSummary(
      '{"type":"text","value":"v","__proto__":"pwned","constructor":"x"}',
    );
    const presence = JSON.parse(projection.presenceJson) as { fields: Record<string, number> };
    expect(Object.keys(presence.fields).sort()).toEqual(["__proto__", "constructor", "value"]);
    expect(({} as Record<string, unknown>).pwned).toBeUndefined();
  });
});

describe("master key text codec", () => {
  test("accepts 64 hex chars, base64 and base64url of exactly 32 bytes", () => {
    const hex = Buffer.from(KEK_A).toString("hex");
    const base64 = Buffer.from(KEK_A).toString("base64");
    const base64url = Buffer.from(KEK_A).toString("base64url");
    for (const text of [hex, base64, base64url, `  ${hex}\n`]) {
      const decoded = decodeMasterKeyText(text);
      expect(decoded).not.toBeNull();
      expect(Buffer.from(decoded as Uint8Array).equals(Buffer.from(KEK_A))).toBe(true);
    }
  });

  test("rejects wrong lengths and non-key text", () => {
    expect(decodeMasterKeyText("abcd")).toBeNull(); // too short
    expect(decodeMasterKeyText("z".repeat(64))).toBeNull(); // not hex
    expect(decodeMasterKeyText(Buffer.from(new Uint8Array(16)).toString("hex"))).toBeNull(); // 16 bytes
    expect(decodeMasterKeyText("")).toBeNull();
    expect(decodeMasterKeyText("not-a-key")).toBeNull();
  });
});
