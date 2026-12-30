import { describe, expect, test } from "bun:test";
import { createHash, createPublicKey, generateKeyPairSync } from "node:crypto";
import { GRANT_KEY_KID_RE, validateGrantKeysRecord } from "./x509";

/**
 * The shared `grant-keys.json` validator (`validateGrantKeysRecord`) — the one
 * function both the `--sudo-gate` installer (before it writes
 * `/etc/muzzle/grant-keys.json`) and the `muzzle-execd` startup loader run, so
 * writer and reader cannot drift. The daemon-side message formats are pinned
 * in `clients/execd/src/config.test.ts`; these tests pin the shared contract
 * itself.
 */

interface TestKey {
  kid: string;
  pubPem: string;
  spkiSha256: string;
}

/** The same derivation the validator applies: kid = sha256(spkiDer).slice(0, 16). */
function makeEd25519Key(): TestKey {
  const { publicKey } = generateKeyPairSync("ed25519");
  const spkiDer = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  const spkiSha256 = createHash("sha256").update(spkiDer).digest("hex");
  return {
    kid: spkiSha256.slice(0, 16),
    pubPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    spkiSha256,
  };
}

function keyEntry(key: TestKey, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { kid: key.kid, alg: "ed25519", pubPem: key.pubPem, ...overrides };
}

function spkiPinOf(key: TestKey): string {
  const publicKey = createPublicKey({ key: key.pubPem, format: "pem" });
  const spkiDer = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  return `sha256/${createHash("sha256").update(spkiDer).digest("base64")}`;
}

describe("GRANT_KEY_KID_RE", () => {
  test("accepts exactly 16 lowercase hex chars", () => {
    expect(GRANT_KEY_KID_RE.test("0123456789abcdef")).toBe(true);
    expect(GRANT_KEY_KID_RE.test("0123456789abcde")).toBe(false);
    expect(GRANT_KEY_KID_RE.test("0123456789abcdef0")).toBe(false);
    expect(GRANT_KEY_KID_RE.test("0123456789abcdeF")).toBe(false);
    expect(GRANT_KEY_KID_RE.test("ZZZZZZZZZZZZZZZZ")).toBe(false);
  });
});

describe("validateGrantKeysRecord", () => {
  test("accepts a valid key set and derives the SPKI digest", () => {
    const key = makeEd25519Key();
    const result = validateGrantKeysRecord({ v: 1, keys: [keyEntry(key)] });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.keys).toHaveLength(1);
    expect(result.keys[0]?.kid).toBe(key.kid);
    expect(result.keys[0]?.alg).toBe("ed25519");
    expect(result.keys[0]?.pubPem).toBe(key.pubPem);
    expect(result.keys[0]?.spkiSha256).toBe(key.spkiSha256);
    expect(result.keys[0]?.key.asymmetricKeyType).toBe("ed25519");
  });

  test("an empty key list is a valid deny-all set, not an error", () => {
    const result = validateGrantKeysRecord({ v: 1, keys: [] });
    expect(result).toEqual({ ok: true, keys: [] });
  });

  test("accepts an optional canonical spkiSha256 pin that matches the PEM", () => {
    const key = makeEd25519Key();
    const result = validateGrantKeysRecord({
      v: 1,
      keys: [keyEntry(key, { spkiSha256: spkiPinOf(key) })],
    });
    expect(result.ok).toBe(true);
  });

  test("rejects a non-object root", () => {
    for (const value of [null, [], "keys", 42]) {
      const result = validateGrantKeysRecord(value);
      expect(result.ok).toBe(false);
      if (result.ok) continue;
      expect(result.message).toContain("must contain a JSON object");
    }
  });

  test("rejects an unknown top-level key (fail closed)", () => {
    const result = validateGrantKeysRecord({ v: 1, keys: [], futureField: 1 });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.message).toBe('the top level carries an unknown key "futureField".');
  });

  test("rejects a wrong format version", () => {
    const result = validateGrantKeysRecord({ v: 2, keys: [] });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.message).toBe("v must be 1.");
  });

  test("rejects a keys field that is not an array", () => {
    for (const value of [{ v: 1 }, { v: 1, keys: "nope" }]) {
      const result = validateGrantKeysRecord(value);
      expect(result.ok).toBe(false);
      if (result.ok) continue;
      expect(result.message).toBe("keys must be an array.");
    }
  });

  test("rejects a malformed entry, naming the broken field", () => {
    const key = makeEd25519Key();
    const cases: Array<[unknown, string]> = [
      [{ v: 1, keys: ["nope"] }, "keys[0] must be an object."],
      [
        { v: 1, keys: [keyEntry(key, { typos: "kid" })] },
        'keys[0] carries an unknown key "typos".',
      ],
      [
        { v: 1, keys: [keyEntry(key, { kid: "ZZZZZZZZZZZZZZZZ" })] },
        "keys[0].kid must be 16 lowercase hex chars.",
      ],
      [{ v: 1, keys: [keyEntry(key, { kid: "" })] }, "keys[0].kid must be 16 lowercase hex chars."],
      [
        { v: 1, keys: [{ alg: "ed25519", pubPem: key.pubPem }] },
        "keys[0].kid must be 16 lowercase hex chars.",
      ],
      [
        { v: 1, keys: [keyEntry(key, { alg: "rsa" })] },
        "keys[0].alg must be one of: ed25519, ml-dsa-65.",
      ],
      [
        { v: 1, keys: [keyEntry(key, { alg: undefined })] },
        "keys[0].alg must be one of: ed25519, ml-dsa-65.",
      ],
      [
        { v: 1, keys: [keyEntry(key, { pubPem: "" })] },
        "keys[0].pubPem must be a non-empty PEM public key.",
      ],
      [
        { v: 1, keys: [keyEntry(key, { pubPem: 42 })] },
        "keys[0].pubPem must be a non-empty PEM public key.",
      ],
      [
        {
          v: 1,
          keys: [
            keyEntry(key, {
              pubPem: "-----BEGIN PUBLIC KEY-----\nnope\n-----END PUBLIC KEY-----\n",
            }),
          ],
        },
        "keys[0].pubPem is not a parseable PEM public key.",
      ],
    ];
    for (const [value, message] of cases) {
      const result = validateGrantKeysRecord(value);
      expect(result.ok).toBe(false);
      if (result.ok) continue;
      expect(result.message).toBe(message);
    }
  });

  test("rejects a kid that does not match the PEM", () => {
    const a = makeEd25519Key();
    const b = makeEd25519Key();
    const result = validateGrantKeysRecord({ v: 1, keys: [keyEntry(a, { kid: b.kid })] });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.message).toContain("does not match the PEM");
  });

  test("rejects an alg that does not match the PEM", () => {
    const { publicKey } = generateKeyPairSync("ml-dsa-65");
    const spkiDer = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
    const kid = createHash("sha256").update(spkiDer).digest("hex").slice(0, 16);
    const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    // The kid is correct for this key — the lie is only the algorithm.
    const result = validateGrantKeysRecord({ v: 1, keys: [{ kid, alg: "ed25519", pubPem }] });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.message).toContain('declares alg "ed25519" but the PEM carries');
  });

  test("rejects a duplicate kid", () => {
    const key = makeEd25519Key();
    const result = validateGrantKeysRecord({ v: 1, keys: [keyEntry(key), keyEntry(key)] });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.message).toBe(`duplicate grant key kid "${key.kid}".`);
  });

  test("rejects a non-canonical or mismatched spkiSha256 pin", () => {
    const key = makeEd25519Key();
    const other = makeEd25519Key();
    const badPins: unknown[] = ["sha256/AAAA", "not-a-pin", 42, spkiPinOf(other)];
    for (const bad of badPins) {
      const result = validateGrantKeysRecord({
        v: 1,
        keys: [keyEntry(key, { spkiSha256: bad })],
      });
      expect(result.ok).toBe(false);
      if (result.ok) continue;
      expect(result.message).toContain("keys[0].spkiSha256");
    }
  });
});
