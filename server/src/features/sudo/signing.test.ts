import { afterEach, describe, expect, test } from "bun:test";
import {
  createHash,
  createPublicKey,
  verify as cryptoVerify,
  generateKeyPairSync,
} from "node:crypto";
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
  SUDO_GRANT_DOMAIN_PREFIX,
  type SudoGrantAlg,
  type SudoGrantPayload,
} from "@muzzle/protocol/sudo";
import { ensureSudoSigningKeys, verifyGrantSignature } from "./index";
import { MAX_GRANT_ENVELOPE_BYTES } from "./signing";

/**
 * The fail-closed key storage of `ensureSudoSigningKeys` (generation, reload
 * stability, half pairs, broken PEMs, SPKI mismatch, unsupported key types,
 * algorithm drift) and the grant sign/verify contract (domain prefix, tamper
 * detection, envelope hardening, staged rotation). Mirrors the posture of
 * `server/test/tls-cert.test.ts`.
 */

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** A fresh temp database path; its directory is removed after the test. */
function tmpDbDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-sudo-signing-test-"));
  dirs.push(dir);
  return join(dir, "muzzle.db");
}

function samplePayload(kid: string, alg: SudoGrantAlg = "ed25519"): SudoGrantPayload {
  return {
    v: 1,
    kid,
    alg,
    jti: "jti-test",
    requestId: "sr_test",
    exclaveId: "ex_test",
    hostId: "host_test",
    callerUid: 1000,
    profile: null,
    execPath: "/usr/bin/git",
    binarySha256: "ab".repeat(32),
    argv: ["status"],
    cwd: "/repo",
    runAsUid: 0,
    runAsGid: 0,
    timeoutMs: 60_000,
    maxOutputBytes: 1_048_576,
    iat: 1_765_000_000,
    exp: 1_765_000_060,
  };
}

interface PemPair {
  keyPath: string;
  pubPath: string;
  keyPem: string;
  pubPem: string;
}

/** Writes a generated Ed25519 key pair to disk; returns the paths and PEMs. */
function writePemPair(dir: string, keyName: string, pubName: string): PemPair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const keyPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const pubPem = publicKey.export({ type: "spki", format: "pem" });
  const keyPath = join(dir, keyName);
  const pubPath = join(dir, pubName);
  writeFileSync(keyPath, keyPem);
  writeFileSync(pubPath, pubPem);
  return { keyPath, pubPath, keyPem, pubPem };
}

/** Independent recomputation: sha256 of the SPKI DER a pubPem parses to. */
function spkiSha256Of(pubPem: string): string {
  const spkiDer = Buffer.from(
    createPublicKey({ key: pubPem, format: "pem" }).export({ type: "spki", format: "der" }),
  );
  return createHash("sha256").update(spkiDer).digest("hex");
}

async function captureWarnings<T>(fn: () => T): Promise<{ result: T; warnings: string[] }> {
  const warnings: string[] = [];
  const original = console.warn;
  console.warn = (message?: unknown) => warnings.push(String(message));
  try {
    return { result: fn(), warnings };
  } finally {
    console.warn = original;
  }
}

describe("ensureSudoSigningKeys: persisted generation", () => {
  test("generates key and pub next to the database with 0600/0644 modes", () => {
    const dbPath = tmpDbDir();
    const signer = ensureSudoSigningKeys({ dbPath, sudoSigningAlg: "ed25519" });

    const keyPath = join(dirname(dbPath), "sudo-grant-key.pem");
    const pubPath = join(dirname(dbPath), "sudo-grant-pub.pem");
    expect(existsSync(keyPath)).toBe(true);
    expect(existsSync(pubPath)).toBe(true);
    expect(statSync(keyPath).mode & 0o777).toBe(0o600);
    expect(statSync(pubPath).mode & 0o777).toBe(0o644);

    expect(signer.active.spkiSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(signer.active.kid).toBe(signer.active.spkiSha256.slice(0, 16));
    expect(signer.active.alg).toBe("ed25519");
    expect(signer.staged).toBeUndefined();
    expect(signer.publicKeys()).toEqual([signer.active]);
  });

  test("a reload keeps the same kid, spkiSha256 and pubPem (no silent regeneration)", () => {
    const dbPath = tmpDbDir();
    const first = ensureSudoSigningKeys({ dbPath, sudoSigningAlg: "ed25519" });
    const second = ensureSudoSigningKeys({ dbPath, sudoSigningAlg: "ed25519" });
    expect(second.active.kid).toBe(first.active.kid);
    expect(second.active.spkiSha256).toBe(first.active.spkiSha256);
    expect(second.active.pubPem).toBe(first.active.pubPem);
  });

  test("the persisted pubPem is a parseable SPKI PEM hashing to spkiSha256", () => {
    const signer = ensureSudoSigningKeys({ dbPath: tmpDbDir(), sudoSigningAlg: "ed25519" });
    expect(spkiSha256Of(signer.active.pubPem)).toBe(signer.active.spkiSha256);
  });

  test("generates and round-trips an ML-DSA-65 key when configured", () => {
    const dbPath = tmpDbDir();
    const signer = ensureSudoSigningKeys({ dbPath, sudoSigningAlg: "ml-dsa-65" });
    expect(signer.active.alg).toBe("ml-dsa-65");
    const payload = samplePayload(signer.active.kid, "ml-dsa-65");
    expect(signer.verifyGrant(signer.signGrant(payload))).toEqual(payload);

    const reloaded = ensureSudoSigningKeys({ dbPath, sudoSigningAlg: "ml-dsa-65" });
    expect(reloaded.active.kid).toBe(signer.active.kid);
  });

  test("algorithm drift keeps the persisted key and warns once", async () => {
    const dbPath = tmpDbDir();
    const first = ensureSudoSigningKeys({ dbPath, sudoSigningAlg: "ed25519" });
    const { result: second, warnings } = await captureWarnings(() =>
      ensureSudoSigningKeys({ dbPath, sudoSigningAlg: "ml-dsa-65" }),
    );
    // Same identity (no silent regeneration), but the drift is loud and the
    // kept key is named truthfully — like the TLS certificate path.
    expect(second.active.kid).toBe(first.active.kid);
    expect(second.active.spkiSha256).toBe(first.active.spkiSha256);
    expect(second.active.alg).toBe("ed25519");
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain('"ml-dsa-65"');
    expect(warnings[0]).toContain('"ed25519"');
    expect(warnings[0]).toContain("sudo-grant-key.pem");
    expect(warnings[0]).toContain("sudo-grant-pub.pem");
  });

  test(":memory: signs and verifies without touching any file", () => {
    const signer = ensureSudoSigningKeys({ dbPath: ":memory:", sudoSigningAlg: "ed25519" });
    expect(signer.active.kid).toMatch(/^[0-9a-f]{16}$/);
    const payload = samplePayload(signer.active.kid);
    expect(signer.verifyGrant(signer.signGrant(payload))).toEqual(payload);
  });
});

describe("ensureSudoSigningKeys: configured paths", () => {
  test("reads an explicit key/pub pair as-is and generates no default files", () => {
    const dbPath = tmpDbDir();
    const dir = dirname(dbPath);
    const pair = writePemPair(dir, "custom-key.pem", "custom-pub.pem");
    const signer = ensureSudoSigningKeys({
      dbPath,
      sudoSigningKeyPath: pair.keyPath,
      sudoSigningPubPath: pair.pubPath,
      sudoSigningAlg: "ed25519",
    });
    const expected = spkiSha256Of(pair.pubPem);
    expect(signer.active.spkiSha256).toBe(expected);
    expect(signer.active.kid).toBe(expected.slice(0, 16));
    expect(existsSync(join(dir, "sudo-grant-key.pem"))).toBe(false);
    expect(existsSync(join(dir, "sudo-grant-pub.pem"))).toBe(false);
  });

  test("only one of the two ENV paths set throws, naming both variables", () => {
    const dbPath = tmpDbDir();
    const pair = writePemPair(dirname(dbPath), "custom-key.pem", "custom-pub.pem");

    expect(() =>
      ensureSudoSigningKeys({
        dbPath,
        sudoSigningKeyPath: pair.keyPath,
        sudoSigningPubPath: undefined,
        sudoSigningAlg: "ed25519",
      }),
    ).toThrow(/MUZZLE_SUDO_SIGNING_PUB_PATH is not set.*MUZZLE_SUDO_SIGNING_KEY_PATH/s);
    expect(() =>
      ensureSudoSigningKeys({
        dbPath,
        sudoSigningKeyPath: undefined,
        sudoSigningPubPath: pair.pubPath,
        sudoSigningAlg: "ed25519",
      }),
    ).toThrow(/MUZZLE_SUDO_SIGNING_KEY_PATH is not set.*MUZZLE_SUDO_SIGNING_PUB_PATH/s);
    // Nothing was generated next to the database.
    expect(existsSync(join(dirname(dbPath), "sudo-grant-key.pem"))).toBe(false);
    expect(existsSync(join(dirname(dbPath), "sudo-grant-pub.pem"))).toBe(false);
  });

  test("only one of the two NEXT paths set throws", () => {
    const dbPath = tmpDbDir();
    const pair = writePemPair(dirname(dbPath), "next-key.pem", "next-pub.pem");

    expect(() =>
      ensureSudoSigningKeys({
        dbPath,
        sudoSigningKeyNextPath: pair.keyPath,
        sudoSigningPubNextPath: undefined,
        sudoSigningAlg: "ed25519",
      }),
    ).toThrow(/MUZZLE_SUDO_SIGNING_PUB_NEXT_PATH is not set.*MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH/s);
    expect(() =>
      ensureSudoSigningKeys({
        dbPath,
        sudoSigningKeyNextPath: undefined,
        sudoSigningPubNextPath: pair.pubPath,
        sudoSigningAlg: "ed25519",
      }),
    ).toThrow(/MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH is not set.*MUZZLE_SUDO_SIGNING_PUB_NEXT_PATH/s);
  });
});

describe("ensureSudoSigningKeys: broken persistence", () => {
  test("only one of the two default files on disk throws instead of regenerating", () => {
    const keyOnly = tmpDbDir();
    writePemPair(dirname(keyOnly), "sudo-grant-key.pem", "sudo-grant-pub.pem");
    rmSync(join(dirname(keyOnly), "sudo-grant-pub.pem"));
    expect(() => ensureSudoSigningKeys({ dbPath: keyOnly, sudoSigningAlg: "ed25519" })).toThrow(
      /sudo-grant-key\.pem exists but .*sudo-grant-pub\.pem does not.*Delete both/s,
    );

    const pubOnly = tmpDbDir();
    writePemPair(dirname(pubOnly), "sudo-grant-key.pem", "sudo-grant-pub.pem");
    rmSync(join(dirname(pubOnly), "sudo-grant-key.pem"));
    expect(() => ensureSudoSigningKeys({ dbPath: pubOnly, sudoSigningAlg: "ed25519" })).toThrow(
      /sudo-grant-pub\.pem exists but .*sudo-grant-key\.pem does not/s,
    );
  });

  test("an unparseable private key or public key stops startup naming the file", () => {
    const brokenKey = tmpDbDir();
    writePemPair(dirname(brokenKey), "sudo-grant-key.pem", "sudo-grant-pub.pem");
    writeFileSync(join(dirname(brokenKey), "sudo-grant-key.pem"), "not a key\n");
    expect(() => ensureSudoSigningKeys({ dbPath: brokenKey, sudoSigningAlg: "ed25519" })).toThrow(
      /sudo-grant-key\.pem is not a parseable private key/s,
    );

    const brokenPub = tmpDbDir();
    writePemPair(dirname(brokenPub), "sudo-grant-key.pem", "sudo-grant-pub.pem");
    writeFileSync(
      join(dirname(brokenPub), "sudo-grant-pub.pem"),
      "-----BEGIN PUBLIC KEY-----\nnope\n",
    );
    expect(() => ensureSudoSigningKeys({ dbPath: brokenPub, sudoSigningAlg: "ed25519" })).toThrow(
      /sudo-grant-pub\.pem is not a parseable public key/s,
    );
  });

  test("a public key that does not belong to the private key is rejected by name", () => {
    const dbPath = tmpDbDir();
    const dir = dirname(dbPath);
    writePemPair(dir, "sudo-grant-key.pem", "sudo-grant-pub.pem");
    const stranger = generateKeyPairSync("ed25519");
    writeFileSync(
      join(dir, "sudo-grant-pub.pem"),
      stranger.publicKey.export({ type: "spki", format: "pem" }),
    );
    expect(() => ensureSudoSigningKeys({ dbPath, sudoSigningAlg: "ed25519" })).toThrow(
      /sudo-grant-key\.pem and .*sudo-grant-pub\.pem are not a matching pair/s,
    );
  });

  test("a pair of an unsupported key algorithm (EC) stops startup naming both files", () => {
    const dbPath = tmpDbDir();
    const dir = dirname(dbPath);
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    writeFileSync(
      join(dir, "sudo-grant-key.pem"),
      privateKey.export({ type: "pkcs8", format: "pem" }),
    );
    writeFileSync(
      join(dir, "sudo-grant-pub.pem"),
      publicKey.export({ type: "spki", format: "pem" }),
    );
    // Fail-closed at startup: an EC pair could never sign a sudo grant, so it
    // is a configuration error naming both files — not drift to warn about.
    expect(() => ensureSudoSigningKeys({ dbPath, sudoSigningAlg: "ed25519" })).toThrow(
      /sudo-grant-key\.pem carries a "ec" key.*not one of the grant algorithms \(ed25519, ml-dsa-65\).*Delete or replace the pair .*sudo-grant-pub\.pem/s,
    );
  });
});

describe("grant signing", () => {
  test("signGrant + verifyGrant round-trip; the signature covers domain prefix and payloadB64", () => {
    const signer = ensureSudoSigningKeys({ dbPath: tmpDbDir(), sudoSigningAlg: "ed25519" });
    const payload = samplePayload(signer.active.kid);
    const envelope = signer.signGrant(payload);

    expect(signer.verifyGrant(envelope)).toEqual(payload);

    // Independent of the implementation: signingInput is prefix || payloadB64.
    const signingInput = Buffer.concat([
      Buffer.from(SUDO_GRANT_DOMAIN_PREFIX, "utf8"),
      Buffer.from(envelope.payloadB64, "ascii"),
    ]);
    expect(
      cryptoVerify(
        null,
        signingInput,
        createPublicKey({ key: signer.active.pubPem, format: "pem" }),
        Buffer.from(envelope.sigB64, "base64url"),
      ),
    ).toBe(true);
  });

  test("tampered payloadB64 or sigB64 verifies to null", () => {
    const signer = ensureSudoSigningKeys({ dbPath: tmpDbDir(), sudoSigningAlg: "ed25519" });
    const payload = samplePayload(signer.active.kid);
    const envelope = signer.signGrant(payload);

    // Re-encoding the payload with a shifted `exp` changes payloadB64.
    const tamperedPayload = {
      ...envelope,
      payloadB64: Buffer.from(
        JSON.stringify({ ...payload, exp: payload.exp + 1 }),
        "utf8",
      ).toString("base64url"),
    };
    expect(signer.verifyGrant(tamperedPayload)).toBeNull();

    const tamperedSig = { ...envelope, sigB64: Buffer.alloc(64, 0x01).toString("base64url") };
    expect(signer.verifyGrant(tamperedSig)).toBeNull();
  });

  test("an oversize envelope (payloadB64 + sigB64 over 16 KiB) verifies to null", () => {
    const signer = ensureSudoSigningKeys({ dbPath: tmpDbDir(), sudoSigningAlg: "ed25519" });
    const envelope = signer.signGrant(samplePayload(signer.active.kid));

    const oversizedPayload = { ...envelope, payloadB64: "A".repeat(MAX_GRANT_ENVELOPE_BYTES) };
    expect(verifyGrantSignature(oversizedPayload, [signer.active])).toBeNull();

    const oversizedSig = { ...envelope, sigB64: "A".repeat(MAX_GRANT_ENVELOPE_BYTES) };
    expect(verifyGrantSignature(oversizedSig, [signer.active])).toBeNull();
  });

  test("non-base64url characters in either half verify to null", () => {
    const signer = ensureSudoSigningKeys({ dbPath: tmpDbDir(), sudoSigningAlg: "ed25519" });
    const envelope = signer.signGrant(samplePayload(signer.active.kid));

    // Standard-base64 characters: the lenient decoder dropped them silently.
    expect(
      verifyGrantSignature({ ...envelope, payloadB64: `ab+${envelope.payloadB64}` }, [
        signer.active,
      ]),
    ).toBeNull();
    expect(
      verifyGrantSignature({ ...envelope, payloadB64: `ab/${envelope.payloadB64}` }, [
        signer.active,
      ]),
    ).toBeNull();
    // Padding and whitespace: a padded signature used to verify once the
    // dropped characters were ignored; the strict alphabet rejects it instead.
    expect(
      verifyGrantSignature({ ...envelope, sigB64: `${envelope.sigB64}=` }, [signer.active]),
    ).toBeNull();
    expect(
      verifyGrantSignature({ ...envelope, sigB64: `${envelope.sigB64} ` }, [signer.active]),
    ).toBeNull();
  });

  test("unknown kid, alg mismatch, v !== 1 and garbage all verify to null", () => {
    const signer = ensureSudoSigningKeys({ dbPath: tmpDbDir(), sudoSigningAlg: "ed25519" });
    const other = ensureSudoSigningKeys({ dbPath: tmpDbDir(), sudoSigningAlg: "ed25519" });

    // A grant signed by another key: the kid is not in this signer's keys.
    expect(signer.verifyGrant(other.signGrant(samplePayload(other.active.kid)))).toBeNull();

    // The payload claims the wrong algorithm for its own key.
    expect(
      signer.verifyGrant(signer.signGrant(samplePayload(signer.active.kid, "ml-dsa-65"))),
    ).toBeNull();

    // A future payload version the verifier does not know.
    const v2 = { ...samplePayload(signer.active.kid), v: 2 } as unknown as SudoGrantPayload;
    expect(signer.verifyGrant(signer.signGrant(v2))).toBeNull();

    // payloadB64 that is not JSON at all.
    expect(
      signer.verifyGrant({
        payloadB64: Buffer.from("{not json", "utf8").toString("base64url"),
        sigB64: signer.signGrant(samplePayload(signer.active.kid)).sigB64,
      }),
    ).toBeNull();
  });

  test("verifyGrantSignature works standalone with an explicit key list", () => {
    const signer = ensureSudoSigningKeys({ dbPath: tmpDbDir(), sudoSigningAlg: "ed25519" });
    const payload = samplePayload(signer.active.kid);
    const envelope = signer.signGrant(payload);
    expect(verifyGrantSignature(envelope, [signer.active])).toEqual(payload);
    expect(verifyGrantSignature(envelope, [])).toBeNull();
    expect(verifyGrantSignature(envelope, signer.publicKeys())).toEqual(payload);
  });

  test("grantKeysJson is pretty JSON listing kid/alg/pubPem", () => {
    const signer = ensureSudoSigningKeys({ dbPath: tmpDbDir(), sudoSigningAlg: "ed25519" });
    const json = signer.grantKeysJson();
    expect(json).toContain("\n");
    expect(JSON.parse(json)).toEqual({
      v: 1,
      keys: [{ kid: signer.active.kid, alg: "ed25519", pubPem: signer.active.pubPem }],
    });
  });
});

describe("staged rotation key", () => {
  test("publishes and verifies the staged pair without letting it sign", () => {
    const dbPath = tmpDbDir();
    const dir = dirname(dbPath);
    // Generate the active pair at the default location first.
    const activeSigner = ensureSudoSigningKeys({ dbPath, sudoSigningAlg: "ed25519" });
    const next = writePemPair(dir, "sudo-grant-key-next.pem", "sudo-grant-pub-next.pem");

    const signer = ensureSudoSigningKeys({
      dbPath,
      sudoSigningKeyNextPath: next.keyPath,
      sudoSigningPubNextPath: next.pubPath,
      sudoSigningAlg: "ed25519",
    });
    const staged = signer.staged;
    expect(staged).toBeDefined();
    if (staged === undefined) throw new Error("staged key missing");
    expect(staged.kid).not.toBe(activeSigner.active.kid);
    expect(staged.kid).not.toBe(signer.active.kid);
    expect(signer.publicKeys()).toEqual([signer.active, staged]);

    const keysJson = JSON.parse(signer.grantKeysJson()) as { v: number; keys: { kid: string }[] };
    expect(keysJson.v).toBe(1);
    expect(keysJson.keys.map((key) => key.kid).sort()).toEqual(
      [signer.active.kid, staged.kid].sort(),
    );

    // signGrant still uses the ACTIVE key: an active-kid grant verifies with
    // the active key alone.
    const activeGrant = signer.signGrant(samplePayload(signer.active.kid));
    expect(verifyGrantSignature(activeGrant, [signer.active])).toEqual(
      samplePayload(signer.active.kid),
    );

    // A grant signed by the staged key verifies through the multi-key list
    // (via the signer and via verifyGrantSignature) but not via active alone.
    const stagedSigner = ensureSudoSigningKeys({
      dbPath: ":memory:",
      sudoSigningKeyPath: next.keyPath,
      sudoSigningPubPath: next.pubPath,
      sudoSigningAlg: "ed25519",
    });
    const stagedPayload = samplePayload(staged.kid);
    const stagedGrant = stagedSigner.signGrant(stagedPayload);
    expect(signer.verifyGrant(stagedGrant)).toEqual(stagedPayload);
    expect(verifyGrantSignature(stagedGrant, [staged])).toEqual(stagedPayload);
    expect(verifyGrantSignature(stagedGrant, [signer.active])).toBeNull();
  });

  test("a broken staged pair stops startup naming the next paths", () => {
    const dbPath = tmpDbDir();
    ensureSudoSigningKeys({ dbPath, sudoSigningAlg: "ed25519" });
    const next = writePemPair(
      dirname(dbPath),
      "sudo-grant-key-next.pem",
      "sudo-grant-pub-next.pem",
    );
    writeFileSync(next.keyPath, "not a key\n");
    expect(() =>
      ensureSudoSigningKeys({
        dbPath,
        sudoSigningKeyNextPath: next.keyPath,
        sudoSigningPubNextPath: next.pubPath,
        sudoSigningAlg: "ed25519",
      }),
    ).toThrow(/sudo-grant-key-next\.pem is not a parseable private key/s);
  });

  test("a staged pair identical to the active pair is rejected (duplicate kid)", () => {
    const dbPath = tmpDbDir();
    // `*NextPath` pointing at the very active pair: one identity would be
    // published twice (F19).
    const pair = writePemPair(dirname(dbPath), "sudo-grant-key.pem", "sudo-grant-pub.pem");
    expect(() =>
      ensureSudoSigningKeys({
        dbPath,
        sudoSigningKeyPath: pair.keyPath,
        sudoSigningPubPath: pair.pubPath,
        sudoSigningKeyNextPath: pair.keyPath,
        sudoSigningPubNextPath: pair.pubPath,
        sudoSigningAlg: "ed25519",
      }),
    ).toThrow(/the staged key pair is the active pair/);
  });
});
