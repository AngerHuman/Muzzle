import { describe, expect, test } from "bun:test";
import { generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { EXECD_RELEASE_PUBLIC_KEY_PEM } from "@muzzle/protocol/execd-signing";
import { verifyExecdReleaseSignature } from "./crypto";

/**
 * The shared fail-closed Ed25519 release-signature verification (DRY-13).
 * Keys are generated at runtime — no key material is committed (the
 * private-key boundary gate scans the source tree).
 */

function makeKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    privateKey,
  };
}

function signB64(privateKey: KeyObject, bytes: Uint8Array): string {
  return sign(null, bytes, privateKey).toString("base64");
}

describe("verifyExecdReleaseSignature", () => {
  test("accepts a valid signature against the matching public key", () => {
    const { publicPem, privateKey } = makeKeyPair();
    const bytes = new TextEncoder().encode("muzzle-execd-0.10.13-linux-x64");
    const signatureB64 = signB64(privateKey, bytes);
    expect(verifyExecdReleaseSignature(bytes, signatureB64, publicPem)).toBe(true);
  });

  test("rejects a signature over different bytes", () => {
    const { publicPem, privateKey } = makeKeyPair();
    const bytes = new TextEncoder().encode("asset-a");
    const signatureB64 = signB64(privateKey, bytes);
    expect(
      verifyExecdReleaseSignature(new TextEncoder().encode("asset-b"), signatureB64, publicPem),
    ).toBe(false);
  });

  test("rejects a signature from a different key", () => {
    const signer = makeKeyPair();
    const other = makeKeyPair();
    const bytes = new TextEncoder().encode("asset");
    const signatureB64 = signB64(signer.privateKey, bytes);
    expect(verifyExecdReleaseSignature(bytes, signatureB64, other.publicPem)).toBe(false);
  });

  test("fail-closed on malformed input: bad base64 shape, unparseable key, wrong key type", () => {
    const { publicPem, privateKey } = makeKeyPair();
    const bytes = new TextEncoder().encode("asset");
    const signatureB64 = signB64(privateKey, bytes);
    // Malformed signature shapes.
    expect(verifyExecdReleaseSignature(bytes, "not-base64", publicPem)).toBe(false);
    expect(verifyExecdReleaseSignature(bytes, "", publicPem)).toBe(false);
    expect(verifyExecdReleaseSignature(bytes, signatureB64.slice(0, -2), publicPem)).toBe(false);
    // Unparseable key material.
    expect(verifyExecdReleaseSignature(bytes, signatureB64, "not a pem")).toBe(false);
    // A non-Ed25519 key (rsa) is refused even with a well-formed signature.
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const rsaPem = rsa.publicKey.export({ format: "pem", type: "spki" }).toString();
    expect(verifyExecdReleaseSignature(bytes, signatureB64, rsaPem)).toBe(false);
  });

  test("the pinned release key default fails closed for foreign signatures", () => {
    // The pinned public key anchors production verification; a signature from
    // an unrelated test key must not verify against it.
    const { privateKey } = makeKeyPair();
    const bytes = new TextEncoder().encode("asset");
    const signatureB64 = signB64(privateKey, bytes);
    expect(verifyExecdReleaseSignature(bytes, signatureB64)).toBe(false);
    expect(verifyExecdReleaseSignature(bytes, signatureB64, EXECD_RELEASE_PUBLIC_KEY_PEM)).toBe(
      false,
    );
  });
});
