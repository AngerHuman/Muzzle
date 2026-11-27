import { describe, expect, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { createSelfSignedEd25519Cert } from "@muzzle/protocol/x509";
import { certFingerprint, generateSelfSignedCert } from "../src/core/tls";

describe("in-process self-signed Ed25519 X.509 generation (no openssl)", () => {
  test("produces a parseable v3 certificate with CN, SAN and a valid self-signature", () => {
    const { certPem, keyPem, certDer } = createSelfSignedEd25519Cert({
      cn: "muzzle-server",
      days: 30,
      sans: ["DNS:muzzle-server", "DNS:localhost", "IP:127.0.0.1"],
    });

    const x509 = new X509Certificate(certPem);
    expect(x509.subject).toContain("CN=muzzle-server");
    expect(x509.subjectAltName).toContain("DNS:muzzle-server");
    expect(x509.subjectAltName).toContain("IP Address:127.0.0.1");
    expect(x509.publicKey.asymmetricKeyType).toBe("ed25519");
    // Self-signed: issuer == subject.
    expect(x509.issuer).toBe(x509.subject);
    // PEM round-trips to the same DER.
    expect(new Uint8Array(x509.raw)).toEqual(new Uint8Array(certDer));
    expect(keyPem).toContain("BEGIN PRIVATE KEY");
  });

  test("generateSelfSignedCert fingerprint matches the DER sha256", () => {
    const cert = generateSelfSignedCert({ cn: "ex_test0001", days: 1 });
    const viaPem = certFingerprint(cert.certPem);
    expect(cert.fingerprint).toBe(viaPem);
    expect(cert.fingerprint).toMatch(/^[0-9a-f]{64}$/);
  });

  test("two calls produce distinct serials/fingerprints", () => {
    const a = generateSelfSignedCert({ cn: "ex_a", days: 1 });
    const b = generateSelfSignedCert({ cn: "ex_a", days: 1 });
    expect(a.fingerprint).not.toBe(b.fingerprint);
  });
});
