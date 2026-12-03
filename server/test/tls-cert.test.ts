import { afterEach, describe, expect, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { ensureServerCertificate } from "../src/core/tls";
import { captureWarnings } from "./helpers";

/** Third-party key pair: a CA-issued-style RSA cert, to test honest reporting. */
const FIXTURES = join(import.meta.dir, "fixtures");
const RSA_CERT = readFileSync(join(FIXTURES, "rsa-selfsigned.pem"), "utf8");
const RSA_KEY = readFileSync(join(FIXTURES, "rsa-selfsigned.key"), "utf8");

/** Fail-loud behaviour of ensureServerCertificate: algorithm drift on a persisted
 * cert is kept (stable pinned identity) but reported with a one-shot warning. */

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tmpDbDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-tls-cert-test-"));
  dirs.push(dir);
  return join(dir, "muzzle.db");
}

describe("ensureServerCertificate algorithm handling", () => {
  test("generates an ML-DSA-65 certificate by default", () => {
    const cert = ensureServerCertificate({ dbPath: tmpDbDir() });
    expect(cert.source).toBe("generated");
    expect(new X509Certificate(cert.certPem).publicKey.asymmetricKeyType).toBe("ml-dsa-65");
  });

  test("ed25519 stays a valid explicit generation algorithm", () => {
    const cert = ensureServerCertificate({ dbPath: tmpDbDir(), tlsCertAlg: "ed25519" });
    expect(new X509Certificate(cert.certPem).publicKey.asymmetricKeyType).toBe("ed25519");
  });

  test("a persisted cert with a different algorithm is kept, with a warning naming both algorithms", async () => {
    const dbPath = tmpDbDir();
    const first = ensureServerCertificate({ dbPath, tlsCertAlg: "ml-dsa-65" });
    expect(new X509Certificate(first.certPem).publicKey.asymmetricKeyType).toBe("ml-dsa-65");
    // Same identity (no silent regeneration), but the drift is loud.
    const { result: second, warnings } = await captureWarnings(() =>
      ensureServerCertificate({ dbPath, tlsCertAlg: "ed25519" }),
    );
    expect(second.fingerprint).toBe(first.fingerprint);
    expect(new X509Certificate(second.certPem).publicKey.asymmetricKeyType).toBe("ml-dsa-65");
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain('"ml-dsa-65"');
    expect(warnings[0]).toContain('"ed25519"');
    expect(warnings[0]).toContain("server-cert.pem");
    expect(warnings[0]).toContain("server-key.pem");
  });

  test("no warning when the persisted algorithm matches the requested one", async () => {
    const dbPath = tmpDbDir();
    ensureServerCertificate({ dbPath, tlsCertAlg: "ml-dsa-65" });

    const { warnings } = await captureWarnings(() =>
      ensureServerCertificate({ dbPath, tlsCertAlg: "ml-dsa-65" }),
    );
    expect(warnings).toEqual([]);
  });

  test("a third-party RSA certificate on disk is named truthfully, not called Ed25519", async () => {
    const dbPath = tmpDbDir();
    const dir = dirname(dbPath);
    writeFileSync(join(dir, "server-cert.pem"), RSA_CERT);
    writeFileSync(join(dir, "server-key.pem"), RSA_KEY);

    const { result, warnings } = await captureWarnings(() =>
      ensureServerCertificate({ dbPath, tlsCertAlg: "ml-dsa-65" }),
    );
    expect(result.source).toBe("generated");
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain('"rsa"');
    expect(warnings[0]).toContain('"ml-dsa-65"');
    expect(warnings[0]).not.toContain('"ed25519"');
  });

  test("an unparseable persisted certificate or key stops startup with the file named", () => {
    const dbPath = tmpDbDir();
    const dir = dirname(dbPath);
    writeFileSync(join(dir, "server-cert.pem"), "not a certificate\n");
    writeFileSync(join(dir, "server-key.pem"), RSA_KEY);
    expect(() => ensureServerCertificate({ dbPath })).toThrow(
      /server-cert\.pem.*not a parseable X\.509/s,
    );

    writeFileSync(join(dir, "server-cert.pem"), RSA_CERT);
    writeFileSync(join(dir, "server-key.pem"), "-----BEGIN PRIVATE KEY-----\nnot-base64\n");
    expect(() => ensureServerCertificate({ dbPath })).toThrow(
      /server-key\.pem.*not a parseable private key/s,
    );
  });

  test("a valid non-default pair on disk is used as-is when explicitly configured", () => {
    const dir = dirname(tmpDbDir());
    const certPath = join(dir, "custom-cert.pem");
    const keyPath = join(dir, "custom-key.pem");
    writeFileSync(certPath, RSA_CERT);
    writeFileSync(keyPath, RSA_KEY);
    const cert = ensureServerCertificate({ tlsCertPath: certPath, tlsKeyPath: keyPath });
    expect(cert.source).toBe("configured");
    expect(new X509Certificate(cert.certPem).publicKey.asymmetricKeyType).toBe("rsa");
    expect(cert.fingerprint).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("ensureServerCertificate refuses a half key pair", () => {
  test("only one ENV path set throws, naming both variables and the missing one", () => {
    const dbPath = tmpDbDir();
    const certPath = join(dirname(dbPath), "custom-cert.pem");
    writeFileSync(certPath, RSA_CERT);

    // A silent fallback here swapped the identity: source="generated", another fingerprint.
    expect(() => ensureServerCertificate({ tlsCertPath: certPath, dbPath })).toThrow(
      /MUZZLE_TLS_KEY_PATH is not set.*MUZZLE_TLS_CERT_PATH/s,
    );
    expect(() => ensureServerCertificate({ tlsKeyPath: certPath, dbPath })).toThrow(
      /MUZZLE_TLS_CERT_PATH is not set.*MUZZLE_TLS_KEY_PATH/s,
    );
    // Nothing was generated next to the database.
    expect(existsSync(join(dirname(dbPath), "server-cert.pem"))).toBe(false);
    expect(existsSync(join(dirname(dbPath), "server-key.pem"))).toBe(false);
  });

  test("only one of the two files on disk throws instead of regenerating the pair", () => {
    const certOnly = tmpDbDir();
    writeFileSync(join(dirname(certOnly), "server-cert.pem"), RSA_CERT);
    expect(() => ensureServerCertificate({ dbPath: certOnly })).toThrow(
      /server-cert\.pem exists but .*server-key\.pem does not.*Delete both server-cert\.pem and server-key\.pem/s,
    );
    expect(existsSync(join(dirname(certOnly), "server-key.pem"))).toBe(false);

    const keyOnly = tmpDbDir();
    writeFileSync(join(dirname(keyOnly), "server-key.pem"), RSA_KEY);
    expect(() => ensureServerCertificate({ dbPath: keyOnly })).toThrow(
      /server-key\.pem exists but .*server-cert\.pem does not/s,
    );
    expect(existsSync(join(dirname(keyOnly), "server-cert.pem"))).toBe(false);
  });

  test("a cert and a key from different pairs are rejected by name, not by Bun.listen", () => {
    const dbPath = tmpDbDir();
    const ours = ensureServerCertificate({ dbPath, tlsCertAlg: "ed25519" });
    const dir = dirname(dbPath);
    const certPath = join(dir, "swapped-cert.pem");
    const keyPath = join(dir, "swapped-key.pem");
    writeFileSync(certPath, ours.certPem);
    writeFileSync(keyPath, RSA_KEY);

    expect(() => ensureServerCertificate({ tlsCertPath: certPath, tlsKeyPath: keyPath })).toThrow(
      /swapped-cert\.pem and .*swapped-key\.pem are not a matching pair/s,
    );
  });
});
