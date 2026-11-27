import { createHash, X509Certificate } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createSelfSignedEd25519Cert } from "@muzzle/protocol/x509";

/**
 * X.509 helpers for the exclave TCP channel (`muzzle-tcp-v1`).
 *
 * Certificates are self-signed Ed25519, generated in-process (see `x509.ts`)
 * — no openssl CLI dependency (stock macOS ships LibreSSL without Ed25519,
 * slim Docker images may lack openssl entirely). Identity is established by
 * sha256 fingerprint of the DER certificate, pinned in the exclave binary at
 * build time — no CA, no CRL, no OCSP.
 */

export interface SelfSignedCert {
  certPem: string;
  keyPem: string;
  /** Normalized sha256 fingerprint of the DER cert (lowercase hex, no colons). */
  fingerprint: string;
}

/** `AA:BB:…` → `aabb…` so fingerprints can be compared as plain strings. */
export function normalizeFingerprint(fingerprint: string): string {
  return fingerprint.replace(/:/g, "").toLowerCase();
}

export function certFingerprint(certPem: string): string {
  return normalizeFingerprint(new X509Certificate(certPem).fingerprint256);
}

/** Server certificate CN/SAN used for the dev self-signed default. */
export const SERVER_CERT_CN = "muzzle-server";
export const SERVER_CERT_SANS = ["DNS:muzzle-server", "DNS:localhost", "IP:127.0.0.1"];

export function generateSelfSignedCert(params: {
  cn: string;
  days: number;
  sans?: string[];
}): SelfSignedCert {
  const { certPem, keyPem, certDer } = createSelfSignedEd25519Cert(params);
  return { certPem, keyPem, fingerprint: createHash("sha256").update(certDer).digest("hex") };
}

export interface ServerCertificate {
  certPem: string;
  keyPem: string;
  fingerprint: string;
  /** "configured" when MUZZLE_TLS_CERT_PATH/KEY_PATH were used, else "generated". */
  source: "configured" | "generated";
}

/**
 * Resolves the server TLS certificate: from `MUZZLE_TLS_CERT_PATH`/`KEY_PATH`
 * when configured, otherwise a self-signed Ed25519 cert persisted next to the
 * database (`<dbDir>/server-cert.pem` / `server-key.pem`), so server restarts
 * keep the same identity and exclave binaries can pin it. The PEM is handed
 * to exclave builds so binaries can pin it.
 */
export function ensureServerCertificate(config: {
  tlsCertPath?: string;
  tlsKeyPath?: string;
  dbPath?: string;
}): ServerCertificate {
  if (config.tlsCertPath && config.tlsKeyPath) {
    const certPem = readFileSync(config.tlsCertPath, "utf8");
    const keyPem = readFileSync(config.tlsKeyPath, "utf8");
    return { certPem, keyPem, fingerprint: certFingerprint(certPem), source: "configured" };
  }

  const dbDir = config.dbPath && config.dbPath !== ":memory:" ? dirname(config.dbPath) : tmpdir();
  const certPath = join(dbDir, "server-cert.pem");
  const keyPath = join(dbDir, "server-key.pem");

  if (existsSync(certPath) && existsSync(keyPath)) {
    const certPem = readFileSync(certPath, "utf8");
    const keyPem = readFileSync(keyPath, "utf8");
    return { certPem, keyPem, fingerprint: certFingerprint(certPem), source: "generated" };
  }

  const generated = generateSelfSignedCert({
    cn: SERVER_CERT_CN,
    days: 3650,
    sans: SERVER_CERT_SANS,
  });
  mkdirSync(dbDir, { recursive: true });
  writeFileSync(certPath, generated.certPem, { mode: 0o644 });
  writeFileSync(keyPath, generated.keyPem, { mode: 0o600 });
  chmodSync(keyPath, 0o600);
  return { ...generated, source: "generated" };
}
