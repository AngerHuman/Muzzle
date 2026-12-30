import { createPrivateKey, createPublicKey, X509Certificate } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  fingerprintOfPem as certFingerprint,
  createSelfSignedCert,
  fingerprintOfDer,
  normalizeFingerprint,
  type SelfSignedCertAlgorithm,
} from "@muzzle/protocol/x509";
import { safeWriteFile } from "./db";

/**
 * X.509 helpers for the exclave TCP channel (`muzzle-tcp-v2`). Certificates are
 * self-signed, generated in-process (see `x509.ts`); identity is the sha256
 * fingerprint of the DER cert pinned in the exclave binary — no CA/CRL/OCSP.
 * Algorithm (ML-DSA-65 default, Ed25519 rollback) is transport-level only.
 */

export interface SelfSignedCert {
  certPem: string;
  keyPem: string;
  /** Normalized sha256 fingerprint of the DER cert (lowercase hex, no colons). */
  fingerprint: string;
}

export { certFingerprint, normalizeFingerprint };

/** Server certificate CN/SAN used for the dev self-signed default. */
export const SERVER_CERT_CN = "muzzle-server";
export const SERVER_CERT_SANS = ["DNS:muzzle-server", "DNS:localhost", "IP:127.0.0.1"];
/** Default validity of generated self-signed certificates (10 years). */
export const DEFAULT_CERT_DAYS = 3650;
/** Default algorithm of generated self-signed certificates (PQC). */
export const DEFAULT_CERT_ALG: SelfSignedCertAlgorithm = "ml-dsa-65";

export function generateSelfSignedCert(params: {
  cn: string;
  days: number;
  sans?: string[];
  /** Key algorithm; default `ml-dsa-65` (see DEFAULT_CERT_ALG). */
  algorithm?: SelfSignedCertAlgorithm;
}): SelfSignedCert {
  const { certPem, keyPem, certDer } = createSelfSignedCert({
    ...params,
    algorithm: params.algorithm ?? DEFAULT_CERT_ALG,
  });
  return { certPem, keyPem, fingerprint: fingerprintOfDer(certDer) };
}

export interface ServerCertificate {
  certPem: string;
  keyPem: string;
  fingerprint: string;
  /** "configured" when MUZZLE_TLS_CERT_PATH/KEY_PATH were used, else "generated". */
  source: "configured" | "generated";
}

/**
 * Reads a cert/key pair from disk and aborts on an unparseable file or on a cert
 * whose public key does not belong to that key — otherwise it surfaces as a bare
 * `NO_START_LINE` or `KEY_VALUES_MISMATCH` from inside `Bun.listen`, which reads
 * like a TLS failure, not a broken file.
 */
function readKeyPair(
  certPath: string,
  keyPath: string,
  context: { hint: string },
): { certPem: string; keyPem: string; keyType: string; fingerprint: string } {
  const certPem = readFileSync(certPath, "utf8");
  const keyPem = readFileSync(keyPath, "utf8");
  // Parse the certificate once: key type and SPKI both come from this object.
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(certPem);
  } catch {
    throw new Error(
      `[muzzle-server] ${certPath} is not a parseable X.509 certificate. ${context.hint}`,
    );
  }
  // Not narrowed to `SelfSignedCertAlgorithm` so a third-party RSA/EC cert is named truthfully.
  const keyType = cert.publicKey.asymmetricKeyType ?? null;
  if (keyType === null) {
    throw new Error(
      `[muzzle-server] ${certPath} is not a parseable X.509 certificate. ${context.hint}`,
    );
  }
  let privateKey: ReturnType<typeof createPrivateKey>;
  try {
    privateKey = createPrivateKey({ key: keyPem, format: "pem" });
  } catch {
    throw new Error(`[muzzle-server] ${keyPath} is not a parseable private key. ${context.hint}`);
  }
  const certSpki = Buffer.from(cert.publicKey.export({ type: "spki", format: "der" }));
  const keySpki = Buffer.from(createPublicKey(privateKey).export({ type: "spki", format: "der" }));
  if (!certSpki.equals(keySpki)) {
    throw new Error(
      `[muzzle-server] ${certPath} and ${keyPath} are not a matching pair: the certificate's ` +
        `public key does not belong to that private key. ${context.hint}`,
    );
  }
  // The fingerprint comes from the already-parsed certificate, not from a
  // second X509Certificate(certPem).
  return { certPem, keyPem, keyType, fingerprint: normalizeFingerprint(cert.fingerprint256) };
}

/**
 * Resolves the server TLS certificate: from `MUZZLE_TLS_CERT_PATH`/`KEY_PATH`
 * when configured, otherwise a self-signed cert (default ML-DSA-65) persisted
 * next to the database so restarts keep the identity binaries pin. For a
 * `:memory:` database (or no dbPath) the pair is generated in RAM only and
 * nothing is written to disk (0.10.5 security batch: the old fallback wrote
 * the keypair into the shared, world-readable tmpdir()). On algorithm drift
 * between the persisted cert and `tlsCertAlg` the cert is kept and a one-shot
 * `console.warn` says how to force regeneration. Only one of the two ENV
 * paths, or only one of the two files on disk, is an error: regenerating on a
 * half pair would silently change the identity binaries pin.
 */
export function ensureServerCertificate(config: {
  tlsCertPath?: string;
  tlsKeyPath?: string;
  dbPath?: string;
  /** Algorithm for the generated self-signed cert; default ML-DSA-65. */
  tlsCertAlg?: SelfSignedCertAlgorithm;
  /** Validity in days for the generated self-signed cert; default 3650. */
  tlsCertDays?: number;
}): ServerCertificate {
  if (Boolean(config.tlsCertPath) !== Boolean(config.tlsKeyPath)) {
    const missing = config.tlsCertPath ? "MUZZLE_TLS_KEY_PATH" : "MUZZLE_TLS_CERT_PATH";
    const present = config.tlsCertPath ?? config.tlsKeyPath;
    throw new Error(
      `[muzzle-server] ${missing} is not set, but its counterpart is ("${present}"). ` +
        `MUZZLE_TLS_CERT_PATH and MUZZLE_TLS_KEY_PATH must be set together: a certificate ` +
        `without its key cannot be served, and generating a fresh pair would change the pinned ` +
        `fingerprint and break the channel (4402) for every exclave pinned to the old one.`,
    );
  }
  if (config.tlsCertPath && config.tlsKeyPath) {
    const { certPem, keyPem, fingerprint } = readKeyPair(config.tlsCertPath, config.tlsKeyPath, {
      hint: "Check MUZZLE_TLS_CERT_PATH/MUZZLE_TLS_KEY_PATH.",
    });
    return { certPem, keyPem, fingerprint, source: "configured" };
  }

  // A :memory: database has no directory to persist a keypair next to: generate
  // it in RAM only. Every start gets a fresh ephemeral identity and no key
  // material ever touches the shared tmpdir.
  if (!config.dbPath || config.dbPath === ":memory:") {
    const generated = generateSelfSignedCert({
      cn: SERVER_CERT_CN,
      days: config.tlsCertDays ?? DEFAULT_CERT_DAYS,
      sans: SERVER_CERT_SANS,
      algorithm: config.tlsCertAlg ?? DEFAULT_CERT_ALG,
    });
    return { ...generated, source: "generated" };
  }

  const dbDir = dirname(config.dbPath);
  const certPath = join(dbDir, "server-cert.pem");
  const keyPath = join(dbDir, "server-key.pem");
  const requestedAlg = config.tlsCertAlg ?? DEFAULT_CERT_ALG;

  if (existsSync(certPath) !== existsSync(keyPath)) {
    const [present, missing] = existsSync(certPath)
      ? ["server-cert.pem", "server-key.pem"]
      : ["server-key.pem", "server-cert.pem"];
    throw new Error(
      `[muzzle-server] ${join(dbDir, present)} exists but ${join(dbDir, missing)} does not. ` +
        `Half a key pair is a configuration error, not a reason to generate one: the new ` +
        `certificate gets a new fingerprint and breaks the channel (4402) for every exclave ` +
        `pinned to the old one. Delete both server-cert.pem and server-key.pem (${dbDir}) to ` +
        `generate a fresh pair, or set both MUZZLE_TLS_CERT_PATH and MUZZLE_TLS_KEY_PATH.`,
    );
  }

  if (existsSync(certPath) && existsSync(keyPath)) {
    const { certPem, keyPem, keyType, fingerprint } = readKeyPair(certPath, keyPath, {
      hint:
        `Delete server-cert.pem and server-key.pem next to the database (${dbDir}) to ` +
        `regenerate the pair, or point MUZZLE_TLS_CERT_PATH/MUZZLE_TLS_KEY_PATH at a valid pair.`,
    });
    if (keyType !== requestedAlg) {
      console.warn(
        `[muzzle-server] ${certPath} already exists with key algorithm "${keyType}" but the ` +
          `configured algorithm is "${requestedAlg}"; keeping the existing certificate so the ` +
          `pinned identity stays stable. To regenerate with "${requestedAlg}", delete ` +
          `server-cert.pem and server-key.pem next to the database (${dbDir}) and restart.`,
      );
    }
    return { certPem, keyPem, fingerprint, source: "generated" };
  }

  const generated = generateSelfSignedCert({
    cn: SERVER_CERT_CN,
    days: config.tlsCertDays ?? DEFAULT_CERT_DAYS,
    sans: SERVER_CERT_SANS,
    algorithm: requestedAlg,
  });
  // Unified safe-write: the directory is created 0700 when missing and the
  // modes are exact regardless of the process umask.
  safeWriteFile(certPath, generated.certPem, 0o644);
  safeWriteFile(keyPath, generated.keyPem, 0o600);
  return { ...generated, source: "generated" };
}
