import type { Database } from "bun:sqlite";
import { X509Certificate } from "node:crypto";
import {
  createIssuedCert,
  fingerprintOfPem,
  type ParsedCsr,
  parseCsr,
} from "@muzzle/protocol/x509";
import { IsNotEmpty, IsString, Matches, MaxLength, MinLength, Validator } from "@muzzle/validator";
import type { ServerConfig } from "../../core/config";
import { sha256Hex } from "../../core/crypto";
import { HttpError } from "../../core/errors";
import { SERVER_CERT_CN, type ServerCertificate } from "../../core/tls";
import { parseDto } from "../../core/validation";
import type { Auth } from "../auth";
import { getExclaveRowByTokenHash, recordEnrolledIdentity } from "./service";

/**
 * CSR enrollment lifecycle (0.10.10 T24b, `docs/design/self-update.md`).
 *
 * Pre-0.10.10 the Hub minted the exclave's mTLS keypair at build time and
 * embedded the private key into the compiled binary — a cloned artifact was a
 * stolen identity. Now the binary carries no key: it generates its own
 * keypair at first run, sends a PKCS#10 CSR (CN = exclave id) to this
 * endpoint, authenticated with the enrollment token embedded in the artifact
 * (the `ex_live_…` token, verified here by its stored sha256 — the token
 * rides ONLY the Authorization header, never a URL), and the Hub issues the
 * client certificate, signed with the Hub's own TLS key. The private key
 * never leaves the host; a cloned artifact yields at most an enrollment
 * capability, and a rebuild rotates the token, killing older clones.
 *
 * Issued fingerprints land through `recordEnrolledIdentity`: the first
 * enrollment becomes the row's identity directly, a re-enrollment stages
 * `next_cert_fingerprint`, which admission already accepts and whose first
 * handshake promotes (retiring the old identity into its grace window) — so
 * legacy embedded identities and enrolled ones coexist during migration, and
 * revocation keeps refusing everything at admission (4403) and here (410).
 *
 * Nothing secret is logged: never the token, never the CSR, never key
 * material — only the exclave id and a truncated fingerprint.
 */

/** Bounded CSR size: an ML-DSA-65 CSR is ~4 KiB of PEM; 16 KiB is generous headroom. */
const CSR_MAX_LENGTH = 16_384;
const CSR_MESSAGE = "csr must be a PEM PKCS#10 certificate request.";

class EnrollBodyDto extends Validator {
  @MaxLength(CSR_MAX_LENGTH, CSR_MESSAGE)
  @MinLength(64, CSR_MESSAGE)
  @Matches(/-----BEGIN CERTIFICATE REQUEST-----/u, CSR_MESSAGE)
  @IsNotEmpty(CSR_MESSAGE)
  @IsString(CSR_MESSAGE)
  csr: string;
}

export interface EnrollDeps {
  config: ServerConfig;
  db: Database;
  auth: Auth;
  /** The Hub's TLS certificate; its key signs the issued client certificates. */
  serverCertificate: ServerCertificate;
}

export interface EnrollmentResult {
  /** The issued client certificate (PEM) — public material, safe to return. */
  certificate: string;
  /** Normalized sha256 fingerprint of the issued certificate. */
  fingerprint: string;
  issuedAt: string;
  expiresAt: string;
  /** True when this enrollment stages a rotation of an existing identity. */
  rotation: boolean;
}

/** The subject CN of a PEM certificate, or null when unparseable/absent. */
function subjectCommonName(certPem: string): string | null {
  try {
    const match = /(?:^|,\s*)CN=([^,\n]+)/u.exec(new X509Certificate(certPem).subject);
    const cn = match?.[1]?.trim();
    return cn === undefined || cn === "" ? null : cn;
  } catch {
    return null;
  }
}

/**
 * Validates one enrollment request and issues the client certificate.
 * Throws `HttpError` for every refusal class; the route maps them as-is.
 */
export async function enrollExclaveCertificate(
  deps: EnrollDeps,
  input: { exclaveId: string; token: string; body: Record<string, unknown>; ip: string },
): Promise<EnrollmentResult> {
  // Dedicated rate-limit domain: token guessing here must not burn the mTLS
  // handshake budget (0.10.5 RC-1 domain separation, extended in 0.10.10).
  const retryAfter = deps.auth.rateLimit(input.ip, "exclave_enroll");
  if (retryAfter !== undefined) {
    throw new HttpError(429, "Too many enrollment attempts. Try again in a minute.");
  }

  // The token resolves the row by its stored sha256; the :id param must name
  // the same exclave (defense in depth — a valid token for another exclave is
  // still a 401, and no oracle distinguishes the two failures).
  const row = getExclaveRowByTokenHash(deps.db, await sha256Hex(input.token));
  if (row === undefined || row.id !== input.exclaveId) {
    deps.auth.recordFailure(input.ip, "exclave_enroll");
    throw new HttpError(401, "Invalid enrollment token.");
  }
  if (row.revoked_at !== null) {
    deps.auth.recordFailure(input.ip, "exclave_enroll");
    throw new HttpError(410, "This exclave has been revoked and cannot enroll.");
  }

  const body = parseDto(EnrollBodyDto, input.body);

  let csr: ParsedCsr;
  try {
    // parseCsr verifies the proof-of-possession signature: the caller holds
    // the private key belonging to the CSR's public key.
    csr = parseCsr(body.csr);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new HttpError(422, `Invalid CSR: ${message}`);
  }
  // Subject-key algorithm allowlist (review follow-up): fail closed on any
  // SPKI algorithm the transport does not support, even when its
  // proof-of-possession signature verifies (e.g. RSA round-trips through
  // node:crypto with a null digest). Only the two product algorithms may
  // reach issuance.
  if (csr.keyType !== "ed25519" && csr.keyType !== "ml-dsa-65") {
    throw new HttpError(
      422,
      "The CSR key algorithm is not supported (ed25519 or ml-dsa-65 required).",
    );
  }
  if (csr.cn !== row.id) {
    throw new HttpError(422, "The CSR common name does not match this exclave.");
  }

  // Issue: subject = the CSR's public key with CN = exclave id, issuer = the
  // Hub's own TLS certificate (its key signs; the client verifies the issuance
  // against its pinned server certificate before trusting the cert).
  const issued = createIssuedCert({
    cn: row.id,
    days: deps.config.tlsCertDays,
    subjectPublicKeyPem: csr.publicKeyPem,
    issuerCn: subjectCommonName(deps.serverCertificate.certPem) ?? SERVER_CERT_CN,
    issuerKeyPem: deps.serverCertificate.keyPem,
  });
  const fingerprint = fingerprintOfPem(issued.certPem);
  const kind = recordEnrolledIdentity(deps.db, row.id, fingerprint);

  const certificate = new X509Certificate(issued.certPem);
  const issuedAt = new Date(certificate.validFrom).toISOString();
  const expiresAt = new Date(certificate.validTo).toISOString();

  // No token, no CSR, no key material in the log — id and a fingerprint
  // prefix only.
  console.warn(
    `[exclaves] ${kind === "initial" ? "enrolled" : "rotated"} identity for exclave ` +
      `"${row.id}" (fingerprint ${fingerprint.slice(0, 12)}…)`,
  );

  return {
    certificate: issued.certPem,
    fingerprint,
    issuedAt,
    expiresAt,
    rotation: kind === "rotation",
  };
}
