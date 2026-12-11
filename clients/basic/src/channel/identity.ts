import { X509Certificate } from "node:crypto";
import type { CertPins } from "@muzzle/protocol/x509";
import { tlsSigalgsForCerts } from "@muzzle/protocol/x509";

/**
 * Server identity material, derived once per session from the embedded
 * certificate pins. Nothing here touches a socket: the per-connection pin
 * check lives in the dialer (`@muzzle/tunnel/bun`).
 */

/**
 * The `ca` bundle for the handshake: every pinned cert joined with a newline
 * plus a trailing newline — fused PEM blocks would parse as a single anchor.
 */
export function caBundle(serverCerts: string[]): string {
  return `${serverCerts.map((pem) => pem.trim()).join("\n")}\n`;
}

/** sha256 fingerprints (hex, normalized) of every pinned server certificate. */
export function serverCertFingerprints(pins: CertPins[]): Set<string> {
  return new Set(pins.map((entry) => entry.fingerprint));
}

/** RFC 7469 SPKI pins (`sha256/<base64>`) of every pinned server certificate. */
export function serverSpkiPins(pins: CertPins[]): Set<string> {
  return new Set(pins.map((entry) => entry.spkiPin));
}

/**
 * sigalgs override when ML-DSA-65 is used on either side; else undefined. Bun
 * 1.4.5 omits `mldsa65` from its default `signature_algorithms`, so an ML-DSA
 * pin or client cert requires the explicit list.
 */
export function sigalgs(certs: string[]): string | undefined {
  return tlsSigalgsForCerts(certs);
}

/**
 * The subject CN of a certificate, or null.
 */
function commonName(cert: X509Certificate): string | null {
  const match = /(?:^|,\s*)CN=([^,\n]+)/.exec(cert.subject);
  const cn = match?.[1]?.trim();
  return cn === undefined || cn === "" ? null : cn;
}

/**
 * The CN of the client certificate — the exclave id the server minted it for
 * (`ex_…`). The HELLO `agentId` defaults to it; null when the certificate
 * does not parse or carries no CN.
 */
export function clientCertCn(clientCert: string): string | null {
  try {
    return commonName(new X509Certificate(clientCert));
  } catch {
    return null;
  }
}
