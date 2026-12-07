import type { CertPins } from "@muzzle/protocol/x509";
import {
  normalizeFingerprint,
  pinsHashOfFingerprints,
  spkiPinOfCertificate,
  tlsSigalgsForCerts,
} from "@muzzle/protocol/x509";

/**
 * Server identity material, derived once per session from the embedded
 * certificate pins. Nothing here touches a socket except `serverCertMatches`,
 * which is the per-connection check.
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
 * sha256 over the sorted fingerprints of every pinned cert — the rotation-gate
 * attestation the binary sends in a `pins` frame after each `welcome`.
 */
export function pinsHash(fingerprints: string[]): string {
  return pinsHashOfFingerprints(fingerprints);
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
 * Server identity is pinned on every open by certificate fingerprint AND by
 * SPKI pin (RFC 7469): a certificate reissued with the same key still matches
 * its SPKI pin, so that rotation does not require rebuilding every binary.
 */
export function serverCertMatches(
  socket: Bun.Socket<undefined>,
  trustedFingerprints: Set<string>,
  trustedSpkiPins: Set<string>,
): boolean {
  try {
    const peer = socket.getPeerX509Certificate();
    if (!peer) return false;
    if (trustedFingerprints.has(normalizeFingerprint(peer.fingerprint256))) return true;
    return trustedSpkiPins.has(spkiPinOfCertificate(peer));
  } catch {
    return false;
  }
}
