import { createPublicKey, verify } from "node:crypto";
import {
  EXECD_RELEASE_PUBLIC_KEY_PEM,
  EXECD_RELEASE_SIGN_ALG,
  EXECD_SIGNATURE_B64_RE,
} from "@muzzle/protocol/execd-signing";

/**
 * Installer-side Ed25519 release-signature verification (0.10.8 T24a).
 *
 * Deliberate small copy of server/src/features/sudo/execd-signing.ts: the
 * verify code needs `node:crypto`, which cannot live in @muzzle/protocol
 * (runtime-pure subpaths, scripts/check-boundaries.test.ts), and clients/basic
 * cannot import server code (workspace boundary) — so each verification side
 * carries this ~30-line verifier (the same accepted duplication pattern as
 * writeAtomicRootOwned in clients/execd/src/keys-set.ts). The pinned public
 * key, the algorithm name and the signature shape are SHARED from
 * @muzzle/protocol/execd-signing, so the two copies can only drift in the
 * mechanics, not in the trust anchor. Keep the two files in sync.
 */

/** One signature check; injected in tests so they use their own keypair. */
export type ExecdSignatureVerifyFn = (bytes: Uint8Array, signatureB64: string) => boolean;

/**
 * Verifies one detached base64 Ed25519 signature over `bytes` against
 * `publicKeyPem` (default: the pinned release public key). Fail-closed:
 * a malformed signature, an unparseable key or a verification error all
 * answer `false` — never an exception the caller could mistake for a pass.
 */
export function verifyExecdReleaseSignature(
  bytes: Uint8Array,
  signatureB64: string,
  publicKeyPem: string = EXECD_RELEASE_PUBLIC_KEY_PEM,
): boolean {
  if (EXECD_RELEASE_SIGN_ALG !== "ed25519") return false;
  if (!EXECD_SIGNATURE_B64_RE.test(signatureB64)) return false;
  let key: ReturnType<typeof createPublicKey>;
  try {
    key = createPublicKey({ key: publicKeyPem, format: "pem" });
  } catch {
    return false;
  }
  if (key.asymmetricKeyType !== "ed25519") return false;
  try {
    // Ed25519 is PureEdDSA: the algorithm parameter is null and the raw
    // message bytes are signed directly (no prehash).
    return verify(null, bytes, key, Buffer.from(signatureB64, "base64"));
  } catch {
    return false;
  }
}
