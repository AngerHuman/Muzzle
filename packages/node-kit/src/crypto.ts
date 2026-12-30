/**
 * Node-capable crypto primitives shared by the Hub and the installer
 * (0.10.13 DRY-13): the fail-closed Ed25519 execd release-signature
 * verification that used to be copied between
 * `server/src/features/sudo/execd-signing.ts` and
 * `clients/basic/src/sudo-gate/execd-signing.ts`.
 *
 * The trust anchor, the algorithm name and the signature shape stay in the
 * runtime-pure `@muzzle/protocol/execd-signing`; only the `node:crypto`
 * mechanics live here ( `@muzzle/protocol` subpaths must stay browser-safe,
 * see scripts/check-boundaries.test.ts).
 */

import { createPublicKey, verify } from "node:crypto";
import {
  EXECD_RELEASE_PUBLIC_KEY_PEM,
  EXECD_RELEASE_SIGN_ALG,
  EXECD_SIGNATURE_B64_RE,
} from "@muzzle/protocol/execd-signing";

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
