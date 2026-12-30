/**
 * The muzzle-execd release-signing trust anchor (0.10.8 T24a) — PURE
 * constants and naming rules only, so this subpath stays runtime-pure (no
 * `node:` imports, see scripts/check-boundaries.test.ts) and the web console
 * can import it. The Ed25519 verify code itself cannot live here: it needs
 * `node:crypto`, so a small documented copy lives on each verification side
 * (server/src/features/sudo/execd-signing.ts and
 * clients/basic/src/sudo-gate/execd-signing.ts — the same accepted
 * duplication pattern as writeAtomicRootOwned in clients/execd).
 *
 * The scheme (docs/design/self-update.md §11): the release workflow signs
 * `sha256sums.txt` and each `muzzle-execd-<ver>-<platform>` binary with an
 * Ed25519 key whose PRIVATE half exists only as the GitHub Actions secret
 * `EXECD_RELEASE_SIGNING_KEY`; the detached base64 signatures ride as
 * `<asset>.sig` release assets. The Hub verifies them before trusting
 * sha256sums.txt and before caching/serving a binary; the installer verifies
 * the binary signature (delivered as the `x-execd-signature` response header
 * and the mint result's `signatureB64`) over the downloaded bytes before
 * writing anything. Both sides pin the PUBLIC key below.
 */

/** The release-signature algorithm; the only one the verifiers accept. */
export const EXECD_RELEASE_SIGN_ALG = "ed25519";

/**
 * The pinned Ed25519 PUBLIC key (SPKI PEM) that anchors execd release
 * verification on both sides. The matching PRIVATE key was generated once for
 * this purpose and lives ONLY in the GitHub Actions repository secret
 * `EXECD_RELEASE_SIGNING_KEY` (base64 of the PKCS8 PEM) — never in this
 * repository. Rotating the key means replacing this constant in the same
 * change that rolls out the new secret (see docs/design/self-update.md §11).
 */
export const EXECD_RELEASE_PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAd8h8lMyuAqxrs/tWc8QeHg9ExDsvxqAVQ1D02LHJWrU=
-----END PUBLIC KEY-----`;

/** The release asset that pins every binary's sha256. */
export const EXECD_SUMS_ASSET_NAME = "sha256sums.txt";

/**
 * The detached-signature asset naming rule: `<asset>.sig`, one per signed
 * asset (`sha256sums.txt.sig`, `muzzle-execd-<ver>-linux-x64.sig`, …). The
 * release workflow, the Hub's asset lookup and the docs all derive the name
 * from here so they cannot drift apart.
 */
export function execdSignatureAssetName(assetName: string): string {
  return `${assetName}.sig`;
}

/**
 * The base64 shape of a raw 64-byte Ed25519 signature (88 chars, `==`
 * padding). Signature assets carry exactly this on one line (a trailing
 * newline is tolerated and trimmed by the readers).
 */
export const EXECD_SIGNATURE_B64_RE = /^[A-Za-z0-9+/]{86}==$/;

/**
 * The `/api/execd/download` response header that carries the binary's base64
 * Ed25519 signature to the installer (alongside `x-execd-sha256`).
 */
export const EXECD_SIGNATURE_HEADER = "x-execd-signature";
