/**
 * Canonical wire-shape regexes — the SINGLE owner of the identifier, digest,
 * boot-id, URL, pin and base64url shapes that the Hub, the navigator, the
 * exclave clients and the e2e harness all validate against.
 *
 * Every surface imports these constants instead of re-declaring the pattern
 * locally (several older copies carried "mirrors / keep in sync" comments;
 * this module replaces them). The module is deliberately pure — no imports,
 * no Node APIs — so the browser console, the dependency-light wire/tunnel
 * packages and every runtime can share it, and it is exposed as the
 * `@muzzle/protocol/wire-shapes` subpath (like ./browser-dto and
 * ./egress-dto) rather than through the index barrel, so it cannot collide
 * with an existing barrel export name.
 *
 * Shape notes (why each pattern is what it is):
 * - ID_SEGMENT_RE is alnum-first: a leading dot would make "."/".." valid
 *   ids, and the profile store joins ids into filesystem paths for rmSync
 *   (arbitrary directory deletion). Minted ids (bs_<uuid>, ex_<hex>,
 *   bp_<uuid>) all start alphanumeric.
 * - NAVIGATE_URL_RE allows an https origin (host[:port]) with optional
 *   path/query/fragment but no credentials, whitespace, C0 controls or DEL —
 *   WHATWG URL parsing would silently strip those, hiding malformed input
 *   instead of rejecting it.
 * - SPKI_PIN_RE is the RFC 7469 `sha256/<base64>` pin shape the Hub enforces
 *   at startup and the exclave client enforces on grant receipt — CANONICAL
 *   only: the base64 of exactly 32 bytes (a sha256 digest), i.e. 43 base64
 *   chars plus one `=` pad (44 total). A short or over-padded pin would
 *   otherwise match a digest that cannot exist, so non-canonical pins are
 *   rejected rather than compared.
 * - BASE64URL_RE is the strict base64url alphabet: `Buffer.from(..., "base64url")`
 *   silently drops anything else, so the shape is checked before decoding.
 */

/** Session/profile/exclave/grant id segment body, unanchored — for embedding in larger patterns. */
export const ID_SEGMENT_SOURCE = "[A-Za-z0-9][A-Za-z0-9._-]{0,63}";

/** Session/profile/exclave/grant id segment: 1-64 chars, alnum-first. */
export const ID_SEGMENT_RE = new RegExp(`^${ID_SEGMENT_SOURCE}$`);

/** Length of a sha256 hex digest (32 bytes, lowercase hex). */
export const SHA256_HEX_LENGTH = 64;

/** sha256 digest / 256-bit token shape: 64 lowercase hex chars. */
export const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/** Hub boot id shape: randomUUID() minted once per Hub process. */
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Navigation target: https origin (host[:port]) with optional path/query/fragment. */
export const NAVIGATE_URL_RE =
  // biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the point — they must be rejected
  /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:[/?#][^\s\x00-\x1f\x7f]*)?$/;

/**
 * RFC 7469 SPKI pin: `sha256/<base64>` of EXACTLY 32 bytes (a sha256 digest) —
 * 43 base64 chars plus one `=` pad, 44 total. Canonical only: `sha256/AAAA`,
 * an unpadded 43-char body or a doubly-padded body all describe a digest length
 * that cannot exist, so they are rejected instead of silently compared.
 */
export const SPKI_PIN_RE = /^sha256\/[A-Za-z0-9+/]{43}=$/;

/** Strict base64url alphabet (no padding): what `Buffer.from(..., "base64url")` accepts losslessly. */
export const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
