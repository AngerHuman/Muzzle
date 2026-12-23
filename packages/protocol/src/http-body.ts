/**
 * Shared bounded JSON request-body reader for the Hub (server) and the
 * navigator control API — the two Bun.serve HTTP surfaces that accept
 * JSON mutation bodies. Both historically implemented the same read with
 * different caps and error shapes; this module is the single implementation
 * with one limit and one error contract.
 *
 * Contract:
 * - ONE byte cap (MAX_JSON_BODY_BYTES, 1 MB): the `content-length` header is
 *   the cheap precheck; the stream itself is read chunk by chunk against the
 *   same cap, so a body sent without (or lying about) its length is cut off
 *   the moment it overshoots — the reader is cancelled and the result is
 *   `payload_too_large` before the rest of the body is buffered.
 * - Error kinds: `payload_too_large` (cap exceeded) and `invalid_json`
 *   (stream read failure or unparseable JSON). Each caller maps the kinds to
 *   its own HTTP answers, preserving its external API contract (the navigator
 *   answers 413 `{error:"payload_too_large"}` / 422 `{error:"bad_request"}`,
 *   the Hub answers HttpError 413 / 400).
 * - An empty or whitespace-only body is NOT an error here: the result carries
 *   `empty: true` and each caller applies its own empty-body policy (the
 *   navigator reads it as `{}`, the Hub answers 400 unless `allowEmpty`).
 * - Shape checks (DTO validation, record checks) stay at the call sites —
 *   this module only bounds and decodes.
 *
 * Auth-before-body is a caller concern and is preserved by construction: both
 * surfaces authorize the request before calling this reader, so an
 * unauthenticated request never reaches the body read (401 before any body
 * processing).
 *
 * Web-standard `Request` in, plain data out — no node imports, so the module
 * stays runtime-agnostic and is only pulled into the artifacts that import
 * this subpath (never the browser bundle).
 */

/** The single body cap shared by every JSON mutation endpoint (bytes). */
export const MAX_JSON_BODY_BYTES = 1_000_000;

export type BoundedJsonBodyError = "payload_too_large" | "invalid_json";

export type BoundedJsonBodyResult =
  | { ok: true; value: unknown; empty: boolean }
  | { ok: false; error: BoundedJsonBodyError };

export interface BoundedJsonBodyOptions {
  /** Byte cap override (tests); defaults to MAX_JSON_BODY_BYTES. */
  maxBytes?: number;
}

/**
 * Read and JSON-decode one request body under the shared byte cap.
 * Fail-closed: any overshoot, stream failure or parse failure is an error
 * result, never a partially-buffered value.
 */
export async function readBoundedJsonBody(
  req: Request,
  options: BoundedJsonBodyOptions = {},
): Promise<BoundedJsonBodyResult> {
  const maxBytes = options.maxBytes ?? MAX_JSON_BODY_BYTES;

  const contentLengthRaw = req.headers.get("content-length");
  if (contentLengthRaw !== null) {
    const contentLength = Number(contentLengthRaw);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      return { ok: false, error: "payload_too_large" };
    }
  }

  let text = "";
  if (req.body !== null) {
    const reader = req.body.getReader();
    const decoder = new TextDecoder();
    let received = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        received += value.byteLength;
        if (received > maxBytes) {
          // Cancel the reader so the rest of the body is never buffered.
          await reader.cancel().catch(() => {});
          return { ok: false, error: "payload_too_large" };
        }
        text += decoder.decode(value, { stream: true });
      }
      text += decoder.decode();
    } catch {
      // A genuine stream failure degrades to the same answer an
      // unparseable body gets — never a partial value.
      return { ok: false, error: "invalid_json" };
    }
  }

  if (text.trim() === "") {
    return { ok: true, value: undefined, empty: true };
  }

  try {
    return { ok: true, value: JSON.parse(text), empty: false };
  } catch {
    return { ok: false, error: "invalid_json" };
  }
}
