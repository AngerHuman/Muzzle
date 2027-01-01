/** Diagnostic sanitization for CLI-backed secret providers. */

const MAX_DIAGNOSTIC_CHARS = 300;
/** Long high-entropy token-like runs (e.g. base64 session keys) in stderr. */
const TOKEN_LIKE_RE = /[A-Za-z0-9+/=_-]{40,}/gu;

/**
 * Scrubs control characters, exact secret values, and long token-like runs
 * BEFORE capping length, so a secret straddling the cap boundary can never leak.
 */
export function sanitizeDiagnostic(
  text: string,
  redactValues: readonly (string | null | undefined)[] = [],
): string {
  let out = text.replace(/[\r\n\t]+/gu, " ").trim();
  for (const secret of redactValues) {
    if (secret && secret.length > 3) {
      out = out.split(secret).join("[redacted]");
    }
  }
  out = out.replace(TOKEN_LIKE_RE, "[redacted]");
  return out.length <= MAX_DIAGNOSTIC_CHARS ? out : out.slice(0, MAX_DIAGNOSTIC_CHARS);
}
