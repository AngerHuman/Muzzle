/**
 * Shared HTTP header readers (0.10.12 DRY-09): one `readBearerToken` for the
 * Authorization header, used by the auth service, the exclaves routes and the
 * sudo routes, which used to parse the scheme independently.
 *
 * Documented AGENTS.md exception: low-level wire framing (Authorization
 * header parsing), not DTO-shaped input.
 */

/** The Bearer credential of an Authorization header, or null when absent/malformed. */
export function readBearerToken(header: string | null): string | null {
  if (header === null || !header.startsWith("Bearer ")) return null;
  const token = header.slice("Bearer ".length).trim();
  return token === "" ? null : token;
}
