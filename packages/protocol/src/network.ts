/**
 * The shared loopback / URL-scheme policy (0.10.12 DRY-04 / SSOT-03): ONE pure
 * predicate and classifier that every Hub-side and client-side URL gate uses,
 * so a URL one side accepts cannot be rejected by another. Runtime-pure (no
 * node:/bun: imports, no server/clients/web imports) so every consumer —
 * server, exclave client, browser — reads the same rule from
 * `@muzzle/protocol/network`.
 *
 * Each caller keeps its own explicit opt-in semantics and error text; this
 * module owns only the matching rule itself:
 *
 * - loopback hosts: `localhost`, `*.localhost`, `127.0.0.0/8`, `::1` (plus
 *   its full expanded form and the bracketed `[::1]` URL form);
 * - schemes: https always; plain http only for a loopback host or behind the
 *   caller's explicit opt-in (`allowHttp`).
 */

/**
 * True for loopback hostnames and addresses: `localhost`, any `*.localhost`
 * name, the whole `127.0.0.0/8` block, and the IPv6 loopback `::1` in its
 * compressed, fully-expanded or bracketed URL form. Case-insensitive and
 * whitespace-tolerant (bind-host config values arrive padded; URL hostnames
 * never are). Anything else — including `0.0.0.0`, link-local and private
 * addresses — is NOT loopback.
 */
export function isLoopbackHost(hostname: string): boolean {
  const host = hostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/gu, "");
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host === "::1" || host === "0:0:0:0:0:0:0:1") return true;
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/u.test(host);
}

/** How a URL passed the shared scheme policy. */
export type UrlSchemeVerdict = "https" | "loopback-http" | "opt-in-http";

export interface UrlSchemePolicy {
  /**
   * The caller's explicit opt-in allowing plain http to ANY host (the
   * enrollment `allowHttp` flag, the dev/test `allowInsecureHttp` gate).
   * Absent means fail-closed: plain http is loopback-only.
   */
  allowHttp?: boolean;
}

/**
 * Classifies an http(s) URL under the shared scheme policy. Returns the
 * verdict when the URL is acceptable, or `null` when it must be refused: a
 * non-http(s) scheme, or plain http to a non-loopback host without the
 * explicit opt-in. Callers map `null` to their own error text.
 */
export function classifyUrlScheme(url: URL, policy: UrlSchemePolicy = {}): UrlSchemeVerdict | null {
  if (url.protocol === "https:") return "https";
  if (url.protocol !== "http:") return null;
  if (isLoopbackHost(url.hostname)) return "loopback-http";
  if (policy.allowHttp === true) return "opt-in-http";
  return null;
}
