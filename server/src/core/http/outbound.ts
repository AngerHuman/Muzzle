import { createHash, timingSafeEqual } from "node:crypto";

/**
 * Shared outbound HTTP helper (0.10.7 T14). Every Hub-side fetch to an
 * external system goes through here so the transport policy cannot drift
 * between call sites (Vaultwarden driver, execd distribution, ...).
 *
 * Policy, fail-closed:
 *
 * - HTTPS only by default. Plain http is accepted only for loopback hosts
 *   (the explicit local opt-in — a co-located Vaultwarden) or when the
 *   caller passes `allowInsecureHttp` (the dev/test opt-in, mirroring the
 *   NODE_ENV gate `loadConfig` applies to the other insecure knobs).
 * - Redirects are followed MANUALLY (`redirect: "manual"`): every hop is
 *   re-validated — scheme, no userinfo, no silent downgrade to plain http,
 *   no hop to a loopback/link-local address unless the request started
 *   there — and the hop count is bounded.
 * - The response body is streamed under a hard byte cap while SHA-256 is
 *   computed incrementally, so an oversized or endless body is cut off the
 *   moment it overshoots and the digest needs no second pass.
 * - A timeout bounds the whole exchange; a caller signal can abort it.
 * - Cached bodies are re-hashed on read (`verifyCachedSha256`) — a content
 *   address is a promise, and a tampered cache entry must not be served.
 */

export const DEFAULT_OUTBOUND_MAX_BYTES = 4 * 1024 * 1024;
export const DEFAULT_OUTBOUND_TIMEOUT_MS = 15_000;
export const DEFAULT_OUTBOUND_MAX_REDIRECTS = 5;

export type OutboundErrorCode =
  | "invalid_url"
  | "insecure_scheme"
  | "redirect_rejected"
  | "too_many_redirects"
  | "size"
  | "timeout"
  | "aborted"
  | "network";

export class OutboundHttpError extends Error {
  constructor(
    readonly code: OutboundErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "OutboundHttpError";
  }
}

/** Loopback names and addresses: localhost, *.localhost, 127.0.0.0/8, ::1. */
export function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/gu, "");
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host === "::1" || host === "0:0:0:0:0:0:0:1") return true;
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/u.test(host);
}

/**
 * Link-local / cloud-metadata addresses (169.254.0.0/16, fe80::/10). These
 * must never be reached through a redirect hop — the classic SSRF target.
 */
export function isLinkLocalHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/gu, "");
  if (/^169\.254\.\d{1,3}\.\d{1,3}$/u.test(host)) return true;
  return host.startsWith("fe80:");
}

export interface OutboundUrlPolicy {
  /** Explicit dev/test opt-in allowing plain http to any host. */
  allowInsecureHttp?: boolean;
}

/**
 * The shared scheme/host policy for an outbound URL, as a problem clause or
 * null when the URL is acceptable. `features/sources/validation.ts` applies
 * the same predicate to a stored source `baseUrl`, so what can be stored is
 * exactly what can be fetched.
 */
export function outboundUrlProblem(url: URL, policy: OutboundUrlPolicy = {}): string | null {
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    return "must use http or https.";
  }
  if (url.username !== "" || url.password !== "") {
    return "must not carry userinfo.";
  }
  if (
    url.protocol === "http:" &&
    policy.allowInsecureHttp !== true &&
    !isLoopbackHost(url.hostname)
  ) {
    return "uses plain http, which is refused outside loopback hosts and the explicit dev/test opt-in.";
  }
  return null;
}

/**
 * The dev/test opt-in for plain-http outbound URLs, mirroring the NODE_ENV
 * gate `loadConfig` applies to the other insecure knobs: any non-production
 * runtime may opt in, production may not. Read at call time so tests can
 * switch the environment.
 */
export function insecureHttpAllowedByDefault(
  env: Record<string, string | undefined> = process.env,
): boolean {
  return (env.NODE_ENV ?? "development") !== "production";
}

export interface OutboundFetchOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string | Uint8Array;
  /** Hard cap on the response body; default DEFAULT_OUTBOUND_MAX_BYTES. */
  maxBytes?: number;
  /** Whole-exchange timeout in ms; default DEFAULT_OUTBOUND_TIMEOUT_MS. */
  timeoutMs?: number;
  /** Caller cancellation, combined with the timeout (either aborts). */
  signal?: AbortSignal;
  /** Bounded manual redirect following; default DEFAULT_OUTBOUND_MAX_REDIRECTS. */
  maxRedirects?: number;
  /** Explicit dev/test opt-in for plain http (see outboundUrlProblem). */
  allowInsecureHttp?: boolean;
}

export interface OutboundResponse {
  status: number;
  headers: Headers;
  /** The final URL after any validated redirects. */
  url: string;
  body: Uint8Array;
  /** Hex SHA-256 of the body, computed incrementally while streaming. */
  sha256: string;
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function parseOutboundUrl(rawUrl: string, policy: OutboundUrlPolicy): URL {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new OutboundHttpError("invalid_url", `"${rawUrl}" is not an absolute URL.`);
  }
  const problem = outboundUrlProblem(url, policy);
  if (problem !== null) {
    throw new OutboundHttpError(
      "insecure_scheme",
      `refusing outbound request to ${url.toString()} — the URL ${problem}`,
    );
  }
  return url;
}

/**
 * Validates one redirect hop. Every hop re-checked, fail-closed: no
 * userinfo, https (plain http only under the explicit opt-in — a redirect
 * never silently downgrades, not even to a loopback hop), and no hop to a
 * loopback/link-local address unless the request started on one.
 */
function resolveRedirectHop(
  current: URL,
  location: string,
  policy: OutboundUrlPolicy,
  originLocal: boolean,
): URL {
  let next: URL;
  try {
    next = new URL(location, current);
  } catch {
    throw new OutboundHttpError(
      "redirect_rejected",
      `refusing redirect: location "${location}" is not a valid URL.`,
    );
  }
  const reject = (reason: string): never => {
    throw new OutboundHttpError(
      "redirect_rejected",
      `refusing redirect from ${current.toString()} to ${next.toString()}: ${reason}`,
    );
  };
  if (next.username !== "" || next.password !== "") reject("the hop carries userinfo.");
  if (next.protocol !== "https:" && next.protocol !== "http:") {
    reject(`the hop uses scheme "${next.protocol}//".`);
  }
  if (next.protocol === "http:" && policy.allowInsecureHttp !== true) {
    reject("the hop downgrades to plain http.");
  }
  if (!originLocal && (isLoopbackHost(next.hostname) || isLinkLocalHost(next.hostname))) {
    reject("the hop targets a loopback or link-local address.");
  }
  return next;
}

async function fetchOnce(
  url: URL,
  init: {
    method: string;
    headers: Record<string, string> | undefined;
    body: string | Uint8Array | undefined;
    timeoutMs: number;
    signal: AbortSignal | undefined;
  },
): Promise<Response> {
  const timeoutSignal = AbortSignal.timeout(init.timeoutMs);
  const signal =
    init.signal === undefined ? timeoutSignal : AbortSignal.any([init.signal, timeoutSignal]);
  try {
    return await fetch(url.toString(), {
      method: init.method,
      headers: init.headers,
      body: toFetchBody(init.body),
      redirect: "manual",
      signal,
    });
  } catch (error) {
    if (init.signal?.aborted === true) {
      throw new OutboundHttpError("aborted", "request aborted by caller");
    }
    if (error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError")) {
      throw new OutboundHttpError("timeout", `timed out after ${init.timeoutMs}ms`);
    }
    const msg = error instanceof Error ? error.message : String(error);
    throw new OutboundHttpError("network", msg);
  }
}

/**
 * The fetch body in the shape BOTH fetch typings accept: the DOM-lib
 * BodyInit (the e2e tsconfig compiles the server sources against it) rejects
 * a generic Uint8Array<ArrayBufferLike>, so a binary body is copied into a
 * plain ArrayBuffer. Request bodies here are small JSON/form payloads, so
 * the copy is negligible.
 */
function toFetchBody(body: string | Uint8Array | undefined): string | ArrayBuffer | undefined {
  if (body === undefined || typeof body === "string") return body;
  const copy = new ArrayBuffer(body.byteLength);
  new Uint8Array(copy).set(body);
  return copy;
}

/** Streams the body under the hard cap, hashing incrementally. */
async function readCappedBody(
  response: Response,
  url: URL,
  maxBytes: number,
): Promise<OutboundResponse> {
  // Cheap precheck; the streaming loop below enforces the real limit against
  // a body that lies about (or omits) its length.
  const contentLength = Number(response.headers.get("content-length") ?? "");
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
    throw new OutboundHttpError("size", `response exceeded ${maxBytes} bytes`);
  }

  const hash = createHash("sha256");
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (response.body) {
    const reader = response.body.getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        size += value.byteLength;
        if (size > maxBytes) {
          await reader.cancel().catch(() => undefined);
          throw new OutboundHttpError("size", `response exceeded ${maxBytes} bytes`);
        }
        hash.update(value);
        chunks.push(value);
      }
    } catch (error) {
      if (error instanceof OutboundHttpError) throw error;
      await reader.cancel().catch(() => undefined);
      const msg = error instanceof Error ? error.message : String(error);
      throw new OutboundHttpError("network", msg);
    }
  }
  return {
    status: response.status,
    headers: response.headers,
    url: url.toString(),
    body: Buffer.concat(chunks, size),
    sha256: hash.digest("hex"),
  };
}

/**
 * One outbound request under the shared policy: validated URL, manual
 * bounded redirects with per-hop validation, streamed body under a hard cap
 * with an incremental SHA-256, and a timeout combined with the caller's
 * signal. Throws OutboundHttpError on every refusal.
 */
export async function outboundFetch(
  rawUrl: string,
  options: OutboundFetchOptions = {},
): Promise<OutboundResponse> {
  const maxBytes = options.maxBytes ?? DEFAULT_OUTBOUND_MAX_BYTES;
  const timeoutMs = options.timeoutMs ?? DEFAULT_OUTBOUND_TIMEOUT_MS;
  const maxRedirects = options.maxRedirects ?? DEFAULT_OUTBOUND_MAX_REDIRECTS;
  const policy: OutboundUrlPolicy = { allowInsecureHttp: options.allowInsecureHttp === true };

  let url = parseOutboundUrl(rawUrl, policy);
  const originLocal = isLoopbackHost(url.hostname) || isLinkLocalHost(url.hostname);
  let method = options.method ?? "GET";
  let body = options.body;

  for (let hop = 0; ; hop += 1) {
    const response = await fetchOnce(url, {
      method,
      headers: options.headers,
      body,
      timeoutMs,
      signal: options.signal,
    });
    const location = response.headers.get("location");
    if (!REDIRECT_STATUSES.has(response.status) || location === null) {
      return await readCappedBody(response, url, maxBytes);
    }
    // The redirect body is never read: only the hop target matters.
    await response.body?.cancel().catch(() => undefined);
    if (hop >= maxRedirects) {
      throw new OutboundHttpError(
        "too_many_redirects",
        `refusing outbound request to ${rawUrl}: more than ${maxRedirects} redirects.`,
      );
    }
    const next = resolveRedirectHop(url, location, policy, originLocal);
    // 303 always rewrites to a GET; 301/302 rewrite non-GET/HEAD methods the
    // way browsers do. 307/308 preserve method and body.
    if (
      response.status === 303 ||
      ((response.status === 301 || response.status === 302) &&
        method !== "GET" &&
        method !== "HEAD")
    ) {
      method = "GET";
      body = undefined;
    }
    url = next;
  }
}

/** Hex SHA-256 of a cached body, for re-verification on read. */
export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/**
 * Cache re-hash: re-verify a cached body against the digest it was stored
 * under (constant-time compare). A mismatch — or a malformed expected digest —
 * means the cache entry cannot be trusted; the caller must fail closed (drop
 * the entry and re-fetch) instead of serving it.
 */
export function verifyCachedSha256(bytes: Uint8Array, expectedHex: string): boolean {
  if (!/^[0-9a-f]{64}$/u.test(expectedHex)) return false;
  const actual = createHash("sha256").update(bytes).digest();
  const expected = Buffer.from(expectedHex, "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
