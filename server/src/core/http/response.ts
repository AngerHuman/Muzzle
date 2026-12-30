import type { ServerConfig } from "../config";
import { currentContext } from "../context";
import { HttpError } from "../errors";

// Accept-Ranges/Content-Range added for the Phase 1 browser artifact relay
// (the Web UI reads them on 206/416 answers); Content-Length/Content-Type are
// CORS-safelisted already.
const EXPOSED_HEADERS = "Content-Disposition, X-Request-Id, Accept-Ranges, Content-Range";

/**
 * The baseline security headers every response leaving the server carries
 * (0.10.5 RC-1 response finalizer). Set only when absent — a route may
 * deliberately carry a stricter value.
 */
const SECURITY_HEADERS: ReadonlyArray<readonly [string, string]> = [
  ["x-content-type-options", "nosniff"],
  ["x-frame-options", "DENY"],
  ["content-security-policy", "frame-ancestors 'none'"],
  ["referrer-policy", "no-referrer"],
];

export type ExtraHeaders = Record<string, string | string[]>;

function applyExtraHeaders(headers: Headers, extraHeaders: ExtraHeaders | undefined): void {
  for (const [name, value] of Object.entries(extraHeaders ?? {})) {
    if (Array.isArray(value)) {
      // Array values append one header each — the logout path clears two
      // cookie names (the port-suffixed one and the unsuffixed fallback) and
      // Set-Cookie cannot be comma-combined.
      for (const entry of value) headers.append(name, entry);
    } else {
      headers.set(name, value);
    }
  }
}

export function json(data: unknown, status = 200, extraHeaders?: ExtraHeaders): Response {
  const headers = new Headers();
  applyExtraHeaders(headers, extraHeaders);
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("cache-control", "no-store");
  setRequestId(headers);
  return new Response(JSON.stringify(data), { status, headers });
}

export function errorJson(message: string, status: number, extraHeaders?: ExtraHeaders): Response {
  return json({ error: message }, status, extraHeaders);
}

export function empty(status: number): Response {
  const headers = new Headers({ "cache-control": "no-store" });
  setRequestId(headers);
  return new Response(null, { status, headers });
}

/**
 * A file download answer (0.10.10 T9b): the one shape feature routes may use
 * for binary bodies, so content-disposition/cache-control stay uniform and
 * raw `new Response` stays out of feature code (architecture gate). The file
 * name is baseline-sanitized here — quotes and CR/LF can never reach the
 * header value.
 */
export function attachment(
  file: ReturnType<typeof Bun.file>,
  fileName: string,
  extraHeaders?: ExtraHeaders,
): Response {
  const safeName = fileName.replace(/["\r\n]/gu, "_");
  const headers = new Headers({
    "content-type": "application/octet-stream",
    "content-length": String(file.size),
    "content-disposition": `attachment; filename="${safeName}"`,
    "cache-control": "no-store",
  });
  applyExtraHeaders(headers, extraHeaders);
  setRequestId(headers);
  return new Response(file, { headers });
}

/** Stamps `x-request-id` from the ambient AsyncLocalStorage context, if any. */
function setRequestId(headers: Headers): void {
  const requestId = currentContext()?.requestId;
  if (requestId) headers.set("x-request-id", requestId);
}

/**
 * The unified response finalizer (0.10.5 RC-1): every response leaving the
 * server — JSON helpers, raw `new Response` answers from feature routes,
 * static files and error paths — carries the baseline security headers and
 * the request id. Applied once at the composition root, so a raw Response
 * can no longer skip them. Existing header values are never overwritten.
 *
 * The request id is passed EXPLICITLY by the composition root: the finalizer
 * runs after the request-scoped AsyncLocalStorage store has been left, so
 * reading it from the ambient context alone would leave raw/stream/error
 * responses without the header (review follow-up on 0ce5a71f). The ambient
 * context is only a fallback for direct callers inside a request scope.
 */
export function finalizeResponse(response: Response, requestId?: string): Response {
  const headers = new Headers(response.headers);
  let changed = false;
  for (const [name, value] of SECURITY_HEADERS) {
    if (!headers.has(name)) {
      headers.set(name, value);
      changed = true;
    }
  }
  const id = requestId ?? currentContext()?.requestId;
  if (id !== undefined && !headers.has("x-request-id")) {
    headers.set("x-request-id", id);
    changed = true;
  }
  if (!changed) return response;
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export function preflight(config: ServerConfig, origin: string | null): Response {
  const headers = new Headers({
    "cache-control": "no-store",
    "access-control-allow-methods": "GET, POST, PATCH, DELETE, OPTIONS",
    // Range is required so the Web UI can send Range requests to the artifact
    // relay (Phase 1 binary streaming) from a cross-origin UI origin.
    "access-control-allow-headers": "Authorization, Content-Type, Range, x-request-id",
    "access-control-max-age": "600",
  });

  if (origin !== null && config.corsOrigins.includes(origin)) {
    headers.set("access-control-allow-origin", origin);
    headers.set("access-control-allow-credentials", "true");
    headers.set("access-control-expose-headers", EXPOSED_HEADERS);
    headers.set("vary", "Origin");
  }

  return new Response(null, { status: 204, headers });
}

export function withCors(req: Request, response: Response, config: ServerConfig): Response {
  const origin = req.headers.get("origin");
  if (origin === null || !config.corsOrigins.includes(origin)) return response;

  const headers = new Headers(response.headers);
  headers.set("access-control-allow-origin", origin);
  headers.set("access-control-allow-credentials", "true");
  headers.set("access-control-expose-headers", EXPOSED_HEADERS);
  headers.set("vary", "Origin");

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export function errorResponse(error: unknown): Response {
  if (error instanceof HttpError) {
    return errorJson(error.message, error.status, error.headers);
  }

  const message = error instanceof Error ? error.message : String(error);
  console.error(`[muzzle-server] request failed: ${message}`);
  return errorJson("Internal server error.", 500);
}
