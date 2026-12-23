import type { ServerConfig } from "../config";
import { currentContext } from "../context";
import { HttpError } from "../errors";

// Accept-Ranges/Content-Range added for the Phase 1 browser artifact relay
// (the Web UI reads them on 206/416 answers); Content-Length/Content-Type are
// CORS-safelisted already.
const EXPOSED_HEADERS = "Content-Disposition, X-Request-Id, Accept-Ranges, Content-Range";

export function json(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  const headers = new Headers(extraHeaders);
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("cache-control", "no-store");
  setRequestId(headers);
  return new Response(JSON.stringify(data), { status, headers });
}

export function errorJson(
  message: string,
  status: number,
  extraHeaders?: Record<string, string>,
): Response {
  return json({ error: message }, status, extraHeaders);
}

export function empty(status: number): Response {
  const headers = new Headers({ "cache-control": "no-store" });
  setRequestId(headers);
  return new Response(null, { status, headers });
}

/** Stamps `x-request-id` from the ambient AsyncLocalStorage context, if any. */
function setRequestId(headers: Headers): void {
  const requestId = currentContext()?.requestId;
  if (requestId) headers.set("x-request-id", requestId);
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
