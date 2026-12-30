import { readBoundedJsonBody } from "@muzzle/protocol/http-body";
import { HttpError } from "../errors";
import { isRecord } from "../validation";
import { currentEdge, resolveEdgeContext } from "./edge";

export interface ReadJsonObjectOptions {
  /**
   * An empty or whitespace-only body reads as `{}` instead of the 400 an
   * absent body normally answers — the shape of a mutation whose whole body
   * is optional (the sudo revoke's bare "revoke now").
   */
  allowEmpty?: boolean;
}

/**
 * Parses one JSON-object request body. The bounded read (byte cap + JSON
 * decode) is the shared @muzzle/protocol/http-body reader — one limit
 * (MAX_JSON_BODY_BYTES) and one error contract with the navigator control
 * API; this wrapper only maps its error kinds to the Hub's HttpError answers
 * and enforces the record shape. The `content-length` header is the cheap
 * precheck inside the shared reader; the stream itself is read chunk by chunk
 * against the same cap, so a body sent without (or lying about) its length is
 * cut off the moment it overshoots — the reader is cancelled and the answer is
 * 413 before the rest of the body is buffered. A null body (or an empty one)
 * is 400 unless `allowEmpty` is set, in which case it reads as `{}`.
 */
export async function readJsonObject(
  req: Request,
  options: ReadJsonObjectOptions = {},
): Promise<Record<string, unknown>> {
  const body = await readBoundedJsonBody(req);
  if (!body.ok) {
    if (body.error === "payload_too_large") {
      throw new HttpError(413, "Request body is too large.");
    }
    throw new HttpError(400, "Expected a JSON request body.");
  }
  if (body.empty) {
    if (options.allowEmpty === true) return {};
    throw new HttpError(400, "Expected a JSON request body.");
  }
  if (!isRecord(body.value)) {
    throw new HttpError(400, "Expected a JSON request body.");
  }
  return body.value;
}

/**
 * The client IP attributed to the request. Forwarded `X-Forwarded-For` is
 * honored ONLY when the socket peer is a trusted proxy (MUZZLE_TRUST_PROXY);
 * otherwise the peer address itself is the client — a direct client rotating
 * the header must not dodge per-IP rate limits (the 0.10.5 split-brain fix).
 * When an edge context was already resolved for this request (the ambient
 * AsyncLocalStorage store), its client IP is returned as-is.
 */
export function requestIp(
  server: Bun.Server<unknown>,
  req: Request,
  trustProxy: readonly string[] = [],
): string {
  const ambient = currentEdge();
  if (ambient) return ambient.clientIp;
  return resolveEdgeContext(req, server.requestIP(req)?.address, trustProxy).clientIp;
}

export function isApiPath(pathname: string): boolean {
  return pathname === "/api" || pathname.startsWith("/api/");
}
