import type { ServerConfig } from "../config";
import { HttpError } from "../errors";

const MAX_BODY_BYTES = 1_000_000;

export async function readJsonObject(req: Request): Promise<Record<string, unknown>> {
  const contentLength = Number(req.headers.get("content-length") ?? "0");
  if (contentLength > MAX_BODY_BYTES) {
    throw new HttpError(413, "Request body is too large.");
  }

  let text: string;
  try {
    text = await req.text();
  } catch {
    throw new HttpError(400, "Expected a JSON request body.");
  }

  if (text.length > MAX_BODY_BYTES) {
    throw new HttpError(413, "Request body is too large.");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new HttpError(400, "Expected a JSON request body.");
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new HttpError(400, "Expected a JSON request body.");
  }

  return parsed as Record<string, unknown>;
}

export function requestIp(server: Bun.Server<unknown>, req: Request): string {
  const address = server.requestIP(req);
  if (address?.address) return address.address;

  const forwarded = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
  return forwarded || "unknown";
}

export function isApiPath(pathname: string): boolean {
  return pathname === "/api" || pathname.startsWith("/api/");
}

export function isAllowedOrigin(config: ServerConfig, origin: string | null): origin is string {
  return origin !== null && config.corsOrigins.includes(origin);
}
