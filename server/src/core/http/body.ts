import { HttpError } from "../errors";
import { isRecord } from "../validation";

const MAX_BODY_BYTES = 1_000_000;

export interface ReadJsonObjectOptions {
  /**
   * An empty or whitespace-only body reads as `{}` instead of the 400 an
   * absent body normally answers — the shape of a mutation whose whole body
   * is optional (the sudo revoke's bare "revoke now").
   */
  allowEmpty?: boolean;
}

/**
 * Parses one JSON-object request body. The `content-length` header is the
 * cheap precheck; the stream itself is read chunk by chunk against the same
 * `MAX_BODY_BYTES` cap, so a body sent without (or lying about) its length is
 * cut off the moment it overshoots — the reader is cancelled and the answer is
 * 413 before the rest of the body is buffered. A null body (or an empty one)
 * is 400 unless `allowEmpty` is set, in which case it reads as `{}`.
 */
export async function readJsonObject(
  req: Request,
  options: ReadJsonObjectOptions = {},
): Promise<Record<string, unknown>> {
  const contentLength = Number(req.headers.get("content-length") ?? "0");
  if (contentLength > MAX_BODY_BYTES) {
    throw new HttpError(413, "Request body is too large.");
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
        if (received > MAX_BODY_BYTES) {
          await reader.cancel();
          throw new HttpError(413, "Request body is too large.");
        }
        text += decoder.decode(value, { stream: true });
      }
      text += decoder.decode();
    } catch (error) {
      // The 413 above rides the same catch: only a genuine stream failure
      // degrades to the 400 an unparseable body answers.
      if (error instanceof HttpError) throw error;
      throw new HttpError(400, "Expected a JSON request body.");
    }
  }

  if (text.trim() === "") {
    if (options.allowEmpty === true) return {};
    throw new HttpError(400, "Expected a JSON request body.");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new HttpError(400, "Expected a JSON request body.");
  }

  if (!isRecord(parsed)) {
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
