import type { ServerConfig } from "../../core/config";
import { errorJson } from "../../core/http/response";
import { resolveStaticFile } from "./service";

export function handleStaticRequest(req: Request, url: URL, config: ServerConfig): Response {
  if (req.method !== "GET" && req.method !== "HEAD") {
    return errorJson("Method not allowed.", 405, { allow: "GET, HEAD" });
  }

  const file = resolveStaticFile(config.staticDir, url.pathname);
  if (!file) return errorJson("Not found.", 404);

  const body = Bun.file(file.path);
  const headers = new Headers({
    "content-type": file.contentType,
    "content-length": String(body.size),
    "cache-control": file.cacheControl,
  });

  if (req.method === "HEAD") return new Response(null, { status: 200, headers });
  return new Response(body, { headers });
}
