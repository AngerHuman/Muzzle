import { statSync } from "node:fs";
import { join, resolve, sep } from "node:path";

export interface StaticFile {
  path: string;
  contentType: string;
  cacheControl: string;
}

function isFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

function safeSegments(pathname: string): string[] | undefined {
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return undefined;
  }

  if (decoded.includes("\0")) return undefined;

  const segments = decoded.split("/").filter(Boolean);
  if (segments.some((segment) => segment === "." || segment === "..")) return undefined;
  return segments;
}

/**
 * Resolves a static file, falling back to index.html for client-side routes.
 * Returns undefined when the directory or index file does not exist.
 */
export function resolveStaticFile(staticDir: string, pathname: string): StaticFile | undefined {
  const root = resolve(staticDir);
  const segments = safeSegments(pathname);
  if (!segments) return undefined;

  const index = join(root, "index.html");
  const candidate = segments.length === 0 ? index : join(root, ...segments);
  const normalized = resolve(candidate);

  if (normalized !== root && !normalized.startsWith(`${root}${sep}`)) return undefined;

  if (isFile(normalized)) {
    const isIndex = normalized === index;
    return {
      path: normalized,
      contentType: contentTypeFor(normalized),
      cacheControl: isIndex ? "no-cache" : "public, max-age=3600",
    };
  }

  if (isFile(index)) {
    return {
      path: index,
      contentType: "text/html; charset=utf-8",
      cacheControl: "no-cache",
    };
  }

  return undefined;
}

function contentTypeFor(path: string): string {
  const file = Bun.file(path);
  return file.type || "application/octet-stream";
}
