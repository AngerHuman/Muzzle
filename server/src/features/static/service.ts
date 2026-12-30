import { realpathSync, statSync } from "node:fs";
import { join, resolve, sep } from "node:path";

export interface StaticFile {
  path: string;
  contentType: string;
  cacheControl: string;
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

type ContainedResolution =
  | { kind: "file"; path: string }
  | { kind: "missing" }
  | { kind: "escape" };

/**
 * Resolves one candidate through the filesystem and checks REALPATH
 * containment against the real static root. The lexical check in
 * resolveStaticFile stops `..` and absolute-path tricks, but a symlink
 * inside the static dir can still point outside it — only the real path
 * proves where the bytes actually live.
 *
 * - "file": exists, is a regular file and its real path is inside the root.
 * - "missing": does not exist (or is not a regular file) — the SPA fallback
 *   may answer instead.
 * - "escape": exists but its real path leaves the root — refused outright,
 *   never served and never answered with the SPA fallback.
 */
function resolveContained(realRoot: string, path: string): ContainedResolution {
  let real: string;
  try {
    real = realpathSync(path);
  } catch {
    return { kind: "missing" };
  }
  if (real !== realRoot && !real.startsWith(`${realRoot}${sep}`)) {
    return { kind: "escape" };
  }
  try {
    if (!statSync(real).isFile()) return { kind: "missing" };
  } catch {
    return { kind: "missing" };
  }
  return { kind: "file", path: real };
}

/**
 * Resolves a static file, falling back to index.html for client-side routes.
 * Returns undefined when the directory or index file does not exist, and
 * also when the requested path resolves (through symlinks) outside the
 * static directory.
 */
export function resolveStaticFile(staticDir: string, pathname: string): StaticFile | undefined {
  const root = resolve(staticDir);
  const segments = safeSegments(pathname);
  if (!segments) return undefined;

  let realRoot: string;
  try {
    realRoot = realpathSync(root);
  } catch {
    return undefined;
  }

  const index = join(root, "index.html");
  const candidate = segments.length === 0 ? index : join(root, ...segments);
  const normalized = resolve(candidate);

  if (normalized !== root && !normalized.startsWith(`${root}${sep}`)) return undefined;

  const served = resolveContained(realRoot, normalized);
  if (served.kind === "escape") return undefined;
  if (served.kind === "file") {
    // The no-cache marker follows the REAL index file: a symlink that
    // points at index.html serves the same bytes under the same policy.
    let realIndex: string | undefined;
    try {
      realIndex = realpathSync(index);
    } catch {
      realIndex = undefined;
    }
    const isIndex = served.path === realIndex;
    return {
      path: served.path,
      contentType: contentTypeFor(served.path),
      cacheControl: isIndex ? "no-cache" : "public, max-age=3600",
    };
  }

  const indexFile = resolveContained(realRoot, index);
  if (indexFile.kind === "file") {
    return {
      path: indexFile.path,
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
