/**
 * 0.10.5 T12b regression tests: static file realpath containment.
 *
 * The lexical containment in resolveStaticFile stops `..` and absolute-path
 * tricks, but a symlink INSIDE the static dir could point outside it and
 * serve arbitrary files (e.g. /etc/passwd) — the realpath check must refuse
 * that. Covered here both at the unit level (resolveStaticFile directly)
 * and end to end over HTTP (a live server whose static dir carries an
 * escaping symlink).
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolveStaticFile } from "../src/features/static/service";
import { makeTestServer } from "./helpers";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** A temp static dir with an index.html, one real asset and one outside file. */
function makeStaticDir(): { root: string; outside: string } {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-static-symlink-"));
  dirs.push(dir);
  const root = join(dir, "static");
  mkdirSync(join(root, "assets"), { recursive: true });
  writeFileSync(join(root, "index.html"), "<html>SPA-INDEX</html>");
  writeFileSync(join(root, "assets", "app.js"), "console.log('spa');");
  const outside = join(dir, "outside-secret.txt");
  writeFileSync(outside, "TOP-SECRET-OUTSIDE-STATIC");
  return { root, outside };
}

describe("resolveStaticFile realpath containment", () => {
  test("a symlink inside the static dir pointing outside is refused", () => {
    const { root, outside } = makeStaticDir();
    symlinkSync(outside, join(root, "leak.txt"));

    expect(resolveStaticFile(root, "/leak.txt")).toBeUndefined();
  });

  test("a symlinked directory inside the static dir pointing outside is refused", () => {
    const { root } = makeStaticDir();
    const outsideDir = join(root, "..", "outside-dir");
    mkdirSync(outsideDir, { recursive: true });
    writeFileSync(join(outsideDir, "deep.txt"), "TOP-SECRET-OUTSIDE-STATIC");
    symlinkSync(outsideDir, join(root, "linked"));

    expect(resolveStaticFile(root, "/linked/deep.txt")).toBeUndefined();
  });

  test("a symlink that stays INSIDE the static dir is still served", () => {
    const { root } = makeStaticDir();
    symlinkSync(join(root, "assets", "app.js"), join(root, "alias.js"));

    const file = resolveStaticFile(root, "/alias.js");
    expect(file).toBeDefined();
    expect(file?.path).toBe(join(root, "assets", "app.js"));
  });

  test("real files, the SPA fallback and traversal rejection are unchanged", () => {
    const { root } = makeStaticDir();

    const asset = resolveStaticFile(root, "/assets/app.js");
    expect(asset?.path).toBe(join(root, "assets", "app.js"));
    expect(asset?.cacheControl).toBe("public, max-age=3600");

    const index = resolveStaticFile(root, "/");
    expect(index?.path).toBe(join(root, "index.html"));
    expect(index?.cacheControl).toBe("no-cache");

    // Unknown path -> SPA fallback.
    expect(resolveStaticFile(root, "/some/deep/route")?.path).toBe(join(root, "index.html"));

    // Traversal still refused.
    expect(resolveStaticFile(root, "/..%2f..%2fetc%2fpasswd")).toBeUndefined();

    // A missing static dir still resolves to nothing.
    expect(resolveStaticFile(join(root, "does-not-exist"), "/")).toBeUndefined();
  });
});

describe("static symlink escape over HTTP", () => {
  test("the server answers 404 for an escaping symlink and keeps serving the SPA", async () => {
    const ctx = await makeTestServer({});
    try {
      const outside = join(ctx.dir, "outside-secret.txt");
      writeFileSync(outside, "TOP-SECRET-OUTSIDE-STATIC");
      symlinkSync(outside, join(ctx.staticDir, "leak.txt"));

      const leak = await fetch(`${ctx.baseUrl}/leak.txt`);
      expect(leak.status).toBe(404);
      expect(await leak.text()).not.toContain("TOP-SECRET-OUTSIDE-STATIC");

      // The escape attempt must not fall back to the SPA either.
      expect(leak.headers.get("content-type")).toContain("application/json");

      // Normal service is unaffected.
      const root = await fetch(`${ctx.baseUrl}/`);
      expect(root.status).toBe(200);
      expect(await root.text()).toContain("SPA-INDEX");

      const asset = await fetch(`${ctx.baseUrl}/assets/app.js`);
      expect(asset.status).toBe(200);
      expect(await asset.text()).toContain("console.log");
    } finally {
      await ctx.cleanup();
    }
  });
});
