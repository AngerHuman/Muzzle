import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  assertDownloadDestAllowed,
  DEFAULT_DOWNLOAD_ROOT_DIRNAME,
  type DownloadRootOptions,
  downloadRootFromEnv,
  isConfinedDownloadDestShape,
  writeDownloadFile,
} from "./download-root";

/**
 * 0.10.4 T26a regression tests — browser_download_save confinement to the
 * safe download root. Every test passes explicit DownloadRootOptions (no
 * process.env mutation), so the suites stay hermetic.
 */

const cleanups: string[] = [];

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-download-root-test-"));
  cleanups.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of cleanups.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function options(root: string, forbidden: string[] = []): DownloadRootOptions {
  return { root, forbidden };
}

const BYTES = Buffer.from("downloaded-bytes");

describe("writeDownloadFile confinement (0.10.4 T26a)", () => {
  test("writes inside the root and returns the normalized path", () => {
    const root = tempDir();
    mkdirSync(join(root, "nested"));
    const dest = join(root, "nested", "report.pdf");
    const written = writeDownloadFile(dest, BYTES, false, options(root));
    expect(written).toBe(dest);
    expect(readFileSync(dest)).toEqual(BYTES);
    expect(lstatSync(dest).mode & 0o777).toBe(0o600);
    // No temp file is left behind.
    expect(readdirSync(join(root, "nested"))).toEqual(["report.pdf"]);
  });

  test("creates a missing root on demand (recursive, 0700)", () => {
    const base = tempDir();
    const root = join(base, "fresh", "downloads");
    const dest = join(root, "file.bin");
    writeDownloadFile(dest, BYTES, false, options(root));
    expect(readFileSync(dest)).toEqual(BYTES);
    expect(lstatSync(root).mode & 0o777).toBe(0o700);
  });

  test("refuses a destination outside the root", () => {
    const root = tempDir();
    const outside = tempDir();
    for (const dest of [join(outside, "evil.txt"), join(root, "..", "evil.txt")]) {
      expect(() => writeDownloadFile(dest, BYTES, false, options(root))).toThrow(
        "download_save_refused",
      );
      expect(() => writeDownloadFile(dest, BYTES, false, options(root))).toThrow(
        "outside the download root",
      );
    }
    expect(existsSync(join(outside, "evil.txt"))).toBe(false);
  });

  test("refuses dotfile destinations (.bashrc, .ssh/authorized_keys, nested dotdirs)", () => {
    const root = tempDir();
    mkdirSync(join(root, ".ssh"));
    mkdirSync(join(root, "sub", ".hidden"), { recursive: true });
    for (const dest of [
      join(root, ".bashrc"),
      join(root, ".ssh", "authorized_keys"),
      join(root, "sub", ".hidden", "x"),
      join(root, "sub", ".env"),
    ]) {
      expect(() => writeDownloadFile(dest, BYTES, false, options(root))).toThrow(
        "download_save_refused",
      );
    }
    expect(existsSync(join(root, ".bashrc"))).toBe(false);
    expect(existsSync(join(root, ".ssh", "authorized_keys"))).toBe(false);
  });

  test("refuses muzzle-internal basenames (muzzle-mcp, muzzle-mcp.prev, activate.json)", () => {
    const root = tempDir();
    mkdirSync(join(root, "sub"));
    for (const dest of [
      join(root, "muzzle-mcp"),
      join(root, "muzzle-mcp.prev"),
      join(root, "activate.json"),
      join(root, "sub", "muzzle-mcp"),
      join(root, "sub", "activate.json"),
    ]) {
      expect(() => writeDownloadFile(dest, BYTES, false, options(root))).toThrow(
        "download_save_refused",
      );
      expect(() => writeDownloadFile(dest, BYTES, true, options(root))).toThrow(
        "download_save_refused",
      );
    }
  });

  test("refuses an intermediate symlink that escapes the root", () => {
    const root = tempDir();
    const outside = tempDir();
    symlinkSync(outside, join(root, "link"));
    const dest = join(root, "link", "evil.txt");
    expect(() => writeDownloadFile(dest, BYTES, false, options(root))).toThrow(
      "download_save_refused",
    );
    expect(() => writeDownloadFile(dest, BYTES, false, options(root))).toThrow(
      "resolves outside the download root",
    );
    expect(existsSync(join(outside, "evil.txt"))).toBe(false);
  });

  test("allows an intermediate symlink that stays inside the root", () => {
    const root = tempDir();
    mkdirSync(join(root, "real"));
    symlinkSync(join(root, "real"), join(root, "alias"));
    const dest = join(root, "alias", "ok.txt");
    writeDownloadFile(dest, BYTES, false, options(root));
    expect(readFileSync(join(root, "real", "ok.txt"))).toEqual(BYTES);
  });

  test("refuses a root that is itself a symlink into a forbidden zone", () => {
    const base = tempDir();
    const zone = join(base, "zone");
    mkdirSync(zone);
    const rootLink = join(base, "rootlink");
    symlinkSync(zone, rootLink);
    const dest = join(rootLink, "evil.txt");
    expect(() => writeDownloadFile(dest, BYTES, false, options(rootLink, [zone]))).toThrow(
      "download_save_refused",
    );
    expect(existsSync(join(zone, "evil.txt"))).toBe(false);
  });

  test("refuses a destination inside a forbidden zone even when the root is its parent", () => {
    const root = tempDir();
    const zone = join(root, "data");
    mkdirSync(zone);
    const dest = join(zone, "evil.txt");
    expect(() => writeDownloadFile(dest, BYTES, false, options(root, [zone]))).toThrow(
      "download_save_refused",
    );
    expect(() => writeDownloadFile(dest, BYTES, false, options(root, [zone]))).toThrow(
      "forbidden muzzle data tree",
    );
    expect(existsSync(dest)).toBe(false);
  });

  test("refuses a root that lives inside a forbidden zone", () => {
    const base = tempDir();
    const zone = join(base, "data");
    const root = join(zone, "dl");
    mkdirSync(root, { recursive: true });
    expect(() =>
      writeDownloadFile(join(root, "x.txt"), BYTES, false, options(root, [zone])),
    ).toThrow("download_save_refused");
  });

  test("refuses a symbolic-link destination, even with overwrite", () => {
    const root = tempDir();
    const target = join(root, "target.txt");
    writeFileSync(target, "original");
    const link = join(root, "link.txt");
    symlinkSync(target, link);
    expect(() => writeDownloadFile(link, BYTES, false, options(root))).toThrow(
      "is a symbolic link",
    );
    expect(() => writeDownloadFile(link, BYTES, true, options(root))).toThrow("is a symbolic link");
    expect(readFileSync(target, "utf8")).toBe("original");
  });

  test("refuses an existing file without overwrite and replaces it with overwrite", () => {
    const root = tempDir();
    const dest = join(root, "report.pdf");
    writeFileSync(dest, "old");
    expect(() => writeDownloadFile(dest, BYTES, false, options(root))).toThrow("download_exists");
    expect(readFileSync(dest, "utf8")).toBe("old");
    writeDownloadFile(dest, BYTES, true, options(root));
    expect(readFileSync(dest)).toEqual(BYTES);
  });

  test("refuses an executable destination even with overwrite (never strips +x)", () => {
    const root = tempDir();
    const dest = join(root, "tool.sh");
    writeFileSync(dest, "#!/bin/sh\n");
    chmodSync(dest, 0o755);
    expect(() => writeDownloadFile(dest, BYTES, true, options(root))).toThrow(
      "download_save_refused",
    );
    expect(() => writeDownloadFile(dest, BYTES, true, options(root))).toThrow("executable");
    expect(lstatSync(dest).mode & 0o111).toBe(0o111);
    expect(readFileSync(dest, "utf8")).toBe("#!/bin/sh\n");
  });

  test("refuses a destination whose directory does not exist", () => {
    const root = tempDir();
    const dest = join(root, "missing", "deep", "file.txt");
    expect(() => writeDownloadFile(dest, BYTES, false, options(root))).toThrow(
      "download_save_refused",
    );
    expect(() => writeDownloadFile(dest, BYTES, false, options(root))).toThrow("does not exist");
  });
});

describe("assertDownloadDestAllowed (lexical confinement)", () => {
  test("accepts a path strictly inside the root", () => {
    const root = tempDir();
    expect(() => assertDownloadDestAllowed(join(root, "a", "b.txt"), options(root))).not.toThrow();
  });

  test("refuses the root itself and sibling prefixes (root vs root-other)", () => {
    const root = tempDir();
    expect(() => assertDownloadDestAllowed(root, options(root))).toThrow("download_save_refused");
    expect(() => assertDownloadDestAllowed(`${root}-other/x.txt`, options(root))).toThrow(
      "download_save_refused",
    );
  });
});

describe("isConfinedDownloadDestShape", () => {
  test("accepts plain absolute paths", () => {
    for (const path of ["/tmp/x/report.pdf", "/a/b/c.txt", "/report.pdf"]) {
      expect(isConfinedDownloadDestShape(path)).toBe(true);
    }
  });

  test("rejects dotfile components and muzzle-internal basenames", () => {
    for (const path of [
      "/home/u/.bashrc",
      "/home/u/.ssh/authorized_keys",
      "/tmp/.hidden/x",
      "/tmp/muzzle-mcp",
      "/tmp/activate.json",
      "/tmp/muzzle-mcp.prev",
      "/tmp/sub/muzzle-mcp",
    ]) {
      expect(isConfinedDownloadDestShape(path)).toBe(false);
    }
  });

  test("is total on non-string input", () => {
    expect(isConfinedDownloadDestShape(42)).toBe(false);
    expect(isConfinedDownloadDestShape(undefined)).toBe(false);
    expect(isConfinedDownloadDestShape(null)).toBe(false);
  });
});

describe("downloadRootFromEnv", () => {
  test("defaults to the workspace-scoped subdir when MUZZLE_DOWNLOAD_DIR is unset", () => {
    const resolved = downloadRootFromEnv({});
    expect(resolved.root).toBe(join(process.cwd(), DEFAULT_DOWNLOAD_ROOT_DIRNAME));
  });

  test("honors MUZZLE_DOWNLOAD_DIR and treats blank as unset", () => {
    expect(downloadRootFromEnv({ MUZZLE_DOWNLOAD_DIR: "/srv/downloads" }).root).toBe(
      "/srv/downloads",
    );
    expect(downloadRootFromEnv({ MUZZLE_DOWNLOAD_DIR: "  " }).root).toBe(
      join(process.cwd(), DEFAULT_DOWNLOAD_ROOT_DIRNAME),
    );
  });

  test("fails closed on a malformed MUZZLE_DOWNLOAD_DIR", () => {
    for (const value of ["relative/path", "/tmp/../etc", "/tmp/a\u0000b"]) {
      expect(() => downloadRootFromEnv({ MUZZLE_DOWNLOAD_DIR: value })).toThrow(
        "MUZZLE_DOWNLOAD_DIR",
      );
    }
  });

  test("forbids MUZZLE_DATA_DIR, MUZZLE_RUNTIME_DIR and the muzzle data tree", () => {
    const home = tempDir();
    const resolved = downloadRootFromEnv({
      HOME: home,
      MUZZLE_DATA_DIR: "/var/lib/muzzle",
      MUZZLE_RUNTIME_DIR: "/run/muzzle",
      MUZZLE_DOWNLOAD_DIR: "/srv/downloads",
    });
    expect(resolved.root).toBe("/srv/downloads");
    expect(resolved.forbidden).toContain("/var/lib/muzzle");
    expect(resolved.forbidden).toContain("/run/muzzle");
    expect(resolved.forbidden).toContain(join(home, ".local", "share", "muzzle"));
  });

  test("honors XDG_DATA_HOME for the muzzle data tree", () => {
    const resolved = downloadRootFromEnv({ XDG_DATA_HOME: "/xdg" });
    expect(resolved.forbidden).toContain(join("/xdg", "muzzle"));
  });

  test("a root inside a forbidden zone is refused by assertDownloadDestAllowed", () => {
    const home = tempDir();
    const resolved = downloadRootFromEnv({
      HOME: home,
      MUZZLE_DOWNLOAD_DIR: join(home, ".local", "share", "muzzle", "dl"),
    });
    expect(() => assertDownloadDestAllowed(join(resolved.root, "x.txt"), resolved)).toThrow(
      "download_save_refused",
    );
  });
});
