import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * build.sh shim-arch rules: aliases normalize, unknown architectures fail
 * loudly BEFORE compiling (the ELF e_machine check must never be silently
 * skipped), and a verified shim lands in the output directory. The daemon
 * half is skipped (BUILD_DAEMON=0) so no bun compile is needed; the shim half
 * needs a static C compiler, which the build-dependent tests probe for and
 * skip without.
 */

const BUILD_SH = join(import.meta.dir, "..", "build.sh");
/** The execd's own SemVer, read from the source of truth — never hardcoded. */
const FILE_VERSION = readFileSync(join(import.meta.dir, "..", "version.txt"), "utf8").trim();
const HOST_ARCH = process.arch === "arm64" ? "aarch64" : "x86_64";
const HOST_MACHINE = HOST_ARCH === "aarch64" ? 183 : 62;

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-build-test-"));
  dirs.push(dir);
  return dir;
}

function runBuild(env: Record<string, string>) {
  return Bun.spawnSync(["sh", BUILD_SH], {
    env: { ...process.env, ...env },
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });
}

/** True when some compiler can produce a static binary on this host. */
function staticCcAvailable(): boolean {
  const dir = tempDir();
  const src = join(dir, "probe.c");
  writeFileSync(src, "int main(void){return 0;}\n");
  for (const cc of ["musl-gcc", "cc", "gcc"]) {
    const probe = Bun.spawnSync([cc, "--version"], {
      stdin: "ignore",
      stdout: "ignore",
      stderr: "ignore",
    });
    if (probe.exitCode !== 0) continue;
    const built = Bun.spawnSync([cc, "-static", "-o", join(dir, "probe"), src], {
      stdin: "ignore",
      stdout: "ignore",
      stderr: "ignore",
    });
    if (built.exitCode === 0) return true;
  }
  return false;
}

const testWithStaticCc = staticCcAvailable() ? test : test.skip;

describe("build.sh shim architecture rules", () => {
  test("an unknown SHIM_ARCH fails loudly before compiling (no silent skip)", () => {
    const dir = tempDir();
    const out = join(dir, "muzzle-execd-shim");
    const result = runBuild({ BUILD_DAEMON: "0", SHIM_ARCH: "bogus-arch", SHIM_OUTFILE: out });
    expect(result.exitCode).not.toBe(0);
    expect(result.stderr.toString()).toContain("unknown shim architecture 'bogus-arch'");
    // Fail-closed: nothing was produced, not even an unverified artifact.
    expect(existsSync(out)).toBe(false);
  });

  testWithStaticCc("the host-arch alias normalizes and builds a verified shim", () => {
    // amd64 on x86_64, arm64 on aarch64: the alias must normalize to the
    // host arch (no cross compiler needed) and the ELF check must pass.
    const alias = HOST_ARCH === "aarch64" ? "arm64" : "amd64";
    const dir = tempDir();
    const out = join(dir, "shim-out", "muzzle-execd-shim");
    const result = runBuild({ BUILD_DAEMON: "0", SHIM_ARCH: alias, SHIM_OUTFILE: out });
    expect(result.exitCode).toBe(0);
    expect(result.stderr.toString()).toContain(HOST_ARCH);
    expect(existsSync(out)).toBe(true);
    // The ELF e_machine of the produced artifact matches the expected arch.
    expect(readFileSync(out).readUInt16LE(18)).toBe(HOST_MACHINE);
    const version = Bun.spawnSync([out, "--version"], {
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(version.exitCode).toBe(0);
    expect(version.stdout.toString()).toBe(`${FILE_VERSION}\n`);
  });

  test("the compiled daemon embeds version.txt as its --version", () => {
    // Regression guard for the --env inlining: an exact-key --env (without
    // the `*` prefix bun requires) fails the build, and a missing inline
    // makes the binary report "unknown" — both stay caught here. BUN_BIN is
    // pinned to the bun running the tests so PATH cannot break the build.
    const dir = tempDir();
    const out = join(dir, "muzzle-execd");
    const result = runBuild({ BUILD_SHIM: "0", OUTFILE: out, BUN_BIN: process.execPath });
    expect(result.exitCode).toBe(0);
    expect(existsSync(out)).toBe(true);
    const version = Bun.spawnSync([out, "--version"], {
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(version.exitCode).toBe(0);
    expect(version.stdout.toString()).toBe(`${FILE_VERSION}\n`);
  });

  test("a foreign-arch alias normalizes and then demands a cross compiler", () => {
    // On x86_64, SHIM_ARCH=arm64 must normalize to aarch64 (not be rejected
    // as unknown) and then fail loudly for want of SHIM_CC — proving the
    // alias mapping and the fail-closed cross rule both fire.
    if (HOST_ARCH !== "x86_64") return;
    const dir = tempDir();
    const out = join(dir, "muzzle-execd-shim");
    const result = runBuild({ BUILD_DAEMON: "0", SHIM_ARCH: "arm64", SHIM_OUTFILE: out });
    expect(result.exitCode).not.toBe(0);
    const stderr = result.stderr.toString();
    expect(stderr).not.toContain("unknown shim architecture");
    expect(stderr).toContain("aarch64");
    expect(stderr).toContain("SHIM_CC");
    expect(existsSync(out)).toBe(false);
  });
});
