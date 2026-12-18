import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants,
  copyFileSync,
  mkdtempSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExecdErrorCode } from "@muzzle/protocol/execd";
import { RunnerError } from "./errors";
import {
  assertShimUsable,
  closePinnedBinary,
  O_CLOEXEC,
  O_PATH,
  openPinnedBinary,
  SHIM_FAILURE_PREFIX,
  shimArgv,
} from "./fdexec";
import { realShimAvailable, testShimPath } from "./test-shim";

/**
 * fd-exec mechanics: the pinned-descriptor checks, the fail-closed shim gate,
 * and the core TOCTOU proof — a file swapped between the pin/hash and the exec
 * still runs the ORIGINAL inode (no wrong binary runs), because the exec goes
 * through the descriptor, never the path.
 */

const dirs: string[] = [];
const openFds: number[] = [];

afterEach(() => {
  for (const fd of openFds.splice(0)) {
    try {
      closeSync(fd);
    } catch {
      // Already closed.
    }
  }
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-fdexec-"));
  dirs.push(dir);
  return dir;
}

function pin(path: string): number {
  const fd = openSync(path, O_PATH | constants.O_NOFOLLOW | O_CLOEXEC);
  openFds.push(fd);
  return fd;
}

function sha256Of(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function expectRunnerError(fn: () => unknown, code: ExecdErrorCode): RunnerError {
  try {
    fn();
  } catch (error) {
    if (!(error instanceof RunnerError)) throw error;
    expect(error.code).toBe(code);
    return error;
  }
  throw new Error(`expected a RunnerError with code ${code}`);
}

/** The first fixed-PATH candidate that resolves to a root-owned, non-writable file. */
function findRootBinary(candidates: string[]): string | null {
  for (const command of candidates) {
    const resolved = Bun.which(command, { PATH: "/usr/sbin:/usr/bin:/sbin:/bin" });
    if (resolved === null) continue;
    try {
      const real = realpathSync(resolved);
      const stats = statSync(real);
      if (stats.uid === 0 && (stats.mode & 0o022) === 0 && stats.isFile()) return real;
    } catch {
      // Try the next candidate.
    }
  }
  return null;
}

function existCompiler(): string | null {
  for (const cc of ["musl-gcc", "cc", "gcc"]) {
    const probe = Bun.spawnSync([cc, "--version"], {
      stdin: "ignore",
      stdout: "ignore",
      stderr: "ignore",
    });
    if (probe.exitCode === 0) return cc;
  }
  return null;
}

const rootBinary = findRootBinary(["echo", "true", "uname"]);
const testWithRootBinary = rootBinary === null ? test.skip : test;
const testWithRealShim = realShimAvailable() ? test : test.skip;

describe("openPinnedBinary", () => {
  test("a vanished path answers binary_not_found", () => {
    const error = expectRunnerError(
      () => openPinnedBinary(join(tempDir(), "nope")),
      "binary_not_found",
    );
    expect(error.message).toBe("`execPath` vanished.");
  });

  test("a user-owned file answers binary_unsafe (the fstat runs on the descriptor)", () => {
    const dir = tempDir();
    const file = join(dir, "user-binary");
    writeFileSync(file, "x");
    chmodSync(file, 0o755);
    const error = expectRunnerError(() => openPinnedBinary(file), "binary_unsafe");
    expect(error.message).toBe("`execPath` is no longer a safe binary.");
  });

  test("a group-writable file answers binary_unsafe", () => {
    const dir = tempDir();
    const file = join(dir, "writable-binary");
    writeFileSync(file, "x");
    chmodSync(file, 0o775);
    expectRunnerError(() => openPinnedBinary(file), "binary_unsafe");
  });

  test("a directory answers binary_unsafe", () => {
    expectRunnerError(() => openPinnedBinary(tempDir()), "binary_unsafe");
  });

  test("a final-component symlink answers binary_unsafe (O_NOFOLLOW keeps the link, S_ISREG fails)", () => {
    const dir = tempDir();
    const target = join(dir, "target");
    writeFileSync(target, "x");
    chmodSync(target, 0o755);
    const link = join(dir, "link");
    symlinkSync(target, link);
    // The descriptor refers to the link itself; the invariant check refuses it
    // instead of following it — fail-closed on a swapped final component.
    expectRunnerError(() => openPinnedBinary(link), "binary_unsafe");
  });

  testWithRootBinary("a root-owned binary pins: fstat facts and the magic-link hash path", () => {
    const pinned = openPinnedBinary(rootBinary as string);
    openFds.push(pinned.fd);
    try {
      expect(pinned.stats.isFile()).toBe(true);
      expect(pinned.stats.uid).toBe(0);
      expect(pinned.hashPath).toBe(`/proc/self/fd/${pinned.fd}`);
      // The magic link streams the same content the path does.
      expect(sha256Of(pinned.hashPath)).toBe(sha256Of(rootBinary as string));
    } finally {
      closePinnedBinary(pinned);
    }
  });
});

describe("the TOCTOU proof: a swap between pin/hash and exec runs the ORIGINAL inode", () => {
  test("swap after pin+hash: the shim execs the pinned descriptor, not the path", async () => {
    const dir = tempDir();
    const payload = join(dir, "payload");
    const swapped = join(dir, "swapped");
    // Script payloads need no compiler and still prove the pin: the kernel
    // reads the shebang from the pinned inode and the interpreter re-opens the
    // same magic link.
    writeFileSync(payload, "#!/bin/sh\necho VERSION-1-ORIGINAL\n");
    writeFileSync(swapped, "#!/bin/sh\necho VERSION-2-SWAPPED\n");
    chmodSync(payload, 0o755);
    chmodSync(swapped, 0o755);

    const fd = pin(payload);
    const hashBefore = sha256Of(`/proc/self/fd/${fd}`);
    expect(hashBefore).toBe(sha256Of(payload));

    // The swap: the path now points at different content.
    renameSync(payload, join(dir, "payload.orig"));
    copyFileSync(swapped, payload);
    expect(sha256Of(payload)).not.toBe(hashBefore);
    // ...but the pinned descriptor still reads (and execs) the original.
    expect(sha256Of(`/proc/self/fd/${fd}`)).toBe(hashBefore);

    const proc = Bun.spawn([testShimPath(), payload], {
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
      stdio: ["ignore", "pipe", "pipe", fd],
    } as Bun.Spawn.SpawnOptions<"ignore", "pipe", "pipe">);
    const out = (await new Response(proc.stdout).text()).trim();
    const err = (await new Response(proc.stderr).text()).trim();
    const code = await proc.exited;

    expect(code).toBe(0);
    expect(err).toBe("");
    // No wrong binary ran: the output is the ORIGINAL inode's, not the swap's.
    expect(out).toBe("VERSION-1-ORIGINAL");
  });
});

describe("assertShimUsable (fail-closed gate)", () => {
  test("a relative or dot-dot shim path is refused up front (the chain walk can never spin)", () => {
    // dirname() converges to "." for relative paths and never reaches "/":
    // pre-fix the ownership-enforced chain walk looped forever on these.
    // The refusal must be immediate, typed, and identical on both seams.
    for (const shimPath of ["relative/shim", "./shim", "shim", "/tmp/../etc/shim"]) {
      for (const enforceOwnership of [true, false]) {
        const error = expectRunnerError(
          () => assertShimUsable(shimPath, enforceOwnership),
          "exec_failed",
        );
        expect(error.details).toMatchObject({ reason: "shim_unsafe" });
        expect(error.message).toContain("absolute path");
      }
    }
  });

  test("a missing shim answers exec_failed / shim_missing with an actionable message", () => {
    const error = expectRunnerError(
      () => assertShimUsable(join(tempDir(), "no-shim"), true),
      "exec_failed",
    );
    expect(error.details).toMatchObject({ reason: "shim_missing" });
    expect(error.message).toContain("refusing to exec");
    expect(error.message).toContain("TOCTOU");
  });

  test("a non-executable file answers shim_unsafe", () => {
    const dir = tempDir();
    const file = join(dir, "shim");
    writeFileSync(file, "x");
    chmodSync(file, 0o644);
    const error = expectRunnerError(() => assertShimUsable(file, false), "exec_failed");
    expect(error.details).toMatchObject({ reason: "shim_unsafe" });
  });

  test("a directory answers shim_unsafe", () => {
    const error = expectRunnerError(() => assertShimUsable(tempDir(), false), "exec_failed");
    expect(error.details).toMatchObject({ reason: "shim_unsafe" });
  });

  test("a symlinked shim answers shim_unsafe (lstat refuses it, never follows)", () => {
    const dir = tempDir();
    const real = join(dir, "real-shim");
    writeFileSync(real, "x");
    chmodSync(real, 0o755);
    const link = join(dir, "shim-link");
    symlinkSync(real, link);
    // A followed link could be retargeted between the check and the exec;
    // the gate refuses the link itself instead.
    const error = expectRunnerError(() => assertShimUsable(link, false), "exec_failed");
    expect(error.details).toMatchObject({ reason: "shim_unsafe" });
    expect(error.message).toContain("not a regular file");
  });

  test("ownership is enforced in production and relaxable only for tests", () => {
    const shim = testShimPath(); // owned by the test user
    const enforced = expectRunnerError(() => assertShimUsable(shim, true), "exec_failed");
    expect(enforced.details).toMatchObject({ reason: "shim_unsafe" });
    expect(enforced.message).toContain("root-owned");
    // The test seam relaxes exactly this check, nothing else.
    expect(() => assertShimUsable(shim, false)).not.toThrow();
  });
});

describe("shimArgv", () => {
  test("the payload argv rides behind the shim, argv[0] = execPath", () => {
    expect(shimArgv("/shim", "/usr/bin/echo", ["hi", "there"])).toEqual([
      "/shim",
      "/usr/bin/echo",
      "hi",
      "there",
    ]);
    expect(shimArgv("/shim", "/usr/bin/echo", [])).toEqual(["/shim", "/usr/bin/echo"]);
  });
});

describe("the real C shim (skipped when no static compiler is available)", () => {
  testWithRealShim("--version prints the embedded version", () => {
    const proc = Bun.spawnSync([testShimPath(), "--version"], {
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(proc.exitCode).toBe(0);
    expect(proc.stdout.toString().trim()).toBe("0.0.0-test");
  });

  testWithRealShim("no payload argv exits 127 with the runner's failure marker", () => {
    const proc = Bun.spawnSync([testShimPath()], {
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(proc.exitCode).toBe(127);
    // The marker the runner keys on (fdexec.ts SHIM_FAILURE_PREFIX) must head
    // the shim's own failure output — the C and TS sides of the contract.
    expect(proc.stderr.toString().startsWith(SHIM_FAILURE_PREFIX)).toBe(true);
  });

  testWithRealShim("a bad fd exits 127 fail-closed instead of running anything", () => {
    // fd 3 closed: the shim must not fall back to a path exec.
    const proc = Bun.spawnSync([testShimPath(), "/bin/echo", "should-not-run"], {
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(proc.exitCode).toBe(127);
    expect(proc.stdout.toString()).toBe("");
    expect(proc.stderr.toString().startsWith(SHIM_FAILURE_PREFIX)).toBe(true);
    expect(proc.stderr.toString()).toContain("exec of /proc/self/fd/3 failed");
  });

  testWithRealShim(
    "the payload receives argv[0] = execPath, exactly like a direct spawn",
    async () => {
      // A compiled printer is the only payload that can observe its own argv[0]
      // (script payloads see the interpreter's rewrite). A compiler exists
      // whenever the real shim could be built.
      const cc = existCompiler();
      if (cc === null) return; // defensive: unreachable when the real shim built
      const dir = tempDir();
      const src = join(dir, "argv0.c");
      const bin = join(dir, "argv0");
      writeFileSync(
        src,
        '#include <stdio.h>\nint main(int c, char **v){printf("%s\\n", v[0]);return 0;}\n',
      );
      const built = Bun.spawnSync([cc, "-O2", "-o", bin, src], {
        stdin: "ignore",
        stdout: "ignore",
        stderr: "pipe",
      });
      expect(built.exitCode).toBe(0);

      const fd = pin(bin);
      const proc = Bun.spawn([testShimPath(), bin, "arg1"], {
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
        stdio: ["ignore", "pipe", "pipe", fd],
      } as Bun.Spawn.SpawnOptions<"ignore", "pipe", "pipe">);
      const out = (await new Response(proc.stdout).text()).trim();
      expect(await proc.exited).toBe(0);
      expect(out).toBe(bin);
    },
  );

  testWithRealShim(
    "an ELF payload starts with fd 3 closed (the shim marks the pin close-on-exec)",
    async () => {
      // The kernel resolves the /proc/self/fd/3 magic link (opens the exec
      // target) BEFORE it closes CLOEXEC descriptors during the exec, so the
      // pinned inode still runs while the payload inherits nothing.
      const cc = existCompiler();
      if (cc === null) return; // defensive: unreachable when the real shim built
      const dir = tempDir();
      const src = join(dir, "fdcheck.c");
      const bin = join(dir, "fdcheck");
      writeFileSync(
        src,
        "#include <fcntl.h>\n#include <stdio.h>\n#include <errno.h>\n" +
          'int main(void){if(fcntl(3,F_GETFD)==-1&&errno==EBADF){printf("FD3-CLOSED\\n");return 0;}' +
          'printf("FD3-OPEN\\n");return 1;}\n',
      );
      const built = Bun.spawnSync([cc, "-O2", "-o", bin, src], {
        stdin: "ignore",
        stdout: "ignore",
        stderr: "pipe",
      });
      expect(built.exitCode).toBe(0);

      const fd = pin(bin);
      const proc = Bun.spawn([testShimPath(), bin], {
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
        stdio: ["ignore", "pipe", "pipe", fd],
      } as Bun.Spawn.SpawnOptions<"ignore", "pipe", "pipe">);
      const out = (await new Response(proc.stdout).text()).trim();
      expect(await proc.exited).toBe(0);
      expect(out).toBe("FD3-CLOSED");
    },
  );

  testWithRealShim(
    "a shebang payload still runs (the interpreter re-opens the magic link, so fd 3 stays open for scripts)",
    async () => {
      // Measured on kernel 7.0.0-48: the kernel hands the interpreter the
      // exec path string ("/proc/self/fd/3"), which it re-opens — with fd 3
      // closed every script payload dies. The shim therefore marks the pin
      // close-on-exec only for ELF payloads; this test pins that constraint.
      const dir = tempDir();
      const script = join(dir, "script-payload");
      writeFileSync(script, "#!/bin/sh\necho SCRIPT-RAN\n");
      chmodSync(script, 0o755);

      const fd = pin(script);
      const proc = Bun.spawn([testShimPath(), script], {
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
        stdio: ["ignore", "pipe", "pipe", fd],
      } as Bun.Spawn.SpawnOptions<"ignore", "pipe", "pipe">);
      const out = (await new Response(proc.stdout).text()).trim();
      const err = (await new Response(proc.stderr).text()).trim();
      expect(await proc.exited).toBe(0);
      expect(err).toBe("");
      expect(out).toBe("SCRIPT-RAN");
    },
  );
});
