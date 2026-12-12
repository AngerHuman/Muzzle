#!/usr/bin/env bun
/**
 * Phase 2 spike: can the executor close the TOCTOU window between "hash the
 * binary" and "exec the binary"?
 *
 * v1 ships `execve(path)` after a `realpath` + `lstat` + streaming sha256
 * check (Phase 2 §0.4): between the hash and the kernel's path resolution an
 * attacker with write access to the directory could swap the file. `fexecve`
 * (glibc: `/proc/self/fd/N`) or `execveat(fd, "", AT_EMPTY_PATH)` would pin
 * the inode instead.
 *
 * This script answers three empirical questions on the host it runs on:
 *   A. Does Bun.spawn inherit a non-CLOEXEC fd opened by the parent?
 *   B. Does `/proc/self/fd/N` (the portable fexecve emulation) exec the fd?
 *   C. Does a ~40-line C shim with `execveat(fd, "", AT_EMPTY_PATH)` work?
 *
 * It writes one JSON object per probe to stdout and never touches the repo.
 */

import { closeSync, mkdtempSync, openSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// realpath first: /bin is a symlink on merged-/usr hosts and O_NOFOLLOW would
// (correctly) refuse to open it. `dash` is a single-link binary that prints,
// unlike the host's uutils multicall (whose argv[0] dispatch is a red herring
// for this probe).
const TARGET = realpathSync("/bin/sh");
const MARKER = "execd-spike-ok";
const MARKER_ARGS = ["-c", `echo ${MARKER}`];
interface ProbeResult {
  probe: string;
  ok: boolean;
  exitCode?: number | null;
  stdout?: string;
  stderr?: string;
  error?: string;
  note?: string;
}

function report(result: ProbeResult): void {
  process.stdout.write(`${JSON.stringify(result)}\n`);
}

/** Runs one command through Bun and collects stdout for the marker. */
async function run(argv: string[], extra: Record<string, unknown> = {}): Promise<ProbeResult> {
  try {
    const proc = Bun.spawn(argv, {
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
      ...extra,
    });
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);
    return {
      probe: argv[0] ?? "",
      ok: stdout.includes(MARKER),
      exitCode,
      stdout: stdout.trim(),
      stderr: stderr.trim(),
    };
  } catch (error) {
    return {
      probe: argv[0] ?? "",
      ok: false,
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

/** `fcntl(F_GETFD)`/`F_SETFD` over bun:ffi — Node has no fd-flag API. */
function fdFlags(fd: number, set?: number): number {
  const { dlopen, FFIType } = require("bun:ffi") as typeof import("bun:ffi");
  const lib = dlopen("libc.so.6", {
    fcntl: { args: [FFIType.i32, FFIType.i32, FFIType.i32], returns: FFIType.i32 },
  });
  return set === undefined
    ? lib.symbols.fcntl(fd, 1 /* F_GETFD */, 0)
    : lib.symbols.fcntl(fd, 2 /* F_SETFD */, set);
}

const O_RDONLY = 0;
const O_NOFOLLOW = 0o400000; // 0x20000
const O_PATH = 0o10000000; // 0x200000
const FD_CLOEXEC = 1;

async function main(): Promise<void> {
  const cwd = process.cwd();
  const work = mkdtempSync(join(tmpdir(), "muzzle-fexecve-spike-"));

  try {
    // --- A: plain fd inheritance through Bun.spawn -------------------------------
    {
      const fd = openSync(TARGET, O_RDONLY | O_NOFOLLOW);
      const before = fdFlags(fd);
      fdFlags(fd, before & ~FD_CLOEXEC);
      const inherited = await run([`/proc/self/fd/${fd}`, ...MARKER_ARGS]);
      report({
        probe: "A: /proc/self/fd with inherited O_RDONLY fd",
        ok: inherited.ok,
        exitCode: inherited.exitCode,
        stdout: inherited.stdout,
        error: inherited.error,
        note: `cloexec_before=${Boolean(before & FD_CLOEXEC)} path=${TARGET}`,
      });
      closeSync(fd);
    }

    // --- B: O_PATH fd through /proc/self/fd --------------------------------------
    {
      let result: ProbeResult;
      try {
        const fd = openSync(TARGET, O_PATH | O_NOFOLLOW);
        const flag = fdFlags(fd);
        fdFlags(fd, flag & ~FD_CLOEXEC);
        const inherited = await run([`/proc/self/fd/${fd}`, ...MARKER_ARGS]);
        result = {
          probe: "B: /proc/self/fd with O_PATH fd",
          ok: inherited.ok,
          exitCode: inherited.exitCode,
          stdout: inherited.stdout,
          error: inherited.error,
          note: `fd=${fd}`,
        };
        closeSync(fd);
      } catch (error) {
        result = {
          probe: "B: /proc/self/fd with O_PATH fd",
          ok: false,
          error: error instanceof Error ? error.message : String(error),
        };
      }
      report(result);
    }

    // --- C: execveat(fd, "", AT_EMPTY_PATH) via a tiny C shim --------------------
    {
      const shimSource = join(work, "execveat-shim.c");
      const shimBinary = join(work, "execveat-shim");
      writeFileSync(
        shimSource,
        `#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
int main(int argc, char **argv) {
  if (argc < 3) { fprintf(stderr, "usage: shim <path> <argv0> [args...]\\n"); return 64; }
  int fd = open(argv[1], O_PATH | O_NOFOLLOW);
  if (fd < 0) { perror("open"); return 65; }
  char **child = &argv[2];
  int rc = execveat(fd, "", child, environ, AT_EMPTY_PATH);
  perror("execveat");
  return rc < 0 ? 66 : 0;
}
`,
      );
      const compile = Bun.spawnSync(["cc", "-O2", "-o", shimBinary, shimSource]);
      if (compile.exitCode !== 0) {
        report({
          probe: "C: execveat AT_EMPTY_PATH",
          ok: false,
          error: compile.stderr.toString().trim() || "cc failed",
        });
      } else {
        const viaShim = await run([shimBinary, TARGET, TARGET, ...MARKER_ARGS]);
        report({
          probe: "C: execveat AT_EMPTY_PATH",
          ok: viaShim.ok,
          exitCode: viaShim.exitCode,
          stdout: viaShim.stdout,
          error: viaShim.error,
          note: 'C shim opens O_PATH and execveat(fd, "", argv, envp, AT_EMPTY_PATH)',
        });
      }
    }

    // --- D: exact future design — parent-opened fd via a stdio slot + shim --------
    {
      const shimSource = join(work, "execveat-fd-shim.c");
      const shimBinary = join(work, "execveat-fd-shim");
      writeFileSync(
        shimSource,
        `#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
extern char **environ;
int main(int argc, char **argv) {
  if (argc < 3) { fprintf(stderr, "usage: shim <fd> <argv0> [args...]\\n"); return 64; }
  int fd = atoi(argv[1]);
  int rc = execveat(fd, "", &argv[2], environ, AT_EMPTY_PATH);
  perror("execveat");
  return rc < 0 ? 66 : 0;
}
`,
      );
      const compile = Bun.spawnSync(["cc", "-O2", "-o", shimBinary, shimSource]);
      let result: ProbeResult;
      if (compile.exitCode !== 0) {
        result = {
          probe: "D: parent fd via stdio slot + execveat shim",
          ok: false,
          error: compile.stderr.toString().trim() || "cc failed",
        };
      } else {
        const fd = openSync(TARGET, O_PATH | O_NOFOLLOW);
        try {
          const proc = Bun.spawn([shimBinary, "3", TARGET, ...MARKER_ARGS], {
            stdio: ["ignore", "pipe", "pipe", fd] as never,
          });
          const [stdout, stderr, exitCode] = await Promise.all([
            new Response(proc.stdout).text(),
            new Response(proc.stderr).text(),
            proc.exited,
          ]);
          result = {
            probe: "D: parent fd via stdio slot + execveat shim",
            ok: stdout.includes(MARKER),
            exitCode,
            stdout: stdout.trim(),
            stderr: stderr.trim(),
            note: "fd duplicated into child fd 3; shim execveat(3, AT_EMPTY_PATH)",
          };
        } catch (error) {
          result = {
            probe: "D: parent fd via stdio slot + execveat shim",
            ok: false,
            error: error instanceof Error ? error.message : String(error),
          };
        } finally {
          closeSync(fd);
        }
      }
      report(result);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  process.stdout.write(
    `${JSON.stringify({ meta: "spike", cwd, platform: process.platform, kernel: process.version })}\n`,
  );
}

await main();
