import { chmodSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * TEST-ONLY helper — never imported by production code (the compiled daemon
 * bundles from `src/index.ts`, which does not reference this module).
 *
 * Every exec now runs through the fd-exec shim, so the test harness needs a
 * shim binary. The real static C shim (`shim/execveat-shim.c`) is built once
 * per test process when a static C compiler is available — full fidelity with
 * production, including the argv[0] and close_range behavior that hardened
 * multicall payloads (uutils coreutils) depend on. When no compiler exists,
 * a two-line shell script stands in: it execs the same /proc/self/fd/3 magic
 * link, which is enough for GNU-coreutils payloads (they do not inspect
 * argv[0]; the uutils multicall guard does, which is why the real shim is
 * preferred whenever it can be built).
 */

const SHIM_SOURCE = join(import.meta.dir, "..", "shim", "execveat-shim.c");

let cached: string | null = null;

/** The shim path for tests, building it on first call. */
export function testShimPath(): string {
  if (cached !== null) return cached;
  cached = buildRealShim() ?? writeScriptShim();
  return cached;
}

/** True when the real C shim could be built on this host. */
export function realShimAvailable(): boolean {
  return testShimPath().endsWith("muzzle-execd-shim");
}

function buildRealShim(): string | null {
  const dir = join(tmpdir(), `muzzle-test-shim-${process.pid}`);
  const out = join(dir, "muzzle-execd-shim");
  if (existsSync(out)) return out;
  mkdirSync(dir, { recursive: true });

  const candidates: string[][] = [
    ["musl-gcc", "-static"],
    ["cc", "-static"],
    ["gcc", "-static"],
  ];
  for (const candidate of candidates) {
    const [cc, ...flags] = candidate;
    if (cc === undefined) continue;
    const probe = Bun.spawnSync([cc, "--version"], {
      stdin: "ignore",
      stdout: "ignore",
      stderr: "ignore",
    });
    if (probe.exitCode !== 0) continue;
    const built = Bun.spawnSync(
      [cc, ...flags, "-O2", "-Wall", '-DMUZZLE_SHIM_VERSION="0.0.0-test"', "-o", out, SHIM_SOURCE],
      { stdin: "ignore", stdout: "ignore", stderr: "pipe" },
    );
    if (built.exitCode === 0 && existsSync(out)) {
      chmodSync(out, 0o755);
      return out;
    }
  }
  return null;
}

function writeScriptShim(): string {
  const dir = join(tmpdir(), `muzzle-test-shim-${process.pid}`);
  const out = join(dir, "shim.sh");
  mkdirSync(dir, { recursive: true });
  if (!existsSync(out)) {
    // "$@" carries [execPath, ...argv]; dash sets argv[0] to the fd path,
    // which GNU coreutils payloads ignore (see the module comment).
    writeFileSync(out, '#!/bin/sh\nexec /proc/self/fd/3 "$@"\n');
    chmodSync(out, 0o755);
  }
  return out;
}
