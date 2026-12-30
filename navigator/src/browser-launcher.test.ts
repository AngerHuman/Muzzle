/**
 * Tests for the navigator uid-split browser launcher
 * (navigator/browser-launcher.sh, 0.10.9 T31).
 *
 * Two layers:
 *  - Static checks (run everywhere): the wrapper parses under `sh -n`, the
 *    world-bits `chmod -R o+rwX` grant is GONE, the group-scoped grant and
 *    the fail-closed refusal are present, and the NAVIGATOR_* env guard is
 *    intact.
 *  - A functional sibling-isolation test for the opt-in per-session-uid
 *    mode. It needs root (to chown profile dirs to the simulated
 *    supervisor uid and to setpriv between uids), so it SKIPS when the test
 *    process is not uid 0 — run it with `sudo bun test` to execute it. The
 *    simulation recreates the production structure exactly: a "supervisor"
 *    process at uid 1000 holding only ambient CAP_SETUID/CAP_SETGID/
 *    CAP_DAC_OVERRIDE (the same set docker-entrypoint.sh raises), launching
 *    the baked wrapper against supervisor-owned profile dirs.
 *
 * No real secrets anywhere: the fake browser binary only reports its id and
 * tries trivial file writes.
 */
import { describe, expect, test } from "bun:test";
import { execFileSync, type SpawnSyncReturns, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

const LAUNCHER = path.join(import.meta.dir, "..", "browser-launcher.sh");

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "muzzle-launcher-test-"));
  // 0755 so the simulated supervisor (uid 1000) can traverse into it when
  // the test process runs as root (mkdtemp creates 0700 root-owned dirs).
  fs.chmodSync(dir, 0o755);
  tempDirs.push(dir);
  return dir;
}

function cleanup(): void {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop() as string;
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** Bake a wrapper copy the way docker-entrypoint.sh does (sed placeholders). */
function bakeWrapper(dir: string, perSessionUid: "0" | "1", realBin: string): string {
  const src = fs.readFileSync(LAUNCHER, "utf8");
  const baked = src
    .replaceAll("@REAL_BIN@", realBin)
    .replaceAll("@PER_SESSION_UID@", perSessionUid);
  const out = path.join(dir, `wrapper-${perSessionUid}`);
  fs.writeFileSync(out, baked);
  fs.chmodSync(out, 0o755);
  return out;
}

describe("browser-launcher.sh static properties", () => {
  test("parses under sh -n", () => {
    execFileSync("sh", ["-n", LAUNCHER]);
  });

  test("the world-bits chmod -R o+rwX grant is gone", () => {
    const src = fs.readFileSync(LAUNCHER, "utf8");
    // Strip comment lines: the header honestly DOCUMENTS the removed
    // o+rwX approach; what must be gone is an executed world-bits grant.
    const code = src
      .split("\n")
      .filter((line) => !line.trimStart().startsWith("#"))
      .join("\n");
    expect(code).not.toContain("o+rwX");
    expect(code).not.toContain("a+rwX");
    expect(code).not.toContain("0777");
  });

  test("the group-scoped grant, fail-closed refusal and env guard are present", () => {
    const src = fs.readFileSync(LAUNCHER, "utf8");
    // Group-scoped grant: chgrp to the drop gid + g+rwX,o-rwx.
    expect(src).toContain("chgrp");
    expect(src).toContain("g+rwX,o-rwx");
    // Fail-closed: refuses to start when the top-dir grant cannot be set up.
    expect(src).toContain("REFUSING to start");
    // The NAVIGATOR_* env guard is intact.
    expect(src).toContain("^NAVIGATOR_[A-Z0-9_]*=");
    // Both drop modes exist and clear all capabilities before the exec.
    expect(src).toContain("@PER_SESSION_UID@");
    expect(src).toContain("--inh-caps=-all");
    expect(src).toContain("--ambient-caps=-all");
    expect(src).toContain("--no-new-privs");
  });

  test("the header states precisely what is and is not enforced", () => {
    const src = fs.readFileSync(LAUNCHER, "utf8");
    // Honest residual statements must not drift out of the wrapper.
    expect(src).toContain("NOT enforced: sibling-session isolation");
    expect(src).toContain("-ac");
  });
});

/**
 * Functional test of the opt-in per-session-uid mode. SKIPS unless the test
 * process runs as root (setpriv between arbitrary uids and chown to the
 * simulated supervisor uid both need it).
 */
const isRoot = typeof process.geteuid === "function" && process.geteuid() === 0;

describe.skipIf(!isRoot)("browser-launcher.sh per-session-uid mode (root only)", () => {
  /**
   * Run the baked wrapper as the simulated supervisor: uid 1000 with exactly
   * the ambient cap set docker-entrypoint.sh raises (SETUID/SETGID/
   * DAC_OVERRIDE) and NoNewPrivs — the production structure.
   */
  function runAsSupervisor(wrapper: string, profileDir: string): SpawnSyncReturns<string> {
    return spawnSync(
      "setpriv",
      [
        "--reuid=1000",
        "--regid=1000",
        "--clear-groups",
        "--inh-caps=+setuid,+setgid,+dac_override",
        "--ambient-caps=+setuid,+setgid,+dac_override",
        "--no-new-privs",
        wrapper,
        "-profile",
        profileDir,
      ],
      { encoding: "utf8" },
    );
  }

  /** Run a command as an arbitrary uid/gid (root only). */
  function runAsUid(uid: number, cmd: string[]): SpawnSyncReturns<string> {
    return spawnSync(
      "setpriv",
      [`--reuid=${uid}`, `--regid=${uid}`, "--clear-groups", "--no-new-privs", ...cmd],
      { encoding: "utf8" },
    );
  }

  function setupSession(root: string, name: string): string {
    const dir = path.join(root, name);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "supervisor-file.txt"), `${name}-data`);
    // The supervisor owns the profile dir (Playwright mkdtemp / ProfileStore
    // mkdir semantics), mode 0700 like the real launch path.
    fs.chownSync(dir, 1000, 1000);
    fs.chmodSync(dir, 0o700);
    fs.chownSync(path.join(dir, "supervisor-file.txt"), 1000, 1000);
    fs.chmodSync(path.join(dir, "supervisor-file.txt"), 0o600);
    return dir;
  }

  test("sibling sessions get distinct uids and cannot read each other's profile dirs", () => {
    const root = makeTempDir();
    try {
      // Fake camoucat-bin: report identity, try to write into the -profile
      // dir, try to read the supervisor's file.
      const fakeBin = path.join(root, "fakebin");
      fs.writeFileSync(
        fakeBin,
        "#!/bin/sh\n" +
          "profile_dir=\nprev=\n" +
          'for arg in "$@"; do\n' +
          '  if [ "$prev" = "-profile" ]; then profile_dir=$arg; fi\n' +
          "  prev=$arg\ndone\n" +
          'echo "IDENTITY: $(id -u):$(id -g)"\n' +
          'if echo browser-write > "$profile_dir/browser-file.txt" 2>/dev/null; then\n' +
          "  echo WRITE_OK\nelse\n  echo WRITE_DENIED\nfi\n",
      );
      fs.chmodSync(fakeBin, 0o755);
      const wrapper = bakeWrapper(root, "1", fakeBin);

      const dirA = setupSession(root, "profile-A");
      const dirB = setupSession(root, "profile-B");

      const launchA = runAsSupervisor(wrapper, dirA);
      const launchB = runAsSupervisor(wrapper, dirB);
      expect(launchA.status).toBe(0);
      expect(launchB.status).toBe(0);
      // Each session wrote its own profile dir via the group-scoped grant.
      expect(launchA.stdout).toContain("WRITE_OK");
      expect(launchB.stdout).toContain("WRITE_OK");
      // Distinct derived uids (overwhelmingly likely; the pool is 1e6 ids).
      const uidA = Number(/IDENTITY: (\d+):/.exec(launchA.stdout)?.[1]);
      const uidB = Number(/IDENTITY: (\d+):/.exec(launchB.stdout)?.[1]);
      expect(uidA).toBeGreaterThanOrEqual(20000);
      expect(uidB).toBeGreaterThanOrEqual(20000);
      expect(uidA).not.toBe(uidB);
      // The top-dir grant is group-scoped: owner supervisor, group session
      // gid, NO world bits.
      const statA = fs.statSync(dirA);
      expect(statA.uid).toBe(1000);
      expect(statA.gid).toBe(uidA);
      expect(statA.mode & 0o007).toBe(0);

      // Sibling isolation: session B's uid is denied read, list and write on
      // session A's profile dir (top-dir gate + owner-bit mismatch).
      const readA = runAsUid(uidB, ["cat", path.join(dirA, "supervisor-file.txt")]);
      expect(readA.status).not.toBe(0);
      const listA = runAsUid(uidB, ["ls", dirA]);
      expect(listA.status).not.toBe(0);
      const readBrowserFile = runAsUid(uidB, ["cat", path.join(dirA, "browser-file.txt")]);
      expect(readBrowserFile.status).not.toBe(0);
      const writeA = runAsUid(uidB, ["sh", "-c", `echo evil > ${path.join(dirA, "evil.txt")}`]);
      expect(writeA.status).not.toBe(0);
      expect(fs.existsSync(path.join(dirA, "evil.txt"))).toBe(false);

      // ...while session B keeps full access to its OWN dir.
      const ownRead = runAsUid(uidB, ["cat", path.join(dirB, "supervisor-file.txt")]);
      expect(ownRead.status).toBe(0);
      expect(ownRead.stdout).toContain("profile-B-data");

      // The supervisor (uid 1000 + ambient DAC_OVERRIDE) retains full access
      // for commit/cleanup — the store's walks and rm -rf keep working.
      const supRead = runAsSupervisor(wrapper, dirA);
      expect(supRead.status).toBe(0);
      const cleanup = spawnSync("setpriv", [
        "--reuid=1000",
        "--regid=1000",
        "--clear-groups",
        "--inh-caps=+dac_override",
        "--ambient-caps=+dac_override",
        "--no-new-privs",
        "rm",
        "-rf",
        dirA,
      ]);
      expect(cleanup.status).toBe(0);
      expect(fs.existsSync(dirA)).toBe(false);
    } finally {
      cleanup();
    }
  });

  test("default mode: shared uid 1001, group-scoped grant, no world bits", () => {
    const root = makeTempDir();
    try {
      const fakeBin = path.join(root, "fakebin");
      fs.writeFileSync(
        fakeBin,
        '#!/bin/sh\necho "IDENTITY: $(id -u):$(id -g)"\n' +
          "profile_dir=\nprev=\n" +
          'for arg in "$@"; do\n' +
          '  if [ "$prev" = "-profile" ]; then profile_dir=$arg; fi\n' +
          "  prev=$arg\ndone\n" +
          'if echo browser-write > "$profile_dir/browser-file.txt" 2>/dev/null; then\n' +
          "  echo WRITE_OK\nelse\n  echo WRITE_DENIED\nfi\n",
      );
      fs.chmodSync(fakeBin, 0o755);
      const wrapper = bakeWrapper(root, "0", fakeBin);
      const dir = setupSession(root, "profile-A");

      const launch = runAsSupervisor(wrapper, dir);
      expect(launch.status).toBe(0);
      expect(launch.stdout).toContain("IDENTITY: 1001:1001");
      expect(launch.stdout).toContain("WRITE_OK");
      // Group-scoped: group becomes 1001, world bits are gone.
      const stat = fs.statSync(dir);
      expect(stat.uid).toBe(1000);
      expect(stat.gid).toBe(1001);
      expect(stat.mode & 0o007).toBe(0);
    } finally {
      cleanup();
    }
  });
});
