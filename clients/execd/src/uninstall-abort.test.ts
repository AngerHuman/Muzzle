/**
 * 0.10.5 T12b regression tests: `muzzle-execd uninstall` must ABORT when
 * `systemctl disable --now` fails while the root daemon is still live — it
 * must never print "removed" while the process is alive. The systemctl seam
 * is stubbed the same way the existing uninstall tests stub it (an injected
 * `exec` recorder); the liveness answer comes from the `systemctl is-active`
 * probe the uninstall now runs after a failed disable.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EXECD_PATHS } from "./paths";
import type { ExecResult } from "./status";
import { runUninstall } from "./uninstall";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function stateFile(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-uninstall-abort-"));
  dirs.push(dir);
  const path = join(dir, "host.json");
  writeFileSync(
    path,
    JSON.stringify({
      v: 1,
      hostId: "host_0194f0c0-1111-7222-8333-444455556666",
      allowedUids: [1001],
      allowedExclaves: ["ex_one"],
    }),
  );
  return path;
}

interface Run {
  code: number;
  out: string[];
  err: string[];
  calls: string[][];
  removed: string[];
}

/**
 * Runs the uninstall with a scripted systemctl: `disable --now` fails, and
 * `is-active` answers the given state (the way real systemctl prints it).
 */
function runWithFailedDisable(isActiveState: string, isActiveStatus = 0): Run {
  const out: string[] = [];
  const err: string[] = [];
  const removed: string[] = [];
  const calls: string[][] = [];
  const exec = (argv: string[]): ExecResult => {
    calls.push(argv);
    const joined = argv.join(" ");
    if (joined === "systemctl disable --now muzzle-execd") {
      return { status: 1, stdout: "", stderr: "Job for muzzle-execd.service failed." };
    }
    if (joined === "systemctl is-active muzzle-execd") {
      return {
        status: isActiveStatus,
        stdout: isActiveState === "" ? "" : `${isActiveState}\n`,
        stderr: "",
      };
    }
    return { status: 0, stdout: "", stderr: "" };
  };
  const code = runUninstall(
    { purge: false, force: false },
    {
      getuid: () => 0,
      enforcePermissions: false,
      paths: { hostState: stateFile() },
      exec,
      unlink: (path) => removed.push(path),
      removeTree: (path) => removed.push(path),
      out: (line) => out.push(line),
      err: (line) => err.push(line),
    },
  );
  return { code, out, err, calls, removed };
}

describe("runUninstall aborts when the daemon is still live", () => {
  test("a failed disable with the unit still active aborts before touching any file", () => {
    const result = runWithFailedDisable("active");

    expect(result.code).toBe(1);
    // Only the disable and the liveness probe ran — no daemon-reload, no
    // file removal, no purge.
    expect(result.calls).toEqual([
      ["systemctl", "disable", "--now", "muzzle-execd"],
      ["systemctl", "is-active", "muzzle-execd"],
    ]);
    expect(result.removed).toEqual([]);
    // Never prints "removed" while the process is alive.
    expect(result.out.join("\n")).not.toContain("removed");
    expect(result.out.join("\n")).not.toContain("muzzle-execd removed");
    const message = result.err.join("\n");
    expect(message).toContain("ABORTING");
    expect(message).toContain("still active");
    expect(message).toContain("systemctl stop muzzle-execd");
  });

  test("a failed disable with the unit activating also aborts", () => {
    const result = runWithFailedDisable("activating");

    expect(result.code).toBe(1);
    expect(result.removed).toEqual([]);
    expect(result.out.join("\n")).not.toContain("removed");
    expect(result.err.join("\n")).toContain("ABORTING");
  });

  test("a failed disable with the daemon confirmed down still continues (warning)", () => {
    const result = runWithFailedDisable("inactive", 3);

    expect(result.code).toBe(0);
    expect(result.calls).toEqual([
      ["systemctl", "disable", "--now", "muzzle-execd"],
      ["systemctl", "is-active", "muzzle-execd"],
      ["systemctl", "daemon-reload"],
    ]);
    expect(result.removed).toEqual([EXECD_PATHS.unit, EXECD_PATHS.binary]);
    expect(result.err.join("\n")).toContain("continuing with the files");
    expect(result.out.join("\n")).toContain("muzzle-execd removed");
  });

  test("an unparseable is-active answer does not abort (only a live state does)", () => {
    // systemctl printed nothing usable: the disable failure itself (e.g.
    // "unit not loaded") is the evidence there is no live daemon, so the
    // uninstall continues with the warning — the pre-T12b behavior for a
    // daemon that is confirmed NOT running.
    const result = runWithFailedDisable("");

    expect(result.code).toBe(0);
    expect(result.err.join("\n")).toContain("the daemon is not running (unknown)");
    expect(result.removed).toEqual([EXECD_PATHS.unit, EXECD_PATHS.binary]);
  });
});
