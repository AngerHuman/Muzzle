import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EXECD_PATHS } from "./paths";
import type { ExecResult } from "./status";
import { runUninstall } from "./uninstall";

/**
 * Uninstall is the one command that can take the gate from several agents at
 * once, so its two guards are pinned here: a multi-exclave `host.json` is a
 * refusal unless `--force` says otherwise, and no agent account — nor anything
 * under `/opt/muzzle/agents` — is ever touched.
 */

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function stateFile(allowedExclaves: string[], allowedUids = [1001]): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-uninstall-"));
  dirs.push(dir);
  const path = join(dir, "host.json");
  writeFileSync(
    path,
    JSON.stringify({
      v: 1,
      hostId: "host_0194f0c0-1111-7222-8333-444455556666",
      allowedUids,
      allowedExclaves,
    }),
  );
  return path;
}

interface Recorder {
  calls: string[][];
  exec: (argv: string[]) => ExecResult;
}

function recorder(fail?: (joined: string) => ExecResult | null): Recorder {
  const calls: string[][] = [];
  return {
    calls,
    exec: (argv) => {
      const joined = argv.join(" ");
      calls.push(argv);
      return fail?.(joined) ?? { status: 0, stdout: "", stderr: "" };
    },
  };
}

function run(
  options: { purge: boolean; force: boolean },
  deps: Parameters<typeof runUninstall>[1] = {},
): { code: number; out: string[]; err: string[]; exec: Recorder; removed: string[] } {
  const out: string[] = [];
  const err: string[] = [];
  const removed: string[] = [];
  const exec = recorder();
  const code = runUninstall(options, {
    getuid: () => 0,
    enforcePermissions: false,
    exec: exec.exec,
    unlink: (path) => {
      // Pretend both installed files are present, except the purge trees.
      if (path.includes("absent")) {
        const error = new Error(`ENOENT: ${path}`) as NodeJS.ErrnoException;
        error.code = "ENOENT";
        throw error;
      }
      removed.push(path);
    },
    removeTree: (path) => removed.push(path),
    out: (line) => out.push(line),
    err: (line) => err.push(line),
    ...deps,
  });
  return { code, out, err, exec, removed };
}

describe("runUninstall", () => {
  test("a multi-exclave host is refused, and the refusal names who loses the gate", () => {
    const hostPath = stateFile(["ex_one", "ex_two"], [1001, 1002]);

    const result = run({ purge: false, force: false }, { paths: { hostState: hostPath } });

    expect(result.code).toBe(1);
    expect(result.exec.calls).toEqual([]);
    expect(result.removed).toEqual([]);
    const message = result.err.join("\n");
    expect(message).toContain("lists 2 exclaves");
    expect(message).toContain(`ex_one (${EXECD_PATHS.agentsDir}/ex_one/muzzle-mcp)`);
    expect(message).toContain(`ex_two (${EXECD_PATHS.agentsDir}/ex_two/muzzle-mcp)`);
    expect(message).toContain("1001, 1002");
    expect(message).toContain("--force");
  });

  test("--force removes the gate for every exclave anyway", () => {
    const hostPath = stateFile(["ex_one", "ex_two"]);

    const result = run({ purge: false, force: true }, { paths: { hostState: hostPath } });

    expect(result.code).toBe(0);
    expect(result.exec.calls).toEqual([
      ["systemctl", "disable", "--now", "muzzle-execd"],
      ["systemctl", "daemon-reload"],
    ]);
    expect(result.removed).toEqual([EXECD_PATHS.unit, EXECD_PATHS.binary, EXECD_PATHS.shim]);
  });

  test("a single-exclave host needs no --force", () => {
    const hostPath = stateFile(["ex_one"]);

    const result = run({ purge: false, force: false }, { paths: { hostState: hostPath } });

    expect(result.code).toBe(0);
    expect(result.removed).toEqual([EXECD_PATHS.unit, EXECD_PATHS.binary, EXECD_PATHS.shim]);
  });

  test("keeps /etc/muzzle and /var/lib/muzzle-execd unless --purge", () => {
    const hostPath = stateFile(["ex_one"]);

    const kept = run({ purge: false, force: false }, { paths: { hostState: hostPath } });
    expect(kept.removed).not.toContain(EXECD_PATHS.configDir);
    expect(kept.removed).not.toContain(EXECD_PATHS.stateDir);
    expect(kept.out.join("\n")).toContain("--purge");

    const purged = run({ purge: true, force: false }, { paths: { hostState: hostPath } });
    expect(purged.removed).toContain(EXECD_PATHS.configDir);
    expect(purged.removed).toContain(EXECD_PATHS.stateDir);
  });

  test("never touches an agent account, a home or /opt/muzzle/agents", () => {
    const hostPath = stateFile(["ex_one", "ex_two"]);

    const result = run({ purge: true, force: true }, { paths: { hostState: hostPath } });

    expect(result.code).toBe(0);
    const touched = result.removed.join("\n");
    expect(touched).not.toContain(EXECD_PATHS.agentsDir);
    expect(touched).not.toContain("/home/");
    expect(result.out.join("\n")).toContain(
      "agent accounts and their home directories were not touched",
    );
    // No user/group commands either: the agent account outlives the gate.
    const commands = result.exec.calls.map((argv) => argv[0]);
    expect(commands).not.toContain("userdel");
    expect(commands).not.toContain("gpasswd");
  });

  test("warns that stopping the daemon kills a running command", () => {
    const hostPath = stateFile(["ex_one"]);
    const result = run({ purge: false, force: false }, { paths: { hostState: hostPath } });
    expect(result.err.join("\n")).toContain("killed by the SIGTERM/drain path");
  });

  test("an already-absent unit and binary are not errors", () => {
    const hostPath = stateFile(["ex_one"]);
    const result = run(
      { purge: false, force: false },
      { paths: { hostState: hostPath, unit: "/tmp/absent.service", binary: "/tmp/absent-execd" } },
    );
    expect(result.code).toBe(0);
    expect(result.out.join("\n")).toContain("was already absent");
  });

  test("a failed disable is a warning, not a dead end", () => {
    const hostPath = stateFile(["ex_one"]);
    const result = run(
      { purge: false, force: false },
      {
        paths: { hostState: hostPath },
        exec: recorder((joined) =>
          joined === "systemctl disable --now muzzle-execd"
            ? { status: 1, stdout: "", stderr: "Unit muzzle-execd.service not loaded." }
            : null,
        ).exec,
      },
    );
    expect(result.code).toBe(0);
    expect(result.err.join("\n")).toContain("continuing with the files");
    expect(result.removed).toContain(EXECD_PATHS.binary);
  });

  test("a failed daemon-reload is an error", () => {
    const hostPath = stateFile(["ex_one"]);
    const result = run(
      { purge: false, force: false },
      {
        paths: { hostState: hostPath },
        exec: recorder((joined) =>
          joined === "systemctl daemon-reload" ? { status: 1, stdout: "", stderr: "nope" } : null,
        ).exec,
      },
    );
    expect(result.code).toBe(1);
    expect(result.err.join("\n")).toContain("daemon-reload failed");
  });

  test("a broken host.json does not block the uninstall", () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-uninstall-broken-"));
    dirs.push(dir);
    const hostPath = join(dir, "host.json");
    writeFileSync(hostPath, "{ nope");

    const result = run({ purge: false, force: false }, { paths: { hostState: hostPath } });

    expect(result.code).toBe(0);
    expect(result.err.join("\n")).toContain("is unreadable");
    expect(result.removed).toContain(EXECD_PATHS.unit);
  });

  test("refuses to run as a non-root user", () => {
    const result = run({ purge: false, force: false }, { getuid: () => 1000 });
    expect(result.code).toBe(1);
    expect(result.err[0]).toContain("re-run with sudo");
    expect(result.exec.calls).toEqual([]);
  });
});
