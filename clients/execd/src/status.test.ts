import { afterEach, describe, expect, test } from "bun:test";
import { createHash, generateKeyPairSync } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EXECD_PATHS } from "./paths";
import {
  allWarnings,
  collectStatus,
  EXECD_ROOT_PATH,
  type ExecResult,
  renderStatus,
  runStatus,
  selfCommand,
} from "./status";
import { EXECD_VERSION } from "./version";

/**
 * `muzzle-execd status` is the one command an operator runs when the gate
 * misbehaves, so its exit code has to be trustworthy: 0 only when the two
 * root-owned inputs, the unit and the socket are usable *and* an allowed uid
 * can actually connect. These tests drive the real loaders and the real
 * filesystem (temp dirs), with the command runner and the probe injected.
 */

const dirs: string[] = [];
const servers: Server[] = [];

afterEach(() => {
  for (const server of servers.splice(0)) server.close();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface Fixture {
  hostPath: string;
  keysPath: string;
  socketPath: string;
  dir: string;
}

function fixture(options: { host?: unknown; keys?: unknown; socket?: boolean } = {}): Fixture {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-status-"));
  dirs.push(dir);
  const hostPath = join(dir, "host.json");
  const keysPath = join(dir, "grant-keys.json");
  const socketPath = join(dir, "exec.sock");

  const { publicKey } = generateKeyPairSync("ed25519");
  const der = publicKey.export({ type: "spki", format: "der" });
  const kid = createHash("sha256").update(der).digest("hex").slice(0, 16);
  const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();

  writeFileSync(
    hostPath,
    JSON.stringify(
      options.host ?? {
        v: 1,
        hostId: "host_0194f0c0-1111-7222-8333-444455556666",
        allowedUids: [1001],
        allowedExclaves: ["ex_test"],
      },
    ),
  );
  writeFileSync(
    keysPath,
    JSON.stringify(options.keys ?? { v: 1, keys: [{ kid, alg: "ed25519", pubPem }] }),
  );
  if (options.socket !== false) writeFileSync(socketPath, "");
  return { hostPath, keysPath, socketPath, dir };
}

/** `/etc/passwd`-shaped fixture files so the account lookup is deterministic. */
function accountFiles(
  dir: string,
  options: { sudo?: boolean } = {},
): { passwd: string; group: string } {
  const passwd = join(dir, "passwd");
  const group = join(dir, "group");
  writeFileSync(
    passwd,
    "root:x:0:0:root:/root:/bin/bash\nagent:x:1001:1001::/home/agent:/bin/bash\n",
  );
  writeFileSync(
    group,
    ["root:x:0:", "agent:x:1001:", options.sudo === true ? "sudo:x:27:agent" : "", ""].join("\n"),
  );
  return { passwd, group };
}

const activeExec = (argv: string[]): ExecResult => {
  const joined = argv.join(" ");
  if (joined === "systemctl is-active muzzle-execd") {
    return { status: 0, stdout: "active\n", stderr: "" };
  }
  return { status: 1, stdout: "", stderr: `unexpected: ${joined}` };
};

/** A real UDS so `lstat` sees an actual socket with the mode root would set. */
async function listen(path: string): Promise<void> {
  const server = createServer(() => {});
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(path, resolve));
}

describe("collectStatus", () => {
  test("a healthy host reports every fact and exits 0", async () => {
    const files = fixture({ socket: false });
    await listen(files.socketPath);
    // The installed mode: 0660 root:<socket group>.
    chmodSync(files.socketPath, 0o660);
    const { passwd, group } = accountFiles(files.dir);

    const report = await collectStatus(
      { hostPath: files.hostPath, keysPath: files.keysPath, socketPath: files.socketPath },
      {
        exec: activeExec,
        exists: (path) => path === EXECD_PATHS.unit,
        paths: {
          passwd,
          group,
          sudoers: join(files.dir, "sudoers"),
          sudoersDir: join(files.dir, "d"),
        },
        enforcePermissions: false,
        getuid: () => 0,
        probeAsUid: async (uid) => ({
          ok: true,
          result: {
            available: true,
            version: "2.0.0",
            os: "linux",
            arch: "x64",
            hostId: "host_0194f0c0-1111-7222-8333-444455556666",
            pinnedGrantKids: ["a1b2c3d4e5f60708"],
            callerUid: uid,
          },
        }),
      },
    );

    expect(report.problems).toEqual([]);
    expect(report.host.state?.hostId).toBe("host_0194f0c0-1111-7222-8333-444455556666");
    expect(report.host.state?.allowedUids).toEqual([1001]);
    expect(report.host.state?.allowedExclaves).toEqual(["ex_test"]);
    expect(report.keys.kids).toHaveLength(1);
    expect(report.socket.mode).toBe("0660");
    expect(report.uids[0]?.account).toBe("agent");
    expect(report.probes[0]?.outcome?.ok).toBe(true);
    expect(report.service.active).toBe("active");

    const lines = renderStatus(report);
    expect(lines[0]).toContain(`muzzle-execd ${EXECD_VERSION}`);
    expect(lines.some((line) => line.includes("(immutable)"))).toBe(true);
    expect(lines.some((line) => line.includes("probe uid 1001 (agent): ok"))).toBe(true);
    expect(lines.at(-1)).toContain("verdict           ok");
  });

  test("a broken host.json and keys file are named and fail the run", async () => {
    const files = fixture({
      host: { v: 2 },
      keys: { v: 1, keys: [{ kid: "zz", alg: "ed25519", pubPem: "x" }] },
    });
    const report = await collectStatus(
      { hostPath: files.hostPath, keysPath: files.keysPath, socketPath: files.socketPath },
      {
        exec: activeExec,
        exists: (path) => path === EXECD_PATHS.unit,
        enforcePermissions: false,
        getuid: () => 0,
      },
    );
    expect(report.host.state).toBeNull();
    expect(report.keys.kids).toBeNull();
    expect(report.problems.some((problem) => problem.startsWith("host.json:"))).toBe(true);
    expect(report.problems.some((problem) => problem.startsWith("grant-keys.json:"))).toBe(true);
    // Nothing to probe: an unreadable host.json has no uid list.
    expect(report.probes).toEqual([]);
  });

  test("a missing unit, a missing socket and an inactive service are problems", async () => {
    const files = fixture();
    const report = await collectStatus(
      { hostPath: files.hostPath, keysPath: files.keysPath, socketPath: files.socketPath },
      {
        exec: () => ({ status: 3, stdout: "inactive\n", stderr: "" }),
        exists: () => false,
        enforcePermissions: false,
        getuid: () => 0,
        probeAsUid: async () => ({ ok: false, reason: "ENOENT" }),
      },
    );
    expect(report.problems.some((problem) => problem.startsWith("unit:"))).toBe(true);
    expect(report.problems.some((problem) => problem.startsWith("socket:"))).toBe(true);
    expect(report.problems.some((problem) => problem.startsWith("service:"))).toBe(true);
    // The probe is skipped rather than attempted against a broken socket.
    expect(report.probes[0]?.problem).toContain("socket is broken");
  });

  test("a regular file where the socket belongs is 'not a socket'", async () => {
    const files = fixture();
    const report = await collectStatus(
      { hostPath: files.hostPath, keysPath: files.keysPath, socketPath: files.socketPath },
      { exec: activeExec, exists: () => true, enforcePermissions: false, getuid: () => 0 },
    );
    expect(report.socket.present).toBe(true);
    expect(report.socket.problem).toContain("is not a socket");
  });

  test("a world-writable socket is a problem", async () => {
    const files = fixture({ socket: false });
    await listen(files.socketPath);
    chmodSync(files.socketPath, 0o666);
    const report = await collectStatus(
      { hostPath: files.hostPath, keysPath: files.keysPath, socketPath: files.socketPath },
      {
        exec: activeExec,
        exists: () => true,
        enforcePermissions: false,
        getuid: () => 0,
        probeAsUid: async () => ({
          ok: true,
          result: {
            available: true,
            version: "2.0.0",
            os: "linux",
            arch: "x64",
            hostId: "h",
            pinnedGrantKids: [],
            callerUid: 1001,
          },
        }),
      },
    );
    expect(report.socket.problem).toContain("world-writable");
    expect(report.problems.some((problem) => problem.startsWith("socket:"))).toBe(true);
  });

  test("the default probe re-executes this binary as the allowed uid", async () => {
    const files = fixture({ socket: false });
    await listen(files.socketPath);
    const calls: string[][] = [];
    const probeLine = JSON.stringify({
      ok: true,
      result: {
        available: true,
        version: "2.0.0",
        os: "linux",
        arch: "x64",
        hostId: "host_0194f0c0-1111-7222-8333-444455556666",
        pinnedGrantKids: ["a1b2c3d4e5f60708"],
        callerUid: 1001,
      },
    });

    const report = await collectStatus(
      { hostPath: files.hostPath, keysPath: files.keysPath, socketPath: files.socketPath },
      {
        exec: (argv) => {
          calls.push(argv);
          if (argv[0] === "systemctl") return { status: 0, stdout: "active\n", stderr: "" };
          return { status: 0, stdout: `${probeLine}\n`, stderr: "" };
        },
        exists: (path) => path === EXECD_PATHS.unit || path === "/usr/bin/sudo",
        selfCommand: () => ["/usr/local/sbin/muzzle-execd"],
        enforcePermissions: false,
        getuid: () => 0,
      },
    );

    expect(calls[1]).toEqual([
      "/usr/bin/sudo",
      "-n",
      "-u",
      "#1001",
      "--",
      "/usr/local/sbin/muzzle-execd",
      "--probe",
      "--socket",
      files.socketPath,
    ]);
    expect(report.probes[0]?.outcome?.ok).toBe(true);
    expect(report.problems).toEqual([]);
  });

  test("a child that answers garbage is a failed probe with its stderr", async () => {
    const files = fixture({ socket: false });
    await listen(files.socketPath);
    const report = await collectStatus(
      { hostPath: files.hostPath, keysPath: files.keysPath, socketPath: files.socketPath },
      {
        exec: (argv) =>
          argv[0] === "systemctl"
            ? { status: 0, stdout: "active\n", stderr: "" }
            : { status: 1, stdout: "not json\n", stderr: "sudo: a password is required\n" },
        exists: (path) => path === EXECD_PATHS.unit || path === "/usr/bin/sudo",
        selfCommand: () => ["/usr/local/sbin/muzzle-execd"],
        enforcePermissions: false,
        getuid: () => 0,
      },
    );
    expect(report.probes[0]?.outcome).toEqual({
      ok: false,
      reason: "sudo: a password is required",
    });
    expect(report.problems.some((problem) => problem.startsWith("probe:"))).toBe(true);
  });

  test("an allowed uid that cannot reach the socket fails the run", async () => {
    const files = fixture({ socket: false });
    await listen(files.socketPath);
    const report = await collectStatus(
      { hostPath: files.hostPath, keysPath: files.keysPath, socketPath: files.socketPath },
      {
        exec: activeExec,
        exists: () => true,
        enforcePermissions: false,
        getuid: () => 0,
        probeAsUid: async () => ({
          ok: false,
          reason: "peer_unauthorized: peer uid is not admitted",
        }),
      },
    );
    expect(report.problems.some((problem) => problem.startsWith("probe:"))).toBe(true);
    expect(report.problems[0]).toContain("peer_unauthorized");
  });

  test("a privileged allowed uid warns without failing the run", async () => {
    const files = fixture({ socket: false });
    await listen(files.socketPath);
    const { passwd, group } = accountFiles(files.dir, { sudo: true });
    const report = await collectStatus(
      { hostPath: files.hostPath, keysPath: files.keysPath, socketPath: files.socketPath },
      {
        exec: activeExec,
        exists: (path) => path === EXECD_PATHS.unit,
        paths: {
          passwd,
          group,
          sudoers: join(files.dir, "sudoers"),
          sudoersDir: join(files.dir, "d"),
        },
        enforcePermissions: false,
        getuid: () => 0,
        probeAsUid: async () => ({
          ok: true,
          result: {
            available: true,
            version: "2.0.0",
            os: "linux",
            arch: "x64",
            hostId: "host_x",
            pinnedGrantKids: [],
            callerUid: 1001,
          },
        }),
      },
    );
    expect(report.problems).toEqual([]);
    expect(allWarnings(report).some((warning) => warning.includes('privileged group "sudo"'))).toBe(
      true,
    );
    expect(
      renderStatus(report).some((line) => line.includes("WARNING") && line.includes("privileged")),
    ).toBe(true);
  });

  test("without root the probes are skipped with the reason, not faked", async () => {
    const files = fixture({ socket: false });
    await listen(files.socketPath);
    const report = await collectStatus(
      { hostPath: files.hostPath, keysPath: files.keysPath, socketPath: files.socketPath },
      {
        exec: activeExec,
        exists: (path) => path === EXECD_PATHS.unit,
        enforcePermissions: false,
        getuid: () => 1000,
        probeAsUid: async () => {
          throw new Error("must not be called without root");
        },
      },
    );
    expect(report.problems).toEqual([]);
    expect(report.probes[0]?.outcome).toBeNull();
    expect(report.probes[0]?.problem).toContain("root is required");
  });
});

describe("runStatus", () => {
  test("prints the report and returns 1 when something is broken", async () => {
    const files = fixture();
    const out: string[] = [];
    const err: string[] = [];
    const code = await runStatus(
      {
        hostPath: join(files.dir, "absent.json"),
        keysPath: files.keysPath,
        socketPath: files.socketPath,
      },
      {
        exec: activeExec,
        exists: () => true,
        enforcePermissions: false,
        getuid: () => 0,
        out: (line) => out.push(line),
        err: (line) => err.push(line),
      },
    );
    expect(code).toBe(1);
    expect(out.at(-1)).toContain("verdict");
    expect(err.some((line) => line.includes("problem(s)"))).toBe(true);
  });
});

describe("selfCommand", () => {
  test("a compiled binary re-executes itself", () => {
    expect(selfCommand("/usr/local/sbin/muzzle-execd", ["/usr/local/sbin/muzzle-execd"])).toEqual([
      "/usr/local/sbin/muzzle-execd",
    ]);
  });

  test("a bun-script run keeps the script argument", () => {
    expect(selfCommand("/home/u/.bun/bin/bun", ["/home/u/.bun/bin/bun", "/srv/index.ts"])).toEqual([
      "/home/u/.bun/bin/bun",
      "/srv/index.ts",
    ]);
  });
});

describe("the root command PATH (T5)", () => {
  test("system directories precede /usr/local, so a dropped binary cannot shadow them", () => {
    // `status`, `keys set` and `uninstall` run root commands through this
    // PATH: a binary planted in /usr/local/sbin must never be picked instead
    // of the system /usr/sbin one.
    expect(EXECD_ROOT_PATH).toBe("/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin");
    const entries = EXECD_ROOT_PATH.split(":");
    expect(entries.indexOf("/usr/sbin")).toBeLessThan(entries.indexOf("/usr/local/sbin"));
    expect(entries.indexOf("/usr/bin")).toBeLessThan(entries.indexOf("/usr/local/bin"));
    expect(entries.indexOf("/sbin")).toBeLessThan(entries.indexOf("/usr/local/sbin"));
    expect(entries.indexOf("/bin")).toBeLessThan(entries.indexOf("/usr/local/bin"));
  });
});
