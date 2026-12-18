import { afterEach, describe, expect, test } from "bun:test";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DEFAULT_HOST_STATE_PATH, type HostState } from "@muzzle/protocol/host-state";
import type { GrantKeySet } from "./config";
import { main, parseArgs, reloadState, USAGE } from "./index";
import { EXECD_VERSION, normalizeExecdVersion } from "./version";

/** The execd's own SemVer, read from the source of truth — never hardcoded. */
const FILE_VERSION = readFileSync(join(import.meta.dir, "..", "version.txt"), "utf8").trim();

describe("parseArgs", () => {
  test("defaults to the systemd paths and run mode", () => {
    expect(parseArgs([])).toEqual({
      mode: "run",
      hostPath: "/var/lib/muzzle-execd/host.json",
      keysPath: "/etc/muzzle/grant-keys.json",
      socketPath: null,
      socketGroup: null,
      jtiDbPath: null,
      shimPath: null,
      sourceKeysPath: null,
      purge: false,
      force: false,
    });
  });

  test("parses the ops subcommands", () => {
    expect(parseArgs(["status"]).mode).toBe("status");
    expect(parseArgs(["run"]).mode).toBe("run");

    const keysSet = parseArgs(["keys", "set", "/tmp/rotated.json"]);
    expect(keysSet.mode).toBe("keys-set");
    expect(keysSet.sourceKeysPath).toBe("/tmp/rotated.json");
    expect(keysSet.keysPath).toBe("/etc/muzzle/grant-keys.json");

    const uninstall = parseArgs(["uninstall", "--purge", "--force"]);
    expect(uninstall.mode).toBe("uninstall");
    expect(uninstall.purge).toBe(true);
    expect(uninstall.force).toBe(true);

    // Flags may precede or follow the subcommand, and `--keys` retargets the
    // rotation target the same way the unit's flag does.
    const retargeted = parseArgs(["--keys", "/tmp/keys.json", "keys", "set", "/tmp/new.json"]);
    expect(retargeted.mode).toBe("keys-set");
    expect(retargeted.keysPath).toBe("/tmp/keys.json");
    expect(parseArgs(["status", "--host", "/tmp/host.json"]).hostPath).toBe("/tmp/host.json");
  });

  test("the hidden probe mode is selected by --probe", () => {
    expect(parseArgs(["--probe", "--socket", "/tmp/exec.sock"])).toMatchObject({
      mode: "probe",
      socketPath: "/tmp/exec.sock",
    });
  });

  test("rejects a malformed subcommand instead of guessing", () => {
    expect(() => parseArgs(["keys"])).toThrow("expected `keys set <path>`");
    expect(() => parseArgs(["keys", "get", "/tmp/k.json"])).toThrow("unknown command: keys");
    expect(() => parseArgs(["keys", "set"])).toThrow("requires a <path>");
    expect(() => parseArgs(["status", "extra"])).toThrow("takes no arguments");
    expect(() => parseArgs(["restart"])).toThrow("unknown command: restart");
    expect(() => parseArgs(["--purge"])).toThrow("only valid for `uninstall`");
    expect(() => parseArgs(["status", "--force"])).toThrow("only valid for `uninstall`");
  });

  test("the host default is the one the unit and the installer share", () => {
    expect(parseArgs([]).hostPath).toBe(DEFAULT_HOST_STATE_PATH);
  });

  test("accepts both --flag value and --flag=value", () => {
    const spaced = parseArgs([
      "--host",
      "/tmp/host.json",
      "--keys",
      "/tmp/keys.json",
      "--socket",
      "/tmp/exec.sock",
    ]);
    expect(spaced).toMatchObject({
      hostPath: "/tmp/host.json",
      keysPath: "/tmp/keys.json",
      socketPath: "/tmp/exec.sock",
    });

    const inline = parseArgs(["--host=/tmp/host.json", "--socket=/tmp/exec.sock"]);
    expect(inline.hostPath).toBe("/tmp/host.json");
    expect(inline.socketPath).toBe("/tmp/exec.sock");
  });

  test("selects the offline modes", () => {
    expect(parseArgs(["--version"]).mode).toBe("version");
    expect(parseArgs(["-v"]).mode).toBe("version");
    expect(parseArgs(["--requires-shim"]).mode).toBe("requires-shim");
    expect(parseArgs(["--help"]).mode).toBe("help");
    expect(parseArgs(["-h"]).mode).toBe("help");
  });

  test("--requires-shim prints true: the installer capability probe", async () => {
    // Every build from this tree execs payloads through the fd-exec shim, so
    // the probe always answers "true"; pre-shim builds exit 2 on the unknown
    // flag instead (verified against a legacy binary, not unit-testable here).
    const writes: string[] = [];
    const original = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: unknown) => {
      writes.push(String(chunk));
      return true;
    }) as typeof process.stdout.write;
    try {
      expect(await main(["--requires-shim"])).toBe(0);
    } finally {
      process.stdout.write = original;
    }
    expect(writes).toEqual(["true\n"]);
  });

  test("--version prints exactly the embedded execd SemVer as one line", async () => {
    // Running from source reads version.txt (a compiled binary gets it
    // inlined by build.sh) — either way one line, no protocol version.
    expect(EXECD_VERSION).toBe(FILE_VERSION);
    const writes: string[] = [];
    const original = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: unknown) => {
      writes.push(String(chunk));
      return true;
    }) as typeof process.stdout.write;
    try {
      expect(await main(["--version"])).toBe(0);
    } finally {
      process.stdout.write = original;
    }
    expect(writes).toEqual([`${FILE_VERSION}\n`]);
  });

  test("normalizeExecdVersion validates through the shared SemVer shape", () => {
    expect(normalizeExecdVersion("1.2.3")).toBe("1.2.3");
    expect(normalizeExecdVersion(" v1.2.3-rc.1\n")).toBe("v1.2.3-rc.1");
    expect(normalizeExecdVersion("2.1")).toBe("");
    expect(normalizeExecdVersion(undefined)).toBe("");
  });

  test("rejects unknown flags and missing values", () => {
    expect(() => parseArgs(["--nope"])).toThrow("unknown argument");
    expect(() => parseArgs(["--host"])).toThrow("requires a value");
    // The v1 flags are gone: a unit file that still passes them must fail
    // loudly instead of silently starting the executor on defaults.
    expect(() => parseArgs(["--config", "/etc/muzzle/executor.json"])).toThrow("unknown argument");
    expect(() => parseArgs(["--policy", "/etc/muzzle/sudo-policy.json"])).toThrow(
      "unknown argument",
    );
    expect(() => parseArgs(["--print-unit"])).toThrow("unknown argument");
    expect(() => parseArgs(["--check-config"])).toThrow("unknown argument");
  });

  test("usage names every flag and command, and no v1 flag", () => {
    for (const flag of [
      "--host",
      "--keys",
      "--socket",
      "--socket-group",
      "--jti",
      "--shim",
      "--version",
      "--requires-shim",
      "--help",
      "--purge",
      "--force",
    ]) {
      expect(USAGE).toContain(flag);
    }
    for (const command of ["status", "keys set <path>", "uninstall"]) {
      expect(USAGE).toContain(command);
    }
    for (const gone of ["--config", "--policy", "--print-unit", "--check-config"]) {
      expect(USAGE).not.toContain(gone);
    }
    // The hidden probe stays out of the operator-facing help.
    expect(USAGE).not.toContain("--probe");
    expect(USAGE).toContain("SIGHUP");
  });
});

describe("reloadState", () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  function tempDir(): string {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-reload-"));
    dirs.push(dir);
    return dir;
  }

  function writeKeys(path: string): string {
    const { publicKey } = generateKeyPairSync("ed25519");
    const der = publicKey.export({ type: "spki", format: "der" });
    const kid = createHash("sha256").update(der).digest("hex").slice(0, 16);
    const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    writeFileSync(path, JSON.stringify({ v: 1, keys: [{ kid, alg: "ed25519", pubPem }] }));
    return kid;
  }

  function writeHost(path: string, body: unknown): void {
    writeFileSync(path, JSON.stringify(body));
  }

  function hostState(overrides: Partial<HostState> = {}): HostState {
    return {
      v: 1,
      hostId: "host_0194f0c0-1111-7222-8333-444455556666",
      allowedUids: [1000],
      allowedExclaves: ["ex_test"],
      ...overrides,
    };
  }

  const emptyKeys: GrantKeySet = { keys: [], byKid: new Map() };

  test("a healthy reload swaps both the host state and the keys", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    const hostPath = join(dir, "host.json");
    const kid = writeKeys(keysPath);
    writeHost(hostPath, {
      v: 1,
      hostId: "host_0194f0c0-1111-7222-8333-444455556666",
      allowedUids: [1000, 1001],
      allowedExclaves: ["ex_test", "ex_second"],
    });

    const next = reloadState(
      { keysPath, hostPath },
      { host: hostState(), keys: emptyKeys },
      { enforcePermissions: false },
    );
    expect(next.errors).toEqual([]);
    expect(next.keys.keys.map((key) => key.kid)).toEqual([kid]);
    expect(next.host.allowedUids).toEqual([1000, 1001]);
    expect(next.host.allowedExclaves).toEqual(["ex_test", "ex_second"]);
  });

  test("a corrupt key file keeps the previous set", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    const hostPath = join(dir, "host.json");
    writeFileSync(keysPath, "{ broken");
    writeHost(hostPath, hostState());

    const previous: GrantKeySet = { keys: [], byKid: new Map([["keep", {} as never]]) };
    const next = reloadState(
      { keysPath, hostPath },
      { host: hostState(), keys: previous },
      { enforcePermissions: false },
    );
    expect(next.keys).toBe(previous);
    expect(next.errors[0]).toContain("keeping previous keys");
  });

  test("a deleted key file becomes an explicit deny-all set", () => {
    const dir = tempDir();
    const hostPath = join(dir, "host.json");
    writeHost(hostPath, hostState());

    const next = reloadState(
      { keysPath: join(dir, "missing.json"), hostPath },
      { host: hostState(), keys: { keys: [], byKid: new Map([["old", {} as never]]) } },
      { enforcePermissions: false },
    );
    expect(next.keys.keys).toEqual([]);
    expect(next.keys.byKid.size).toBe(0);
  });

  test("a broken or absent host.json keeps the previous state", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    writeKeys(keysPath);
    const previous = hostState();

    for (const hostPath of [join(dir, "missing.json"), join(dir, "broken.json")]) {
      if (hostPath.endsWith("broken.json")) writeFileSync(hostPath, "{ nope");
      const next = reloadState(
        { keysPath, hostPath },
        { host: previous, keys: emptyKeys },
        { enforcePermissions: false },
      );
      // Keeping the previous state is the safe half: the uids/exclaves already
      // being served keep working instead of locking every agent out.
      expect(next.host).toBe(previous);
      expect(next.errors).toHaveLength(1);
      expect(next.errors[0]).toContain("keeping previous state");
    }
  });

  test("a changed hostId is refused: the identity is immutable mid-flight", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    const hostPath = join(dir, "host.json");
    writeKeys(keysPath);
    // A new hostId on disk would invalidate every grant already signed for
    // the old one, so the reload keeps the running state and says why.
    writeHost(hostPath, {
      v: 1,
      hostId: "host_0194f0c0-9999-7222-8333-444455556666",
      allowedUids: [1000, 1002],
      allowedExclaves: ["ex_test"],
    });

    const previous = hostState();
    const next = reloadState(
      { keysPath, hostPath },
      { host: previous, keys: emptyKeys },
      { enforcePermissions: false },
    );
    expect(next.host).toBe(previous);
    expect(next.host.hostId).toBe(previous.hostId);
    // The uid list rode along with the refused file, so it is not applied.
    expect(next.host.allowedUids).toEqual([1000]);
    expect(next.errors).toHaveLength(1);
    expect(next.errors[0]).toContain("hostId changed");
    expect(next.errors[0]).toContain("immutable");
  });

  test("a fresh host.json with the same hostId only widens the lists", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    const hostPath = join(dir, "host.json");
    writeKeys(keysPath);
    writeHost(hostPath, {
      v: 1,
      hostId: "host_0194f0c0-1111-7222-8333-444455556666",
      allowedUids: [1000, 1003],
      allowedExclaves: ["ex_test", "ex_third"],
    });

    const next = reloadState(
      { keysPath, hostPath },
      { host: hostState(), keys: emptyKeys },
      { enforcePermissions: false },
    );
    expect(next.errors).toEqual([]);
    expect(next.host.allowedUids).toEqual([1000, 1003]);
    expect(next.host.allowedExclaves).toEqual(["ex_test", "ex_third"]);
  });
});
