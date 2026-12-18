import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_HOST_STATE_PATH } from "@muzzle/protocol/host-state";
import { main, parseArgs, USAGE } from "./index";
import { EXECD_VERSION, normalizeExecdVersion } from "./version";

/**
 * The raw version.txt content. The --version expectation is derived from this
 * file DIRECTLY (one bare SemVer line), independently of
 * `normalizeExecdVersion` — comparing two outputs of the same normalizer
 * would pass even if the normalizer itself drifted.
 */
const RAW_VERSION_FILE = readFileSync(join(import.meta.dir, "..", "version.txt"), "utf8");
const EXPECTED_VERSION = RAW_VERSION_FILE.trim();

describe("parseArgs", () => {
  test("defaults to the systemd paths and run mode", () => {
    expect(parseArgs([])).toEqual({
      mode: "run",
      hostPath: "/var/lib/muzzle-execd/host.json",
      keysPath: "/etc/muzzle/grant-keys.json",
      socketPath: null,
      socketGroup: null,
      jtiDbPath: null,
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
    expect(parseArgs(["--help"]).mode).toBe("help");
    expect(parseArgs(["-h"]).mode).toBe("help");
  });

  test("--version prints exactly the embedded execd SemVer as one line", async () => {
    // The file carries exactly one bare SemVer line — pinned here without
    // the DTO normalizer, so a normalizer drift cannot hide behind it.
    expect(RAW_VERSION_FILE).toBe(`${EXPECTED_VERSION}\n`);
    expect(EXPECTED_VERSION).toMatch(
      /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$/,
    );
    // Running from source reads version.txt (a compiled binary gets it
    // inlined by build.sh) — either way one line, no protocol version.
    expect(EXECD_VERSION).toBe(EXPECTED_VERSION);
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
    expect(writes).toEqual([`${EXPECTED_VERSION}\n`]);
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
      "--version",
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
