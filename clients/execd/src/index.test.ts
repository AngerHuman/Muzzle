import { describe, expect, test } from "bun:test";
import { parseArgs, USAGE } from "./index";

describe("parseArgs", () => {
  test("defaults to the systemd paths and run mode", () => {
    expect(parseArgs([])).toEqual({
      mode: "run",
      configPath: "/etc/muzzle/executor.json",
      keysPath: "/etc/muzzle/grant-keys.json",
      policyPath: "/etc/muzzle/sudo-policy.json",
      socketPath: null,
    });
  });

  test("accepts both --flag value and --flag=value", () => {
    const spaced = parseArgs([
      "--config",
      "/tmp/executor.json",
      "--keys",
      "/tmp/keys.json",
      "--policy",
      "/tmp/policy.json",
      "--socket",
      "/tmp/exec.sock",
    ]);
    expect(spaced).toMatchObject({
      configPath: "/tmp/executor.json",
      keysPath: "/tmp/keys.json",
      policyPath: "/tmp/policy.json",
      socketPath: "/tmp/exec.sock",
    });

    const inline = parseArgs(["--config=/tmp/executor.json", "--socket=/tmp/exec.sock"]);
    expect(inline.configPath).toBe("/tmp/executor.json");
    expect(inline.socketPath).toBe("/tmp/exec.sock");
  });

  test("selects the offline modes", () => {
    expect(parseArgs(["--print-unit"]).mode).toBe("print-unit");
    expect(parseArgs(["--check-config"]).mode).toBe("check-config");
    expect(parseArgs(["--help"]).mode).toBe("help");
    expect(parseArgs(["-h"]).mode).toBe("help");
  });

  test("rejects unknown flags and missing values", () => {
    expect(() => parseArgs(["--nope"])).toThrow("unknown argument");
    expect(() => parseArgs(["--config"])).toThrow("requires a value");
  });

  test("usage names every flag", () => {
    for (const flag of [
      "--config",
      "--keys",
      "--policy",
      "--socket",
      "--print-unit",
      "--check-config",
    ]) {
      expect(USAGE).toContain(flag);
    }
  });
});
