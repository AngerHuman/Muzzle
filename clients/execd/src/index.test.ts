import { afterEach, describe, expect, test } from "bun:test";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { GrantKeySet } from "./config";
import { parseArgs, reloadState, USAGE } from "./index";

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

describe("reloadState", () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  function writeKeys(path: string): string {
    const { publicKey } = generateKeyPairSync("ed25519");
    const der = publicKey.export({ type: "spki", format: "der" });
    const kid = createHash("sha256").update(der).digest("hex").slice(0, 16);
    const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    writeFileSync(path, JSON.stringify({ v: 1, keys: [{ kid, alg: "ed25519", pubPem }] }));
    return kid;
  }

  function writePolicy(path: string, body: unknown): void {
    writeFileSync(path, JSON.stringify(body));
  }

  const emptyKeys: GrantKeySet = { keys: [], byKid: new Map() };

  test("a healthy reload swaps both keys and policy", () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-reload-"));
    dirs.push(dir);
    const keysPath = join(dir, "keys.json");
    const policyPath = join(dir, "policy.json");
    const kid = writeKeys(keysPath);
    writePolicy(policyPath, { v: 1, profiles: [] });

    const next = reloadState(
      { keysPath, policyPath },
      { keys: emptyKeys },
      { enforcePermissions: false },
    );
    expect(next.errors).toEqual([]);
    expect(next.keys.keys.map((key) => key.kid)).toEqual([kid]);
    expect(next.policy.policyHash).toMatch(/^[0-9a-f]{64}$/);
  });

  test("a corrupt key file keeps the previous set", () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-reload-"));
    dirs.push(dir);
    const keysPath = join(dir, "keys.json");
    const policyPath = join(dir, "policy.json");
    writeFileSync(keysPath, "{ broken");
    writePolicy(policyPath, { v: 1, profiles: [] });

    const previous: GrantKeySet = { keys: [], byKid: new Map([["keep", {} as never]]) };
    const next = reloadState(
      { keysPath, policyPath },
      { keys: previous },
      { enforcePermissions: false },
    );
    expect(next.keys).toBe(previous);
    expect(next.errors[0]).toContain("keeping previous keys");
  });

  test("a deleted key file becomes an explicit deny-all set", () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-reload-"));
    dirs.push(dir);
    const policyPath = join(dir, "policy.json");
    writePolicy(policyPath, { v: 1, profiles: [] });

    const next = reloadState(
      { keysPath: join(dir, "missing.json"), policyPath },
      { keys: { keys: [], byKid: new Map([["old", {} as never]]) } },
      { enforcePermissions: false },
    );
    expect(next.keys.keys).toEqual([]);
    expect(next.keys.byKid.size).toBe(0);
  });

  test("a broken or missing policy becomes deny-all", () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-reload-"));
    dirs.push(dir);
    const keysPath = join(dir, "keys.json");
    writeKeys(keysPath);

    for (const policyPath of [join(dir, "missing.json"), join(dir, "broken.json")]) {
      if (policyPath.endsWith("broken.json")) writeFileSync(policyPath, "{ nope");
      const next = reloadState(
        { keysPath, policyPath },
        { keys: emptyKeys },
        { enforcePermissions: false },
      );
      expect(next.policy.policyHash).toBeNull();
      expect(next.policy.profiles).toEqual([]);
      expect(next.policy.error).not.toBeNull();
      expect(next.errors).toHaveLength(1);
    }
  });
});
