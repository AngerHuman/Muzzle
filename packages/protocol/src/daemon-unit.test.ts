import { describe, expect, test } from "bun:test";
import {
  EXECD_UNIT_PATH,
  execdSystemdUnit,
  executorJsonExample,
  grantKeysJson,
  sudoPolicyJsonExample,
} from "./daemon-unit";

describe("execdSystemdUnit", () => {
  test("is a root service in the socket group with matching runtime dir modes", () => {
    const unit = execdSystemdUnit();
    expect(unit).toContain("[Unit]");
    expect(unit).toContain("User=root");
    expect(unit).toContain("Group=muzzle-sudo");
    expect(unit).toContain("RuntimeDirectory=muzzle");
    expect(unit).toContain("RuntimeDirectoryMode=0750");
    expect(unit).toContain("StateDirectory=muzzle-execd");
    expect(unit).toContain("StateDirectoryMode=0700");
    expect(unit).toContain("ExecReload=/bin/kill -HUP $MAINPID");
    expect(unit).toContain("WantedBy=multi-user.target");
    // The 0750 directory and the 0660 socket must share one group; a root-only
    // runtime dir would make the socket unreachable for the agent group.
    expect(unit).toMatch(/Group=muzzle-sudo[\s\S]*RuntimeDirectory=muzzle/);
  });

  test("passes the three config files as arguments, never as environment", () => {
    const unit = execdSystemdUnit();
    expect(unit).toContain("--config /etc/muzzle/executor.json");
    expect(unit).toContain("--keys /etc/muzzle/grant-keys.json");
    expect(unit).toContain("--policy /etc/muzzle/sudo-policy.json");
    expect(unit).not.toContain("Environment=");
  });

  test("honours custom paths and group", () => {
    const unit = execdSystemdUnit({
      binaryPath: "/opt/muzzle/muzzle-execd",
      configDir: "/etc/muzzle-custom",
      socketGroup: "agents",
      runtimeDir: "muzzle-run",
      stateDir: "muzzle-state",
    });
    expect(unit).toContain("ExecStart=/opt/muzzle/muzzle-execd");
    expect(unit).toContain("--config /etc/muzzle-custom/executor.json");
    expect(unit).toContain("Group=agents");
    expect(unit).toContain("RuntimeDirectory=muzzle-run");
    expect(unit).toContain("StateDirectory=muzzle-state");
  });

  test("exposes the canonical unit path", () => {
    expect(EXECD_UNIT_PATH).toBe("/etc/systemd/system/muzzle-execd.service");
  });
});

describe("grantKeysJson", () => {
  test("emits a v1 key list in the given order", () => {
    const json = grantKeysJson([
      { kid: "oldkid", alg: "ed25519", pubPem: "-----BEGIN PUBLIC KEY-----\nold\n" },
      { kid: "newkid", alg: "ml-dsa-65", pubPem: "-----BEGIN PUBLIC KEY-----\nnew\n" },
    ]);
    const parsed = JSON.parse(json);
    expect(parsed.v).toBe(1);
    expect(parsed.keys.map((key: { kid: string }) => key.kid)).toEqual(["oldkid", "newkid"]);
    expect(parsed.keys[0].alg).toBe("ed25519");
    expect(parsed.keys[1].alg).toBe("ml-dsa-65");
    expect(json.endsWith("\n")).toBe(true);
  });

  test("an empty list is still valid JSON (deny-all on the host)", () => {
    expect(JSON.parse(grantKeysJson([]))).toEqual({ v: 1, keys: [] });
  });

  test("trailingNewline: false serves the REST shape (no final \\n)", () => {
    const keys = [{ kid: "kid1", alg: "ed25519", pubPem: "-----BEGIN PUBLIC KEY-----\nk\n" }];
    const withNewline = grantKeysJson(keys);
    const rest = grantKeysJson(keys, { trailingNewline: false });
    expect(withNewline.endsWith("\n")).toBe(true);
    expect(rest.endsWith("\n")).toBe(false);
    expect(rest).toBe(withNewline.slice(0, -1));
    expect(JSON.parse(rest)).toEqual(JSON.parse(withNewline));
  });
});

describe("executorJsonExample", () => {
  test("defaults are a parseable, sandboxed host config", () => {
    const parsed = JSON.parse(executorJsonExample());
    expect(parsed.v).toBe(1);
    expect(parsed.socketPath).toBe("/run/muzzle/exec.sock");
    expect(parsed.allowedUids).toEqual([1000]);
    expect(parsed.maxGrantTtlSec).toBeLessThanOrEqual(60);
    expect(parsed.jtiDbPath).toBe("/var/lib/muzzle-execd/jti.db");
  });

  test("honours hostId and allowedUids overrides", () => {
    const parsed = JSON.parse(executorJsonExample({ hostId: "host_test", allowedUids: [1001] }));
    expect(parsed.hostId).toBe("host_test");
    expect(parsed.allowedUids).toEqual([1001]);
  });
});

describe("sudoPolicyJsonExample", () => {
  test("is a narrow, shell-free profile", () => {
    const parsed = JSON.parse(sudoPolicyJsonExample());
    expect(parsed.v).toBe(1);
    expect(parsed.profiles).toHaveLength(1);
    expect(parsed.profiles[0].execPath).toBe("/usr/bin/systemctl");
    expect(parsed.profiles[0].argv.length).toBeGreaterThan(0);
    // No interpreter may appear as an exec path in the shipped example.
    expect(parsed.profiles[0].execPath).not.toMatch(/\b(?:sh|bash|python|perl|node|bun)$/);
  });
});
