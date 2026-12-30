import { describe, expect, test } from "bun:test";
import { EXECD_UNIT_PATH, execdSystemdUnit, grantKeysJson } from "./daemon-unit";
import { DEFAULT_EXECD_SOCKET_GROUP } from "./execd";
import { DEFAULT_HOST_STATE_PATH, EXECD_STATE_DIR_NAME } from "./host-state";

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

  test("passes host state and grant keys as arguments, never as environment", () => {
    const unit = execdSystemdUnit();
    expect(unit).toContain("--host /var/lib/muzzle-execd/host.json");
    expect(unit).toContain("--keys /etc/muzzle/grant-keys.json");
    expect(unit).not.toContain("--config");
    expect(unit).not.toContain("--policy");
    expect(unit).not.toContain("executor.json");
    expect(unit).not.toContain("sudo-policy.json");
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
    expect(unit).toContain("--host /var/lib/muzzle-execd/host.json");
    expect(unit).toContain("--keys /etc/muzzle-custom/grant-keys.json");
    expect(unit).toContain("Group=agents");
    expect(unit).toContain("RuntimeDirectory=muzzle-run");
    expect(unit).toContain("StateDirectory=muzzle-state");
  });

  test("derives its paths and group from the shared contract constants (SSOT-12)", () => {
    const unit = execdSystemdUnit();
    expect(unit).toContain(`Group=${DEFAULT_EXECD_SOCKET_GROUP}`);
    expect(unit).toContain(`StateDirectory=${EXECD_STATE_DIR_NAME}`);
    expect(unit).toContain(`--host ${DEFAULT_HOST_STATE_PATH}`);
    // The derived defaults are the documented values.
    expect(DEFAULT_EXECD_SOCKET_GROUP).toBe("muzzle-sudo");
    expect(EXECD_STATE_DIR_NAME).toBe("muzzle-execd");
    expect(DEFAULT_HOST_STATE_PATH).toBe("/var/lib/muzzle-execd/host.json");
  });

  test("exposes the canonical unit path", () => {
    expect(EXECD_UNIT_PATH).toBe("/etc/systemd/system/muzzle-execd.service");
  });

  test("does not restrict address families (regression: scope payload inherits the unit's seccomp)", () => {
    // `systemd-run --scope` forks the payload inside the execd unit, so a
    // `RestrictAddressFamilies=AF_UNIX AF_NETLINK` line here was inherited by
    // the payload as an irrevocable seccomp filter: root commands got
    // EAFNOSUPPORT for AF_INET/AF_INET6 (`apt-get update` failed with
    // "Temporary failure resolving"). The daemon still opens no network
    // listener on its own — that is a property of the binary, not of the unit.
    const unit = execdSystemdUnit();
    expect(unit).not.toContain("RestrictAddressFamilies");
    expect(unit).not.toMatch(/AF_INET|AF_NETLINK/);
  });

  test("carries no sandboxing a `systemd-run --scope` child would inherit", () => {
    // Seccomp filters, mount-namespace options and the umask of this unit all
    // cross fork/exec into the `systemd-run` wrapper and the payload it spawns,
    // so any of them would constrain the command, not just the daemon
    // (read-only /root via ProtectHome, 0640 file modes via UMask=0027, …).
    // Command policy belongs to the Hub; only explicitly neutral directives
    // stay, so the payload runs like a plain root process on the host.
    const unit = execdSystemdUnit();
    const inheritedKeys = [
      "RestrictAddressFamilies",
      "SystemCallFilter",
      "ProtectHome",
      "ProtectSystem",
      "PrivateDevices",
      "PrivateTmp=yes",
      "PrivateUsers",
      "RestrictNamespaces",
      "IPAddressDeny",
      "CapabilityBoundingSet",
      "MemoryDenyWriteExecute",
    ];
    for (const key of inheritedKeys) {
      expect(unit).not.toContain(key);
    }
    expect(unit).not.toMatch(/^UMask=/m);
    // The two deliberately neutral directives remain, so nobody re-sandboxes
    // the payload by flipping them.
    expect(unit).toContain("PrivateTmp=no");
    expect(unit).toContain("NoNewPrivileges=no");
  });
});

describe("grantKeysJson", () => {
  test("emits a key list in the given order", () => {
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
