import { describe, expect, test } from "bun:test";
import { DEFAULT_EXECD_SOCKET_GROUP, DEFAULT_EXECD_SOCKET_PATH } from "@muzzle/protocol/execd";
import { DEFAULT_HOST_STATE_PATH } from "@muzzle/protocol/host-state";
import { EXECD_SOCKET_GROUP, SUDO_GATE_PATHS } from "./paths";

/**
 * The installer's path table parity (SSOT-12): every muzzle-owned location
 * derives from the shared protocol constants — the same values the generated
 * systemd unit and the executor's compiled-in defaults carry — so the
 * installer, the unit and the daemon cannot drift apart.
 */
describe("sudo-gate paths parity", () => {
  test("the socket group is the shared protocol constant", () => {
    expect(EXECD_SOCKET_GROUP).toBe(DEFAULT_EXECD_SOCKET_GROUP);
    expect(EXECD_SOCKET_GROUP).toBe("muzzle-sudo");
  });

  test("the muzzle-owned paths are the shared protocol constants", () => {
    expect(SUDO_GATE_PATHS.hostState).toBe(DEFAULT_HOST_STATE_PATH);
    expect(SUDO_GATE_PATHS.socket).toBe(DEFAULT_EXECD_SOCKET_PATH);
    expect(SUDO_GATE_PATHS.hostState).toBe("/var/lib/muzzle-execd/host.json");
    expect(SUDO_GATE_PATHS.socket).toBe("/run/muzzle/exec.sock");
  });
});
