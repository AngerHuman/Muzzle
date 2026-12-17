import { describe, expect, test } from "bun:test";
import { DEFAULT_EXECD_VERSION_ALLOWED, type ExecdProbeResult } from "@muzzle/protocol/execd";
import { type ExclavePosture, isValidPosture } from "@muzzle/protocol/sudo";
import type { ExecdClient } from "../execd/client";
import { collectPosture } from "./posture";

/**
 * The posture is assembled from a fake `ExecdClient`: platform routing, the
 * probe → posture mapping (no `profiles`/`policyHash` on the wire in v2), the
 * `agentUid` the console prefills and the fail-closed fallbacks are this
 * file's contract. The UDS plumbing itself is covered by
 * `../execd/client.test.ts`.
 */

const AGENT_UID = 1001;

const PROBE_RESULT: ExecdProbeResult = {
  available: true,
  version: "2.0.0",
  os: "linux",
  arch: "x64",
  hostId: "host_test_0001",
  pinnedGrantKids: ["kid-1", "kid-2"],
  callerUid: 1000,
};

interface FakeExecd extends ExecdClient {
  probeCalls: number;
}

function fakeExecd(probe: () => Promise<ExecdProbeResult | null>): FakeExecd {
  const fake: FakeExecd = {
    probeCalls: 0,
    probe: async () => {
      fake.probeCalls += 1;
      return probe();
    },
    prepare: async () => {
      throw new Error("prepare must not be called");
    },
    exec: async () => {
      throw new Error("exec must not be called");
    },
    cancel: async () => false,
  };
  return fake;
}

function unavailable(overrides: Partial<ExclavePosture> = {}): ExclavePosture {
  return {
    os: "linux",
    arch: "x64",
    agentUid: AGENT_UID,
    execdVersionAllowed: DEFAULT_EXECD_VERSION_ALLOWED,
    executor: {
      available: false,
      version: null,
      hostId: null,
      pinnedGrantKids: [],
      callerUid: null,
    },
    ...overrides,
  };
}

describe("collectPosture", () => {
  test("darwin never touches the UDS", async () => {
    const execd = fakeExecd(async () => PROBE_RESULT);
    const posture = await collectPosture(execd, "darwin", "arm64", AGENT_UID);

    expect(execd.probeCalls).toBe(0);
    expect(posture).toEqual(unavailable({ os: "darwin", arch: "arm64" }));
    expect(isValidPosture(posture)).toBe(true);
  });

  test("win32 never touches the UDS", async () => {
    const execd = fakeExecd(async () => PROBE_RESULT);
    const posture = await collectPosture(execd, "win32", "x64", AGENT_UID);

    expect(execd.probeCalls).toBe(0);
    expect(posture).toEqual(unavailable({ os: "win32" }));
    expect(isValidPosture(posture)).toBe(true);
  });

  test("an unknown platform normalizes to linux but stays executor-less", async () => {
    const execd = fakeExecd(async () => PROBE_RESULT);
    const posture = await collectPosture(execd, "freebsd", "x64", AGENT_UID);

    expect(execd.probeCalls).toBe(0);
    expect(posture).toEqual(unavailable({ os: "linux" }));
    expect(isValidPosture(posture)).toBe(true);
  });

  test("linux without an executor answers unavailable, but still names the agent uid", async () => {
    const execd = fakeExecd(async () => null);
    const posture = await collectPosture(execd, "linux", "x64", AGENT_UID);

    expect(execd.probeCalls).toBe(1);
    expect(posture).toEqual(unavailable());
    expect(isValidPosture(posture)).toBe(true);
  });

  test("linux maps the probe result and drops the policy projections", async () => {
    const execd = fakeExecd(async () => PROBE_RESULT);
    const posture = await collectPosture(execd, "linux", "x64", AGENT_UID);

    expect(posture).toEqual({
      os: "linux",
      arch: "x64",
      agentUid: AGENT_UID,
      execdVersionAllowed: DEFAULT_EXECD_VERSION_ALLOWED,
      executor: {
        available: true,
        version: "2.0.0",
        hostId: "host_test_0001",
        pinnedGrantKids: ["kid-1", "kid-2"],
        callerUid: 1000,
      },
    });
    // v2 attests no policy at all: neither the hash nor a profile list.
    expect("profiles" in posture.executor).toBe(false);
    expect("policyHash" in posture.executor).toBe(false);
    expect(isValidPosture(posture)).toBe(true);
  });

  test("a probe result that fails isValidPosture degrades to unavailable", async () => {
    // A wrongly-typed field must not ride the attestation half-trusted.
    const execd = fakeExecd(async () => ({
      ...PROBE_RESULT,
      callerUid: "1000" as unknown as number,
    }));
    const posture = await collectPosture(execd, "linux", "x64", AGENT_UID);

    expect(posture).toEqual(unavailable());
    expect(isValidPosture(posture)).toBe(true);
  });

  test("the configured execdVersionAllowed rides the posture", async () => {
    const execd = fakeExecd(async () => PROBE_RESULT);
    const posture = await collectPosture(execd, "linux", "x64", AGENT_UID, "^2.1.0");

    expect(posture.execdVersionAllowed).toBe("^2.1.0");
    expect(isValidPosture(posture)).toBe(true);
    // An older posture without the field stays valid and reads as "*".
    const legacy = { ...posture };
    delete legacy.execdVersionAllowed;
    expect(isValidPosture(legacy)).toBe(true);
  });

  test("platform and arch default to the running process", async () => {
    const execd = fakeExecd(async () => PROBE_RESULT);
    const posture = await collectPosture(execd);

    expect(posture.arch).toBe(process.arch);
    expect(["linux", "darwin", "win32"]).toContain(posture.os);
    // The default agentUid is this process's uid: that is what the console
    // prefills into `--sudo-gate --allow-uid`.
    expect(posture.agentUid).toBe(typeof process.getuid === "function" ? process.getuid() : null);
  });
});
