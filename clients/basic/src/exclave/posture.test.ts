import { describe, expect, test } from "bun:test";
import type { ExecdProbeResult } from "@muzzle/protocol/execd";
import { type ExclavePosture, isValidPosture } from "@muzzle/protocol/sudo";
import type { ExecdClient } from "../execd/client";
import { collectPosture } from "./posture";

/**
 * The posture is assembled from a fake `ExecdClient`: platform routing, the
 * probe → posture mapping (no `profiles` on the wire) and the fail-closed
 * fallbacks are this file's contract. The UDS plumbing itself is covered by
 * `../execd/client.test.ts`.
 */

const PROBE_RESULT: ExecdProbeResult = {
  available: true,
  version: "1.0.0",
  os: "linux",
  arch: "x64",
  hostId: "host_test_0001",
  policyHash: "a".repeat(64),
  pinnedGrantKids: ["kid-1", "kid-2"],
  callerUid: 1000,
  profiles: ["systemctl-app"],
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
    executor: {
      available: false,
      version: null,
      hostId: null,
      policyHash: null,
      pinnedGrantKids: [],
      callerUid: null,
    },
    ...overrides,
  };
}

describe("collectPosture", () => {
  test("darwin never touches the UDS", async () => {
    const execd = fakeExecd(async () => PROBE_RESULT);
    const posture = await collectPosture(execd, "darwin", "arm64");

    expect(execd.probeCalls).toBe(0);
    expect(posture).toEqual(unavailable({ os: "darwin", arch: "arm64" }));
    expect(isValidPosture(posture)).toBe(true);
  });

  test("win32 never touches the UDS", async () => {
    const execd = fakeExecd(async () => PROBE_RESULT);
    const posture = await collectPosture(execd, "win32", "x64");

    expect(execd.probeCalls).toBe(0);
    expect(posture).toEqual(unavailable({ os: "win32" }));
    expect(isValidPosture(posture)).toBe(true);
  });

  test("an unknown platform normalizes to linux but stays executor-less", async () => {
    const execd = fakeExecd(async () => PROBE_RESULT);
    const posture = await collectPosture(execd, "freebsd", "x64");

    expect(execd.probeCalls).toBe(0);
    expect(posture).toEqual(unavailable({ os: "linux" }));
    expect(isValidPosture(posture)).toBe(true);
  });

  test("linux without an executor answers unavailable", async () => {
    const execd = fakeExecd(async () => null);
    const posture = await collectPosture(execd, "linux", "x64");

    expect(execd.probeCalls).toBe(1);
    expect(posture).toEqual(unavailable());
    expect(isValidPosture(posture)).toBe(true);
  });

  test("linux maps the probe result and drops profiles", async () => {
    const execd = fakeExecd(async () => PROBE_RESULT);
    const posture = await collectPosture(execd, "linux", "x64");

    expect(posture).toEqual({
      os: "linux",
      arch: "x64",
      executor: {
        available: true,
        version: "1.0.0",
        hostId: "host_test_0001",
        policyHash: "a".repeat(64),
        pinnedGrantKids: ["kid-1", "kid-2"],
        callerUid: 1000,
      },
    });
    expect("profiles" in posture.executor).toBe(false);
    expect(isValidPosture(posture)).toBe(true);
  });

  test("a probe result that fails isValidPosture degrades to unavailable", async () => {
    // A wrongly-typed field must not ride the attestation half-trusted.
    const execd = fakeExecd(async () => ({
      ...PROBE_RESULT,
      callerUid: "1000" as unknown as number,
    }));
    const posture = await collectPosture(execd, "linux", "x64");

    expect(posture).toEqual(unavailable());
    expect(isValidPosture(posture)).toBe(true);
  });

  test("a throwing probe degrades to unavailable", async () => {
    const execd = fakeExecd(async () => {
      throw new Error("socket gone");
    });
    const posture = await collectPosture(execd, "linux", "x64");

    expect(posture).toEqual(unavailable());
    expect(isValidPosture(posture)).toBe(true);
  });

  test("platform and arch default to the running process", async () => {
    const execd = fakeExecd(async () => PROBE_RESULT);
    const posture = await collectPosture(execd);

    expect(posture.arch).toBe(process.arch);
    expect(["linux", "darwin", "win32"]).toContain(posture.os);
  });
});
