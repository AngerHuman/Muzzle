import { describe, expect, test } from "bun:test";
import type { ExclavePosture } from "@muzzle/protocol/sudo";
import { type ExclaveSudoColumns, parseExclaveSudoState } from "./sudo-state";

function linuxPosture(): ExclavePosture {
  return {
    os: "linux",
    arch: "x64",
    agentUid: 1000,
    executor: {
      available: true,
      version: "2.0.0",
      hostId: "host-0001",
      pinnedGrantKids: ["kid1"],
      callerUid: 1000,
    },
  };
}

describe("parseExclaveSudoState", () => {
  const POSTURE_JSON = JSON.stringify(linuxPosture());

  function columns(overrides: Partial<ExclaveSudoColumns> = {}): ExclaveSudoColumns {
    return {
      enabled: 1,
      policy: "always",
      leaseExpiresAt: null,
      postureJson: null,
      postureAt: null,
      ...overrides,
    };
  }

  test("decodes a healthy row", () => {
    const parsed = parseExclaveSudoState(
      columns({ postureJson: POSTURE_JSON, postureAt: "2026-12-11T00:00:00.000Z" }),
    );

    expect(parsed).toEqual({
      enabled: true,
      policy: "always",
      leaseExpiresAt: null,
      posture: linuxPosture(),
      lastPostureAt: "2026-12-11T00:00:00.000Z",
    });
  });

  test("an unknown policy falls back to always; a known one rides through", () => {
    expect(parseExclaveSudoState(columns({ policy: "whenever" })).policy).toBe("always");
    expect(parseExclaveSudoState(columns({ policy: "lease" })).policy).toBe("lease");
  });

  test("an absent or malformed posture reads as null", () => {
    expect(parseExclaveSudoState(columns({ postureJson: null })).posture).toBeNull();
    expect(parseExclaveSudoState(columns({ postureJson: "{broken" })).posture).toBeNull();
    // Valid JSON, wrong shape: dropped by the runtime guard.
    expect(parseExclaveSudoState(columns({ postureJson: '{"os":"linux"}' })).posture).toBeNull();
    // A posture without agentUid fails the runtime guard: dropped fail-closed.
    expect(
      parseExclaveSudoState(columns({ postureJson: JSON.stringify({ os: "linux", arch: "x64" }) }))
        .posture,
    ).toBeNull();
    expect(parseExclaveSudoState(columns({ postureJson: POSTURE_JSON })).posture).toEqual(
      linuxPosture(),
    );
  });

  test("enabled accepts the DB number and a boolean alike", () => {
    expect(parseExclaveSudoState(columns({ enabled: 1 })).enabled).toBe(true);
    expect(parseExclaveSudoState(columns({ enabled: 0 })).enabled).toBe(false);
    expect(parseExclaveSudoState(columns({ enabled: true })).enabled).toBe(true);
    expect(parseExclaveSudoState(columns({ enabled: false })).enabled).toBe(false);
  });
});
