import { describe, expect, test } from "bun:test";
import type { ExclavePosture } from "@muzzle/protocol/sudo";
import { type ExclaveSudoColumns, parseExclaveSudoState } from "./sudo-state";

function linuxPosture(): ExclavePosture {
  return {
    os: "linux",
    arch: "x64",
    executor: {
      available: true,
      version: "1.0.0",
      hostId: "host_1",
      policyHash: "a".repeat(64),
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
      allowedBinsJson: '["echo","*"]',
      leaseExpiresAt: null,
      postureJson: null,
      postureAt: null,
      ...overrides,
    };
  }

  test("decodes a healthy row without the corrupt flag", () => {
    const parsed = parseExclaveSudoState(
      columns({ postureJson: POSTURE_JSON, postureAt: "2026-12-11T00:00:00.000Z" }),
    );

    expect(parsed.allowedBinsCorrupt).toBe(false);
    expect(parsed.state).toEqual({
      enabled: true,
      policy: "always",
      allowedBins: ["echo", "*"],
      leaseExpiresAt: null,
      posture: linuxPosture(),
      lastPostureAt: "2026-12-11T00:00:00.000Z",
    });
    expect("allowedBinsCorrupt" in parsed.state).toBe(false);
  });

  test("an unknown policy falls back to always; a known one rides through", () => {
    expect(parseExclaveSudoState(columns({ policy: "whenever" })).state.policy).toBe("always");
    expect(parseExclaveSudoState(columns({ policy: "lease" })).state.policy).toBe("lease");
  });

  test("a corrupt bins blob degrades to [] and flags the corrupt scope", () => {
    // Not a JSON array at all, an array with a non-string entry, and broken
    // JSON: all three degrade to the empty scope, flagged on both levels.
    for (const blob of ['{"broken": true}', '["echo", 1]', "{not json"]) {
      const parsed = parseExclaveSudoState(columns({ allowedBinsJson: blob }));
      expect(parsed.allowedBinsCorrupt).toBe(true);
      expect(parsed.state.allowedBins).toEqual([]);
      expect(parsed.state.allowedBinsCorrupt).toBe(true);
    }
  });

  test("an absent or malformed posture reads as null", () => {
    expect(parseExclaveSudoState(columns({ postureJson: null })).state.posture).toBeNull();
    expect(parseExclaveSudoState(columns({ postureJson: "{broken" })).state.posture).toBeNull();
    // Valid JSON, wrong shape: dropped by the runtime guard.
    expect(
      parseExclaveSudoState(columns({ postureJson: '{"os":"linux"}' })).state.posture,
    ).toBeNull();
    expect(parseExclaveSudoState(columns({ postureJson: POSTURE_JSON })).state.posture).toEqual(
      linuxPosture(),
    );
  });

  test("enabled accepts the DB number and a boolean alike", () => {
    expect(parseExclaveSudoState(columns({ enabled: 1 })).state.enabled).toBe(true);
    expect(parseExclaveSudoState(columns({ enabled: 0 })).state.enabled).toBe(false);
    expect(parseExclaveSudoState(columns({ enabled: true })).state.enabled).toBe(true);
    expect(parseExclaveSudoState(columns({ enabled: false })).state.enabled).toBe(false);
  });
});
