import { describe, expect, test } from "bun:test";
import {
  createPolicyEpoch,
  openRevalidateGate,
  PolicyChangedError,
  policyEpoch,
} from "./policy-epoch";

/**
 * T16: the PolicyEpoch counters and the post-await RevalidateGate
 * (server/src/core/policy-epoch.ts). The epoch is deliberately coarse — any
 * mutation bumps `global` plus its own scope, and a gate compares the whole
 * snapshot — because fail-closed wins over precision.
 */

describe("policyEpoch (T16)", () => {
  test("bump increments global plus the named scope only", () => {
    const epoch = createPolicyEpoch();
    const before = epoch.snapshot();
    epoch.bump("secret");
    const after = epoch.snapshot();
    expect(after.global).toBe(before.global + 1);
    expect(after.secret).toBe(before.secret + 1);
    expect(after.source).toBe(before.source);
    expect(after.exclave).toBe(before.exclave);
    expect(epoch.current()).toBe(after.global);
  });

  test('bump("global") moves only the global counter', () => {
    const epoch = createPolicyEpoch();
    const before = epoch.snapshot();
    epoch.bump("global");
    const after = epoch.snapshot();
    expect(after.global).toBe(before.global + 1);
    expect(after.secret).toBe(before.secret);
    expect(after.source).toBe(before.source);
    expect(after.exclave).toBe(before.exclave);
  });

  test("each scope counter moves independently", () => {
    const epoch = createPolicyEpoch();
    epoch.bump("source");
    epoch.bump("exclave");
    const snap = epoch.snapshot();
    expect(snap.global).toBe(2);
    expect(snap.secret).toBe(0);
    expect(snap.source).toBe(1);
    expect(snap.exclave).toBe(1);
  });

  test("unchanged compares the whole snapshot", () => {
    const epoch = createPolicyEpoch();
    const snap = epoch.snapshot();
    expect(epoch.unchanged(snap)).toBe(true);
    epoch.bump("exclave");
    expect(epoch.unchanged(snap)).toBe(false);
  });

  test("a gate opened before a bump refuses; a gate opened after passes", () => {
    const epoch = createPolicyEpoch();
    const gate = openRevalidateGate(epoch);
    expect(() => gate.check()).not.toThrow();
    epoch.bump("source");
    expect(() => gate.check()).toThrow(PolicyChangedError);
    // A gate opened after the mutation sees the new baseline and passes.
    const fresh = openRevalidateGate(epoch);
    expect(() => fresh.check()).not.toThrow();
  });

  test("the refusal carries no secret material", () => {
    const epoch = createPolicyEpoch();
    const gate = openRevalidateGate(epoch);
    epoch.bump("secret");
    try {
      gate.check();
      expect.unreachable("the gate must refuse");
    } catch (error) {
      expect(error).toBeInstanceOf(PolicyChangedError);
      expect((error as Error).message).toBe("Policy changed while the operation was in flight.");
    }
  });

  test("the process-wide singleton is shared and monotonic", () => {
    const before = policyEpoch.current();
    policyEpoch.bump("exclave");
    expect(policyEpoch.current()).toBe(before + 1);
    const gate = openRevalidateGate();
    policyEpoch.bump("global");
    expect(() => gate.check()).toThrow(PolicyChangedError);
  });
});
