/**
 * Tests for the shared insecure-knob production gate
 * (packages/protocol/src/insecure-knobs.ts): the full policy matrix —
 * dev/test modes never refuse, production refuses an enabled knob unless the
 * explicit harness allowance is set, and the refusal message names the knob
 * and the allowance flag.
 */
import { describe, expect, test } from "bun:test";
import { INSECURE_KNOB_ALLOWANCE_ENV, insecureKnobRefusal } from "./insecure-knobs";

const KNOB = "MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS";

describe("insecureKnobRefusal", () => {
  test("a disabled knob is never refused, in any mode", () => {
    expect(
      insecureKnobRefusal({ knob: KNOB, enabled: false, production: true, allowance: false }),
    ).toBeNull();
    expect(
      insecureKnobRefusal({ knob: KNOB, enabled: false, production: false, allowance: false }),
    ).toBeNull();
  });

  test("dev mode (NODE_ENV unset/development) never refuses", () => {
    expect(
      insecureKnobRefusal({ knob: KNOB, enabled: true, production: false, allowance: false }),
    ).toBeNull();
  });

  test("test mode (NODE_ENV=test) never refuses", () => {
    // production is the DTO-parsed NODE_ENV=production signal; "test" maps
    // to production: false at the call sites.
    expect(
      insecureKnobRefusal({ knob: KNOB, enabled: true, production: false, allowance: false }),
    ).toBeNull();
  });

  test("production refuses an enabled knob without the allowance", () => {
    const refusal = insecureKnobRefusal({
      knob: KNOB,
      enabled: true,
      production: true,
      allowance: false,
    });
    expect(refusal).not.toBeNull();
    expect(refusal).toContain(KNOB);
    expect(refusal).toContain("NODE_ENV=production");
    expect(refusal).toContain(INSECURE_KNOB_ALLOWANCE_ENV);
  });

  test("production allows an enabled knob with the explicit harness allowance", () => {
    expect(
      insecureKnobRefusal({ knob: KNOB, enabled: true, production: true, allowance: true }),
    ).toBeNull();
  });

  test("the allowance flag name is the documented one", () => {
    expect(INSECURE_KNOB_ALLOWANCE_ENV).toBe("MUZZLE_ALLOW_INSECURE_KNOBS");
  });
});
