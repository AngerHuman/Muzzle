import { describe, expect, test } from "bun:test";
import { isProductionEnv, loadConfig, rootRuntimeRefusal, rootRuntimeWarning } from "./config";

/**
 * 0.10.9 T25: the uid-0 startup gate. A production Hub running as root
 * refuses to start (root reads through every 0600/0700 mode the data layer
 * enforces, so the file-permission posture is meaningless under root);
 * dev/test modes and the explicit MUZZLE_ALLOW_ROOT opt-out get a loud
 * warning instead, so a root-run test container keeps working. The gate
 * functions are pure — the uid is an input, so the matrix is testable
 * without actually running as root.
 */

describe("rootRuntimeRefusal (0.10.9 T25 uid-0 gate)", () => {
  test("refuses uid 0 in production without the opt-out", () => {
    const refusal = rootRuntimeRefusal({ uid: 0, production: true, allowRoot: false });
    expect(refusal).not.toBeNull();
    expect(refusal).toContain("refusing to start as root");
    expect(refusal).toContain("MUZZLE_ALLOW_ROOT=1");
  });

  test("does not refuse a non-root uid, whatever the mode", () => {
    expect(rootRuntimeRefusal({ uid: 1000, production: true, allowRoot: false })).toBeNull();
    expect(rootRuntimeRefusal({ uid: 1000, production: false, allowRoot: false })).toBeNull();
  });

  test("does not refuse uid 0 outside production (dev/test keep working)", () => {
    expect(rootRuntimeRefusal({ uid: 0, production: false, allowRoot: false })).toBeNull();
  });

  test("the explicit MUZZLE_ALLOW_ROOT opt-out lifts the production refusal", () => {
    expect(rootRuntimeRefusal({ uid: 0, production: true, allowRoot: true })).toBeNull();
  });

  test("a null uid (platforms without getuid) never fires the gate", () => {
    expect(rootRuntimeRefusal({ uid: null, production: true, allowRoot: false })).toBeNull();
    expect(rootRuntimeWarning({ uid: null, production: true, allowRoot: false })).toBeNull();
  });
});

describe("rootRuntimeWarning (0.10.9 T25 uid-0 gate)", () => {
  test("warns on uid 0 in dev/test modes", () => {
    const warning = rootRuntimeWarning({ uid: 0, production: false, allowRoot: false });
    expect(warning).not.toBeNull();
    expect(warning).toContain("WARNING");
    expect(warning).toContain("uid 0");
  });

  test("warns on uid 0 in production WITH the explicit opt-out", () => {
    expect(rootRuntimeWarning({ uid: 0, production: true, allowRoot: true })).not.toBeNull();
  });

  test("stays silent when the refusal covers the case (no double message)", () => {
    expect(rootRuntimeWarning({ uid: 0, production: true, allowRoot: false })).toBeNull();
  });

  test("stays silent for a non-root uid", () => {
    expect(rootRuntimeWarning({ uid: 1000, production: true, allowRoot: false })).toBeNull();
    expect(rootRuntimeWarning({ uid: 1000, production: false, allowRoot: false })).toBeNull();
  });
});

describe("MUZZLE_ALLOW_ROOT env parsing (0.10.9 T25)", () => {
  test("defaults to false when unset, blank or junk (fail-closed, never open)", () => {
    expect(loadConfig({}, {}).allowRoot).toBe(false);
    expect(loadConfig({}, { MUZZLE_ALLOW_ROOT: "" }).allowRoot).toBe(false);
    expect(loadConfig({}, { MUZZLE_ALLOW_ROOT: "yes" }).allowRoot).toBe(false);
    expect(loadConfig({}, { MUZZLE_ALLOW_ROOT: "true" }).allowRoot).toBe(false);
    expect(loadConfig({}, { MUZZLE_ALLOW_ROOT: "0" }).allowRoot).toBe(false);
  });

  test('accepts the explicit "1" opt-out', () => {
    expect(loadConfig({}, { MUZZLE_ALLOW_ROOT: "1" }).allowRoot).toBe(true);
  });

  test("an explicit override wins verbatim, like every other knob", () => {
    expect(loadConfig({ allowRoot: true }, {}).allowRoot).toBe(true);
    expect(loadConfig({ allowRoot: false }, { MUZZLE_ALLOW_ROOT: "1" }).allowRoot).toBe(false);
  });
});

describe("isProductionEnv", () => {
  test("reads NODE_ENV=production as production, everything else as not", () => {
    expect(isProductionEnv({ NODE_ENV: "production" })).toBe(true);
    expect(isProductionEnv({ NODE_ENV: "development" })).toBe(false);
    expect(isProductionEnv({ NODE_ENV: "test" })).toBe(false);
    expect(isProductionEnv({})).toBe(false);
  });
});
