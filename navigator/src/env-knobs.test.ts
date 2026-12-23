/**
 * Tests for the navigator env-knob resolution + production gate
 * (navigator/src/env-knobs.ts): NAVIGATOR_ALLOW_INSECURE_HTTP resolves from
 * the env, and the shared production gate refuses it under
 * NODE_ENV=production unless the explicit harness allowance is set.
 */
import { describe, expect, test } from "bun:test";
import { resolveNavigatorKnobEnv } from "./env-knobs";

describe("resolveNavigatorKnobEnv", () => {
  test("NAVIGATOR_ALLOW_INSECURE_HTTP resolves: '1' => true, '0'/absent/junk => false", () => {
    expect(resolveNavigatorKnobEnv({ NAVIGATOR_ALLOW_INSECURE_HTTP: "1" }).allowInsecureHttp).toBe(
      true,
    );
    expect(resolveNavigatorKnobEnv({ NAVIGATOR_ALLOW_INSECURE_HTTP: "0" }).allowInsecureHttp).toBe(
      false,
    );
    expect(resolveNavigatorKnobEnv({}).allowInsecureHttp).toBe(false);
    expect(
      resolveNavigatorKnobEnv({ NAVIGATOR_ALLOW_INSECURE_HTTP: "yes" }).allowInsecureHttp,
    ).toBe(false);
  });

  test("dev mode (NODE_ENV unset) allows the knob without any allowance", () => {
    const resolved = resolveNavigatorKnobEnv({ NAVIGATOR_ALLOW_INSECURE_HTTP: "1" });
    expect(resolved.allowInsecureHttp).toBe(true);
    expect(resolved.refusals).toEqual([]);
  });

  test("test mode (NODE_ENV=test) allows the knob without any allowance", () => {
    const resolved = resolveNavigatorKnobEnv({
      NODE_ENV: "test",
      NAVIGATOR_ALLOW_INSECURE_HTTP: "1",
    });
    expect(resolved.refusals).toEqual([]);
  });

  test("production refuses NAVIGATOR_ALLOW_INSECURE_HTTP=1 without the allowance", () => {
    const resolved = resolveNavigatorKnobEnv({
      NODE_ENV: "production",
      NAVIGATOR_ALLOW_INSECURE_HTTP: "1",
    });
    expect(resolved.refusals.length).toBe(1);
    expect(resolved.refusals[0]).toContain("NAVIGATOR_ALLOW_INSECURE_HTTP");
    expect(resolved.refusals[0]).toContain("MUZZLE_ALLOW_INSECURE_KNOBS");
  });

  test("production allows the knob with the explicit harness allowance", () => {
    const resolved = resolveNavigatorKnobEnv({
      NODE_ENV: "production",
      NAVIGATOR_ALLOW_INSECURE_HTTP: "1",
      MUZZLE_ALLOW_INSECURE_KNOBS: "1",
    });
    expect(resolved.allowInsecureHttp).toBe(true);
    expect(resolved.refusals).toEqual([]);
  });

  test("production without the knob enabled starts clean", () => {
    const resolved = resolveNavigatorKnobEnv({ NODE_ENV: "production" });
    expect(resolved.allowInsecureHttp).toBe(false);
    expect(resolved.refusals).toEqual([]);
  });
});
