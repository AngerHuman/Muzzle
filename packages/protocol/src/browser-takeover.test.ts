/**
 * Tests for the class-free takeover vocabulary module
 * (packages/protocol/src/browser-takeover.ts) — the single declaration of
 * BROWSER_TAKEOVER_STATUSES / BrowserTakeoverStatus / BROWSER_TAKEOVER_LIMITS
 * (SSOT), re-exported by ./browser-dto for existing consumers and imported
 * directly by ./admin (which must stay free of Validator subclasses so the
 * web console's typecheck program never pulls DTO classes in).
 */
import { describe, expect, test } from "bun:test";
import {
  BROWSER_TAKEOVER_LIMITS as DTO_LIMITS,
  BROWSER_TAKEOVER_STATUSES as DTO_STATUSES,
} from "./browser-dto";
import {
  BROWSER_TAKEOVER_LIMITS,
  BROWSER_TAKEOVER_STATUSES,
  type BrowserTakeoverStatus,
} from "./browser-takeover";

describe("browser-takeover vocabulary (SSOT module)", () => {
  test("the status list and limits pin their exact values", () => {
    expect(BROWSER_TAKEOVER_STATUSES).toEqual(["none", "requested", "active"]);
    expect(BROWSER_TAKEOVER_LIMITS).toEqual({
      requestTtlMs: 300_000,
      activeIdleMs: 300_000,
      activeMaxMs: 900_000,
      disconnectGraceMs: 30_000,
    });
  });

  test("the status type covers exactly the listed statuses", () => {
    const statuses: BrowserTakeoverStatus[] = ["none", "requested", "active"];
    expect(statuses).toEqual([...BROWSER_TAKEOVER_STATUSES]);
  });

  test("browser-dto re-exports the SAME bindings (no duplicated union)", () => {
    // Identity, not just equality: one declaration, many import paths.
    expect(DTO_STATUSES).toBe(BROWSER_TAKEOVER_STATUSES);
    expect(DTO_LIMITS).toBe(BROWSER_TAKEOVER_LIMITS);
  });

  test("the module is dependency-free (no imports, no Validator subclasses)", async () => {
    const source = await Bun.file(`${import.meta.dir}/browser-takeover.ts`).text();
    // Strip comments first: the doc prose explains the validator split and
    // must not false-positive the check.
    const code = source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
    expect(code).not.toMatch(/^\s*import\s/m);
    expect(code).not.toContain("extends Validator");
  });
});
