import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { PRODUCT_VERSION_RE } from "@muzzle/protocol/vocabulary";
import { NAVIGATOR_VERSION, PRODUCT_VERSION_FILE } from "./version";

/**
 * The navigator reads the SAME root `version.txt` the Hub reads, validated by
 * the shared `@muzzle/protocol/version-dto` rule (0.10.13 DRY-05) — this pins
 * that the value it serves is exactly the file's line, not a local copy.
 */
describe("NAVIGATOR_VERSION", () => {
  test("is the shared version.txt line, validated by the shared pattern", () => {
    const raw = readFileSync(PRODUCT_VERSION_FILE, "utf8");
    expect(NAVIGATOR_VERSION).toBe(raw.trim());
    expect(PRODUCT_VERSION_RE.test(NAVIGATOR_VERSION)).toBe(true);
  });
});
