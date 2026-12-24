import { describe, expect, test } from "bun:test";
import { requireBunVersion } from "../src/core/runtime";

describe("runtime support policy (F10)", () => {
  test("the pinned 1.5.x line passes silently", () => {
    expect(() => requireBunVersion("1.5.0")).not.toThrow();
    expect(() => requireBunVersion("1.5.9")).not.toThrow();
  });

  test("below 1.5.0 fails fast (the TLS listener silently stayed plaintext on 1.4.x)", () => {
    expect(() => requireBunVersion("1.4.4")).toThrow(/Bun >= 1\.5\.0/);
    expect(() => requireBunVersion("1.4.5")).toThrow(/Bun >= 1\.5\.0/);
    expect(() => requireBunVersion("0.9.0")).toThrow(/Bun >= 1\.5\.0/);
  });

  test("1.6+ is newer than the pin: warn, do not fail", () => {
    const warnings: string[] = [];
    const original = console.warn;
    console.warn = (msg: string) => warnings.push(String(msg));
    try {
      expect(() => requireBunVersion("1.6.0")).not.toThrow();
      expect(() => requireBunVersion("2.0.0")).not.toThrow();
    } finally {
      console.warn = original;
    }
    expect(warnings.length).toBe(2);
    expect(warnings[0]).toContain("1.6.0");
    expect(warnings[0]).toContain("pinned support line");
  });

  test("1.5.x does not warn", () => {
    const warnings: string[] = [];
    const original = console.warn;
    console.warn = (msg: string) => warnings.push(String(msg));
    try {
      requireBunVersion("1.5.0");
    } finally {
      console.warn = original;
    }
    expect(warnings).toEqual([]);
  });
});
