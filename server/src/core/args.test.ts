import { describe, expect, test } from "bun:test";
import { ARGS_PREVIEW_CHARS, argsPreview, parseArgsJson } from "./args";

/**
 * DRY-10 (0.10.12): the shared argv-JSON contract — corrupt blobs degrade to
 * [], and the joined preview is capped with an ellipsis. The legacy sudo
 * migration and both admin projections delegate here.
 */

describe("parseArgsJson", () => {
  test("decodes a string array", () => {
    expect(parseArgsJson('["a","b"]')).toEqual(["a", "b"]);
    expect(parseArgsJson("[]")).toEqual([]);
  });

  test("a corrupt blob degrades to []", () => {
    expect(parseArgsJson("not json")).toEqual([]);
    expect(parseArgsJson('{"a":1}')).toEqual([]);
    expect(parseArgsJson('["a", 1]')).toEqual([]);
    expect(parseArgsJson("42")).toEqual([]);
    expect(parseArgsJson("null")).toEqual([]);
  });
});

describe("argsPreview", () => {
  test("joins short argv without ellipsis", () => {
    expect(argsPreview(["git", "status"])).toBe("git status");
    expect(argsPreview([])).toBe("");
  });

  test("caps the joined preview at ARGS_PREVIEW_CHARS with an ellipsis", () => {
    expect(ARGS_PREVIEW_CHARS).toBe(200);
    const long = ["x".repeat(ARGS_PREVIEW_CHARS + 50)];
    const preview = argsPreview(long);
    expect(preview.length).toBe(ARGS_PREVIEW_CHARS + 1);
    expect(preview.endsWith("…")).toBe(true);
    expect(preview.slice(0, ARGS_PREVIEW_CHARS)).toBe("x".repeat(ARGS_PREVIEW_CHARS));
    // Exactly at the cap: no ellipsis.
    expect(argsPreview(["x".repeat(ARGS_PREVIEW_CHARS)])).toBe("x".repeat(ARGS_PREVIEW_CHARS));
  });
});
