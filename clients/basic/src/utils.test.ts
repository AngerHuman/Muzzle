import { describe, expect, test } from "bun:test";
import { safeParse } from "./utils";

describe("safeParse", () => {
  test("parses valid JSON", () => {
    expect(safeParse<{ id: number; method: string }>('{"id":1,"method":"ping"}')).toEqual({
      id: 1,
      method: "ping",
    });
  });

  test("returns undefined for absent or empty input without logging", () => {
    const lines: string[] = [];
    expect(safeParse(undefined, (line) => lines.push(line))).toBeUndefined();
    expect(safeParse("", (line) => lines.push(line))).toBeUndefined();
    expect(lines).toEqual([]);
  });

  test("returns undefined and logs a bounded preview for invalid JSON", () => {
    const lines: string[] = [];
    const invalid = `{not-json-${"x".repeat(300)}`;

    expect(safeParse(invalid, (line) => lines.push(line))).toBeUndefined();
    expect(lines).toHaveLength(1);
    expect(lines[0]?.startsWith("Failed to parse: {not-json-")).toBe(true);
    // The preview is capped at 200 characters of the payload.
    expect(lines[0]?.length).toBe("Failed to parse: ".length + 200);
  });
});
