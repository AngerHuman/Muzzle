import { describe, expect, test } from "bun:test";
import { HttpError } from "../../core/errors";
import { normalizeBaseUrl, validateBuildInput } from "./validation";

describe("exclave build validation", () => {
  test("normalizes baseUrl and port into an origin", () => {
    expect(normalizeBaseUrl("http://192.168.1.10", 8081)).toBe("http://192.168.1.10:8081");
    expect(normalizeBaseUrl("https://example.com/", 443)).toBe("https://example.com");
    expect(
      validateBuildInput({
        name: "hermes-anime",
        baseUrl: "http://127.0.0.1",
        port: 8081,
        target: "bun-linux-x64",
      }),
    ).toEqual({
      name: "hermes-anime",
      baseUrl: "http://127.0.0.1:8081",
      target: "bun-linux-x64",
    });
  });

  test("rejects invalid names, ports, targets and URLs with 422", () => {
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ name: "a", baseUrl: "http://x", port: 1, target: "bun-linux-x64" }, "Name must be"],
      [{ name: "valid", baseUrl: "http://x", port: 0, target: "bun-linux-x64" }, "Port must be"],
      [{ name: "valid", baseUrl: "http://x", port: 1, target: "mips" }, "supported build target"],
      [
        { name: "valid", baseUrl: "http://x/path", port: 1, target: "bun-linux-x64" },
        "must not include a path",
      ],
    ];

    for (const [body, message] of cases) {
      expect(() => validateBuildInput(body)).toThrow(message);
    }

    try {
      validateBuildInput(cases[0]?.[0] ?? {});
    } catch (error) {
      expect(error).toBeInstanceOf(HttpError);
      expect((error as HttpError).status).toBe(422);
    }
  });
});
