import { describe, expect, test } from "bun:test";
import { readBearerToken } from "./headers";

/**
 * DRY-09 (0.10.12): the shared bearer read — one scheme match, prefix slice,
 * trim and empty-token rule for the auth service, the exclaves routes and the
 * sudo routes.
 */
describe("readBearerToken", () => {
  test("extracts a trimmed bearer token", () => {
    expect(readBearerToken("Bearer abc123")).toBe("abc123");
    expect(readBearerToken("Bearer   abc123  ")).toBe("abc123");
  });

  test("absent, wrong-scheme and empty tokens read as null", () => {
    expect(readBearerToken(null)).toBeNull();
    expect(readBearerToken("")).toBeNull();
    expect(readBearerToken("Basic abc")).toBeNull();
    expect(readBearerToken("bearer abc")).toBeNull(); // case-sensitive scheme
    expect(readBearerToken("Bearer")).toBeNull();
    expect(readBearerToken("Bearer ")).toBeNull();
    expect(readBearerToken("Bearer    ")).toBeNull();
  });
});
