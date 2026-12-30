import { describe, expect, test } from "bun:test";
import { DEFAULT_API_PORT } from "@muzzle/protocol/vocabulary";
import { pairBaseUrl } from "./pair";

/**
 * The pairing target URL precedence (0.10.13 T45): explicit MUZZLE_URL wins,
 * then the API_PORT the server binds (production images publish the API
 * there, so `docker exec -it muzzle bun run pair` hits the right port), then
 * the shared DEFAULT_API_PORT for host/dev runs with neither set.
 *
 * Importing ./pair must not run the pairing flow — the executable body is
 * guarded by `import.meta.main`; these tests exercise only the pure helper.
 */
describe("pairBaseUrl", () => {
  test("defaults to the shared DEFAULT_API_PORT with neither variable set", () => {
    expect(pairBaseUrl({})).toBe(`http://localhost:${DEFAULT_API_PORT}`);
    expect(pairBaseUrl({ MUZZLE_URL: undefined, API_PORT: undefined })).toBe(
      `http://localhost:${DEFAULT_API_PORT}`,
    );
  });

  test("respects API_PORT when MUZZLE_URL is unset (production container)", () => {
    expect(pairBaseUrl({ API_PORT: "80" })).toBe("http://localhost:80");
    expect(pairBaseUrl({ API_PORT: "8081" })).toBe("http://localhost:8081");
  });

  test("an explicit MUZZLE_URL wins over API_PORT and loses trailing slashes", () => {
    expect(pairBaseUrl({ MUZZLE_URL: "https://gw.example.com", API_PORT: "80" })).toBe(
      "https://gw.example.com",
    );
    expect(pairBaseUrl({ MUZZLE_URL: "https://gw.example.com///", API_PORT: "80" })).toBe(
      "https://gw.example.com",
    );
  });

  test("blank values read as unset and fall through the precedence", () => {
    expect(pairBaseUrl({ MUZZLE_URL: "   ", API_PORT: "80" })).toBe("http://localhost:80");
    expect(pairBaseUrl({ API_PORT: "  " })).toBe(`http://localhost:${DEFAULT_API_PORT}`);
    expect(pairBaseUrl({ MUZZLE_URL: "", API_PORT: "" })).toBe(
      `http://localhost:${DEFAULT_API_PORT}`,
    );
  });
});
