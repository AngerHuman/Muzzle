import { describe, expect, test } from "bun:test";
import { PRODUCT_VERSION_MESSAGE, ProductVersionDto, parseProductVersionLine } from "./version-dto";
import { MAX_PRODUCT_VERSION_LENGTH, PRODUCT_VERSION_RE } from "./vocabulary";

/**
 * The shared product-version rule (0.10.13 DRY-05): one DTO and one parser
 * for the Hub, the navigator and the exclave client. These tests pin the
 * rule itself — the surfaces' own suites pin that they USE it.
 */

describe("ProductVersionDto", () => {
  test("accepts one trimmed product SemVer", () => {
    const ok = ProductVersionDto.validate({ version: "  0.2.0  " });
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.value.version).toBe("0.2.0");
    expect(ProductVersionDto.validate({ version: "0.2.0-rc.1+build.7" }).ok).toBe(true);
  });

  test("rejects non-SemVer values with the shared message", () => {
    for (const raw of ["", "   ", "0.2", "v0.2.0", "0.2.0.1", "latest", "0.2.0\n0.2.1", "01.2.3"]) {
      const bad = ProductVersionDto.validate({ version: raw });
      expect(bad.ok, JSON.stringify(raw)).toBe(false);
      if (!bad.ok) expect(bad.issues[0]?.message).toBe(PRODUCT_VERSION_MESSAGE);
    }
    expect(ProductVersionDto.validate({ version: 42 }).ok).toBe(false);
    expect(ProductVersionDto.validate({}).ok).toBe(false);
  });

  test("enforces the shared length cap (overlong versions are refused)", () => {
    // MAX_PRODUCT_VERSION_LENGTH bounds the line; a SemVer never needs more.
    const atCap = `1.0.0+${"x".repeat(MAX_PRODUCT_VERSION_LENGTH - "1.0.0+".length)}`;
    expect(atCap.length).toBe(MAX_PRODUCT_VERSION_LENGTH);
    expect(PRODUCT_VERSION_RE.test(atCap)).toBe(true);
    expect(ProductVersionDto.validate({ version: atCap }).ok).toBe(true);

    const over = `1.0.0+${"x".repeat(MAX_PRODUCT_VERSION_LENGTH)}`;
    expect(over.length).toBeGreaterThan(MAX_PRODUCT_VERSION_LENGTH);
    expect(PRODUCT_VERSION_RE.test(over)).toBe(true); // the pattern alone would accept it
    const bad = ProductVersionDto.validate({ version: over });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.issues[0]?.message).toBe(PRODUCT_VERSION_MESSAGE);
  });
});

describe("parseProductVersionLine", () => {
  test("returns the trimmed version and names the source on failure", () => {
    expect(parseProductVersionLine("0.10.13\n")).toBe("0.10.13");
    expect(() => parseProductVersionLine("garbage", "/app/version.txt")).toThrow(
      `/app/version.txt: ${PRODUCT_VERSION_MESSAGE}`,
    );
    expect(() => parseProductVersionLine("garbage")).toThrow("version.txt");
  });
});
