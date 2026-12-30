import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { parseStagedMarker, parseUpdateManifest } from "./validate";

/**
 * The wire-side guards of the self-update path (`docs/design/self-update.md`):
 * the `update.check` answer must carry its `manifest` key (an absent key is
 * malformed, not "nothing offered" — 0.10.5 T2), and the on-disk staged marker
 * must be exactly `{ version, sha256 }` or it reads as `null` (fail closed).
 */

const SHA = createHash("sha256").update("artifact").digest("hex");

function manifest(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: "0.3.0",
    sha256: SHA,
    sizeBytes: 1024,
    allowDowngrade: false,
    ...overrides,
  };
}

describe("parseUpdateManifest", () => {
  test("an explicit null manifest means nothing is offered", () => {
    expect(parseUpdateManifest({ manifest: null })).toBeNull();
  });

  test("a valid manifest round-trips", () => {
    expect(parseUpdateManifest({ manifest: manifest() })).toEqual({
      version: "0.3.0",
      sha256: SHA,
      sizeBytes: 1024,
      allowDowngrade: false,
    });
  });

  test("an answer without the manifest key is malformed, not 'nothing offered'", () => {
    // 0.10.5 T2: a Hub that cannot name its own answer fails closed.
    expect(() => parseUpdateManifest({})).toThrow(/malformed manifest/);
    expect(() => parseUpdateManifest({ somethingElse: true })).toThrow(/malformed manifest/);
  });

  test("a malformed manifest is refused", () => {
    expect(() => parseUpdateManifest({ manifest: manifest({ sha256: "not-hex" }) })).toThrow(
      /malformed manifest/,
    );
    expect(() => parseUpdateManifest({ manifest: manifest({ version: "latest" }) })).toThrow(
      /malformed manifest/,
    );
    expect(() => parseUpdateManifest({ manifest: manifest({ sizeBytes: 0 }) })).toThrow(
      /malformed manifest/,
    );
    expect(() => parseUpdateManifest({ manifest: "0.3.0" })).toThrow(/malformed manifest/);
  });
});

describe("parseStagedMarker", () => {
  test("round-trips a well-formed marker", () => {
    const contents = `${JSON.stringify({ version: "0.3.0", sha256: SHA })}\n`;
    expect(parseStagedMarker(contents)).toEqual({ version: "0.3.0", sha256: SHA });
  });

  test("anything broken reads as null (fail closed)", () => {
    for (const contents of [
      "not json",
      "",
      "null",
      "[]",
      '"0.3.0"',
      "{}",
      JSON.stringify({ version: "0.3.0" }),
      JSON.stringify({ sha256: SHA }),
      JSON.stringify({ version: "latest", sha256: SHA }),
      JSON.stringify({ version: "0.3.0", sha256: "not-hex" }),
      JSON.stringify({ version: "0.3.0", sha256: SHA.toUpperCase() }),
      JSON.stringify({ version: 3, sha256: SHA }),
      JSON.stringify({ version: "0.3.0", sha256: SHA, extra: true }),
    ]) {
      expect(parseStagedMarker(contents)).toBeNull();
    }
  });
});
