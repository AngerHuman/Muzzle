import { describe, expect, test } from "bun:test";
import { verifyExecdReleaseSignature } from "./crypto";
import { sha256File, writeAtomicRootOwned } from "./fs";
import * as nodeKit from "./index";

/**
 * The `@muzzle/node-kit` barrel (0.10.13 T40 follow-up): consumers may import
 * the subpaths (`./fs`, `./crypto`) or the barrel — both must be equivalent,
 * so the re-exports are asserted by identity against the subpath imports.
 * Loading the barrel here also gives coverage:check an lcov SF record for
 * index.ts: the subpath-only tests never load it, and the coverage manifest
 * requires a record for every product file.
 */
describe("node-kit barrel", () => {
  test("re-exports the fs and crypto primitives unchanged", () => {
    expect(nodeKit.sha256File).toBe(sha256File);
    expect(nodeKit.writeAtomicRootOwned).toBe(writeAtomicRootOwned);
    expect(nodeKit.verifyExecdReleaseSignature).toBe(verifyExecdReleaseSignature);
  });
});
