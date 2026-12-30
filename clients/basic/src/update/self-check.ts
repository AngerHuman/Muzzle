/**
 * `muzzle-mcp --self-check` (`docs/design/self-update.md`).
 *
 * The updater needs one question answered about a binary it just downloaded but
 * has not run yet: "are you really the product version the manifest promised?"
 * This invocation answers it without touching the filesystem beyond itself — no
 * config read, no certificate, no stdin — and prints one JSON line:
 *
 *     {"ok":true,"version":"0.2.0","sha256":"…"}
 *
 * Its own sha256 is part of the answer on purpose: the updater compares it to
 * the manifest, so a binary that was swapped between the hash and the exec is
 * caught by the binary itself, not only by the parent.
 */

import { sha256File } from "@muzzle/node-kit/fs";
import { BUILD_VERSION } from "../version";

/** True for the early `--self-check` invocation (handled before config). */
export function isSelfCheckInvocation(argv: readonly string[]): boolean {
  return argv.includes("--self-check");
}

/** The payload `--self-check` prints for `path` (its own executable). */
export async function selfCheckPayload(
  path: string = process.execPath,
  version: string = BUILD_VERSION,
): Promise<{ ok: true; version: string; sha256: string }> {
  return { ok: true, version, sha256: await sha256File(path) };
}

/**
 * Runs the self-check and returns the exit code (0 = the JSON line was
 * printed). A binary that cannot even hash itself exits 1, which the updater
 * treats as a failed candidate.
 */
export async function runSelfCheckInvocation(path: string = process.execPath): Promise<number> {
  try {
    const payload = await selfCheckPayload(path);
    console.log(JSON.stringify(payload));
    return 0;
  } catch (error) {
    console.error(
      `[muzzle-mcp] --self-check failed: ${error instanceof Error ? error.message : String(error)}`,
    );
    return 1;
  }
}
