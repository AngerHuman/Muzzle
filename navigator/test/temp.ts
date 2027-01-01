/**
 * Generic temp-dir lifecycle helper for the navigator test suites.
 *
 * Deliberately small and dependency-free: no session, TLS or fake-browser
 * knowledge lives here — the shared session harness (harness.ts) and the
 * profile-store suite build their own fixtures on top of these two
 * functions.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** Create a fresh temp directory under the OS temp dir with the given prefix. */
export function createTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

/** Best-effort recursive removal of a directory created by createTempDir. */
export function removeTempDir(dir: string): void {
  rmSync(dir, { recursive: true, force: true });
}
