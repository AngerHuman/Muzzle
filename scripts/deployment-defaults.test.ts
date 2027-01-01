import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT, E2E_API_PORT } from "@muzzle/protocol/vocabulary";

/**
 * Deployment-default parity, WITHOUT Docker (0.10.13 DRY-07 / SSOT-11 /
 * SSOT-13): the shell/yaml deployment files cannot import the TypeScript
 * vocabulary, so this test pins their literals to the shared constants at
 * the text level.
 *
 * docker-compose.yml and e2e/browser/compose.override.yml are no longer
 * pinned here: their vocabulary-derived defaults (ports, memory/PID/SHM
 * limits, profile quotas/TTL) are RENDERED from @muzzle/protocol/vocabulary
 * by scripts/generate-compose.ts, and `bun scripts/generate-compose.ts
 * --check` — the first half of `bun run check:compose` — fails when a
 * checked-in file drifts from its template. scripts/generate-compose.test.ts
 * re-verifies that drift guard in plain `bun test`.
 *
 * Covered drift sites (the DRY-07 duplicate list):
 * - navigator/docker-entrypoint.sh ingress port default
 * - web/src/components/BuildExclaveDialog.tsx pre-filled port
 * - navigator/src/main.ts ingress port fallback
 * - e2e/console-sudo-gate.e2e.ts console URL default
 */

const REPO_ROOT = resolve(import.meta.dir, "..");

function repoFile(path: string): string {
  return readFileSync(join(REPO_ROOT, path), "utf8");
}

describe("navigator/docker-entrypoint.sh defaults match the shared vocabulary", () => {
  const entrypoint = repoFile("navigator/docker-entrypoint.sh");

  test("the ingress port default is DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT", () => {
    expect(entrypoint).toContain(
      `INGRESS_PORT="\${NAVIGATOR_EGRESS_INGRESS_PORT:-${DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT}}"`,
    );
  });
});

describe("TypeScript drift sites derive their port defaults", () => {
  test("the build dialog pre-fills the shared API port, not a literal", () => {
    const dialog = repoFile("web/src/components/BuildExclaveDialog.tsx");
    expect(dialog).toContain("DEFAULT_API_PORT");
    expect(dialog).not.toContain('"8081"');
  });

  test("the navigator main derives the ingress port fallback from the constant", () => {
    const main = repoFile("navigator/src/main.ts");
    expect(main).toContain("DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT");
    expect(main).not.toContain("NAVIGATOR_EGRESS_INGRESS_PORT, 9444");
  });

  test("the console smoke default derives from E2E_API_PORT", () => {
    const smoke = repoFile("e2e/console-sudo-gate.e2e.ts");
    expect(smoke).toContain("E2E_API_PORT");
    // No hardcoded copy of the e2e port literal anywhere in the file.
    expect(smoke).not.toContain(String(E2E_API_PORT));
  });
});
