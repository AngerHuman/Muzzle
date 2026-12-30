import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  DEFAULT_API_PORT,
  DEFAULT_EXCLAVE_TCP_PORT,
  DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT,
  DEFAULT_PROFILE_STORE_QUOTAS,
  E2E_API_PORT,
} from "@muzzle/protocol/vocabulary";

/**
 * Deployment-default parity, WITHOUT Docker (0.10.13 DRY-07 / SSOT-11 /
 * SSOT-13): the shell/yaml deployment files cannot import the TypeScript
 * vocabulary, so this test pins their literals to the shared constants at
 * the text level. `scripts/check-compose.ts` asserts the same values against
 * the RENDERED compose config when Docker is available; this suite runs in
 * plain `bun test` everywhere else.
 *
 * Covered drift sites (the DRY-07 duplicate list):
 * - docker-compose.yml published-port and quota/TTL env defaults
 * - navigator/docker-entrypoint.sh ingress port default
 * - web/src/components/BuildExclaveDialog.tsx pre-filled port
 * - navigator/src/main.ts ingress port fallback
 * - e2e/console-sudo-gate.e2e.ts console URL default
 */

const REPO_ROOT = resolve(import.meta.dir, "..");

function repoFile(path: string): string {
  return readFileSync(join(REPO_ROOT, path), "utf8");
}

describe("docker-compose.yml defaults match the shared vocabulary", () => {
  const compose = repoFile("docker-compose.yml");

  test("published port defaults derive from the port constants", () => {
    expect(compose).toContain(`"\${MUZZLE_HTTP_PORT:-${DEFAULT_API_PORT}}:${DEFAULT_API_PORT}"`);
    expect(compose).toContain(
      `"\${MUZZLE_TCP_PORT:-${DEFAULT_EXCLAVE_TCP_PORT}}:${DEFAULT_EXCLAVE_TCP_PORT}"`,
    );
    expect(compose).toContain(
      `"\${MUZZLE_NAVIGATOR_EGRESS_INGRESS_PUBLISHED_PORT:-${DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT}}:${DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT}"`,
    );
  });

  test("the five quota/TTL env defaults equal DEFAULT_PROFILE_STORE_QUOTAS", () => {
    // The staging TTL crosses a units boundary: compose carries SECONDS,
    // the shared constant is milliseconds.
    expect(compose).toContain(
      `NAVIGATOR_PROFILE_QUOTA_BYTES: "\${MUZZLE_NAVIGATOR_PROFILE_QUOTA_BYTES:-${DEFAULT_PROFILE_STORE_QUOTAS.profileBytes}}"`,
    );
    expect(compose).toContain(
      `NAVIGATOR_PROFILE_QUOTA_INODES: "\${MUZZLE_NAVIGATOR_PROFILE_QUOTA_INODES:-${DEFAULT_PROFILE_STORE_QUOTAS.profileInodes}}"`,
    );
    expect(compose).toContain(
      `NAVIGATOR_PROFILES_QUOTA_BYTES: "\${MUZZLE_NAVIGATOR_PROFILES_QUOTA_BYTES:-${DEFAULT_PROFILE_STORE_QUOTAS.storeBytes}}"`,
    );
    expect(compose).toContain(
      `NAVIGATOR_PROFILES_QUOTA_INODES: "\${MUZZLE_NAVIGATOR_PROFILES_QUOTA_INODES:-${DEFAULT_PROFILE_STORE_QUOTAS.storeInodes}}"`,
    );
    expect(compose).toContain(
      `NAVIGATOR_PROFILE_STAGING_TTL_SECONDS: "\${MUZZLE_NAVIGATOR_PROFILE_STAGING_TTL_SECONDS:-${DEFAULT_PROFILE_STORE_QUOTAS.stagingTtlMs / 1000}}"`,
    );
  });
});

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
