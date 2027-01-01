import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import path from "node:path";
import {
  BROWSER_PIDS_LIMIT,
  BROWSER_SHM_SIZE_BYTES,
  DEFAULT_API_PORT,
  DEFAULT_BROWSER_MAX_SESSIONS,
  DEFAULT_EXCLAVE_TCP_PORT,
  DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT,
  DEFAULT_PROFILE_STORE_QUOTAS,
  E2E_API_PORT,
  E2E_EXCLAVE_TCP_PORT,
  formatDockerMemory,
  HUB_MEM_LIMIT_BYTES,
  HUB_PIDS_LIMIT,
  navigatorMemoryBytes,
} from "@muzzle/protocol/vocabulary";
import { renderTargets, renderTemplate, staleReport, substitutions } from "./generate-compose";

const repoRoot = path.resolve(import.meta.dir, "..");

describe("generate-compose substitutions derive from the vocabulary", () => {
  const subs = substitutions();
  const quotas = DEFAULT_PROFILE_STORE_QUOTAS;

  test("ports and limits render the shared constants", () => {
    expect(subs["@@API_PORT@@"]).toBe(String(DEFAULT_API_PORT));
    expect(subs["@@TCP_PORT@@"]).toBe(String(DEFAULT_EXCLAVE_TCP_PORT));
    expect(subs["@@INGRESS_PORT@@"]).toBe(String(DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT));
    expect(subs["@@E2E_API_PORT@@"]).toBe(String(E2E_API_PORT));
    expect(subs["@@E2E_TCP_PORT@@"]).toBe(String(E2E_EXCLAVE_TCP_PORT));
    expect(subs["@@HUB_MEM_LIMIT@@"]).toBe(formatDockerMemory(HUB_MEM_LIMIT_BYTES));
    expect(subs["@@HUB_PIDS_LIMIT@@"]).toBe(String(HUB_PIDS_LIMIT));
    expect(subs["@@NAV_MEM_LIMIT@@"]).toBe(
      formatDockerMemory(navigatorMemoryBytes(DEFAULT_BROWSER_MAX_SESSIONS)),
    );
    expect(subs["@@NAV_MEM_LIMIT_NEXT@@"]).toBe(
      formatDockerMemory(navigatorMemoryBytes(DEFAULT_BROWSER_MAX_SESSIONS + 1)),
    );
    expect(subs["@@NAV_SHM_SIZE@@"]).toBe(formatDockerMemory(BROWSER_SHM_SIZE_BYTES));
    expect(subs["@@NAV_PIDS_LIMIT@@"]).toBe(String(BROWSER_PIDS_LIMIT));
  });

  test("profile quota/TTL defaults render the shared table", () => {
    expect(subs["@@PROFILE_QUOTA_BYTES@@"]).toBe(String(quotas.profileBytes));
    expect(subs["@@PROFILE_QUOTA_INODES@@"]).toBe(String(quotas.profileInodes));
    expect(subs["@@STORE_QUOTA_BYTES@@"]).toBe(String(quotas.storeBytes));
    expect(subs["@@STORE_QUOTA_INODES@@"]).toBe(String(quotas.storeInodes));
    // The staging TTL crosses a units boundary: compose carries SECONDS.
    expect(subs["@@STAGING_TTL_SECONDS@@"]).toBe(String(quotas.stagingTtlMs / 1000));
  });
});

describe("renderTemplate", () => {
  test("substitutes every placeholder and leaves none behind", () => {
    const out = renderTemplate("a @@API_PORT@@ b @@API_PORT@@ c", substitutions());
    expect(out).toBe("a 8081 b 8081 c");
  });

  test("throws on a placeholder with no substitution", () => {
    expect(() => renderTemplate("x @@NO_SUCH_PLACEHOLDER@@ y", substitutions())).toThrow(
      "unsubstituted placeholder",
    );
  });

  test("throws on a digit-containing placeholder with no substitution", () => {
    // The leftover scan must catch digits too, or a typo like @@API_PORT2@@
    // would render through silently.
    expect(() => renderTemplate("x @@API_PORT2@@ y", substitutions())).toThrow(
      "unsubstituted placeholder @@API_PORT2@@",
    );
  });
});

describe("checked-in compose files match their templates", () => {
  for (const { output, rendered } of renderTargets()) {
    test(`${output} is up to date`, () => {
      const onDisk = readFileSync(path.join(repoRoot, output), "utf8");
      expect(staleReport(output, rendered, onDisk)).toBeNull();
    });

    test(`${output} renders without leftover placeholders`, () => {
      expect(rendered).not.toMatch(/@@[A-Z0-9_]+@@/);
    });
  }
});

describe("staleReport", () => {
  test("returns null for identical content", () => {
    expect(staleReport("f.yml", "a\nb\n", "a\nb\n")).toBeNull();
  });

  test("reports the first differing lines for drifted content", () => {
    const report = staleReport("f.yml", "a\nrendered\nc\n", "a\non disk\nc\n");
    expect(report).toContain("f.yml is stale");
    expect(report).toContain("line 2");
    expect(report).toContain("rendered: rendered");
    expect(report).toContain("on disk:  on disk");
  });
});
