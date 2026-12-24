import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { NAVIGATOR_TLS_ENV_VARS } from "./tls-env";

/**
 * F24 TLS env parity: the entrypoint's secure_tls_copy set, the vars main.ts
 * consumes and the owned NAVIGATOR_TLS_ENV_VARS list must be EQUAL — not
 * subsets — so a new TLS var cannot land on one surface without the others.
 */

const SRC_DIR = join(import.meta.dir);
const ENTRYPOINT = join(SRC_DIR, "..", "docker-entrypoint.sh");

function entrypointTlsCopyVars(): string[] {
  const script = readFileSync(ENTRYPOINT, "utf8");
  const vars: string[] = [];
  for (const match of script.matchAll(/secure_tls_copy\s+([A-Z_]+)\s/g)) {
    const name = match[1];
    if (name !== undefined) vars.push(name);
  }
  return vars;
}

/** Every NAVIGATOR_*TLS* var read via process.env in navigator product code. */
function consumedTlsVars(): string[] {
  const vars = new Set<string>();
  for (const file of readdirSync(SRC_DIR)) {
    if (!file.endsWith(".ts") || file.endsWith(".test.ts")) continue;
    const source = readFileSync(join(SRC_DIR, file), "utf8");
    for (const match of source.matchAll(/process\.env\.([A-Z_]*TLS[A-Z_]*)/g)) {
      const name = match[1];
      if (name !== undefined) vars.add(name);
    }
  }
  return [...vars].sort();
}

describe("navigator TLS env parity (F24)", () => {
  test("the entrypoint secure-copies EXACTLY the owned TLS var set", () => {
    expect([...entrypointTlsCopyVars()].sort()).toEqual([...NAVIGATOR_TLS_ENV_VARS].sort());
  });

  test("the navigator consumes EXACTLY the owned TLS var set", () => {
    expect(consumedTlsVars()).toEqual([...NAVIGATOR_TLS_ENV_VARS].sort());
  });

  test("the owned list has no duplicates and only TLS vars", () => {
    expect(new Set(NAVIGATOR_TLS_ENV_VARS).size).toBe(NAVIGATOR_TLS_ENV_VARS.length);
    for (const name of NAVIGATOR_TLS_ENV_VARS) {
      expect(name).toMatch(/^NAVIGATOR_[A-Z_]*TLS[A-Z_]*$/);
    }
  });
});
