import { describe, expect, test } from "bun:test";
import { scrubBuildEnv } from "../src/features/exclaves/build";

describe("scrubBuildEnv", () => {
  test("removes named source credential env vars and MUZZLE_SOURCE_* vars and returns their values", () => {
    const env: Record<string, string | undefined> = {
      PATH: "/usr/bin:/bin",
      BW_SESSION: "secret-bw-session-value",
      CUSTOM_VAULT_TOKEN: "secret-custom-token",
      MUZZLE_SOURCE_TIMEOUT_MS: "15000",
      MUZZLE_SOURCE_CUSTOM: "source-custom-val",
      SAFE_VAR: "keep-me",
    };

    const scrubbedValues = scrubBuildEnv(env, ["BW_SESSION", "CUSTOM_VAULT_TOKEN", "MISSING_VAR"]);

    expect(env.BW_SESSION).toBeUndefined();
    expect(env.CUSTOM_VAULT_TOKEN).toBeUndefined();
    expect(env.MUZZLE_SOURCE_TIMEOUT_MS).toBeUndefined();
    expect(env.MUZZLE_SOURCE_CUSTOM).toBeUndefined();
    expect(env.PATH).toBe("/usr/bin:/bin");
    expect(env.SAFE_VAR).toBe("keep-me");

    expect(scrubbedValues).toContain("secret-bw-session-value");
    expect(scrubbedValues).toContain("secret-custom-token");
    expect(scrubbedValues).toContain("source-custom-val");
  });
});
