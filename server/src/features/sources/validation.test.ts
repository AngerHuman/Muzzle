import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase } from "../../core/db";
import type { ProviderRegistry } from "../../core/providers/port";
import { getSourceRow, insertSourceRow } from "./repository";
import { updateSource } from "./service";
import { validateSourceCreate, validateSourcePatch } from "./validation";

/**
 * T14: source validation hardening — the plain-http/SSRF gate on `baseUrl`
 * (production refuses plain http outside the loopback/dev opt-in), the DTO
 * shape checks, and the patch-preserves-defaultModes contract.
 */

const VAULT_SOURCE = {
  name: "vw",
  kind: "vaultwarden",
  baseUrl: "https://vault.example.com",
  config: { email: "ops@example.com", masterPassword: "test-master-password" },
} as const;

const originalNodeEnv = process.env.NODE_ENV;

afterEach(() => {
  if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
  else process.env.NODE_ENV = originalNodeEnv;
});

function withNodeEnv(value: string, fn: () => void): void {
  process.env.NODE_ENV = value;
  try {
    fn();
  } finally {
    if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = originalNodeEnv;
  }
}

describe("baseUrl plain-http gate (T14)", () => {
  test("production refuses a plain-http baseUrl outside loopback", () => {
    withNodeEnv("production", () => {
      expect(() =>
        validateSourceCreate({ ...VAULT_SOURCE, baseUrl: "http://vault.example.com" }),
      ).toThrow(/plain http/u);
      expect(() =>
        validateSourcePatch("vaultwarden", { baseUrl: "http://vault.example.com" }),
      ).toThrow(/plain http/u);
    });
  });

  test("production still allows https and the loopback opt-in", () => {
    withNodeEnv("production", () => {
      expect(
        validateSourceCreate({ ...VAULT_SOURCE, baseUrl: "https://vault.example.com" }).baseUrl,
      ).toBe("https://vault.example.com/");
      expect(
        validateSourceCreate({ ...VAULT_SOURCE, baseUrl: "http://localhost:8080" }).baseUrl,
      ).toBe("http://localhost:8080/");
      expect(
        validateSourceCreate({ ...VAULT_SOURCE, baseUrl: "http://127.0.0.1:8080" }).baseUrl,
      ).toBe("http://127.0.0.1:8080/");
    });
  });

  test("dev/test runtimes keep the explicit plain-http opt-in", () => {
    for (const env of ["development", "test"]) {
      withNodeEnv(env, () => {
        expect(
          validateSourceCreate({ ...VAULT_SOURCE, baseUrl: "http://vault.example.com" }).baseUrl,
        ).toBe("http://vault.example.com/");
      });
    }
  });
});

describe("baseUrl shape checks (DTO)", () => {
  test("userinfo, query, fragment, non-http schemes and relative URLs are refused", () => {
    expect(() =>
      validateSourceCreate({ ...VAULT_SOURCE, baseUrl: "https://user:pw@vault.example.com" }),
    ).toThrow(/userinfo/u);
    expect(() =>
      validateSourceCreate({ ...VAULT_SOURCE, baseUrl: "https://vault.example.com/?x=1" }),
    ).toThrow(/query or fragment/u);
    expect(() =>
      validateSourceCreate({ ...VAULT_SOURCE, baseUrl: "https://vault.example.com/#frag" }),
    ).toThrow(/query or fragment/u);
    expect(() =>
      validateSourceCreate({ ...VAULT_SOURCE, baseUrl: "ftp://vault.example.com" }),
    ).toThrow(/http or https/u);
    expect(() => validateSourceCreate({ ...VAULT_SOURCE, baseUrl: "/relative" })).toThrow(
      /absolute URL/u,
    );
    expect(() => validateSourceCreate({ ...VAULT_SOURCE, baseUrl: 42 })).toThrow(/baseUrl/u);
  });

  test("an over-long baseUrl is refused", () => {
    const long = `https://vault.example.com/${"a".repeat(4096)}`;
    expect(() => validateSourceCreate({ ...VAULT_SOURCE, baseUrl: long })).toThrow(/baseUrl/u);
  });
});

describe("kind validation (DTO)", () => {
  test("a reserved kind and an unknown kind say so; a missing kind is refused", () => {
    expect(() => validateSourceCreate({ ...VAULT_SOURCE, kind: "http" })).toThrow(/reserved/u);
    expect(() => validateSourceCreate({ ...VAULT_SOURCE, kind: "no-such" })).toThrow(
      /Kind must be one of/u,
    );
    expect(() => {
      const body: Record<string, unknown> = { ...VAULT_SOURCE };
      delete body.kind;
      validateSourceCreate(body);
    }).toThrow(/Kind must be one of/u);
  });
});

describe("a patch preserves defaultModes (T14)", () => {
  test("a patch that omits defaultModes carries no defaultModes key", () => {
    expect(validateSourcePatch("vaultwarden", { name: "renamed" })).toEqual({ name: "renamed" });
    expect(validateSourcePatch("vaultwarden", { enabled: false })).toEqual({ enabled: false });
  });

  test("a partial defaultModes patch carries only the given keys", () => {
    expect(validateSourcePatch("vaultwarden", { defaultModes: { plain: false } })).toEqual({
      defaultModes: { plain: false },
    });
  });

  test("updateSource leaves the stored modes untouched when the patch omits them", () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-t14-validation-"));
    const db = openDatabase(join(dir, "muzzle.db"));
    try {
      const created = validateSourceCreate({
        ...VAULT_SOURCE,
        defaultModes: { plain: true, inject: false, browser: true },
      });
      const row = insertSourceRow(db, created);
      expect(row.default_plain).toBe(1);
      expect(row.default_inject).toBe(0);
      expect(row.default_browser).toBe(1);

      const registry = {
        invalidate: () => {},
        dispose: () => {},
        withProvider: () => Promise.reject(new Error("unused")),
      } as unknown as ProviderRegistry;

      // A patch that omits defaultModes entirely (but touches the driver).
      const patch = validateSourcePatch("vaultwarden", { enabled: false });
      updateSource(db, row, patch, registry);
      const afterOmission = getSourceRow(db, row.id);
      expect(afterOmission?.default_plain).toBe(1);
      expect(afterOmission?.default_inject).toBe(0);
      expect(afterOmission?.default_browser).toBe(1);

      // A partial modes patch merges over the stored flags, not over defaults.
      if (!afterOmission) throw new Error("row vanished");
      const modesPatch = validateSourcePatch("vaultwarden", { defaultModes: { inject: true } });
      const merged = updateSource(db, afterOmission, modesPatch, registry);
      expect(merged.defaultModes).toEqual({ plain: true, inject: true, browser: true });
    } finally {
      db.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
