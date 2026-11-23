import { describe, expect, test } from "bun:test";
import { openDatabase } from "../../core/db";
import { HttpError } from "../../core/errors";
import {
  createSecret,
  deleteSecret,
  getSecretRow,
  listSecrets,
  maskSecretValue,
  toSecretRecord,
  updateSecret,
} from "./service";
import type { SecretRow } from "./types";
import { validateSecretCreate, validateSecretPatch } from "./validation";

describe("secret masking", () => {
  test("keeps known prefixes and masks the rest", () => {
    expect(maskSecretValue("bb_session=abcdef")).toBe("bb_session=••••••••");
    expect(maskSecretValue("sk-proj-abcdefgh")).toBe("sk-proj-••••••••");
    expect(maskSecretValue("ghp_abcdefgh")).toBe("ghp_••••••••");
    expect(maskSecretValue("xoxb-abcdefgh")).toBe("xoxb-••••••••");
    expect(maskSecretValue("eyJhbGciOiJIUzI1NiJ9.demo")).toBe("eyJhbGciOi••••");
    expect(maskSecretValue("plainvalue1234")).toBe("••••••••1234");
    expect(maskSecretValue("short")).toBe("••••••••");
  });

  test("maps a row to the public record", () => {
    const row: SecretRow = {
      id: "sec_test",
      key: "demo_key",
      value: "sk-proj-super-secret",
      plain: 0,
      inject: 1,
      rest: 1,
      allowed_domains: '["example.com"]',
      allowed_bins: '["curl"]',
      created_at: "2026-01-01T00:00:00.000Z",
      updated_at: "2026-01-02T00:00:00.000Z",
    };

    expect(toSecretRecord(row)).toEqual({
      id: "sec_test",
      key: "demo_key",
      maskedValue: "sk-proj-••••••••",
      modes: { plain: false, inject: true, rest: true },
      allowedDomains: ["example.com"],
      allowedBins: ["curl"],
      updatedAt: "2026-01-02T00:00:00.000Z",
    });
  });
});

describe("secret service", () => {
  test("creates, updates and deletes a secret", () => {
    const db = openDatabase(":memory:");
    try {
      const created = createSecret(
        db,
        validateSecretCreate({ key: "demo_key", value: "sk-proj-super-secret" }),
      );
      expect(created.key).toBe("demo_key");
      expect(listSecrets(db)).toHaveLength(1);

      const row = getSecretRow(db, created.id);
      expect(row).toBeDefined();
      if (!row) return;

      const updated = updateSecret(db, row, validateSecretPatch({ modes: { plain: true } }));
      expect(updated.modes).toEqual({ plain: true, inject: true, rest: true });

      const deleted = deleteSecret(db, created.id);
      expect(deleted.id).toBe(created.id);
      expect(listSecrets(db)).toEqual([]);
    } finally {
      db.close();
    }
  });

  test("rejects duplicate keys with 409 and missing rows with 404", () => {
    const db = openDatabase(":memory:");
    try {
      createSecret(db, validateSecretCreate({ key: "dupe", value: "one" }));

      try {
        createSecret(db, validateSecretCreate({ key: "dupe", value: "two" }));
        throw new Error("expected a duplicate key error");
      } catch (error) {
        expect(error).toBeInstanceOf(HttpError);
        expect((error as HttpError).status).toBe(409);
      }

      expect(() => deleteSecret(db, "sec_missing")).toThrow("Secret not found.");
    } finally {
      db.close();
    }
  });
});
