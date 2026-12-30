import { Database } from "bun:sqlite";
import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase } from "../src/core/db";
import type { SecretKeyRing } from "../src/core/secret-crypto";
import {
  createSecret,
  getSecretRowByKey,
  listSecretSummaries,
  revealSecret,
} from "../src/features/secrets/service";
import { validateSecretCreate } from "../src/features/secrets/validation";
import {
  getSourceRow,
  insertSourceRow,
  listCredentialRefs,
  updateSourceRow,
} from "../src/features/sources/repository";
import type { ValidatedSourceCreate } from "../src/features/sources/types";

/**
 * Tests for the 0.10.9 T23 plaintext→encrypted migration and key rotation in
 * `openDatabase` (core/db.ts + core/secret-crypto.ts):
 *
 * - plaintext rows are re-encrypted at open when a KEK is configured, and the
 *   values AND the list summaries survive the migration unchanged;
 * - a re-run is idempotent (rows already under the current KEK are left
 *   byte-identical);
 * - a missing or wrong KEK refuses the open, fail-closed, without corrupting
 *   the file;
 * - rotation through the previous-KEK slot re-encrypts old rows under the new
 *   key and preserves values;
 * - without a KEK, plaintext databases keep working (backward compatibility)
 *   with a loud startup warning;
 * - `secret_sources.config_json` (Vaultwarden masterPassword/clientSecret)
 *   is encrypted at rest like `secret_values.data`.
 *
 * All key material and payloads are SYNTHETIC — no real secrets in tests.
 */

/** Synthetic KEKs: deterministic byte patterns, never real key material. */
const KEK_A = new Uint8Array(32).fill(0xaa);
const KEK_B = new Uint8Array(32).fill(0xbb);

const ringA: SecretKeyRing = { current: KEK_A };
const ringB: SecretKeyRing = { current: KEK_B };
const ringBA: SecretKeyRing = { current: KEK_B, previous: KEK_A };

const dirs: string[] = [];

function tempDbPath(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-enc-test-"));
  dirs.push(dir);
  return join(dir, "muzzle.db");
}

afterEach(() => {
  for (const dir of dirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** Raw stored payloads, bypassing every repository helper. */
function rawValueRows(db: Database): Array<{ secret_id: string; data: string }> {
  return db.query("SELECT secret_id, data FROM secret_values").all() as Array<{
    secret_id: string;
    data: string;
  }>;
}

function rawSourceConfigs(db: Database): Array<{ id: string; config_json: string }> {
  return db.query("SELECT id, config_json FROM secret_sources").all() as Array<{
    id: string;
    config_json: string;
  }>;
}

/** Creates a file-backed database with two synthetic secrets, without a KEK. */
function createPlaintextDb(path: string): {
  loginId: string;
  textId: string;
  summaries: string;
  loginPassword: string;
  textValue: string;
} {
  const db = openDatabase(path);
  try {
    const login = createSecret(
      db,
      validateSecretCreate({
        key: "site_login",
        type: "login",
        data: {
          username: "alice@example.com",
          password: "synthetic-pw-1",
          uris: [{ uri: "https://example.com/login", match: "host" }],
        },
        modes: { plain: true, inject: false, browser: false },
      }),
    );
    const text = createSecret(
      db,
      validateSecretCreate({
        key: "api_token",
        value: "synthetic-token-value",
        modes: { plain: true, inject: false, browser: false },
      }),
    );
    const summaries = JSON.stringify(listSecretSummaries(db));
    const loginPassword = revealSecret(db, "site_login", "plain", undefined, "password");
    const textValue = revealSecret(db, "api_token", "plain");
    if ("error" in loginPassword || "error" in textValue) {
      throw new Error("setup failed: synthetic secrets must be revealable");
    }
    // Sanity: without a KEK the rows are plaintext at rest.
    for (const row of rawValueRows(db)) {
      expect(row.data.startsWith("muzenc:")).toBe(false);
    }
    return {
      loginId: login.id,
      textId: text.id,
      summaries,
      loginPassword: loginPassword.value,
      textValue: textValue.value,
    };
  } finally {
    db.close();
  }
}

describe("plaintext→encrypted migration (0.10.9 T23)", () => {
  test("re-encrypts plaintext rows at open and preserves values AND list summaries", () => {
    const path = tempDbPath();
    const before = createPlaintextDb(path);

    const db = openDatabase(path, { secretKeyRing: ringA });
    try {
      // At rest the payloads are now ciphertext.
      const raw = rawValueRows(db);
      expect(raw).toHaveLength(2);
      for (const row of raw) {
        expect(row.data.startsWith("muzenc:v1:")).toBe(true);
        expect(row.data).not.toContain("synthetic");
      }
      // The listing answers from the summary columns, identical to before.
      expect(JSON.stringify(listSecretSummaries(db))).toBe(before.summaries);
      // The values decrypt back to exactly what was stored.
      expect(revealSecret(db, "site_login", "plain", undefined, "password")).toEqual({
        value: before.loginPassword,
      });
      expect(revealSecret(db, "api_token", "plain")).toEqual({ value: before.textValue });
      const loginRow = getSecretRowByKey(db, "site_login");
      expect(JSON.parse(loginRow?.data ?? "null")).toEqual({
        type: "login",
        username: "alice@example.com",
        password: "synthetic-pw-1",
        uris: [{ uri: "https://example.com/login", match: "host" }],
      });
    } finally {
      db.close();
    }
  });

  test("is idempotent: a re-run leaves rows under the current KEK byte-identical", () => {
    const path = tempDbPath();
    const before = createPlaintextDb(path);

    const first = openDatabase(path, { secretKeyRing: ringA });
    const ciphertextAfterFirst = JSON.stringify(rawValueRows(first));
    first.close();

    const second = openDatabase(path, { secretKeyRing: ringA });
    try {
      expect(JSON.stringify(rawValueRows(second))).toBe(ciphertextAfterFirst);
      expect(JSON.stringify(listSecretSummaries(second))).toBe(before.summaries);
      expect(revealSecret(second, "api_token", "plain")).toEqual({ value: before.textValue });
    } finally {
      second.close();
    }
  });

  test("refuses to open an encrypted database when no KEK is configured", () => {
    const path = tempDbPath();
    createPlaintextDb(path);
    const encrypted = openDatabase(path, { secretKeyRing: ringA });
    encrypted.close();

    expect(() => openDatabase(path)).toThrow(/no master key is configured/);
    // The refusal left the file intact: the right key still opens it.
    const db = openDatabase(path, { secretKeyRing: ringA });
    try {
      expect(revealSecret(db, "api_token", "plain")).toEqual({ value: "synthetic-token-value" });
    } finally {
      db.close();
    }
  });

  test("refuses to open with a wrong KEK, without corrupting the data", () => {
    const path = tempDbPath();
    createPlaintextDb(path);
    const encrypted = openDatabase(path, { secretKeyRing: ringA });
    const ciphertext = JSON.stringify(rawValueRows(encrypted));
    encrypted.close();

    expect(() => openDatabase(path, { secretKeyRing: ringB })).toThrow(/cannot decrypt/);
    // Fail-closed means the file was not rewritten by the failed open.
    const db = openDatabase(path, { secretKeyRing: ringA });
    try {
      expect(JSON.stringify(rawValueRows(db))).toBe(ciphertext);
      expect(revealSecret(db, "api_token", "plain")).toEqual({ value: "synthetic-token-value" });
    } finally {
      db.close();
    }
  });

  test("keeps working without a KEK (backward compat) and warns loudly", () => {
    const path = tempDbPath();
    const before = createPlaintextDb(path);

    const warn = spyOn(console, "warn").mockImplementation(() => {});
    try {
      const db = openDatabase(path);
      try {
        // Plaintext rows still read; the summary columns were backfilled.
        expect(JSON.stringify(listSecretSummaries(db))).toBe(before.summaries);
        expect(revealSecret(db, "api_token", "plain")).toEqual({ value: before.textValue });
        const raw = rawValueRows(db);
        for (const row of raw) {
          expect(row.data.startsWith("muzenc:")).toBe(false);
        }
        const presence = db.query("SELECT presence_json FROM secret_values LIMIT 1").get() as {
          presence_json: string;
        };
        expect(presence.presence_json).not.toBe("{}");
      } finally {
        db.close();
      }
      const messages = warn.mock.calls.map((call) => String(call[0] ?? ""));
      expect(messages.some((message) => message.includes("UNENCRYPTED"))).toBe(true);
    } finally {
      warn.mockRestore();
    }
  });

  test("migrates a pre-T23 database that has no summary columns at all", () => {
    const path = tempDbPath();
    const before = createPlaintextDb(path);

    // Simulate the pre-T23 shape: drop the summary columns (SQLite DROP COLUMN).
    const raw = new Database(path);
    raw.exec("ALTER TABLE secret_values DROP COLUMN presence_json;");
    raw.exec("ALTER TABLE secret_values DROP COLUMN uris_json;");
    raw.close();

    const db = openDatabase(path, { secretKeyRing: ringA });
    try {
      const columns = (
        db.query("PRAGMA table_info(secret_values)").all() as Array<{ name: string }>
      ).map((column) => column.name);
      expect(columns).toContain("presence_json");
      expect(columns).toContain("uris_json");
      for (const row of rawValueRows(db)) {
        expect(row.data.startsWith("muzenc:v1:")).toBe(true);
      }
      expect(JSON.stringify(listSecretSummaries(db))).toBe(before.summaries);
      expect(revealSecret(db, "site_login", "plain", undefined, "password")).toEqual({
        value: before.loginPassword,
      });
    } finally {
      db.close();
    }
  });
});

describe("KEK rotation (previous key slot)", () => {
  test("re-encrypts old rows under the new KEK at open and preserves values", () => {
    const path = tempDbPath();
    const before = createPlaintextDb(path);
    const encrypted = openDatabase(path, { secretKeyRing: ringA });
    const ciphertextUnderA = JSON.stringify(rawValueRows(encrypted));
    encrypted.close();

    // Rotation open: new current key + the old key as previous.
    const rotated = openDatabase(path, { secretKeyRing: ringBA });
    try {
      const ciphertextUnderB = JSON.stringify(rawValueRows(rotated));
      expect(ciphertextUnderB).not.toBe(ciphertextUnderA);
      expect(JSON.stringify(listSecretSummaries(rotated))).toBe(before.summaries);
      expect(revealSecret(rotated, "api_token", "plain")).toEqual({ value: before.textValue });
      expect(revealSecret(rotated, "site_login", "plain", undefined, "password")).toEqual({
        value: before.loginPassword,
      });
    } finally {
      rotated.close();
    }

    // After the rotation open, the previous slot is no longer needed.
    const after = openDatabase(path, { secretKeyRing: ringB });
    try {
      expect(revealSecret(after, "api_token", "plain")).toEqual({ value: before.textValue });
    } finally {
      after.close();
    }
    // ... and the old key alone can no longer open the database.
    expect(() => openDatabase(path, { secretKeyRing: ringA })).toThrow(/cannot decrypt/);
  });
});

describe("source credentials at rest (secret_sources.config_json)", () => {
  const sourceInput: ValidatedSourceCreate = {
    name: "vw",
    kind: "vaultwarden",
    baseUrl: "https://vw.example.com",
    config: {
      email: "alice@example.com",
      masterPassword: "synthetic-master-pw",
      clientId: "synthetic-client-id",
      clientSecret: "synthetic-client-secret",
    },
    credentialRef: "VW_SYNTHETIC_TOKEN",
    refreshMode: "cache",
    refreshTtlMs: null,
    maxConcurrent: 4,
    defaultModes: { plain: false, inject: true, browser: false },
    enabled: true,
  };

  test("encrypts config_json on write and decrypts it on read", () => {
    const path = tempDbPath();
    const db = openDatabase(path, { secretKeyRing: ringA });
    try {
      const created = insertSourceRow(db, sourceInput);
      // At rest the config is ciphertext and leaks no credential material.
      const raw = rawSourceConfigs(db);
      expect(raw).toHaveLength(1);
      expect(raw[0]?.config_json.startsWith("muzenc:v1:")).toBe(true);
      expect(raw[0]?.config_json).not.toContain("synthetic-master-pw");
      // Reads decrypt in JS: the row and the credential-ref listing see plaintext.
      const row = getSourceRow(db, created.id);
      expect(row?.config_json).toBe(JSON.stringify(sourceInput.config));
      expect(listCredentialRefs(db)).toContain("VW_SYNTHETIC_TOKEN");
      // A config patch is encrypted on write too.
      updateSourceRow(db, row as NonNullable<typeof row>, {
        config_json: JSON.stringify({ ...sourceInput.config, masterPassword: "synthetic-pw-2" }),
      });
      const afterRaw = rawSourceConfigs(db);
      expect(afterRaw[0]?.config_json.startsWith("muzenc:v1:")).toBe(true);
      expect(afterRaw[0]?.config_json).not.toContain("synthetic-pw-2");
      expect(getSourceRow(db, created.id)?.config_json).toContain("synthetic-pw-2");
    } finally {
      db.close();
    }
  });

  test("migrates a plaintext source config at open when a KEK is configured", () => {
    const path = tempDbPath();
    const plain = openDatabase(path);
    const created = insertSourceRow(plain, sourceInput);
    expect(rawSourceConfigs(plain)[0]?.config_json.startsWith("muzenc:")).toBe(false);
    plain.close();

    const db = openDatabase(path, { secretKeyRing: ringA });
    try {
      const raw = rawSourceConfigs(db);
      expect(raw[0]?.config_json.startsWith("muzenc:v1:")).toBe(true);
      expect(getSourceRow(db, created.id)?.config_json).toBe(JSON.stringify(sourceInput.config));
      expect(listCredentialRefs(db)).toContain("VW_SYNTHETIC_TOKEN");
    } finally {
      db.close();
    }
  });

  test("refuses to open when the source config is encrypted and the KEK is wrong", () => {
    const path = tempDbPath();
    const db = openDatabase(path, { secretKeyRing: ringA });
    insertSourceRow(db, sourceInput);
    db.close();

    expect(() => openDatabase(path, { secretKeyRing: ringB })).toThrow(/cannot decrypt/);
    expect(() => openDatabase(path)).toThrow(/no master key is configured/);
  });
});
