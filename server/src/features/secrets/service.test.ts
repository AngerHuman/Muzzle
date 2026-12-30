import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MAX_LIST_ENTRIES } from "@muzzle/protocol";
import { isSqliteConstraintError, openDatabase } from "../../core/db";
import { HttpError } from "../../core/errors";
import { projectSecretSummary } from "../../core/secret-crypto";
import {
  createSecret,
  deleteSecret,
  getSecretRow,
  getSecretRowByKey,
  listSecretSummaries,
  listSecrets,
  maskSecretValue,
  revealSecret,
  revealSecretFields,
  sensitiveFieldsForType,
  stripUriForAgents,
  toSecretRecord,
  updateSecret,
} from "./service";
import type { SecretRow, SecretType } from "./types";
import {
  parseSecretKey,
  validateSecretCreate,
  validateSecretData,
  validateSecretDataPatch,
  validateSecretPatch,
} from "./validation";

/**
 * Hand-edits a stored payload the way an operator editing the database file
 * would (0.10.9 T23): `data` AND its non-secret summary columns move
 * together, because `secrets.list` reads the summary columns (presence_json /
 * uris_json) without decrypting `data`. Tests that simulate a hand-edited or
 * corrupt blob must keep the two in sync.
 */
function handEditPayload(db: Database, secretId: string, plaintextJson: string): void {
  const projection = projectSecretSummary(plaintextJson);
  db.query(
    "UPDATE secret_values SET data = ?, presence_json = ?, uris_json = ? WHERE secret_id = ?",
  ).run(plaintextJson, projection.presenceJson, projection.urisJson, secretId);
}

describe("parseSecretKey borders", () => {
  test("trims then applies KEY_RE; wrong types and bad shapes return null", () => {
    expect(parseSecretKey("  api.key-1_x  ")).toBe("api.key-1_x");
    expect(parseSecretKey("plain")).toBe("plain");
    for (const bad of [
      "",
      "   ",
      "has space",
      "sla/sh",
      "x".repeat(129),
      42,
      null,
      undefined,
      {},
      ["k"],
    ]) {
      expect(parseSecretKey(bad)).toBeNull();
    }
    // 128 chars is the cap and still valid.
    expect(parseSecretKey("x".repeat(128))).toBe("x".repeat(128));
  });
});

describe("secret masking", () => {
  test("keeps known prefixes and masks the rest", () => {
    expect(maskSecretValue("session=abcdef")).toBe("session=••••••••");
    expect(maskSecretValue("sk-proj-abcdefgh")).toBe("sk-proj-••••••••");
    expect(maskSecretValue("ghp_abcdefgh")).toBe("ghp_••••••••");
    expect(maskSecretValue("xoxb-abcdefgh")).toBe("xoxb-••••••••");
    expect(maskSecretValue("eyJhbGciOiJIUzI1NiJ9.demo")).toBe("eyJhbGciOi••••");
    expect(maskSecretValue("plainvalue1234")).toBe("••••••••1234");
    expect(maskSecretValue("short")).toBe("••••••••");
  });

  test("0.10.4 T12: a Base64 secret with trailing = padding is never revealed through the separator branch", () => {
    // Regression: indexOf("=") treated Base64 padding as a key/value
    // separator and revealed everything up to it (11 of 12 chars here).
    expect(maskSecretValue("QUJDREVGR0g=")).toBe("••••••••g=");
    expect(maskSecretValue("QUJDREVRRw==")).toBe("••••••••==");
    // 13+ chars with padding still never reveal a prefix.
    expect(maskSecretValue("QUJDREVGR0hJSg==")).toBe("••••••••Sg==");
  });

  test("0.10.4 T12: short secrets (length 9-12) reveal at most the last 2 chars", () => {
    expect(maskSecretValue("abcdefghi")).toBe("••••••••hi");
    expect(maskSecretValue("abcdefghij")).toBe("••••••••ij");
    expect(maskSecretValue("abcdefghijk")).toBe("••••••••jk");
    expect(maskSecretValue("abcdefghijkl")).toBe("••••••••kl");
    // 13+ chars keep the conventional last-4.
    expect(maskSecretValue("abcdefghijklm")).toBe("••••••••jklm");
    // A short value with an interior "=" reveals no prefix either.
    expect(maskSecretValue("ab=cdefgh")).toBe("••••••••gh");
    // A long env-file shape keeps a CAPPED key prefix.
    expect(maskSecretValue("session=abcdef")).toBe("session=••••••••");
    expect(maskSecretValue("MY_VERY_LONG_KEY_NAME=abcdefgh")).toBe("MY_VERY_••••••••");
    // A short eyJ value is masked completely (the 10-char header reveal
    // only applies to long tokens).
    expect(maskSecretValue("eyJhbGciOiA")).toBe("••••••••");
  });

  test("maps a row to the public record", () => {
    const row: SecretRow = {
      id: "sec_test",
      key: "demo_key",
      type: "text",
      data: JSON.stringify({ type: "text", value: "sk-proj-super-secret" }),
      plain: 0,
      inject: 1,
      browser: 1,
      require_approval: 0,
      allowed_domains: '["example.com"]',
      allowed_bins: '["curl"]',
      exclave_scope: "granted",
      exclave_grants_json: '["ex_one","ex_two"]',
      note: "http://192.0.2.10:8096",
      created_at: "2026-01-01T00:00:00.000Z",
      updated_at: "2026-01-02T00:00:00.000Z",
    };

    expect(toSecretRecord(row)).toEqual({
      id: "sec_test",
      key: "demo_key",
      type: "text",
      maskedFields: { value: "sk-proj-••••••••" },
      modes: { plain: false, inject: true, browser: true },
      allowedDomains: ["example.com"],
      allowedBins: ["curl"],
      requireApproval: false,
      exclaveScope: "granted",
      grantedExclaves: ["ex_one", "ex_two"],
      note: "http://192.0.2.10:8096",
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

      const updated = updateSecret(
        db,
        row,
        validateSecretPatch({ modes: { plain: true } }, row.type as SecretType),
      );
      // 0.10.8 T22: new secrets default to ALL modes off, so the patch merges
      // plain:true over the deny-all defaults instead of the old inject/browser
      // defaults.
      expect(updated.modes).toEqual({ plain: true, inject: false, browser: false });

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

describe("corrupt data blobs", () => {
  test("a corrupt blob is flagged in the record and never revealed", () => {
    const db = openDatabase(":memory:");
    try {
      const created = createSecret(db, validateSecretCreate({ key: "broken", value: "top" }));
      db.query("UPDATE secret_values SET data = 'not-json' WHERE secret_id = ?").run(created.id);
      db.query("UPDATE secrets SET plain = 1 WHERE id = ?").run(created.id);

      const record = toSecretRecord(getSecretRow(db, created.id) as SecretRow);
      expect(record.corrupt).toBe(true);
      expect(record.maskedFields).toEqual({});

      // plain=1: the mode gate passes, but the unreadable payload releases nothing.
      expect(revealSecret(db, "broken", "plain")).toEqual({ error: "data_corrupt" });
      expect(revealSecret(db, "broken", "plain", undefined, "value")).toEqual({
        error: "data_corrupt",
      });
    } finally {
      db.close();
    }
  });

  test("a type-mismatched or empty blob is corrupt, including the schema default", () => {
    const db = openDatabase(":memory:");
    try {
      const login = createSecret(
        db,
        validateSecretCreate({ key: "login_row", type: "login", data: { password: "pw" } }),
      );
      const blanked = createSecret(
        db,
        validateSecretCreate({ key: "blanked", type: "login", data: { password: "pw" } }),
      );
      // Direct writes: a hand-edited blob and the bare schema default (data
      // and summary columns move together — see handEditPayload).
      handEditPayload(db, login.id, "{}");
      handEditPayload(db, blanked.id, "{}");
      db.query("UPDATE secrets SET plain = 1, inject = 1 WHERE id IN (?, ?)").run(
        login.id,
        blanked.id,
      );

      expect(revealSecret(db, "login_row", "plain")).toEqual({ error: "data_corrupt" });
      expect(revealSecret(db, "blanked", "inject", "sh")).toEqual({ error: "data_corrupt" });

      const listing = listSecretSummaries(db);
      expect(listing.secrets.map((entry) => entry.corrupt)).toEqual([true, true]);
      expect(listing.secrets[0]?.fields).toEqual({
        username: "EMPTY",
        password: "EMPTY",
        totp: "EMPTY",
      });
    } finally {
      db.close();
    }
  });

  test("one corrupt row does not take down the listing of healthy rows", () => {
    const db = openDatabase(":memory:");
    try {
      createSecret(db, validateSecretCreate({ key: "healthy", value: "fine" }));
      const broken = createSecret(db, validateSecretCreate({ key: "broken", value: "x" }));
      handEditPayload(db, broken.id, "not-json");

      const listing = listSecretSummaries(db);
      expect(listing.total).toBe(2);
      expect(listing.secrets).toHaveLength(2);
      const healthy = listing.secrets.find((entry) => entry.key === "healthy");
      const brokenEntry = listing.secrets.find((entry) => entry.key === "broken");
      expect(healthy?.corrupt).toBeUndefined();
      expect(healthy?.fields).toEqual({ value: "<REDACTED>" });
      expect(brokenEntry?.corrupt).toBe(true);
      expect(JSON.stringify(listing)).not.toContain("fine");
    } finally {
      db.close();
    }
  });

  test("login URIs reach agents stripped: no query, fragment or userinfo", () => {
    const db = openDatabase(":memory:");
    try {
      createSecret(
        db,
        validateSecretCreate({
          key: "dirty_login",
          type: "login",
          data: {
            password: "pw",
            uris: [
              {
                uri: "https://user:pass@example.com/login?next=/a&token=secret#frag",
                match: "host",
              },
              { uri: "http://grafana.example.com:3000/d/abc?kiosk", match: "startsWith" },
              { uri: "web+widget:plain-no-parse", match: "default" },
            ],
          },
        }),
      );

      const listing = listSecretSummaries(db);
      const entry = listing.secrets[0];
      expect(entry?.uris).toEqual([
        { uri: "https://example.com/login", match: "host" },
        { uri: "http://grafana.example.com:3000/d/abc", match: "startsWith" },
        { uri: "web+widget:plain-no-parse", match: "default" },
      ]);
      // The secrets stay in the vault: the REST view shows them verbatim.
      const record = toSecretRecord(getSecretRowByKey(db, "dirty_login") as SecretRow);
      expect(record.maskedFields.uris).toEqual([
        { uri: "https://user:pass@example.com/login?next=/a&token=secret#frag", match: "host" },
        { uri: "http://grafana.example.com:3000/d/abc?kiosk", match: "startsWith" },
        { uri: "web+widget:plain-no-parse", match: "default" },
      ]);
    } finally {
      db.close();
    }
  });

  test("login URIs with query/fragment before any path are stripped too", () => {
    const db = openDatabase(":memory:");
    try {
      // A `?`/`#` may precede the first `/` (or there may be no path at all);
      // tokens in either must never reach the ops listing.
      const hostile = [
        "https://example.com?api_key=SUPERSECRET",
        "https://example.com#SUPERSECRET",
        "https://example.com:8443?token=SECRET",
        "https://user:hunter2@example.com?token=SUPERSECRET",
        "https://example.com?next=/a",
        "https://example.com?redirect=/login",
        "https://example.com?x=/y&token=SECRET",
        "https://example.com#x/y",
      ];
      createSecret(
        db,
        validateSecretCreate({
          key: "hostile_login",
          type: "login",
          data: {
            password: "pw",
            uris: hostile.map((uri) => ({ uri, match: "default" as const })),
          },
        }),
      );

      const entry = listSecretSummaries(db).secrets[0];
      expect(entry?.uris?.map((item) => item.uri)).toEqual([
        "https://example.com",
        "https://example.com",
        "https://example.com:8443",
        "https://example.com",
        "https://example.com",
        "https://example.com",
        "https://example.com",
        "https://example.com",
      ]);
      for (const item of entry?.uris ?? []) {
        expect(item.uri).not.toMatch(/[?#]/);
        expect(item.uri).not.toContain("SECRET");
        expect(item.uri).not.toContain("hunter2");
      }
    } finally {
      db.close();
    }
  });

  test("0.10.4 T12: protocol-relative and backslash URIs are redacted, never passed through", () => {
    // Regression: without "://" to anchor the scheme, the authority split
    // never ran and "//user:pass@host/path" reached agents verbatim.
    expect(stripUriForAgents("//user:pass@example.com/login")).toBe("<REDACTED>");
    expect(stripUriForAgents("///example.com/login")).toBe("<REDACTED>");
    expect(stripUriForAgents("/user:pass@example.com/login")).toBe("<REDACTED>");
    expect(stripUriForAgents("https:\\user:pass@example.com/login")).toBe("<REDACTED>");
    expect(stripUriForAgents("\\user:pass@example.com")).toBe("<REDACTED>");
    // The suffix strip still applies first: a token after ?/# never leaks
    // even when the shape itself is redacted.
    expect(stripUriForAgents("//user:pass@example.com/?token=SECRET")).toBe("<REDACTED>");
    // Well-formed URIs keep their existing stripped form.
    expect(stripUriForAgents("https://user:pass@example.com/login?a=1#f")).toBe(
      "https://example.com/login",
    );
    expect(stripUriForAgents("web+widget:plain-no-parse")).toBe("web+widget:plain-no-parse");
  });
});

describe("typed secrets", () => {
  test("login payload: masked fields, primary value column, field-gated reveal", () => {
    const db = openDatabase(":memory:");
    try {
      const created = createSecret(
        db,
        validateSecretCreate({
          key: "site_login",
          type: "login",
          data: {
            username: "alice@example.com",
            password: "sk-proj-hunter2hunter2",
            totp: "JBSWY3DPEHPK3PXP",
            uris: [{ uri: "https://example.com/login", match: "startsWith" }],
          },
          modes: { plain: true, inject: true, browser: true },
        }),
      );

      expect(created.type).toBe("login");
      expect(created.maskedFields).toEqual({
        username: "alice@example.com",
        password: "sk-proj-••••••••",
        totp: "••••••••3PXP",
        uris: [{ uri: "https://example.com/login", match: "startsWith" }],
      });

      const row = getSecretRow(db, created.id);
      expect(row?.type).toBe("login");
      expect(JSON.parse(row?.data ?? "{}")).toEqual({
        type: "login",
        username: "alice@example.com",
        password: "sk-proj-hunter2hunter2",
        totp: "JBSWY3DPEHPK3PXP",
        uris: [{ uri: "https://example.com/login", match: "startsWith" }],
      });

      // Multi-field types have no implicit field: the caller names one.
      expect(revealSecret(db, "site_login", "plain")).toEqual({
        error: "field_required",
        type: "login",
      });
      expect(revealSecret(db, "site_login", "plain", undefined, "password")).toEqual({
        value: "sk-proj-hunter2hunter2",
      });
      expect(revealSecret(db, "site_login", "plain", undefined, "username")).toEqual({
        value: "alice@example.com",
      });
      expect(revealSecret(db, "site_login", "plain", undefined, "totp")).toEqual({
        value: "JBSWY3DPEHPK3PXP",
      });
      expect(revealSecret(db, "site_login", "plain", undefined, "nope")).toEqual({
        error: "field_not_found",
        field: "nope",
      });
    } finally {
      db.close();
    }
  });

  test("the flat value shorthand is the single `value` field of text/note", () => {
    const db = openDatabase(":memory:");
    try {
      const created = createSecret(
        db,
        validateSecretCreate({
          key: "text_via_value",
          value: "plain-text-value",
          modes: { plain: true, inject: true, browser: true },
        }),
      );
      expect(created.type).toBe("text");
      expect(revealSecret(db, "text_via_value", "plain")).toEqual({ value: "plain-text-value" });

      // Multi-field types reject the shorthand: there is no field to map onto.
      expect(() =>
        validateSecretCreate({ key: "card_via_value", type: "card", value: "4242424242424242" }),
      ).toThrow();

      // `value` sugar on a multi-field type is a 422…
      expect(() => validateSecretPatch({ value: "5555555555554444" }, "card")).toThrow();
      // …and on text it rewrites the `value` field inside `data`.
      const row = getSecretRow(db, created.id);
      if (!row) throw new Error("missing row");
      const repacked = updateSecret(
        db,
        row,
        validateSecretPatch({ value: "rewritten-value" }, row.type as SecretType),
      );
      expect(repacked.maskedFields).toEqual({ value: "••••••••alue" });
      expect(revealSecret(db, "text_via_value", "plain")).toEqual({ value: "rewritten-value" });
    } finally {
      db.close();
    }
  });

  test("mode enforcement still precedes field resolution", () => {
    const db = openDatabase(":memory:");
    try {
      createSecret(
        db,
        validateSecretCreate({
          key: "denied",
          type: "login",
          data: { password: "pw", username: "bob" },
          modes: { plain: false, inject: false, browser: false },
        }),
      );
      expect(revealSecret(db, "denied", "plain", undefined, "username")).toEqual({
        error: "mode_forbidden",
        mode: "plain",
      });
      expect(revealSecret(db, "denied", "inject", "sh", "username")).toEqual({
        error: "mode_forbidden",
        mode: "inject",
      });
    } finally {
      db.close();
    }
  });

  test("validation rejects bad typed payloads", () => {
    expect(() =>
      validateSecretCreate({ key: "k", type: "login", data: { username: "x" } }),
    ).toThrow();
    expect(() =>
      validateSecretCreate({
        key: "k",
        type: "login",
        data: { password: "p", uris: [{ uri: "u", match: "bogus" }] },
      }),
    ).toThrow();
    expect(() => validateSecretCreate({ key: "k", type: "wat", value: "v" })).toThrow();
    expect(() =>
      validateSecretCreate({ key: "k", value: "v", data: { type: "text", value: "v" } }),
    ).toThrow();
    // Changing type without a matching data payload is a 422.
    expect(() => validateSecretPatch({ type: "card" }, "login")).toThrow();
    // `value` and `data` are mutually exclusive on patch, as on create.
    expect(() => validateSecretPatch({ value: "v", data: { value: "v" } }, "text")).toThrow();
    // An explicit `match: null` is rejected, not silently read as "default".
    expect(() =>
      validateSecretCreate({
        key: "k",
        type: "login",
        data: { password: "p", uris: [{ uri: "u", match: null as unknown as "default" }] },
      }),
    ).toThrow();
    // `null` in a create payload is invalid: there is no stored value to delete.
    expect(() => validateSecretDataPatch({ username: null, password: "pw" })).not.toThrow();
    expect(() =>
      validateSecretCreate({ key: "k", type: "login", data: { password: "pw", totp: null } }),
    ).toThrow();
  });

  test("patch data null deletes the field; required fields stay guarded", () => {
    const db = openDatabase(":memory:");
    try {
      createSecret(
        db,
        validateSecretCreate({
          key: "site_login",
          type: "login",
          data: { username: "alice@example.com", password: "pw", totp: "JBSW" },
          modes: { plain: true, inject: true, browser: true },
        }),
      );

      // A visible field the operator erased: explicit delete via null.
      const row = getSecretRowByKey(db, "site_login") as SecretRow;
      const cleared = updateSecret(
        db,
        row,
        validateSecretPatch({ data: { username: null, totp: null } }, row.type as SecretType),
      );
      expect(cleared.maskedFields).toEqual({ password: "••••••••" });
      expect(revealSecret(db, "site_login", "plain", undefined, "username")).toEqual({
        error: "field_not_found",
        field: "username",
      });

      // Deleting a required field fails whole-payload validation at merge time.
      const rowAfterClear = getSecretRowByKey(db, "site_login") as SecretRow;
      expect(() =>
        updateSecret(
          db,
          rowAfterClear,
          validateSecretPatch({ data: { password: null } }, rowAfterClear.type as SecretType),
        ),
      ).toThrow();
      // And the stored payload survived the failed patch untouched.
      expect(revealSecret(db, "site_login", "plain", undefined, "password")).toEqual({
        value: "pw",
      });

      // A type-change patch replaces the payload wholesale: nulls make no
      // sense there and are rejected by the full validation — null-deletion
      // is scoped to same-type merges only.
      expect(() =>
        validateSecretData("login", { type: "login", password: "pw", totp: null }),
      ).toThrow();
      expect(() =>
        updateSecret(
          db,
          rowAfterClear,
          validateSecretPatch(
            { type: "card", data: { type: "card", number: "4111111111111111", code: null } },
            rowAfterClear.type as SecretType,
          ),
        ),
      ).toThrow();
    } finally {
      db.close();
    }
  });

  test("field is whitelisted to the type's known fields", () => {
    const db = openDatabase(":memory:");
    try {
      createSecret(
        db,
        validateSecretCreate({
          key: "login_wl",
          type: "login",
          data: { username: "u", password: "p" },
          modes: { plain: true, inject: true, browser: true },
        }),
      );

      // "type" is payload metadata, not a revealable field.
      expect(revealSecret(db, "login_wl", "plain", undefined, "type")).toEqual({
        error: "field_not_found",
        field: "type",
      });
      // "uris" belongs to the type but is an array, not a string value.
      expect(revealSecret(db, "login_wl", "plain", undefined, "uris")).toEqual({
        error: "field_not_found",
        field: "uris",
      });

      // Extra keys of a hand-edited blob are not revealable either.
      db.query(
        "UPDATE secret_values SET data = ? WHERE secret_id = (SELECT id FROM secrets WHERE key = 'login_wl')",
      ).run(JSON.stringify({ type: "login", password: "p", hint: "LEAK" }));
      expect(revealSecret(db, "login_wl", "plain", undefined, "hint")).toEqual({
        error: "field_not_found",
        field: "hint",
      });
      // Prototype keys never resolve to a value.
      expect(revealSecret(db, "login_wl", "plain", undefined, "__proto__")).toEqual({
        error: "field_not_found",
        field: "__proto__",
      });
    } finally {
      db.close();
    }
  });

  test("hand-edited blob hygiene: prototype names and extra keys never surface", () => {
    const db = openDatabase(":memory:");
    try {
      const dirty = createSecret(
        db,
        validateSecretCreate({
          key: "dirty",
          value: "v",
          modes: { plain: true, inject: true, browser: true },
        }),
      );

      // Prototype-chain names and extras in the payload: the admin view is
      // whitelisted to the type's known fields, and the object prototype
      // stays clean.
      handEditPayload(
        db,
        dirty.id,
        JSON.stringify({
          type: "text",
          value: "v",
          __proto__: "pwned",
          constructor: "x",
          toString: "x",
          hasOwnProperty: "x",
          hint: "extra",
        }),
      );
      const record = toSecretRecord(getSecretRowByKey(db, "dirty") as SecretRow);
      expect(Object.keys(record.maskedFields)).toEqual(["value"]);
      expect(({} as Record<string, unknown>).pwned).toBeUndefined();

      // The ops projection: same whitelist — inherited names can not become
      // markers even though `in` would find them on a prototype chain.
      const listing = listSecretSummaries(db);
      expect(Object.keys(listing.secrets[0]?.fields ?? {}).sort()).toEqual(["value"]);

      // uris entries with extra keys are projected to exactly {uri, match}.
      const login = createSecret(
        db,
        validateSecretCreate({ key: "dirty_login", type: "login", data: { password: "p" } }),
      );
      handEditPayload(
        db,
        login.id,
        JSON.stringify({
          type: "login",
          password: "p",
          uris: [{ uri: "https://example.com", match: "host", smuggled: "x" }],
        }),
      );
      const loginListing = listSecretSummaries(db);
      const dirtyEntry = loginListing.secrets.find((item) => item.key === "dirty_login");
      expect(dirtyEntry?.uris).toEqual([{ uri: "https://example.com", match: "host" }]);
      expect(Object.keys(dirtyEntry?.fields ?? {}).sort()).toEqual([
        "password",
        "totp",
        "username",
      ]);
    } finally {
      db.close();
    }
  });

  test("a non-string sensitive field in a hand-edited blob is masked, not shown verbatim", () => {
    const db = openDatabase(":memory:");
    try {
      createSecret(
        db,
        validateSecretCreate({
          key: "num_pw",
          type: "login",
          data: { password: "p" },
          modes: { plain: true, inject: true, browser: true },
        }),
      );
      db.query(
        "UPDATE secret_values SET data = ? WHERE secret_id = (SELECT id FROM secrets WHERE key = 'num_pw')",
      ).run(JSON.stringify({ type: "login", password: 123 }));
      const record = toSecretRecord(getSecretRowByKey(db, "num_pw") as SecretRow);
      // Not corrupt (the `type` discriminator matches), but the REST view must
      // still never surface a sensitive field verbatim, whatever its shape.
      expect(record.corrupt).toBeUndefined();
      expect(record.maskedFields.password).toBe("••••••••");
      // Reveal stays fail-closed on the non-string field.
      expect(revealSecret(db, "num_pw", "plain", undefined, "password")).toEqual({
        error: "field_not_found",
        field: "password",
      });
    } finally {
      db.close();
    }
  });

  test("the page byte budget truncates honestly before the wire cap", () => {
    const db = openDatabase(":memory:");
    try {
      // Six logins with fat verbatim URIs: each entry far exceeds the budget.
      for (let index = 0; index < 6; index += 1) {
        createSecret(
          db,
          validateSecretCreate({
            key: `fat_${index}`,
            type: "login",
            data: {
              password: "p",
              uris: [{ uri: `https://host${index}.example.com/${"a".repeat(300)}`, match: "host" }],
            },
          }),
        );
      }

      // A 1 KiB budget fits roughly one entry: the page is shorter than the
      // row count and `truncated` says so - the agent keeps paging instead of
      // misreading a short page as the end.
      const listing = listSecretSummaries(db, { limit: 6 }, 1024);
      expect(listing.secrets.length).toBeLessThan(6);
      expect(listing.secrets.length).toBeGreaterThanOrEqual(1);
      expect(listing.total).toBe(6);
      expect(listing.truncated).toBe(true);

      // A generous budget fits everything: no truncation.
      const full = listSecretSummaries(db, { limit: 6 }, 128 * 1024);
      expect(full.secrets).toHaveLength(6);
      expect(full.truncated).toBe(false);
    } finally {
      db.close();
    }
  });

  test("migrates a legacy database: old rows become text secrets with mirrored data", () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-migration-"));
    try {
      const path = join(dir, "legacy.db");
      const legacy = new Database(path, { create: true });
      legacy.exec(`
        CREATE TABLE secrets (
          id TEXT PRIMARY KEY,
          key TEXT NOT NULL UNIQUE,
          value TEXT NOT NULL,
          plain INTEGER NOT NULL DEFAULT 0,
          inject INTEGER NOT NULL DEFAULT 1,
          rest INTEGER NOT NULL DEFAULT 1,
          allowed_domains TEXT NOT NULL DEFAULT '[]',
          allowed_bins TEXT NOT NULL DEFAULT '[]',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
      `);
      legacy
        .query(
          "INSERT INTO secrets (id, key, value, plain, inject, rest, allowed_domains, allowed_bins, created_at, updated_at) VALUES ('sec_a', 'old_key', 'old-secret-value', 0, 1, 1, '[]', '[]', '2026-01-01', '2026-01-01')",
        )
        .run();
      // An empty legacy value must backfill as a valid empty text blob, not
      // degrade to a corrupt row after the `value` column is dropped.
      legacy
        .query(
          "INSERT INTO secrets (id, key, value, plain, inject, rest, allowed_domains, allowed_bins, created_at, updated_at) VALUES ('sec_b', 'empty_key', '', 0, 1, 1, '[]', '[]', '2026-01-01', '2026-01-01')",
        )
        .run();
      legacy.close();

      const db = openDatabase(path);
      try {
        const row = getSecretRow(db, "sec_a");
        expect(row?.type).toBe("text");
        expect(JSON.parse(row?.data ?? "{}")).toEqual({ type: "text", value: "old-secret-value" });
        // 0.10.8 T22: an empty allowed_bins is deny-all now (it used to mean
        // "no restriction"), so the inject reveal opts in explicitly.
        db.query("UPDATE secrets SET allowed_bins = ? WHERE id = 'sec_a'").run(
          JSON.stringify(["sh"]),
        );
        expect(revealSecret(db, "old_key", "inject", "sh")).toEqual({ value: "old-secret-value" });
        expect(toSecretRecord(row as SecretRow).type).toBe("text");
        // The legacy flat column is gone: `data` is the single source of truth.
        expect("value" in (row as object)).toBe(false);
        const emptyRow = getSecretRowByKey(db, "empty_key");
        expect(JSON.parse(emptyRow?.data ?? "{}")).toEqual({ type: "text", value: "" });
        expect(toSecretRecord(emptyRow as SecretRow).corrupt).toBeUndefined();
      } finally {
        db.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("multi-field reveal (revealSecretFields)", () => {
  test("reveals several fields of one login from one snapshot and computes sensitivity from the type", () => {
    const db = openDatabase(":memory:");
    try {
      createSecret(
        db,
        validateSecretCreate({
          key: "site_login",
          type: "login",
          data: { username: "alice@example.com", password: "hunter2hunter2", totp: "TOTPSECRET" },
          modes: { plain: true, inject: true, browser: false },
          allowedBins: ["sh"],
        }),
      );

      expect(
        revealSecretFields(db, "site_login", "inject", "sh", ["username", "password", "totp"]),
      ).toEqual({
        values: {
          username: "alice@example.com",
          password: "hunter2hunter2",
          totp: "TOTPSECRET",
        },
        sensitiveFields: ["password", "totp"],
      });

      // Card: only number + code are sensitive; the expiry and brand are not.
      createSecret(
        db,
        validateSecretCreate({
          key: "site_card",
          type: "card",
          data: { number: "4111111111111111", code: "321", expMonth: "05", brand: "Visa" },
          modes: { plain: false, inject: true, browser: false },
          // 0.10.8 T22: empty allowed_bins is deny-all; opt in explicitly.
          allowedBins: ["sh"],
        }),
      );
      expect(
        revealSecretFields(db, "site_card", "inject", "sh", [
          "number",
          "code",
          "expMonth",
          "brand",
        ]),
      ).toEqual({
        values: {
          number: "4111111111111111",
          code: "321",
          expMonth: "05",
          brand: "Visa",
        },
        sensitiveFields: ["number", "code"],
      });
    } finally {
      db.close();
    }
  });

  test("is atomic: one missing, denied or empty field returns the error and no values", () => {
    const db = openDatabase(":memory:");
    try {
      createSecret(
        db,
        validateSecretCreate({
          key: "site_login",
          type: "login",
          data: { username: "alice@example.com", password: "hunter2hunter2" },
          modes: { plain: false, inject: true, browser: false },
          allowedBins: ["sh"],
        }),
      );

      // totp is a legal login field but absent on this secret.
      expect(revealSecretFields(db, "site_login", "inject", "sh", ["username", "totp"])).toEqual({
        error: "field_not_found",
        field: "totp",
      });
      // A field the type vocabulary does not own.
      expect(revealSecretFields(db, "site_login", "inject", "sh", ["username", "number"])).toEqual({
        error: "field_not_found",
        field: "number",
      });
      // Mode gate first, before any field work.
      expect(revealSecretFields(db, "site_login", "plain", "sh", ["password"])).toEqual({
        error: "mode_forbidden",
        mode: "plain",
      });
      // Binary gate.
      expect(revealSecretFields(db, "site_login", "inject", "curl", ["password"])).toEqual({
        error: "bin_not_allowed",
        command: "curl",
      });
      // Unknown key.
      expect(revealSecretFields(db, "absent", "inject", "sh", ["password"])).toEqual({
        error: "not_found",
      });
    } finally {
      db.close();
    }
  });

  test("an empty field value is field_not_found on the reveal path, single-field wrapper included", () => {
    const db = openDatabase(":memory:");
    try {
      createSecret(
        db,
        validateSecretCreate({
          key: "site_login",
          type: "login",
          data: { username: "alice@example.com", password: "hunter2hunter2" },
          modes: { plain: true, inject: true, browser: false },
          allowedBins: ["sh"],
        }),
      );
      // Blank the optional username the way an upstream import could.
      db.query(
        `UPDATE secret_values SET data = ?
         WHERE secret_id = (SELECT id FROM secrets WHERE key = ?)`,
      ).run(
        JSON.stringify({ type: "login", username: "", password: "hunter2hunter2" }),
        "site_login",
      );

      expect(revealSecretFields(db, "site_login", "inject", "sh", ["username"])).toEqual({
        error: "field_not_found",
        field: "username",
      });
      // The single-field wrapper reports the same verdict: an empty value is
      // never handed to a caller as if it were set.
      expect(revealSecret(db, "site_login", "plain", undefined, "username")).toEqual({
        error: "field_not_found",
        field: "username",
      });
      // The healthy field is unaffected.
      expect(revealSecret(db, "site_login", "plain", undefined, "password")).toEqual({
        value: "hunter2hunter2",
      });
    } finally {
      db.close();
    }
  });

  test("sensitiveFieldsForType fails closed for foreign (custom) fields", () => {
    expect(sensitiveFieldsForType("login", ["username", "password", "totp"])).toEqual([
      "password",
      "totp",
    ]);
    expect(
      sensitiveFieldsForType("card", ["number", "expMonth", "brand", "cardholderName"]),
    ).toEqual(["number"]);
    // A custom item has no vocabulary: every field is sensitive.
    expect(sensitiveFieldsForType("custom", ["password", "api_key", "anything"])).toEqual([
      "password",
      "api_key",
      "anything",
    ]);
    // Deduplicated.
    expect(sensitiveFieldsForType("login", ["password", "password"])).toEqual(["password"]);
  });
});

describe("secret service — typed SQLite UNIQUE constraint classification", () => {
  test("a duplicate key surfaces a 409 via typed SQLiteError.code, not message matching", () => {
    const db = openDatabase(":memory:");
    try {
      createSecret(db, validateSecretCreate({ key: "duplicate-key", value: "secret-value" }));

      // Second create with the same key: the pre-check catches it, but the
      // typed SQLiteError path is what guards the race between check and insert.
      expect(() =>
        createSecret(db, validateSecretCreate({ key: "duplicate-key", value: "another-value" })),
      ).toThrow(HttpError);

      // Verify the typed classification directly: trigger a real SQLite
      // UNIQUE violation and confirm it classifies correctly.
      try {
        db.query(
          "INSERT INTO secrets (id, key, type, created_at, updated_at) VALUES (?, ?, 'text', ?, ?)",
        ).run("sec_race", "duplicate-key", new Date().toISOString(), new Date().toISOString());
        expect.unreachable("should have thrown a UNIQUE constraint error");
      } catch (error) {
        // The raw SQLiteError must classify as UNIQUE via its typed code.
        expect(isSqliteConstraintError(error, "UNIQUE")).toBe(true);
        expect(isSqliteConstraintError(error, "FOREIGN KEY")).toBe(false);
        expect(isSqliteConstraintError(error, "CHECK")).toBe(false);
      }
    } finally {
      db.close();
    }
  });

  test("a plain Error with a constraint-flavoured message does not produce a 409", () => {
    // Simulate a non-SQLite error that happens to carry a constraint message.
    // The typed classifier must reject it — only real SQLiteError instances
    // with the matching code classify.
    const fakeError = new Error("UNIQUE constraint failed: secrets.key");
    expect(isSqliteConstraintError(fakeError, "UNIQUE")).toBe(false);
  });
});

describe("list paging clamp (F16 semantics matrix)", () => {
  // The client tool (clients/basic/src/tools/list.ts) deliberately passes
  // integers through unclamped; THIS clamp is the server half of the
  // list_secrets policy: limit into 1..MAX_LIST_ENTRIES, offset to >= 0.
  test("limit is clamped into 1..MAX_LIST_ENTRIES and offset to >= 0", () => {
    const db = openDatabase(":memory:");
    try {
      for (const key of ["alpha", "beta", "gamma"]) {
        createSecret(db, validateSecretCreate({ key, value: `value-of-${key}` }));
      }

      // Below the floor: limit 0 clamps to 1 row, and the page says truncated.
      const floored = listSecretSummaries(db, { limit: 0 });
      expect(floored.secrets.map((entry) => entry.key)).toEqual(["alpha"]);
      expect(floored.total).toBe(3);
      expect(floored.truncated).toBe(true);

      // Above the ceiling: clamped to MAX_LIST_ENTRIES, so everything fits.
      const ceiled = listSecretSummaries(db, { limit: MAX_LIST_ENTRIES + 1000 });
      expect(ceiled.secrets).toHaveLength(3);
      expect(ceiled.truncated).toBe(false);

      // Negative offset clamps to 0 (the first page).
      const negativeOffset = listSecretSummaries(db, { offset: -5 });
      expect(negativeOffset.secrets.map((entry) => entry.key)).toEqual(["alpha", "beta", "gamma"]);

      // In-range paging is honored exactly (sorted by key).
      const page = listSecretSummaries(db, { limit: 2, offset: 1 });
      expect(page.secrets.map((entry) => entry.key)).toEqual(["beta", "gamma"]);
      expect(page.truncated).toBe(false);
    } finally {
      db.close();
    }
  });
});
