import { describe, expect, test } from "bun:test";
import { openDatabase } from "../../core/db";
import { HttpError } from "../../core/errors";
import {
  getSecretRow,
  getSecretRowByKey,
  hasSecretExclaveGrant,
  insertPolicyRow,
  listSecretExclaveGrants,
} from "./repository";
import {
  authorizeExclaveAccess,
  authorizePolicyAccess,
  createSecret,
  toSecretRecord,
  updateSecretExclaveAcl,
} from "./service";
import type { SecretRow } from "./types";
import { validateSecretCreate, validateSecretExclaveAcl } from "./validation";

/**
 * The per-exclave secret ACL (0.10.8 T22): the scope column, the grant table,
 * the fail-closed gate, the admin ACL update and its DTO validation, and the
 * deny-by-default shape of NEW secrets.
 */

function makeDb() {
  return openDatabase(":memory:");
}

let counter = 0;
function uniqueKey(prefix: string): string {
  counter += 1;
  return `${prefix}_${counter}`;
}

function insertExclave(db: ReturnType<typeof openDatabase>, id: string): void {
  db.query(
    `INSERT INTO exclaves
      (id, name, token_hash, token_prefix, base_url, target, artifact_path,
       artifact_size, downloads, created_at, revoked_at)
     VALUES (?, ?, ?, ?, 'http://127.0.0.1:8081', 'bun-linux-x64', NULL, 0, 0,
             '2026-01-01T00:00:00.000Z', NULL)`,
  ).run(id, `name-${id}`, `hash-${id}`, id.slice(0, 8));
}

/** A local text secret created through the real create path (new-secret defaults). */
function createText(db: ReturnType<typeof openDatabase>, key: string): SecretRow {
  createSecret(db, validateSecretCreate({ key, value: "v" }));
  const row = getSecretRowByKey(db, key);
  if (!row) throw new Error("secret missing after create");
  return row;
}

describe("new-secret defaults are deny-by-default (0.10.8 T22)", () => {
  test("create defaults: all modes off, approval on, scope none, no grants", () => {
    const db = makeDb();
    const row = createText(db, uniqueKey("defaults"));

    expect(row.plain).toBe(0);
    expect(row.inject).toBe(0);
    expect(row.browser).toBe(0);
    expect(row.require_approval).toBe(1);
    expect(row.exclave_scope).toBe("none");
    expect(row.allowed_bins).toBe("[]");
    expect(row.allowed_domains).toBe("[]");
    expect(listSecretExclaveGrants(db, row.id)).toEqual([]);

    const record = toSecretRecord(row);
    expect(record.modes).toEqual({ plain: false, inject: false, browser: false });
    expect(record.requireApproval).toBe(true);
    expect(record.exclaveScope).toBe("none");
    expect(record.grantedExclaves).toEqual([]);
    db.close();
  });

  test("an empty allowed_bins denies every inject command (fail-closed)", () => {
    const db = makeDb();
    const row = createText(db, uniqueKey("bins"));
    // The mode flag is off too, but the binary gate must deny on its own:
    // enable inject mode and keep the empty list.
    db.query("UPDATE secrets SET inject = 1 WHERE id = ?").run(row.id);
    const updated = getSecretRow(db, row.id) as SecretRow;

    expect(authorizePolicyAccess(updated, "inject", "curl")).toEqual({
      error: "bin_not_allowed",
      command: "curl",
    });
    expect(authorizePolicyAccess(updated, "inject", "sh")).toEqual({
      error: "bin_not_allowed",
      command: "sh",
    });
    // An explicit list still allows the named binary and denies the rest.
    db.query("UPDATE secrets SET allowed_bins = ? WHERE id = ?").run(
      JSON.stringify(["curl"]),
      row.id,
    );
    const listed = getSecretRow(db, row.id) as SecretRow;
    expect(authorizePolicyAccess(listed, "inject", "curl")).toEqual({ ok: true });
    expect(authorizePolicyAccess(listed, "inject", "wget")).toEqual({
      error: "bin_not_allowed",
      command: "wget",
    });
    db.close();
  });

  test("policy-only rows (imports) also default to approval on + scope none", () => {
    const db = makeDb();
    const row = insertPolicyRow(db, {
      key: uniqueKey("policy"),
      type: "text",
      modes: { plain: false, inject: true, browser: false },
      allowedDomains: [],
      allowedBins: [],
      note: "",
    });
    expect(row.require_approval).toBe(1);
    expect(row.exclave_scope).toBe("none");
    db.close();
  });
});

describe("authorizeExclaveAccess (the fail-closed gate)", () => {
  test("scope none denies every exclave; scope all allows every exclave", () => {
    const db = makeDb();
    const row = createText(db, uniqueKey("gate"));

    expect(authorizeExclaveAccess(db, row, "ex_anyone")).toEqual({
      error: "exclave_not_granted",
    });

    db.query("UPDATE secrets SET exclave_scope = 'all' WHERE id = ?").run(row.id);
    const all = getSecretRow(db, row.id) as SecretRow;
    expect(authorizeExclaveAccess(db, all, "ex_anyone")).toEqual({ ok: true });
    expect(authorizeExclaveAccess(db, all, "ex_someone_else")).toEqual({ ok: true });
    db.close();
  });

  test("scope granted requires a matching grant row; unknown scope values deny", () => {
    const db = makeDb();
    insertExclave(db, "ex_grantee");
    const row = createText(db, uniqueKey("gate"));
    db.query("UPDATE secrets SET exclave_scope = 'granted' WHERE id = ?").run(row.id);
    const granted = getSecretRow(db, row.id) as SecretRow;

    // No grant rows yet: deny.
    expect(authorizeExclaveAccess(db, granted, "ex_grantee")).toEqual({
      error: "exclave_not_granted",
    });

    db.query(
      "INSERT INTO secret_exclave_grants (secret_id, exclave_id, created_at) VALUES (?, ?, ?)",
    ).run(row.id, "ex_grantee", new Date().toISOString());
    expect(authorizeExclaveAccess(db, granted, "ex_grantee")).toEqual({ ok: true });
    // A different exclave still denies.
    expect(authorizeExclaveAccess(db, granted, "ex_stranger")).toEqual({
      error: "exclave_not_granted",
    });

    // A hand-edited/unknown scope value fails closed. (The column CHECK
    // refuses writing one through SQL, so the gate is exercised with a
    // synthetic row — the defense-in-depth read for restored/hand-edited
    // databases.)
    expect(
      authorizeExclaveAccess(db, { id: row.id, exclave_scope: "everyone" }, "ex_grantee"),
    ).toEqual({
      error: "exclave_not_granted",
    });
    db.close();
  });

  test("deleting an exclave cascades its grants (no orphaned access)", () => {
    const db = makeDb();
    insertExclave(db, "ex_cascade");
    const row = createText(db, uniqueKey("gate"));
    updateSecretExclaveAcl(db, row, { scope: "granted", exclaveIds: ["ex_cascade"] });
    expect(hasSecretExclaveGrant(db, row.id, "ex_cascade")).toBe(true);

    db.query("DELETE FROM exclaves WHERE id = ?").run("ex_cascade");
    expect(hasSecretExclaveGrant(db, row.id, "ex_cascade")).toBe(false);
    expect(listSecretExclaveGrants(db, row.id)).toEqual([]);
    db.close();
  });
});

describe("updateSecretExclaveAcl (admin ACL update)", () => {
  test("sets the scope and replaces the grant set atomically", () => {
    const db = makeDb();
    insertExclave(db, "ex_a");
    insertExclave(db, "ex_b");
    const row = createText(db, uniqueKey("acl"));

    const granted = updateSecretExclaveAcl(db, row, {
      scope: "granted",
      exclaveIds: ["ex_a", "ex_b"],
    });
    expect(granted.exclaveScope).toBe("granted");
    expect(granted.grantedExclaves).toEqual(["ex_a", "ex_b"]);
    expect(listSecretExclaveGrants(db, row.id)).toEqual(["ex_a", "ex_b"]);

    // Replacing shrinks the set; scope all clears the grants.
    const all = updateSecretExclaveAcl(db, getSecretRow(db, row.id) as SecretRow, {
      scope: "all",
      exclaveIds: [],
    });
    expect(all.exclaveScope).toBe("all");
    expect(all.grantedExclaves).toEqual([]);
    expect(listSecretExclaveGrants(db, row.id)).toEqual([]);
    db.close();
  });

  test("rejects unknown exclave ids and contradictory payloads", () => {
    const db = makeDb();
    insertExclave(db, "ex_known");
    const row = createText(db, uniqueKey("acl"));

    expect(() =>
      updateSecretExclaveAcl(db, row, { scope: "granted", exclaveIds: ["ex_ghost"] }),
    ).toThrow(HttpError);
    expect(() =>
      updateSecretExclaveAcl(db, row, { scope: "all", exclaveIds: ["ex_known"] }),
    ).toThrow(HttpError);
    expect(() =>
      updateSecretExclaveAcl(db, row, { scope: "none", exclaveIds: ["ex_known"] }),
    ).toThrow(HttpError);

    // Scope granted with an empty list is valid and denies every exclave.
    const empty = updateSecretExclaveAcl(db, row, { scope: "granted", exclaveIds: [] });
    expect(empty.exclaveScope).toBe("granted");
    expect(authorizeExclaveAccess(db, getSecretRow(db, row.id) as SecretRow, "ex_known")).toEqual({
      error: "exclave_not_granted",
    });
    db.close();
  });
});

describe("validateSecretExclaveAcl (DTO)", () => {
  test("accepts a well-formed payload and defaults exclaveIds to []", () => {
    expect(validateSecretExclaveAcl({ scope: "all" })).toEqual({
      scope: "all",
      exclaveIds: [],
    });
    expect(validateSecretExclaveAcl({ scope: "granted", exclaveIds: ["ex_a", "ex_b"] })).toEqual({
      scope: "granted",
      exclaveIds: ["ex_a", "ex_b"],
    });
  });

  test("rejects malformed input", () => {
    // Unknown scope value.
    expect(() => validateSecretExclaveAcl({ scope: "everyone" })).toThrow();
    // Missing scope.
    expect(() => validateSecretExclaveAcl({})).toThrow();
    // Non-string / empty / over-long ids.
    expect(() => validateSecretExclaveAcl({ scope: "granted", exclaveIds: [42] })).toThrow();
    expect(() => validateSecretExclaveAcl({ scope: "granted", exclaveIds: [""] })).toThrow();
    expect(() =>
      validateSecretExclaveAcl({ scope: "granted", exclaveIds: ["x".repeat(129)] }),
    ).toThrow();
    // Not an array.
    expect(() => validateSecretExclaveAcl({ scope: "granted", exclaveIds: "ex_a" })).toThrow();
    // Unknown keys are rejected (strict envelope).
    expect(() => validateSecretExclaveAcl({ scope: "all", exclaveId: "ex_a" })).toThrow();
  });
});
