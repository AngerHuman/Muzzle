import { describe, expect, test } from "bun:test";
import { openDatabase } from "../../core/db";
import { getSecretRow, getSecretRowByKey, insertPolicyRow, insertSecretRow } from "./repository";
import { createSecret, toSecretRecord, updateSecret, updateSecretPolicy } from "./service";
import type { SecretRow } from "./types";
import { validateSecretCreate, validateSecretPatch } from "./validation";

/**
 * The require_approval round-trip (0.10.0 PR 2): the create/update REST
 * bodies gain `requireApproval` through the @muzzle/validator DTOs, the
 * repository row shape reads/writes the new column, and the admin
 * SecretRecord projection exposes it.
 */

function makeDb() {
  return openDatabase(":memory:");
}

let counter = 0;
function uniqueKey(prefix: string): string {
  counter += 1;
  return `${prefix}_${counter}_${crypto.randomUUID().slice(0, 8)}`;
}

describe("requireApproval DTO (create)", () => {
  test("accepts a boolean and defaults to TRUE when absent (0.10.8 T22 fail-closed)", () => {
    const on = validateSecretCreate({ key: uniqueKey("ra"), value: "v", requireApproval: true });
    expect(on.requireApproval).toBe(true);

    // 0.10.8 T22: a new secret routes through the approval queue unless the
    // admin explicitly turns approval off.
    const absent = validateSecretCreate({ key: uniqueKey("ra"), value: "v" });
    expect(absent.requireApproval).toBe(true);

    const explicitOff = validateSecretCreate({
      key: uniqueKey("ra"),
      value: "v",
      requireApproval: false,
    });
    expect(explicitOff.requireApproval).toBe(false);
  });

  test("rejects a non-boolean requireApproval", () => {
    expect(() =>
      validateSecretCreate({ key: uniqueKey("ra"), value: "v", requireApproval: "yes" }),
    ).toThrow();
    expect(() =>
      validateSecretCreate({ key: uniqueKey("ra"), value: "v", requireApproval: 1 }),
    ).toThrow();
  });
});

describe("requireApproval DTO (patch)", () => {
  test("carries the toggle only when present", () => {
    const on = validateSecretPatch({ requireApproval: true }, "text");
    expect(on.requireApproval).toBe(true);

    const off = validateSecretPatch({ requireApproval: false }, "text");
    expect(off.requireApproval).toBe(false);

    const absent = validateSecretPatch({ note: "x" }, "text");
    expect(absent.requireApproval).toBeUndefined();
  });

  test("rejects a non-boolean requireApproval", () => {
    expect(() => validateSecretPatch({ requireApproval: "yes" }, "text")).toThrow();
  });
});

describe("require_approval row shape and projection", () => {
  test("insert reads the column back and the record projects it", () => {
    const db = makeDb();
    const key = uniqueKey("ra");
    const row = insertSecretRow(
      db,
      validateSecretCreate({ key, value: "v", requireApproval: true }),
    );
    expect(row.require_approval).toBe(1);

    const reread = getSecretRowByKey(db, key);
    expect(reread?.require_approval).toBe(1);
    expect(toSecretRecord(reread as SecretRow).requireApproval).toBe(true);

    const defaultRow = insertSecretRow(
      db,
      validateSecretCreate({ key: uniqueKey("ra"), value: "v" }),
    );
    // 0.10.8 T22: the create default is now approval-ON.
    expect(defaultRow.require_approval).toBe(1);
    expect(toSecretRecord(defaultRow).requireApproval).toBe(true);
    db.close();
  });

  test("policy-only rows default to 1 (fail-closed) and can be toggled", () => {
    const db = makeDb();
    const row = insertPolicyRow(db, {
      key: uniqueKey("ra"),
      type: "text",
      modes: { plain: true, inject: true, browser: true },
      allowedDomains: [],
      allowedBins: [],
      note: "",
    });
    // 0.10.8 T22: an absent requireApproval means ON for new policy rows.
    expect(row.require_approval).toBe(1);

    const toggled = updateSecretPolicy(db, row, { requireApproval: true });
    expect(toggled.requireApproval).toBe(true);
    expect(getSecretRow(db, row.id)?.require_approval).toBe(1);

    const back = updateSecretPolicy(db, getSecretRow(db, row.id) as SecretRow, {
      requireApproval: false,
    });
    expect(back.requireApproval).toBe(false);
    expect(getSecretRow(db, row.id)?.require_approval).toBe(0);
    db.close();
  });

  test("create/update service round-trip keeps the flag across patches", () => {
    const db = makeDb();
    const key = uniqueKey("ra");
    const created = createSecret(
      db,
      validateSecretCreate({ key, value: "v", requireApproval: true }),
    );
    expect(created.requireApproval).toBe(true);

    const row = getSecretRow(db, created.id) as SecretRow;
    // A patch that does not mention requireApproval leaves it untouched.
    const noted = updateSecret(db, row, validateSecretPatch({ note: "hello" }, "text"));
    expect(noted.requireApproval).toBe(true);

    // An explicit toggle flips it.
    const flipped = updateSecret(
      db,
      getSecretRow(db, created.id) as SecretRow,
      validateSecretPatch({ requireApproval: false }, "text"),
    );
    expect(flipped.requireApproval).toBe(false);
    expect(getSecretRow(db, created.id)?.require_approval).toBe(0);
    db.close();
  });
});
