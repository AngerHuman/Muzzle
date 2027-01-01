import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import {
  ACTIVE_OPERATION_STATUSES,
  OPERATION_ERROR_CODES,
  OPERATION_STAMPED_ERROR_CODES,
  OPERATION_STATUSES,
  OPERATIONS_METHODS,
  type OperationKind,
  type OperationStatus,
} from "@muzzle/protocol/operations";
import { SUDO_POLICIES } from "@muzzle/protocol/sudo";
import {
  OP_STATUSES,
  OPS_METHOD_NAMES,
  REFRESH_MODES,
  SECRET_EXCLAVE_SCOPES,
} from "@muzzle/protocol/vocabulary";
import { openDatabase } from "../src/core/db";
import { UPDATE_OPS_METHODS } from "../src/features/exclaves/update-ops";
import {
  expireDueOperations,
  insertOperation,
  markOperationFailed,
  revokeActiveOperationsForExclave,
  stampOperationError,
} from "../src/features/operations/repository";
import { revokeActiveSudoOperations } from "../src/features/sudo/repository";

/**
 * Operation vocabulary contract tests (0.10.13 ticket 36: SSOT-04, SSOT-05,
 * SSOT-06). The catalogs, the schema DDL and the stamped error codes are
 * checked against the one protocol owner at runtime, so a handwritten mirror
 * cannot drift silently:
 *
 * - SSOT-04: OPERATIONS_METHODS / UPDATE_OPS_METHODS are exactly the
 *   `operations.*` / `update.*` slices of OPS_METHOD_NAMES.
 * - SSOT-05: the fresh-schema DDL (status CHECK + active-status index) and
 *   the sudo gate-close cascade agree with the protocol status lists.
 * - SSOT-06: every error code the lifecycle cascades stamp on an operations
 *   row belongs to the one OPERATION_ERROR_CODES table.
 */

const EXCLAVE_A = "ex_contract_a";
const NOW = "2026-01-01T00:10:00.000Z";
const CREATED = "2026-01-01T00:00:00.000Z";

/** Inserts one operations row directly (full control over status/expiry). */
function seedOperation(
  db: Database,
  row: {
    id: string;
    exclaveId?: string;
    kind?: OperationKind;
    status: OperationStatus;
    expiresAt?: string | null;
  },
): void {
  insertOperation(db, {
    id: row.id,
    exclaveId: row.exclaveId ?? EXCLAVE_A,
    sessionId: null,
    kind: row.kind ?? "sudo.exec",
    requiresApproval: false,
    idempotencyKey: null,
    requestHash: `hash-${row.id}`,
    status: row.status,
    summary: "summary",
    details: {},
    createdAt: CREATED,
    updatedAt: CREATED,
    expiresAt: row.expiresAt ?? null,
  });
}

function readRow(db: Database, id: string): { status: string; error_code: string | null } {
  return db.query("SELECT status, error_code FROM operations WHERE id = ?").get(id) as {
    status: string;
    error_code: string | null;
  };
}

/**
 * Asserts a stamped code belongs to the one OPERATION_ERROR_CODES table. The
 * `unknown[]` view keeps the nullable column honest; the membership check
 * itself is the contract.
 */
function expectTableMember(code: string | null): void {
  expect(OPERATION_ERROR_CODES as readonly unknown[]).toContain(code);
}

describe("operation method catalogs (SSOT-04)", () => {
  test("OPERATIONS_METHODS is exactly the operations.* slice of OPS_METHOD_NAMES", () => {
    const slice = OPS_METHOD_NAMES.filter((name) => name.startsWith("operations."));
    expect([...OPERATIONS_METHODS] as readonly string[]).toEqual(slice);
  });

  test("UPDATE_OPS_METHODS is exactly the update.* slice of OPS_METHOD_NAMES", () => {
    const slice = OPS_METHOD_NAMES.filter((name) => name.startsWith("update."));
    expect([...UPDATE_OPS_METHODS] as readonly string[]).toEqual(slice);
  });

  test("every derived catalog method is dispatched by its handler table", () => {
    // The update handler keys its dispatch Record by UpdateOpsMethod, so
    // membership is compile-checked; assert the runtime advertisement matches
    // the catalog slice here.
    for (const method of UPDATE_OPS_METHODS) {
      expect(OPS_METHOD_NAMES).toContain(method);
    }
    for (const method of OPERATIONS_METHODS) {
      expect(OPS_METHOD_NAMES).toContain(method);
    }
  });
});

describe("schema/protocol status parity (SSOT-05)", () => {
  test("the fresh DDL status CHECK lists exactly OPERATION_STATUSES", () => {
    const db = openDatabase(":memory:");
    const row = db
      .query("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'operations'")
      .get() as { sql: string };
    const expected = OPERATION_STATUSES.map((status) => `'${status}'`).join(",");
    expect(row.sql).toContain(`CHECK (status IN (${expected}))`);
  });

  test("the active-status index lists exactly ACTIVE_OPERATION_STATUSES", () => {
    const db = openDatabase(":memory:");
    const row = db
      .query(
        "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_operations_expiry'",
      )
      .get() as { sql: string };
    const expected = ACTIVE_OPERATION_STATUSES.map((status) => `'${status}'`).join(",");
    expect(row.sql).toContain(`WHERE status IN (${expected})`);
  });

  test("the CHECK constraint accepts every protocol status and rejects others", () => {
    const db = openDatabase(":memory:");
    for (const status of OPERATION_STATUSES) {
      seedOperation(db, { id: `op_status_${status}`, status });
    }
    expect(() =>
      db
        .query(
          `INSERT INTO operations (id, exclave_id, session_id, kind, requires_approval, request_hash,
             status, summary, details_json, created_at, updated_at)
           VALUES ('op_bogus', ?, NULL, 'sudo.exec', 0, 'hash', 'bogus', 's', '{}', ?, ?)`,
        )
        .run(EXCLAVE_A, CREATED, CREATED),
    ).toThrow();
  });

  test("the sudo gate-close cascade revokes exactly the protocol active statuses", () => {
    const db = openDatabase(":memory:");
    for (const status of OPERATION_STATUSES) {
      seedOperation(db, { id: `op_cascade_${status}`, status });
    }
    const revoked = revokeActiveSudoOperations(db, EXCLAVE_A, NOW).sort();
    const expected = ACTIVE_OPERATION_STATUSES.map((status) => `op_cascade_${status}`).sort();
    expect(revoked).toEqual(expected);
    for (const status of OPERATION_STATUSES) {
      const row = readRow(db, `op_cascade_${status}`);
      if ((ACTIVE_OPERATION_STATUSES as readonly string[]).includes(status)) {
        expect(row.status).toBe("revoked");
        expect(row.error_code).toBe(OPERATION_STAMPED_ERROR_CODES.sudoGateClosed);
      } else {
        expect(row.status).toBe(status);
      }
    }
  });
});

describe("schema/protocol CHECK parity (CR22-02)", () => {
  // The remaining fresh-schema CHECK enums are DERIVED from the protocol
  // constants (db.ts sqlStringList placeholders in sql/*.sql), so the rendered
  // DDL cannot drift from the runtime vocabularies. Same pattern as SSOT-05:
  // read sqlite_master and check each CHECK list against its protocol owner.
  function tableSql(db: Database, table: string): string {
    const row = db
      .query("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?")
      .get(table) as { sql: string };
    return row.sql;
  }

  test("ops_log.status CHECK lists exactly OP_STATUSES", () => {
    const db = openDatabase(":memory:");
    const expected = OP_STATUSES.map((status) => `'${status}'`).join(",");
    expect(tableSql(db, "ops_log")).toContain(`CHECK (status IN (${expected}))`);
  });

  test("secret_sources.refresh_mode CHECK keeps the pre-CR22 byte order and the REFRESH_MODES member set", () => {
    const db = openDatabase(":memory:");
    const sql = tableSql(db, "secret_sources");
    // Byte-exact pre-CR22 rendering: the IN-list member order ('op','cache')
    // is preserved even though the member set is derived from REFRESH_MODES
    // (whose array order is cache-first) — the rendered DDL does not change.
    expect(sql).toContain("CHECK (refresh_mode IN ('op','cache'))");
    // The member set still matches the protocol constant exactly, so a mode
    // added to REFRESH_MODES lands in the CHECK automatically.
    const match = /CHECK \(refresh_mode IN \(([^)]*)\)\)/.exec(sql);
    expect(match).not.toBeNull();
    const members = (match?.[1] ?? "").split(",").map((token) => token.trim().slice(1, -1));
    expect([...members].sort()).toEqual([...REFRESH_MODES].sort());
  });

  test("secrets.exclave_scope CHECK lists exactly SECRET_EXCLAVE_SCOPES", () => {
    const db = openDatabase(":memory:");
    const expected = SECRET_EXCLAVE_SCOPES.map((scope) => `'${scope}'`).join(",");
    expect(tableSql(db, "secrets")).toContain(`CHECK (exclave_scope IN (${expected}))`);
  });

  test("exclaves.sudo_policy CHECK lists exactly SUDO_POLICIES", () => {
    const db = openDatabase(":memory:");
    const expected = SUDO_POLICIES.map((policy) => `'${policy}'`).join(",");
    expect(tableSql(db, "exclaves")).toContain(`CHECK (sudo_policy IN (${expected}))`);
  });

  test("the derived CHECK constraints enforce their protocol vocabularies", () => {
    const db = openDatabase(":memory:");
    // ops_log rejects a status outside OP_STATUSES (the CHECK is live, not decorative).
    expect(() =>
      db
        .query(
          `INSERT INTO ops_log (ts, exclave_id, status, duration_ms) VALUES (?, ?, 'bogus', 0)`,
        )
        .run(CREATED, EXCLAVE_A),
    ).toThrow();
    // …and accepts every protocol status.
    for (const status of OP_STATUSES) {
      db.query(`INSERT INTO ops_log (ts, exclave_id, status, duration_ms) VALUES (?, ?, ?, 0)`).run(
        CREATED,
        EXCLAVE_A,
        status,
      );
    }
  });
});

describe("stamped error codes belong to the one table (SSOT-06)", () => {
  test("every stamped code constant is a member of OPERATION_ERROR_CODES", () => {
    for (const code of Object.values(OPERATION_STAMPED_ERROR_CODES)) {
      expect(OPERATION_ERROR_CODES).toContain(code);
    }
  });

  test("the expiry sweeper stamps a table member", () => {
    const db = openDatabase(":memory:");
    seedOperation(db, { id: "op_exp", status: "ready", expiresAt: "2026-01-01T00:05:00.000Z" });
    expect(expireDueOperations(db, NOW)).toEqual(["op_exp"]);
    const row = readRow(db, "op_exp");
    expect(row.status).toBe("expired");
    expect(row.error_code).toBe(OPERATION_STAMPED_ERROR_CODES.expired);
    expectTableMember(row.error_code);
  });

  test("the exclave-revocation cascade stamps a table member", () => {
    const db = openDatabase(":memory:");
    seedOperation(db, { id: "op_revoke", status: "waiting_human" });
    expect(revokeActiveOperationsForExclave(db, EXCLAVE_A, NOW)).toEqual(["op_revoke"]);
    const row = readRow(db, "op_revoke");
    expect(row.status).toBe("revoked");
    expect(row.error_code).toBe(OPERATION_STAMPED_ERROR_CODES.exclaveRevoked);
    expectTableMember(row.error_code);
  });

  test("the pre-consume failure guard stamps a table member", () => {
    const db = openDatabase(":memory:");
    seedOperation(db, { id: "op_fail", status: "ready" });
    expect(
      markOperationFailed(db, "op_fail", OPERATION_STAMPED_ERROR_CODES.failed, "boom", NOW),
    ).toBe(1);
    const row = readRow(db, "op_fail");
    expect(row.status).toBe("failed");
    expect(row.error_code).toBe(OPERATION_STAMPED_ERROR_CODES.failed);
    expectTableMember(row.error_code);
  });

  test("the post-consume error stamp records a table member", () => {
    const db = openDatabase(":memory:");
    seedOperation(db, { id: "op_mat", status: "consumed" });
    stampOperationError(
      db,
      "op_mat",
      OPERATION_STAMPED_ERROR_CODES.materializationFailed,
      "boom",
      NOW,
    );
    const row = readRow(db, "op_mat");
    expect(row.status).toBe("consumed");
    expect(row.error_code).toBe(OPERATION_STAMPED_ERROR_CODES.materializationFailed);
    expectTableMember(row.error_code);
  });

  test("the sudo gate-close cascade stamps a table member", () => {
    const db = openDatabase(":memory:");
    seedOperation(db, { id: "op_gate", status: "pending", kind: "sudo.exec" });
    expect(revokeActiveSudoOperations(db, EXCLAVE_A, NOW)).toEqual(["op_gate"]);
    const row = readRow(db, "op_gate");
    expect(row.error_code).toBe(OPERATION_STAMPED_ERROR_CODES.sudoGateClosed);
    expectTableMember(row.error_code);
  });
});
