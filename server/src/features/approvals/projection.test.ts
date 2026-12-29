import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { ADMIN_EVENT_MAX_BYTES } from "@muzzle/protocol/admin";
import { openDatabase } from "../../core/db";
import type { OperationRow } from "../operations";
import { projectApprovalRow, projectOperationForAdmin } from "./projection";
import type { ApprovalListRow } from "./repository";

/**
 * The bounded, value-free admin projection (0.10.0 PR 2): these tests pin
 * that NO full argv, secret or grant ever rides the admin wire — sudo.exec
 * projects `{ argsCount, argsPreview }` from `sudo_executions.args_json`
 * only, secret.* project sanitized metadata (browser: a strict whitelist),
 * unknown kinds project no details at all, and one projection stays far
 * below `ADMIN_EVENT_MAX_BYTES`.
 */

function insertOperationRow(
  db: Database,
  seed: {
    id: string;
    kind: string;
    status?: string;
    requiresApproval?: number;
    summary?: string;
    detailsJson?: string;
    decisionActor?: string | null;
    decisionNote?: string | null;
    errorCode?: string | null;
  },
): void {
  const now = "2026-01-01T00:00:00.000Z";
  db.query(
    `INSERT INTO operations (
       id, exclave_id, session_id, kind, requires_approval, idempotency_key, request_hash,
       status, summary, details_json, policy_meta_json, decision_actor, decision_note,
       decided_at, error_code, error_message, created_at, updated_at, expires_at, consumed_at
     ) VALUES (?, 'ex_1', NULL, ?, ?, NULL, 'hash', ?, ?, ?, NULL, ?, ?, NULL, ?, NULL, ?, ?, NULL, NULL)`,
  ).run(
    seed.id,
    seed.kind,
    seed.requiresApproval ?? 1,
    seed.status ?? "waiting_human",
    seed.summary ?? "summary",
    seed.detailsJson ?? "{}",
    seed.decisionActor ?? null,
    seed.decisionNote ?? null,
    seed.errorCode ?? null,
    now,
    now,
  );
}

function insertSudoExecution(db: Database, operationId: string, argsJson: string): void {
  db.query(
    `INSERT INTO sudo_executions (
       operation_id, host_id, caller_uid, profile, command, exec_path, binary_sha256,
       args_json, cwd, reason, timeout_ms
     ) VALUES (?, 'host-1', 1000, NULL, 'cmd', '/bin/cmd', 'sha', ?, '/tmp', 'r', 1000)`,
  ).run(operationId, argsJson);
}

function rowOf(db: Database, id: string): OperationRow {
  const row = db.query("SELECT * FROM operations WHERE id = ?").get(id) as OperationRow | null;
  if (row === null) throw new Error(`missing row ${id}`);
  return row;
}

describe("projectOperationForAdmin: sudo.exec", () => {
  test("projects argsCount/argsPreview from sudo_executions.args_json, never the full argv", () => {
    const db = openDatabase(":memory:");
    try {
      insertOperationRow(db, { id: "op_1", kind: "sudo.exec" });
      // An argv whose full text must NEVER appear on the admin wire.
      const secretArg = `token=${"s".repeat(500)}`;
      insertSudoExecution(db, "op_1", JSON.stringify(["--flag", secretArg, "ZZZTAILZZZ"]));

      const projection = projectOperationForAdmin(db, rowOf(db, "op_1"));
      expect(projection.operationId).toBe("op_1");
      expect(projection.kind).toBe("sudo.exec");
      expect(projection.requiresApproval).toBe(true);
      const joined = `--flag token=${"s".repeat(500)} ZZZTAILZZZ`;
      expect(projection.details).toEqual({
        argsCount: 3,
        argsPreview: `${joined.slice(0, 200)}…`,
      });

      // The full argv is nowhere in the serialized projection...
      const serialized = JSON.stringify(projection);
      expect(serialized).not.toContain(secretArg);
      expect(serialized).not.toContain("ZZZTAILZZZ");
      // ...and one event stays far below the admin frame cap.
      expect(serialized.length).toBeLessThan(ADMIN_EVENT_MAX_BYTES);
      const preview = projection.details?.argsPreview;
      expect(typeof preview).toBe("string");
      expect((preview as string).length).toBeLessThanOrEqual(201);
    } finally {
      db.close();
    }
  });

  test("a short argv projects untruncated", () => {
    const db = openDatabase(":memory:");
    try {
      insertOperationRow(db, { id: "op_2", kind: "sudo.exec" });
      insertSudoExecution(db, "op_2", JSON.stringify(["-la", "/tmp"]));
      const projection = projectOperationForAdmin(db, rowOf(db, "op_2"));
      expect(projection.details).toEqual({ argsCount: 2, argsPreview: "-la /tmp" });
    } finally {
      db.close();
    }
  });

  test("a sudo.exec row without a sudo_executions projection carries no details", () => {
    const db = openDatabase(":memory:");
    try {
      insertOperationRow(db, { id: "op_3", kind: "sudo.exec" });
      const projection = projectOperationForAdmin(db, rowOf(db, "op_3"));
      expect(projection.details).toBeUndefined();
    } finally {
      db.close();
    }
  });

  test("a corrupt args blob degrades to an empty preview instead of throwing", () => {
    const db = openDatabase(":memory:");
    try {
      insertOperationRow(db, { id: "op_4", kind: "sudo.exec" });
      insertSudoExecution(db, "op_4", "{not json");
      const projection = projectOperationForAdmin(db, rowOf(db, "op_4"));
      expect(projection.details).toEqual({ argsCount: 0, argsPreview: "" });
    } finally {
      db.close();
    }
  });

  test("the full argv in details_json is NOT projected for sudo.exec (the blob is never read)", () => {
    const db = openDatabase(":memory:");
    try {
      // A misbehaving adapter stored the argv in details_json: the projection
      // must still answer from sudo_executions only.
      insertOperationRow(db, {
        id: "op_5",
        kind: "sudo.exec",
        detailsJson: JSON.stringify({ args: ["--secret-value"] }),
      });
      insertSudoExecution(db, "op_5", JSON.stringify(["-la"]));
      const projection = projectOperationForAdmin(db, rowOf(db, "op_5"));
      expect(projection.details).toEqual({ argsCount: 1, argsPreview: "-la" });
      expect(JSON.stringify(projection)).not.toContain("--secret-value");
    } finally {
      db.close();
    }
  });
});

describe("projectOperationForAdmin: secret.*", () => {
  test("secret.plain passes the sanitized details_json metadata through", () => {
    const db = openDatabase(":memory:");
    try {
      insertOperationRow(db, {
        id: "op_6",
        kind: "secret.plain",
        detailsJson: JSON.stringify({ secretId: "sec_1", key: "api-key", mode: "plain" }),
      });
      const projection = projectOperationForAdmin(db, rowOf(db, "op_6"));
      expect(projection.details).toEqual({ secretId: "sec_1", key: "api-key", mode: "plain" });
    } finally {
      db.close();
    }
  });

  test("secret.inject passes the sanitized details_json metadata through", () => {
    const db = openDatabase(":memory:");
    try {
      insertOperationRow(db, {
        id: "op_7",
        kind: "secret.inject",
        detailsJson: JSON.stringify({ secretId: "sec_2", key: "db", mode: "inject", bin: "app" }),
      });
      const projection = projectOperationForAdmin(db, rowOf(db, "op_7"));
      expect(projection.details).toEqual({
        secretId: "sec_2",
        key: "db",
        mode: "inject",
        bin: "app",
      });
    } finally {
      db.close();
    }
  });

  test("secret.browser projects ONLY the { secretKey, expectedHost, field } whitelist", () => {
    const db = openDatabase(":memory:");
    try {
      insertOperationRow(db, {
        id: "op_8",
        kind: "secret.browser",
        detailsJson: JSON.stringify({
          secretKey: "api-key",
          expectedHost: "example.com",
          field: "password",
          // Anything else a future adapter might store must not ride along.
          value: "PLAINTEXT-LEAK",
          cookies: ["session=abc"],
          url: "https://example.com/login",
        }),
      });
      const projection = projectOperationForAdmin(db, rowOf(db, "op_8"));
      expect(projection.details).toEqual({
        secretKey: "api-key",
        expectedHost: "example.com",
        field: "password",
      });
      const serialized = JSON.stringify(projection);
      expect(serialized).not.toContain("PLAINTEXT-LEAK");
      expect(serialized).not.toContain("session=abc");
    } finally {
      db.close();
    }
  });

  test("an oversized details blob is dropped whole, never truncated mid-JSON", () => {
    const db = openDatabase(":memory:");
    try {
      insertOperationRow(db, {
        id: "op_9",
        kind: "secret.plain",
        detailsJson: JSON.stringify({ blob: "x".repeat(10_000) }),
      });
      const projection = projectOperationForAdmin(db, rowOf(db, "op_9"));
      expect(projection.details).toBeUndefined();
      expect(JSON.stringify(projection).length).toBeLessThan(ADMIN_EVENT_MAX_BYTES);
    } finally {
      db.close();
    }
  });

  test("an unknown kind projects no details at all (fail closed)", () => {
    const db = openDatabase(":memory:");
    try {
      insertOperationRow(db, {
        id: "op_10",
        kind: "future.kind",
        detailsJson: JSON.stringify({ anything: "goes" }),
      });
      const projection = projectOperationForAdmin(db, rowOf(db, "op_10"));
      expect(projection.details).toBeUndefined();
    } finally {
      db.close();
    }
  });
});

describe("projectOperationForAdmin: row metadata", () => {
  test("carries the decision and error metadata, omitting absent fields", () => {
    const db = openDatabase(":memory:");
    try {
      insertOperationRow(db, {
        id: "op_11",
        kind: "secret.plain",
        status: "denied",
        decisionActor: "operator",
        decisionNote: "not on friday",
        errorCode: "operation_expired",
      });
      const projection = projectOperationForAdmin(db, rowOf(db, "op_11"));
      expect(projection).toMatchObject({
        operationId: "op_11",
        exclaveId: "ex_1",
        status: "denied",
        decisionActor: "operator",
        decisionNote: "not on friday",
        errorCode: "operation_expired",
        expiresAt: null,
      });

      insertOperationRow(db, { id: "op_12", kind: "secret.plain" });
      const fresh = projectOperationForAdmin(db, rowOf(db, "op_12"));
      expect("decisionActor" in fresh).toBe(false);
      expect("decisionNote" in fresh).toBe(false);
      expect("errorCode" in fresh).toBe(false);
    } finally {
      db.close();
    }
  });
});

describe("projectApprovalRow: the list-read path", () => {
  test("projects from the joined sudo_args_json blob without extra queries", () => {
    const db = openDatabase(":memory:");
    try {
      insertOperationRow(db, { id: "op_13", kind: "sudo.exec" });
      insertSudoExecution(db, "op_13", JSON.stringify(["-la", "/tmp"]));
      const joined = db
        .query(
          `SELECT o.*, s.args_json AS sudo_args_json FROM operations o
           LEFT JOIN sudo_executions s ON s.operation_id = o.id WHERE o.id = 'op_13'`,
        )
        .get() as ApprovalListRow;
      const projection = projectApprovalRow(joined);
      expect(projection.details).toEqual({ argsCount: 2, argsPreview: "-la /tmp" });
    } finally {
      db.close();
    }
  });

  test("a non-sudo row ignores the joined blob", () => {
    const db = openDatabase(":memory:");
    try {
      insertOperationRow(db, {
        id: "op_14",
        kind: "secret.plain",
        detailsJson: JSON.stringify({ key: "k" }),
      });
      const joined = {
        ...rowOf(db, "op_14"),
        sudo_args_json: JSON.stringify(["should-not-appear"]),
      } as ApprovalListRow;
      const projection = projectApprovalRow(joined);
      expect(projection.details).toEqual({ key: "k" });
    } finally {
      db.close();
    }
  });
});
