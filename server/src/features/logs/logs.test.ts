import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { openDatabase } from "../../core/db";
import {
  capParams,
  insertOpLog,
  listOpLogs,
  listOpLogsPage,
  matchesLogFilter,
  OPS_LOG_RETENTION_DAYS,
  OPS_METHOD_CHARS,
  OPS_PARAMS_BYTES,
  pruneOpLogs,
} from "./repository";

function makeDb(): Database {
  const db = openDatabase(":memory:");
  const insert = db.query(
    `INSERT INTO exclaves
      (id, name, token_hash, token_prefix, base_url, target, artifact_path,
       artifact_size, downloads, created_at, revoked_at)
     VALUES (?, ?, ?, ?, 'http://127.0.0.1:8081', 'bun-linux-x64', NULL, 0, 0,
             '2026-01-01T00:00:00.000Z', NULL)`,
  );
  insert.run("ex_a", "alpha", "hash-a", "aaaa1111");
  insert.run("ex_b", "beta", "hash-b", "bbbb2222");
  return db;
}

function bytes(text: string): number {
  return Buffer.byteLength(text, "utf8");
}

describe("ops_log repository", () => {
  test("inserts and lists newest-first with the joined exclave name", () => {
    const db = makeDb();
    insertOpLog(db, {
      ts: "2026-01-01T00:00:01.000Z",
      exclaveId: "ex_a",
      sessionId: "s1",
      opId: 4,
      method: "secrets.list",
      params: {},
      status: "ok",
      durationMs: 3,
    });
    insertOpLog(db, {
      ts: "2026-01-01T00:00:02.000Z",
      exclaveId: "ex_b",
      method: "secrets.get",
      params: { key: "media_key" },
      status: "err",
      errorCode: "mode_forbidden",
      durationMs: 1,
    });

    const all = listOpLogs(db);
    expect(all).toHaveLength(2);
    expect(all[0]?.method).toBe("secrets.get"); // newest first
    expect(all[0]?.exclaveName).toBe("beta");
    expect(all[0]?.params).toBe('{"key":"media_key"}'); // stored text, not re-parsed
    expect(all[0]?.status).toBe("err");
    expect(all[0]?.errorCode).toBe("mode_forbidden");
    expect(all[1]?.sessionId).toBe("s1");
    expect(all[1]?.opId).toBe(4);

    expect(listOpLogs(db, { exclaveId: "ex_a" })).toHaveLength(1);
    expect(listOpLogs(db, { method: "secrets.get" })[0]?.exclaveId).toBe("ex_b");
    expect(listOpLogs(db, { status: "ok" })[0]?.exclaveId).toBe("ex_a");
    expect(listOpLogs(db, { limit: 1 })).toHaveLength(1);
    db.close();
  });

  test("keeps the record when the exclave row is deleted", () => {
    const db = makeDb();
    insertOpLog(db, { ts: "2026-01-01T00:00:01.000Z", exclaveId: "ex_a", status: "ok" });
    db.query("DELETE FROM exclaves WHERE id = 'ex_a'").run();

    const rows = listOpLogs(db);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.exclaveId).toBe("ex_a");
    expect(rows[0]?.exclaveName).toBeNull();
    db.close();
  });

  test("records an op for an exclave id that has no row (no foreign key)", () => {
    const db = makeDb();
    insertOpLog(db, { ts: "2026-01-01T00:00:01.000Z", exclaveId: "ex_gone", status: "ok" });
    expect(listOpLogs(db)[0]?.exclaveName).toBeNull();
    db.close();
  });

  test("caps method to OPS_METHOD_CHARS so agent text cannot ride every poll", () => {
    const db = makeDb();
    insertOpLog(db, {
      ts: "2026-01-01T00:00:01.000Z",
      exclaveId: "ex_a",
      method: "m".repeat(100_001),
      status: "err",
      errorCode: "unknown_op",
    });
    expect(listOpLogs(db)[0]?.method).toBe("m".repeat(OPS_METHOD_CHARS));
    db.close();
  });

  test("pruneOpLogs drops rows older than OPS_LOG_RETENTION_DAYS and keeps recent ones", () => {
    const db = makeDb();
    const now = Date.parse("2026-02-15T12:00:00.000Z");
    const dayMs = 24 * 60 * 60 * 1000;

    insertOpLog(db, {
      ts: new Date(now - (OPS_LOG_RETENTION_DAYS + 1) * dayMs).toISOString(),
      exclaveId: "ex_a",
      method: "secrets.list",
      status: "ok",
    });
    insertOpLog(db, {
      ts: new Date(now - (OPS_LOG_RETENTION_DAYS - 1) * dayMs).toISOString(),
      exclaveId: "ex_b",
      method: "secrets.get",
      status: "ok",
    });

    const deleted = pruneOpLogs(db, now);
    expect(deleted).toBe(1);
    const rows = listOpLogs(db);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.exclaveId).toBe("ex_b");
    db.close();
  });

  test("pruneOpLogs trims an exclave that exceeds maxRowsPerExclave without touching others", () => {
    const db = makeDb();
    const now = Date.parse("2026-02-15T12:00:00.000Z");

    for (let i = 1; i <= 5; i += 1) {
      insertOpLog(db, {
        ts: new Date(now - (10 - i) * 1000).toISOString(),
        exclaveId: "ex_a",
        method: "secrets.get",
        params: { key: "k", i },
        status: "ok",
      });
    }
    insertOpLog(db, {
      ts: new Date(now - 1000).toISOString(),
      exclaveId: "ex_b",
      method: "secrets.list",
      params: {},
      status: "ok",
    });

    const deleted = pruneOpLogs(db, now, 2);
    expect(deleted).toBe(3);
    const remainingA = listOpLogs(db, { exclaveId: "ex_a" });
    expect(remainingA).toHaveLength(2);
    expect(remainingA.map((row) => row.params)).toEqual(['{"key":"k","i":5}', '{"key":"k","i":4}']);
    expect(listOpLogs(db, { exclaveId: "ex_b" })).toHaveLength(1);
    db.close();
  });
});

describe("ops_log pagination and filter parity", () => {
  function seedFiveOps(db: Database): number[] {
    const ids: number[] = [];
    for (let i = 1; i <= 5; i += 1) {
      const record = insertOpLog(db, {
        ts: new Date(Date.parse("2026-03-01T00:00:00.000Z") + i * 1000).toISOString(),
        exclaveId: i % 2 === 1 ? "ex_a" : "ex_b",
        method: i % 2 === 1 ? "secrets.list" : "secrets.get",
        params: { i },
        status: i % 2 === 1 ? "ok" : "err",
        errorCode: i % 2 === 1 ? null : "mode_forbidden",
      });
      ids.push(record.id);
    }
    return ids;
  }

  test("insertOpLog returns the stored record with the joined name", () => {
    const db = makeDb();
    const record = insertOpLog(db, {
      ts: "2026-03-01T00:00:01.000Z",
      exclaveId: "ex_a",
      method: "secrets.list",
      params: { key: "media_key" },
      status: "ok",
    });

    expect(record.id).toBeGreaterThan(0);
    expect(record.exclaveName).toBe("alpha"); // same join as the REST select
    expect(record.params).toBe('{"key":"media_key"}'); // stored text, verbatim
    expect(record.paramsTruncated).toBe(false);
    expect(listOpLogs(db)[0]?.id).toBe(record.id);
    db.close();
  });

  test("listOpLogsPage is newest-first and honours an exclusive before", () => {
    const db = makeDb();
    seedFiveOps(db);

    const first = listOpLogsPage(db, {}, { limit: 2 });
    expect(first.entries).toHaveLength(2);
    expect(first.hasMore).toBe(true);

    const second = listOpLogsPage(db, {}, { limit: 2, before: first.entries[1]?.id });
    expect(second.entries).toHaveLength(2);
    expect(second.hasMore).toBe(true);
    // Exclusive cursor: the boundary row never repeats.
    expect(second.entries.map((row) => row.id)).not.toContain(first.entries[1]?.id);

    const third = listOpLogsPage(db, {}, { limit: 2, before: second.entries[1]?.id });
    expect(third.entries).toHaveLength(1);
    expect(third.hasMore).toBe(false);
    expect(third.entries[0]?.id).toBe(1);

    const ids = [...first.entries, ...second.entries, ...third.entries].map((row) => row.id);
    expect(ids).toEqual([5, 4, 3, 2, 1]);
    db.close();
  });

  test("matchesLogFilter mirrors the SQL filter", () => {
    const db = makeDb();
    seedFiveOps(db);

    const page = listOpLogsPage(db, { exclaveId: "ex_a", status: "ok" }, { limit: 10 });
    expect(page.entries).toHaveLength(3);
    for (const entry of page.entries) {
      expect(matchesLogFilter({ exclaveId: "ex_a", status: "ok" }, entry)).toBe(true);
    }
    expect(matchesLogFilter({ exclaveId: "ex_b" }, page.entries[0] ?? ({} as never))).toBe(false);
    expect(matchesLogFilter({ method: "secrets.get" }, page.entries[0] ?? ({} as never))).toBe(
      false,
    );
    expect(matchesLogFilter({}, page.entries[0] ?? ({} as never))).toBe(true);

    // A row the SQL filter would drop never passes the predicate.
    const errPage = listOpLogsPage(db, { status: "err" }, { limit: 10 });
    for (const entry of errPage.entries) {
      expect(matchesLogFilter({ status: "err" }, entry)).toBe(true);
      expect(matchesLogFilter({ status: "ok" }, entry)).toBe(false);
    }
    db.close();
  });
});

describe("capParams", () => {
  test("serializes any JSON shape and leaves a small payload alone", () => {
    expect(capParams(null)).toBeNull();
    expect(capParams(undefined)).toBeNull();
    expect(capParams("plain string")?.text).toBe('"plain string"');
    expect(capParams([1, 2])?.text).toBe("[1,2]");
    const small = capParams({ key: "k", field: "value" });
    expect(small?.truncated).toBe(false);
    expect(small?.text).toBe('{"key":"k","field":"value"}');
  });

  test("non-object params are stored, not dropped", () => {
    const db = makeDb();
    insertOpLog(db, {
      ts: "2026-01-01T00:00:01.000Z",
      exclaveId: "ex_a",
      method: "secrets.get",
      params: "whoops-a-string",
      status: "err",
      errorCode: "bad_request",
    });
    expect(listOpLogs(db)[0]?.params).toBe('"whoops-a-string"');
    db.close();
  });

  test("caps by bytes, not UTF-16 units", () => {
    const cyrillic = { blob: "日本語".repeat(1_400) };
    const capped = capParams(cyrillic);
    expect(capped?.truncated).toBe(true);
    expect(bytes(capped?.text ?? "")).toBeLessThanOrEqual(OPS_PARAMS_BYTES);
    expect(bytes(capped?.text ?? "")).toBeGreaterThan(OPS_PARAMS_BYTES / 2);
  });

  test("keeps whole leading fields and a head of the one that overflows", () => {
    const capped = capParams({
      key: "worker_pass",
      command: "worker-daemon",
      args: Array.from({ length: 128 }, () => "a".repeat(1_024)),
    });
    expect(capped?.truncated).toBe(true);
    expect(bytes(capped?.text ?? "")).toBeLessThanOrEqual(OPS_PARAMS_BYTES);
    expect(capped?.text.startsWith('{"key":"worker_pass","command":"worker-daemon"')).toBe(true);
  });
});
