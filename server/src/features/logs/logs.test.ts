import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { openDatabase } from "../../core/db";
import { HttpError } from "../../core/errors";
import {
  capParams,
  insertOpLog,
  listOpLogs,
  matchesLogFilter,
  OPS_LOG_RETENTION_DAYS,
  OPS_METHOD_CHARS,
  OPS_PARAMS_BYTES,
  pruneOpLogs,
} from "./repository";
import { listOpLogsFromQuery } from "./service";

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

  test("round-trips trafficTag independently of sourceId provenance", () => {
    const db = makeDb();
    // A browser.fill_secret-style row: external source provenance AND a
    // harness tag ride the same row without overloading each other.
    const tagged = insertOpLog(db, {
      ts: "2026-01-01T00:00:01.000Z",
      exclaveId: "ex_a",
      sessionId: "s1",
      method: "browser.fill_secret",
      params: { sessionId: "s1", secretKey: "media_key" },
      status: "ok",
      sourceId: "src_1",
      trafficTag: "harness",
    });
    expect(tagged.trafficTag).toBe("harness");
    expect(tagged.sourceId).toBe("src_1");

    // An untagged real-agent row reads back null, not undefined.
    const untagged = insertOpLog(db, {
      ts: "2026-01-01T00:00:02.000Z",
      exclaveId: "ex_a",
      method: "secrets.list",
      status: "ok",
    });
    expect(untagged.trafficTag).toBeNull();
    expect(untagged.sourceId).toBeNull();

    // The list read (REST page / live tail shape) carries both fields.
    const rows = listOpLogs(db);
    expect(rows).toHaveLength(2);
    expect(rows[0]?.trafficTag).toBeNull(); // newest first
    expect(rows[1]?.trafficTag).toBe("harness");
    expect(rows[1]?.sourceId).toBe("src_1");

    // The stored columns themselves, not just the mapped record.
    const raw = db
      .query("SELECT source_id, traffic_tag FROM ops_log WHERE id = ?")
      .get(tagged.id) as { source_id: string | null; traffic_tag: string | null };
    expect(raw).toEqual({ source_id: "src_1", traffic_tag: "harness" });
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

  test("0.10.4 T12: pruneOpLogs keeps the newest rows by id ORDER when ids have gaps", () => {
    // Regression: `MAX(id) - cap` assumed a contiguous per-exclave id
    // sequence, but ids are global — interleaved exclaves leave gaps and the
    // subtraction deleted the wrong rows.
    const db = makeDb();
    const now = Date.parse("2026-02-15T12:00:00.000Z");
    // ex_a gets ids 1, 3, 5, 7, 9 (ex_b interleaved at 2, 4, 6, 8, 10).
    for (let i = 1; i <= 5; i += 1) {
      insertOpLog(db, {
        ts: new Date(now - (10 - i) * 1000).toISOString(),
        exclaveId: "ex_a",
        method: "secrets.get",
        params: { key: "k", i },
        status: "ok",
      });
      insertOpLog(db, {
        ts: new Date(now - (10 - i) * 1000).toISOString(),
        exclaveId: "ex_b",
        method: "secrets.list",
        params: { i },
        status: "ok",
      });
    }

    // cap 2 for ex_a: the newest two ex_a rows are ids 9 and 7 (i=5, i=4).
    const deleted = pruneOpLogs(db, now, 2);
    // ex_a loses 3 rows (ids 1, 3, 5); ex_b is at its cap of 2? No — ex_b has
    // 5 rows too, so it also loses 3 (ids 2, 4, 6).
    expect(deleted).toBe(6);
    const remainingA = listOpLogs(db, { exclaveId: "ex_a" });
    expect(remainingA.map((row) => row.params)).toEqual(['{"key":"k","i":5}', '{"key":"k","i":4}']);
    const remainingB = listOpLogs(db, { exclaveId: "ex_b" });
    expect(remainingB.map((row) => row.params)).toEqual(['{"i":5}', '{"i":4}']);
    db.close();
  });

  test("0.10.4 T12: pruneOpLogs at exactly the cap deletes nothing", () => {
    const db = makeDb();
    const now = Date.parse("2026-02-15T12:00:00.000Z");
    for (let i = 1; i <= 2; i += 1) {
      insertOpLog(db, {
        ts: new Date(now - i * 1000).toISOString(),
        exclaveId: "ex_a",
        method: "secrets.get",
        params: { i },
        status: "ok",
      });
    }
    expect(pruneOpLogs(db, now, 2)).toBe(0);
    expect(listOpLogs(db, { exclaveId: "ex_a" })).toHaveLength(2);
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

  test("listOpLogs is newest-first and honours an exclusive before cursor", () => {
    const db = makeDb();
    seedFiveOps(db);

    const first = listOpLogs(db, { limit: 2 });
    expect(first).toHaveLength(2);

    const second = listOpLogs(db, { limit: 2, before: first[1]?.id });
    expect(second).toHaveLength(2);
    // Exclusive cursor: the boundary row never repeats.
    expect(second.map((row) => row.id)).not.toContain(first[1]?.id);

    const third = listOpLogs(db, { limit: 2, before: second[1]?.id });
    expect(third).toHaveLength(1);
    expect(third[0]?.id).toBe(1);

    const ids = [...first, ...second, ...third].map((row) => row.id);
    expect(ids).toEqual([5, 4, 3, 2, 1]);
    db.close();
  });

  test("matchesLogFilter mirrors the SQL filter", () => {
    const db = makeDb();
    seedFiveOps(db);

    const page = listOpLogs(db, { exclaveId: "ex_a", status: "ok", limit: 10 });
    expect(page).toHaveLength(3);
    for (const entry of page) {
      expect(matchesLogFilter({ exclaveId: "ex_a", status: "ok" }, entry)).toBe(true);
    }
    expect(matchesLogFilter({ exclaveId: "ex_b" }, page[0] ?? ({} as never))).toBe(false);
    expect(matchesLogFilter({ method: "secrets.get" }, page[0] ?? ({} as never))).toBe(false);
    expect(matchesLogFilter({}, page[0] ?? ({} as never))).toBe(true);

    // A row the SQL filter would drop never passes the predicate.
    const errPage = listOpLogs(db, { status: "err", limit: 10 });
    for (const entry of errPage) {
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
    // Latin-script multibyte (U+1E9E: 3 UTF-8 bytes, 1 UTF-16 unit) — same
    // byte/unit ratio the test needs, English-only per AGENTS.md.
    const multibyte = { blob: "ẞ".repeat(1_400) };
    const capped = capParams(multibyte);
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

describe("GET /api/logs query", () => {
  function seed(db: Database, count: number): void {
    for (let i = 1; i <= count; i += 1) {
      insertOpLog(db, {
        ts: new Date(Date.parse("2026-03-01T00:00:00.000Z") + i * 1000).toISOString(),
        exclaveId: "ex_a",
        method: "secrets.list",
        status: "ok",
      });
    }
  }

  test("before pages backwards with an exclusive cursor", () => {
    const db = makeDb();
    seed(db, 4);

    const first = listOpLogsFromQuery(db, new URL("http://x/api/logs?limit=2"));
    expect(first.map((row) => row.id)).toEqual([4, 3]);

    const second = listOpLogsFromQuery(
      db,
      new URL(`http://x/api/logs?limit=2&before=${first[1]?.id}`),
    );
    expect(second.map((row) => row.id)).toEqual([2, 1]);
    db.close();
  });

  test("limit + 1 is how the client learns that older rows exist", () => {
    const db = makeDb();
    seed(db, 3);

    // The page size is 2; asking for 3 makes "there is more" observable
    // without a COUNT query or a protocol field.
    const page = listOpLogsFromQuery(db, new URL("http://x/api/logs?limit=3"));
    expect(page).toHaveLength(3);
    db.close();
  });

  test("a malformed before cursor is a 400, not a silent first page", () => {
    const db = makeDb();
    for (const before of ["0", "abc", "1.5", "-3"]) {
      expect(() => listOpLogsFromQuery(db, new URL(`http://x/api/logs?before=${before}`))).toThrow(
        /Invalid before/,
      );
    }
    db.close();
  });

  test("an empty before means no cursor", () => {
    const db = makeDb();
    seed(db, 1);
    expect(listOpLogsFromQuery(db, new URL("http://x/api/logs?before="))).toHaveLength(1);
    db.close();
  });

  test('error messages echo the RAW param: "00" must not become 0', () => {
    const db = makeDb();
    seed(db, 1);

    const bogusStatus = (() => {
      try {
        listOpLogsFromQuery(db, new URL("http://x/api/logs?status=bogus"));
      } catch (error) {
        return error;
      }
    })();
    expect(bogusStatus).toBeInstanceOf(HttpError);
    expect((bogusStatus as HttpError).status).toBe(400);
    expect((bogusStatus as HttpError).message).toBe(
      'Unknown status "bogus"; expected "ok" or "err".',
    );

    for (const raw of ["00", "0", "abc", "1.5", "-3", " 1", "1e3", "1".repeat(16)]) {
      expect(() => listOpLogsFromQuery(db, new URL(`http://x/api/logs?before=${raw}`))).toThrow(
        `Invalid before "${raw}"; expected a positive integer cursor (an ops_log id).`,
      );
    }
    for (const raw of ["00", "0", "0x3", "1.5", "-1", "1".repeat(8)]) {
      expect(() => listOpLogsFromQuery(db, new URL(`http://x/api/logs?limit=${raw}`))).toThrow(
        `Invalid limit "${raw}"; expected a positive integer.`,
      );
    }
    db.close();
  });

  test("valid cursors: leading zeros that still parse to >= 1 are accepted and coerced", () => {
    const db = makeDb();
    seed(db, 3);
    // "000000000000001" is 15 digits and Number(...) === 1: a valid cursor.
    const rows = listOpLogsFromQuery(db, new URL("http://x/api/logs?before=000000000000001"));
    expect(rows).toHaveLength(0); // exclusive: only rows with id < 1
    expect(listOpLogsFromQuery(db, new URL("http://x/api/logs?before=0000002"))).toHaveLength(1);
    db.close();
  });

  test("limit borders: 1 works, 7 digits work, oversized clamps to 1000, blank defaults to 200", () => {
    const db = makeDb();
    seed(db, 5);
    expect(listOpLogsFromQuery(db, new URL("http://x/api/logs?limit=1"))).toHaveLength(1);
    expect(listOpLogsFromQuery(db, new URL("http://x/api/logs?limit=9999999"))).toHaveLength(5); // clamped to 1000
    expect(listOpLogsFromQuery(db, new URL("http://x/api/logs?limit="))).toHaveLength(5); // default 200
    expect(listOpLogsFromQuery(db, new URL("http://x/api/logs"))).toHaveLength(5);
    // status=ok filters; status with padding is rejected (no trimming on purpose).
    expect(
      listOpLogsFromQuery(db, new URL("http://x/api/logs?status=ok&limit=10")).every(
        (row) => row.status === "ok",
      ),
    ).toBe(true);
    expect(() => listOpLogsFromQuery(db, new URL("http://x/api/logs?status=%20ok"))).toThrow(
      'Unknown status " ok"; expected "ok" or "err".',
    );
    db.close();
  });
});
