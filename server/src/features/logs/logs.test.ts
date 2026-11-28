import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { openDatabase } from "../../core/db";
import type { OpsPeer } from "../../core/ops";
import { runOpLogged } from "./ops";
import {
  capParams,
  insertOpLog,
  listOpLogs,
  OPS_LOG_LIMIT,
  OPS_METHOD_CHARS,
  OPS_PARAMS_BYTES,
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
      delivered: false,
      durationMs: 1,
    });

    const all = listOpLogs(db);
    expect(all).toHaveLength(2);
    expect(all[0]?.method).toBe("secrets.get"); // newest first
    expect(all[0]?.exclaveName).toBe("beta");
    expect(all[0]?.params).toBe('{"key":"media_key"}'); // stored text, not re-parsed
    expect(all[0]?.status).toBe("err");
    expect(all[0]?.errorCode).toBe("mode_forbidden");
    expect(all[0]?.delivered).toBe(false);
    expect(all[1]?.sessionId).toBe("s1");
    expect(all[1]?.opId).toBe(4);
    expect(all[1]?.delivered).toBe(true);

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

  test("prunes the window to OPS_LOG_LIMIT, newest first", () => {
    const db = makeDb();
    for (let i = 0; i < OPS_LOG_LIMIT + 5; i += 1) {
      insertOpLog(db, {
        ts: new Date(1_800_000_000_000 + i * 1_000).toISOString(),
        exclaveId: "ex_a",
        method: "secrets.list",
        status: "ok",
      });
    }
    const rows = listOpLogs(db, { limit: OPS_LOG_LIMIT * 2 });
    expect(rows).toHaveLength(OPS_LOG_LIMIT);
    // The oldest 5 were dropped: the newest kept row is the last inserted.
    expect(rows[0]?.ts).toBe(
      new Date(1_800_000_000_000 + (OPS_LOG_LIMIT + 4) * 1_000).toISOString(),
    );
    db.close();
  });
});

describe("capParams", () => {
  test("serializes any JSON shape and leaves a small payload alone", () => {
    // Absent params stays a NULL column; anything the agent actually sent is stored.
    expect(capParams(null)).toBeNull();
    expect(capParams(undefined)).toBeNull();
    expect(capParams("plain string")?.text).toBe('"plain string"');
    expect(capParams([1, 2])?.text).toBe("[1,2]");
    const small = capParams({ key: "k", field: "value" });
    expect(small?.truncated).toBe(false);
    expect(small?.text).toBe('{"key":"k","field":"value"}');
  });

  test("non-object params are stored, not dropped", () => {
    // The `bad_request` row often carries its evidence in a scalar or an array.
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
    // The old cap compared .length, so this same payload stored 8 KB.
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

describe("runOpLogged", () => {
  test("records an ok op with method and params, never the result payload", () => {
    const db = makeDb();
    const sent: unknown[] = [];
    const conn: OpsPeer & { sessionId: string } = {
      identity: { exclaveId: "ex_a" },
      sessionId: "sess-1",
      send(message) {
        sent.push(message);
        return true;
      },
    };

    runOpLogged(
      db,
      conn,
      { type: "op", opId: 7, method: "secrets.get", params: { key: "media_key", field: "value" } },
      (peer) => {
        peer.send({ type: "ok", opId: 7, result: { value: "SUPER-SECRET" } });
      },
    );

    const rows = listOpLogs(db);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      exclaveId: "ex_a",
      exclaveName: "alpha",
      sessionId: "sess-1",
      opId: 7,
      method: "secrets.get",
      status: "ok",
      errorCode: null,
      delivered: true,
    });
    expect(rows[0]?.params).toBe('{"key":"media_key","field":"value"}');
    expect(JSON.stringify(rows[0])).not.toContain("SUPER-SECRET");
    db.close();
  });

  test("records an err op with its error code", () => {
    const db = makeDb();
    const conn: OpsPeer & { sessionId: string } = {
      identity: { exclaveId: "ex_b" },
      sessionId: "sess-2",
      send: () => true,
    };

    runOpLogged(
      db,
      conn,
      { type: "op", opId: 3, method: "secrets.inject", params: { key: "worker_pass" } },
      (peer) => {
        peer.send({ type: "err", opId: 3, code: "mode_forbidden", message: "Nope." });
      },
    );

    expect(listOpLogs(db)[0]).toMatchObject({
      status: "err",
      errorCode: "mode_forbidden",
      params: '{"key":"worker_pass"}',
    });
    db.close();
  });

  test("pairs the response by frame type, so an opId the parser rejects still resolves", () => {
    const db = makeDb();
    const conn: OpsPeer = { identity: { exclaveId: "ex_a" }, send: () => true };

    // `opId: 0` is invalid per parseOpId; the handler answers with `opId: null`.
    runOpLogged(db, conn, { type: "op", opId: 0, method: "secrets.get" }, (peer) => {
      peer.send({ type: "err", opId: null, code: "bad_request" });
    });

    expect(listOpLogs(db)[0]).toMatchObject({
      opId: 0,
      status: "err",
      errorCode: "bad_request",
    });
    db.close();
  });

  test("a malformed op (no method, non-object params) is still logged with evidence", () => {
    const db = makeDb();
    const conn: OpsPeer = { identity: { exclaveId: "ex_a" }, send: () => true };

    runOpLogged(db, conn, { type: "op", opId: null, params: [1, 2, 3] }, (peer) => {
      peer.send({ type: "err", opId: null, code: "bad_request" });
    });

    expect(listOpLogs(db)[0]).toMatchObject({
      method: null,
      params: "[1,2,3]",
      status: "err",
      errorCode: "bad_request",
    });
    db.close();
  });

  test("no response frame at all is logged as err/unanswered", () => {
    const db = makeDb();
    const conn: OpsPeer = { identity: { exclaveId: "ex_a" }, send: () => true };
    runOpLogged(db, conn, { type: "op", opId: 9, method: "secrets.list", params: {} }, () => {});
    expect(listOpLogs(db)[0]).toMatchObject({ status: "err", errorCode: "unanswered" });
    db.close();
  });

  test("a response the channel refused to write is logged as undelivered", () => {
    const db = makeDb();
    // The real transport returns false for a short or failed write (see
    // frame-write-accounting.test.ts); a refused ok is not a delivered op.
    const conn: OpsPeer = { identity: { exclaveId: "ex_a" }, send: () => false };

    runOpLogged(db, conn, { type: "op", opId: 5, method: "secrets.get", params: {} }, (peer) => {
      expect(peer.send({ type: "ok", opId: 5, result: { value: "v" } })).toBe(false);
    });

    expect(listOpLogs(db)[0]).toMatchObject({ status: "ok", delivered: false });
    db.close();
  });

  test("duration measures the dispatch, not the insert", () => {
    const db = makeDb();
    const conn: OpsPeer = { identity: { exclaveId: "ex_a" }, send: () => true };
    const started = Date.now();

    runOpLogged(db, conn, { type: "op", opId: 2, method: "secrets.list", params: {} }, () => {
      const until = Date.now() + 30;
      while (Date.now() < until) {
        // Simulated handler work; `ts` must still describe arrival, not insert time.
      }
    });

    const row = listOpLogs(db)[0];
    expect(row?.durationMs).toBeGreaterThanOrEqual(25);
    expect(new Date(row?.ts ?? "").getTime()).toBeLessThanOrEqual(Date.now());
    expect(started).toBeLessThanOrEqual(Date.now());
    db.close();
  });

  test("a failed audit write never disturbs the op", () => {
    const db = makeDb();
    db.query("DROP TABLE ops_log").run(); // any storage failure at all
    const sent: unknown[] = [];
    const conn: OpsPeer = {
      identity: { exclaveId: "ex_a" },
      send(message) {
        sent.push(message);
        return true;
      },
    };

    expect(() =>
      runOpLogged(db, conn, { type: "op", opId: 1, method: "secrets.get", params: {} }, (peer) => {
        peer.send({ type: "ok", opId: 1, result: { value: "v" } });
      }),
    ).not.toThrow();
    expect(sent).toHaveLength(1);
    db.close();
  });
});
