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
  OPS_PARAMS_BYTES,
  PARAMS_TRUNCATION_KEY,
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
    expect(all[0]?.params).toEqual({ key: "media_key" });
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

  test("caps stored params and marks the truncation", () => {
    const db = makeDb();
    insertOpLog(db, {
      ts: "2026-01-01T00:00:01.000Z",
      exclaveId: "ex_a",
      method: "secrets.inject",
      params: {
        key: "worker_pass",
        command: "worker-daemon",
        args: Array.from({ length: 128 }, () => "a".repeat(1_024)),
      },
      status: "ok",
    });

    const row = listOpLogs(db)[0];
    expect(row?.paramsTruncated).toBe(true);
    expect(JSON.stringify(row?.params ?? {}).length).toBeLessThanOrEqual(OPS_PARAMS_BYTES);
    expect(row?.params?.[PARAMS_TRUNCATION_KEY]).toBe(true);
    expect(row?.params?.key).toBe("worker_pass");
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
  test("leaves a payload inside the cap untouched", () => {
    const params = { key: "k", field: "value" };
    const capped = capParams(params);
    expect(capped.truncated).toBe(false);
    expect(JSON.parse(capped.text)).toEqual(params);
  });

  test("keeps whole leading entries and previews the one that overflows", () => {
    const params = { key: "worker_pass", command: "x", args: ["b".repeat(6_000)] };
    const capped = capParams(params);
    const parsed = JSON.parse(capped.text) as Record<string, unknown>;
    expect(capped.text.length).toBeLessThanOrEqual(OPS_PARAMS_BYTES);
    expect(parsed.key).toBe("worker_pass");
    expect(parsed[PARAMS_TRUNCATION_KEY]).toBe(true);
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
    expect(rows[0]?.params).toEqual({ key: "media_key", field: "value" });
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
      {
        type: "op",
        opId: 3,
        method: "secrets.inject",
        params: { key: "worker_pass", command: "worker-daemon" },
      },
      (peer) => {
        peer.send({
          type: "err",
          opId: 3,
          code: "mode_forbidden",
          message: "Secret mode is disabled.",
        });
      },
    );

    const rows = listOpLogs(db);
    expect(rows[0]?.status).toBe("err");
    expect(rows[0]?.errorCode).toBe("mode_forbidden");
    expect(rows[0]?.params).toEqual({ key: "worker_pass", command: "worker-daemon" });
    db.close();
  });

  test("pairs the response by frame type, so an opId the parser rejects still resolves", () => {
    const db = makeDb();
    const conn: OpsPeer = { identity: { exclaveId: "ex_a" }, send: () => true };

    // `opId: 0` is invalid per parseOpId; the handler answers with `opId: null`.
    runOpLogged(db, conn, { type: "op", opId: 0, method: "secrets.get" }, (peer) => {
      peer.send({ type: "err", opId: null, code: "bad_request" });
    });

    const rows = listOpLogs(db);
    expect(rows[0]?.opId).toBe(0);
    expect(rows[0]?.status).toBe("err");
    expect(rows[0]?.errorCode).toBe("bad_request");
    db.close();
  });

  test("a malformed op (no method) is still logged", () => {
    const db = makeDb();
    const conn: OpsPeer = { identity: { exclaveId: "ex_a" }, send: () => true };

    runOpLogged(db, conn, { type: "op", opId: null }, (peer) => {
      peer.send({ type: "err", opId: null, code: "bad_request" });
    });

    const rows = listOpLogs(db);
    expect(rows[0]?.method).toBeNull();
    expect(rows[0]?.params).toBeNull();
    expect(rows[0]?.status).toBe("err");
    expect(rows[0]?.errorCode).toBe("bad_request");
    db.close();
  });

  test("no response frame at all is logged as err/unanswered", () => {
    const db = makeDb();
    const conn: OpsPeer = { identity: { exclaveId: "ex_a" }, send: () => true };
    runOpLogged(db, conn, { type: "op", opId: 9, method: "secrets.list", params: {} }, () => {});
    const rows = listOpLogs(db);
    expect(rows[0]?.status).toBe("err");
    expect(rows[0]?.errorCode).toBe("unanswered");
    db.close();
  });

  test("a response the channel refused to write is logged as undelivered", () => {
    const db = makeDb();
    const conn: OpsPeer = { identity: { exclaveId: "ex_a" }, send: () => false };

    runOpLogged(db, conn, { type: "op", opId: 5, method: "secrets.get", params: {} }, (peer) => {
      expect(peer.send({ type: "ok", opId: 5, result: { value: "v" } })).toBe(false);
    });

    const rows = listOpLogs(db);
    expect(rows[0]?.status).toBe("ok");
    expect(rows[0]?.delivered).toBe(false);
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

  test("ts is stamped at receipt, before the response is produced", () => {
    const db = makeDb();
    const conn: OpsPeer = { identity: { exclaveId: "ex_a" }, send: () => true };
    const before = Date.now();

    runOpLogged(db, conn, { type: "op", opId: 2, method: "secrets.list", params: {} }, (peer) => {
      peer.send({ type: "ok", opId: 2, result: {} });
    });

    const stamped = new Date(listOpLogs(db)[0]?.ts ?? "").getTime();
    expect(stamped).toBeGreaterThanOrEqual(before);
    db.close();
  });
});
