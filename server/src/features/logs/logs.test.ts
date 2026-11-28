import { describe, expect, test } from "bun:test";
import type { Database } from "bun:sqlite";
import { openDatabase } from "../../core/db";
import type { OpsPeer } from "../../core/ops";
import { insertOpLog, listOpLogs, OPS_LOG_LIMIT } from "./repository";
import { runOpLogged } from "./ops";

function makeDb(): Database {
  const db = openDatabase(":memory:");
  db.query(
    `INSERT INTO exclaves
      (id, name, token_hash, token_prefix, base_url, target, artifact_path,
       artifact_size, downloads, created_at, revoked_at)
     VALUES ('ex_a', 'alpha', 'hash-a', 'aaaa1111', 'http://127.0.0.1:8081',
             'bun-linux-x64', NULL, 0, 0, '2026-01-01T00:00:00.000Z', NULL)`,
  ).run();
  db.query(
    `INSERT INTO exclaves
      (id, name, token_hash, token_prefix, base_url, target, artifact_path,
       artifact_size, downloads, created_at, revoked_at)
     VALUES ('ex_b', 'beta', 'hash-b', 'bbbb2222', 'http://127.0.0.1:8081',
             'bun-linux-x64', NULL, 0, 0, '2026-01-01T00:00:00.000Z', NULL)`,
  ).run();
  return db;
}

describe("ops_log repository", () => {
  test("inserts and lists newest-first with the joined exclave name", () => {
    const db = makeDb();
    insertOpLog(db, {
      ts: "2026-01-01T00:00:01.000Z",
      exclaveId: "ex_a",
      sessionId: "s1",
      method: "secrets.list",
      params: JSON.stringify({}),
      status: "ok",
      durationMs: 3,
    });
    insertOpLog(db, {
      ts: "2026-01-01T00:00:02.000Z",
      exclaveId: "ex_b",
      method: "secrets.get",
      params: JSON.stringify({ key: "media_key" }),
      status: "err",
      errorCode: "mode_forbidden",
      durationMs: 1,
    });

    const all = listOpLogs(db);
    expect(all).toHaveLength(2);
    expect(all[0]?.method).toBe("secrets.get"); // newest first
    expect(all[0]?.exclaveName).toBe("beta");
    expect(all[0]?.params).toEqual({ key: "media_key" });
    expect(all[0]?.status).toBe("err");
    expect(all[0]?.errorCode).toBe("mode_forbidden");
    expect(all[1]?.sessionId).toBe("s1");

    expect(listOpLogs(db, { exclaveId: "ex_a" })).toHaveLength(1);
    expect(listOpLogs(db, { method: "secrets.get" })[0]?.exclaveId).toBe("ex_b");
    expect(listOpLogs(db, { status: "ok" })[0]?.exclaveId).toBe("ex_a");
    expect(listOpLogs(db, { limit: 1 })).toHaveLength(1);
    db.close();
  });

  test("prunes the ring buffer to OPS_LOG_LIMIT", () => {
    const db = makeDb();
    for (let i = 0; i < OPS_LOG_LIMIT + 5; i += 1) {
      insertOpLog(db, {
        ts: new Date(1_800_000_000_000 + i * 1000).toISOString(),
        exclaveId: "ex_a",
        method: "secrets.list",
        status: "ok",
      });
    }
    const rows = listOpLogs(db, { limit: OPS_LOG_LIMIT * 2 });
    expect(rows).toHaveLength(OPS_LOG_LIMIT);
    // The oldest 5 were dropped: the newest kept row is the last inserted.
    expect(rows[0]?.ts).toBe(new Date(1_800_000_000_000 + (OPS_LOG_LIMIT + 4) * 1000).toISOString());
    db.close();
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
      method: "secrets.get",
      status: "ok",
      errorCode: null,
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
      { type: "op", opId: 3, method: "secrets.inject", params: { key: "worker_pass", command: "worker-daemon" } },
      (peer) => {
        peer.send({ type: "err", opId: 3, code: "mode_forbidden", message: "Secret mode is disabled." });
      },
    );

    const rows = listOpLogs(db);
    expect(rows[0]?.status).toBe("err");
    expect(rows[0]?.errorCode).toBe("mode_forbidden");
    expect(rows[0]?.params).toEqual({ key: "worker_pass", command: "worker-daemon" });
    db.close();
  });

  test("a malformed op (no method) is still logged, as unanswered err when no frame fits", () => {
    const db = makeDb();
    const conn: OpsPeer = {
      identity: { exclaveId: "ex_a" },
      send: () => true,
    };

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
    const conn: OpsPeer = {
      identity: { exclaveId: "ex_a" },
      send: () => true,
    };
    runOpLogged(db, conn, { type: "op", opId: 9, method: "secrets.list", params: {} }, () => {});
    const rows = listOpLogs(db);
    expect(rows[0]?.status).toBe("err");
    expect(rows[0]?.errorCode).toBe("unanswered");
    db.close();
  });
});
