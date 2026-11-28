import { afterEach, describe, expect, test } from "bun:test";
import type { OpLogRecord } from "../src/features/logs";
import {
  closeTrackedConnections,
  connectExclave,
  type ErrFrame,
  type OkFrame,
  opResponse,
  sendOp,
  trackConnection,
  useTestServer,
} from "./helpers";

/**
 * End-to-end wiring of the ops log: an op frame on the exclave TCP channel
 * is recorded in `ops_log` and served by `GET /api/logs`.
 */
const ctx = useTestServer();

afterEach(async () => {
  await closeTrackedConnections();
});

async function listLogs(query = ""): Promise<OpLogRecord[]> {
  const response = await ctx.api(`/api/logs${query}`);
  expect(response.status).toBe(200);
  return (await response.json()) as OpLogRecord[];
}

describe("ops log", () => {
  test("records each op with exclave, method, params and outcome", async () => {
    const { connection, exclaveId } = await connectExclave(ctx);
    const conn = trackConnection(connection);

    sendOp(conn, 1, "secrets.list", {});
    await opResponse<OkFrame>(conn, 1);

    sendOp(conn, 2, "secrets.get", { key: "missing_key" });
    const err = await opResponse<ErrFrame>(conn, 2);
    expect(err.code).toBe("not_found");

    const logs = await listLogs();
    const list = logs.find((entry) => entry.method === "secrets.list");
    const get = logs.find((entry) => entry.method === "secrets.get");

    expect(list).toMatchObject({
      exclaveId,
      exclaveName: expect.any(String),
      status: "ok",
      errorCode: null,
    });
    expect(list?.params).toBe("{}");
    expect(get).toMatchObject({ exclaveId, status: "err", errorCode: "not_found" });
    expect(get?.params).toBe('{"key":"missing_key"}'); // stored text, as the agent sent it
    expect(typeof get?.durationMs).toBe("number");
    expect(typeof get?.sessionId).toBe("string");
    expect(get?.opId).toBe(2);
    expect(get?.delivered).toBe(true);
    expect(get?.paramsTruncated).toBe(false);
  });

  test("keeps the record after the exclave is deleted", async () => {
    const { connection, exclaveId } = await connectExclave(ctx);
    const conn = trackConnection(connection);
    sendOp(conn, 1, "secrets.list", {});
    await opResponse<OkFrame>(conn, 1);

    const removed = await ctx.api(`/api/exclaves/${exclaveId}`, { method: "DELETE" });
    expect(removed.status).toBe(204);

    const mine = (await listLogs(`?exclaveId=${exclaveId}`)).filter(
      (entry) => entry.exclaveId === exclaveId,
    );
    expect(mine.length).toBeGreaterThan(0);
    expect(mine.every((entry) => entry.exclaveName === null)).toBe(true);
  });

  test("filters by exclaveId, method, status and limit", async () => {
    const a = await connectExclave(ctx);
    const connA = trackConnection(a.connection);
    sendOp(connA, 1, "secrets.list", {});
    await opResponse<OkFrame>(connA, 1);

    const b = await connectExclave(ctx);
    const connB = trackConnection(b.connection);
    sendOp(connB, 1, "secrets.get", { key: "x" });
    await opResponse(connB, 1);

    const byExclave = await listLogs(`?exclaveId=${a.exclaveId}`);
    expect(byExclave.length).toBeGreaterThan(0);
    expect(byExclave.every((entry) => entry.exclaveId === a.exclaveId)).toBe(true);

    const byMethod = await listLogs("?method=secrets.list");
    expect(byMethod.length).toBeGreaterThan(0);
    expect(byMethod.every((entry) => entry.method === "secrets.list")).toBe(true);

    const errs = await listLogs("?status=err");
    expect(errs.length).toBeGreaterThan(0);
    expect(errs.every((entry) => entry.status === "err")).toBe(true);

    expect(await listLogs("?limit=1")).toHaveLength(1);
    // Newest first.
    const all = await listLogs("?limit=50");
    for (let i = 1; i < all.length; i += 1) {
      expect(all[i - 1]?.id).toBeGreaterThan(all[i]?.id ?? 0);
    }
  });

  test("rejects an unknown status and a non-decimal limit instead of guessing", async () => {
    const bogus = await ctx.api("/api/logs?status=bogus");
    expect(bogus.status).toBe(400);
    expect(((await bogus.json()) as { error: string }).error).toContain("ok");

    const hex = await ctx.api("/api/logs?limit=0x3");
    expect(hex.status).toBe(400);

    const zero = await ctx.api("/api/logs?limit=0");
    expect(zero.status).toBe(400);

    // Oversized limits clamp to the window instead of failing.
    const clamped = await ctx.api("/api/logs?limit=99999");
    expect(clamped.status).toBe(200);
    expect(((await clamped.json()) as OpLogRecord[]).length).toBeLessThanOrEqual(1000);
  });

  test("records an op whose opId the parser rejects, and caps big params", async () => {
    const { connection } = await connectExclave(ctx);
    const conn = trackConnection(connection);

    sendOp(conn, 0, "secrets.get", { key: "x" });
    await opResponse<ErrFrame>(conn, null);

    sendOp(conn, 11, "secrets.inject", {
      key: "worker_pass",
      envVar: "WORKER_PASS",
      command: "worker-daemon",
      // ~8 KiB: over the 4 KiB params cap, under the 128 KiB frame cap.
      args: Array.from({ length: 8 }, () => "a".repeat(1024)),
    });
    await opResponse(conn, 11);

    const logs = await listLogs();
    const rejected = logs.find((entry) => entry.opId === 0);
    expect(rejected?.status).toBe("err");
    expect(rejected?.errorCode).toBe("bad_request");

    const inject = logs.find((entry) => entry.method === "secrets.inject");
    expect(inject?.paramsTruncated).toBe(true);
    expect(Buffer.byteLength(inject?.params ?? "", "utf8")).toBeLessThanOrEqual(4_096);
  });

  test("oversized op frames are answered outside the window", async () => {
    const { connection } = await connectExclave(ctx);
    const conn = trackConnection(connection);

    conn.sendRaw(
      `{"type":"op","opId":21,"method":"secrets.list","params":{"pad":"${"p".repeat(140_000)}"}}`,
    );
    const err = await opResponse<ErrFrame>(conn, null);
    expect(err.code).toBe("bad_request");

    const logged = await listLogs("?method=secrets.list");
    expect(logged.every((entry) => entry.opId !== 21)).toBe(true);
  });

  test("requires admin auth", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/logs`);
    expect(response.status).toBe(401);
  });
});
