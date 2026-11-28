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
    expect(list?.params).toEqual({});
    expect(get).toMatchObject({ exclaveId, status: "err", errorCode: "not_found" });
    expect(get?.params).toEqual({ key: "missing_key" });
    expect(typeof get?.durationMs).toBe("number");
    expect(typeof get?.sessionId).toBe("string");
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

  test("requires admin auth", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/logs`);
    expect(response.status).toBe(401);
  });
});
