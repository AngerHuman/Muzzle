import { afterEach, describe, expect, test } from "bun:test";
import {
  closeTrackedConnections,
  connectExclave,
  type ErrFrame,
  type OkFrame,
  opResponse,
  sendOp,
  type TcpConnection,
  trackConnection,
  useTestServer,
} from "./helpers";

/**
 * Request-shape edge cases and the exact frame-size boundary: the transport
 * guards on the serialized byte length before JSON.parse, so the boundary must
 * match `Buffer.byteLength`, not the string length.
 */

const ctx = useTestServer();

afterEach(async () => {
  await closeTrackedConnections();
});

async function connect(): Promise<TcpConnection> {
  const { connection } = await connectExclave(ctx);
  return trackConnection(connection);
}

/** Serializes a `secrets.list` frame whose UTF-8 length is exactly `bytes`. */
function listFrameOfSize(bytes: number): string {
  const base = { type: "op", opId: 1, method: "secrets.list", params: { pad: "" } };
  const emptyLength = Buffer.byteLength(JSON.stringify(base), "utf8");
  const padLength = bytes - emptyLength;
  if (padLength < 0) throw new Error(`Frame cannot shrink below ${emptyLength} bytes`);

  const frame = JSON.stringify({ ...base, params: { pad: "x".repeat(padLength) } });
  expect(Buffer.byteLength(frame, "utf8")).toBe(bytes);
  return frame;
}

describe("op request forms", () => {
  test("a non-string key is bad_request", async () => {
    const connection = await connect();

    sendOp(connection, 1, "secrets.get", { key: 42 });
    const frame = await opResponse<ErrFrame>(connection, 1);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("bad_request");
  });

  test("an invalid envVar, empty command or non-string inject key is bad_request", async () => {
    const connection = await connect();

    sendOp(connection, 1, "secrets.inject", { key: "k", envVar: "1BAD", command: "sh" });
    expect((await opResponse<ErrFrame>(connection, 1)).code).toBe("bad_request");

    sendOp(connection, 2, "secrets.inject", { key: "k", envVar: "OK", command: "" });
    expect((await opResponse<ErrFrame>(connection, 2)).code).toBe("bad_request");

    sendOp(connection, 3, "secrets.inject", { key: null, envVar: "OK", command: "sh" });
    expect((await opResponse<ErrFrame>(connection, 3)).code).toBe("bad_request");
  });

  test("inject on an unknown key is not_found and leaks no value", async () => {
    const connection = await connect();

    sendOp(connection, 1, "secrets.inject", {
      key: "definitely_absent",
      envVar: "OK",
      command: "sh",
    });
    const frame = await opResponse<ErrFrame>(connection, 1);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("not_found");
    expect(JSON.stringify(frame)).not.toContain("value");
  });

  test("a frame of exactly maxOpFrameBytes is accepted", async () => {
    const connection = await connect();
    const max = ctx.instance.config.opsFrameBytes;

    connection.sendRaw(listFrameOfSize(max));
    const frame = await opResponse<OkFrame>(connection, 1);
    expect(frame.type).toBe("ok");
    expect(frame.opId).toBe(1);
  });

  test("one byte over maxOpFrameBytes is bad_request/too_large", async () => {
    const connection = await connect();
    const max = ctx.instance.config.opsFrameBytes;

    connection.sendRaw(listFrameOfSize(max + 1));
    const frame = await connection.waitFor<ErrFrame>(
      (message) =>
        typeof message === "object" &&
        message !== null &&
        (message as { type?: unknown }).type === "err",
    );
    expect(frame.code).toBe("bad_request");
    expect(frame.details?.reason).toBe("too_large");
    expect(frame.details?.maxBytes).toBe(max);
    expect(frame.opId).toBeNull();
  });

  test("list paging is limit 1..512 and offset 0..2^31-1, absent means default", async () => {
    const connection = await connect();

    for (const [opId, params] of [
      [1, { limit: 100 }],
      [2, { limit: 512 }],
      [3, { offset: 0 }],
      [4, { offset: 2 ** 31 - 1 }],
    ] as const) {
      sendOp(connection, opId, "secrets.list", params);
      expect((await opResponse<OkFrame>(connection, opId)).type).toBe("ok");
    }

    for (const [opId, params] of [
      [5, { limit: 513 }],
      [6, { limit: 0 }],
      [7, { limit: 1.5 }],
      [8, { limit: null }],
      [9, { offset: 2 ** 31 }],
      [10, { offset: -1 }],
    ] as const) {
      sendOp(connection, opId, "secrets.list", params);
      expect((await opResponse<ErrFrame>(connection, opId)).code).toBe("bad_request");
    }
  });

  test("field, envVar, command and args shapes are checked before any lookup", async () => {
    const connection = await connect();

    // A well-shaped field reaches the reveal, so the answer is about the key.
    sendOp(connection, 1, "secrets.get", { key: "definitely_absent", field: "a.b-c_1" });
    expect((await opResponse<ErrFrame>(connection, 1)).code).toBe("not_found");

    for (const [opId, field] of [
      [2, "no spaces"],
      [3, "x".repeat(65)],
    ] as const) {
      sendOp(connection, opId, "secrets.get", { key: "definitely_absent", field });
      expect((await opResponse<ErrFrame>(connection, opId)).code).toBe("bad_request");
    }

    for (const [opId, params] of [
      [4, { key: "k", envVar: "", command: "sh" }],
      [5, { key: "k", envVar: "A".repeat(257), command: "sh" }],
      [6, { key: "k", envVar: "OK", command: " sh" }],
      [7, { key: "k", envVar: "OK", command: "sh", args: "sh" }],
      [8, { key: "k", envVar: "OK", command: "sh", args: ["a", 1] }],
    ] as const) {
      sendOp(connection, opId, "secrets.inject", params);
      expect((await opResponse<ErrFrame>(connection, opId)).code).toBe("bad_request");
    }

    // 128 args is the cap: validation passes, the missing key decides.
    sendOp(connection, 9, "secrets.inject", {
      key: "definitely_absent",
      envVar: "OK",
      command: "sh",
      args: Array.from({ length: 128 }, () => "a"),
    });
    expect((await opResponse<ErrFrame>(connection, 9)).code).toBe("not_found");
  });
});
