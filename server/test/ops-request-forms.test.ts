import { afterEach, describe, expect, test } from "bun:test";
import {
  closeTrackedConnections,
  connectEnclave,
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
  const { connection } = await connectEnclave(ctx);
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
});
