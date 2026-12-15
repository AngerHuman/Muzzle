import { afterEach, describe, expect, test } from "bun:test";
import { MESSAGE_TYPE } from "@muzzle/wire";
import {
  closeTrackedConnections,
  connectExclave,
  type ErrFrame,
  type OkFrame,
  opResponse,
  sendOp,
  type TcpConnection,
  TEST_OP_DEADLINE_MS,
  trackConnection,
  useTestServer,
} from "./helpers";

/**
 * Request-shape edge cases and the exact frame-size boundary: the wire guards
 * on the serialized body length before the schema runs, so the boundary must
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

/** Serializes a `secrets.list` OP body (the wire drops the `type` key) of exactly `bytes`. */
function listBodyOfSize(bytes: number): string {
  const base = {
    opId: 1,
    method: "secrets.list",
    params: { pad: "" },
    deadlineMs: TEST_OP_DEADLINE_MS,
  };
  const emptyLength = Buffer.byteLength(JSON.stringify(base), "utf8");
  const padLength = bytes - emptyLength;
  if (padLength < 0) throw new Error(`Body cannot shrink below ${emptyLength} bytes`);

  const body = JSON.stringify({ ...base, params: { pad: "x".repeat(padLength) } });
  expect(Buffer.byteLength(body, "utf8")).toBe(bytes);
  return body;
}

describe("op request forms", () => {
  test("a non-string key is bad_request", async () => {
    const connection = await connect();

    sendOp(connection, 1, "secrets.get", { key: 42 });
    const frame = await opResponse<ErrFrame>(connection, 1);
    expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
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

  test("a denied envVar is bad_request before the vault is read, a safe one still injects", async () => {
    const key = `op_${crypto.randomUUID().slice(0, 8)}`;
    const created = await ctx.api("/api/secrets", {
      method: "POST",
      body: JSON.stringify({ key, value: "denylist-probe-value" }),
    });
    expect(created.status).toBe(201);

    const connection = await connect();

    // A denied name on a key that does not exist answers bad_request, not
    // not_found: the name gate runs before `revealFromVault`.
    sendOp(connection, 1, "secrets.inject", {
      key: "definitely_absent",
      envVar: "LD_PRELOAD",
      command: "sh",
    });
    expect((await opResponse<ErrFrame>(connection, 1)).code).toBe("bad_request");

    // Every denied family is the same opaque bad_request as a malformed name,
    // and no value comes back.
    for (const [opId, envVar] of [
      [2, "LD_PRELOAD"],
      [3, "DYLD_INSERT_LIBRARIES"],
      [4, "NODE_OPTIONS"],
      [5, "PATH"],
      [6, "IFS"],
    ] as const) {
      sendOp(connection, opId, "secrets.inject", { key, envVar, command: "sh" });
      const frame = await opResponse<ErrFrame>(connection, opId);
      expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
      expect(frame.code).toBe("bad_request");
      expect(JSON.stringify(frame)).not.toContain("denylist-probe-value");
    }

    // The gate is the name, not the key: the same secret injects as TOKEN.
    sendOp(connection, 7, "secrets.inject", { key, envVar: "TOKEN", command: "sh" });
    const ok = await opResponse<OkFrame>(connection, 7);
    expect(ok.type).toBe(MESSAGE_TYPE.RESULT);
    expect(ok.result.value).toBe("denylist-probe-value");
  });

  test("inject on an unknown key is not_found and leaks no value", async () => {
    const connection = await connect();

    sendOp(connection, 1, "secrets.inject", {
      key: "definitely_absent",
      envVar: "OK",
      command: "sh",
    });
    const frame = await opResponse<ErrFrame>(connection, 1);
    expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
    expect(frame.code).toBe("not_found");
    expect(JSON.stringify(frame)).not.toContain("value");
  });

  test("a frame of exactly maxOpFrameBytes is accepted", async () => {
    const connection = await connect();
    const max = ctx.instance.config.opsFrameBytes;

    connection.sendRaw(listBodyOfSize(max), MESSAGE_TYPE.OP);
    const frame = await opResponse<OkFrame>(connection, 1);
    expect(frame.type).toBe(MESSAGE_TYPE.RESULT);
    expect(frame.opId).toBe(1);
  });

  test("one byte over maxOpFrameBytes closes the tunnel", async () => {
    const connection = await connect();
    const max = ctx.instance.config.opsFrameBytes;

    connection.sendRaw(listBodyOfSize(max + 1), MESSAGE_TYPE.OP);
    // The reader's too_large verdict is a hard close: no bye, no op response,
    // so the client only observes the dropped socket.
    const closed = await connection.closed;
    expect(closed.code).toBe(1006);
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
      expect((await opResponse<OkFrame>(connection, opId)).type).toBe(MESSAGE_TYPE.RESULT);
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

describe("secrets.inject multi-field env map forms", () => {
  test("env + envVar, env + field, or neither is bad_request", async () => {
    const connection = await connect();

    // Mixed forms.
    sendOp(connection, 1, "secrets.inject", {
      key: "k",
      env: { A: "password" },
      envVar: "B",
      command: "sh",
    });
    expect((await opResponse<ErrFrame>(connection, 1)).code).toBe("bad_request");

    sendOp(connection, 2, "secrets.inject", {
      key: "k",
      env: { A: "password" },
      field: "password",
      command: "sh",
    });
    expect((await opResponse<ErrFrame>(connection, 2)).code).toBe("bad_request");

    // Neither form.
    sendOp(connection, 3, "secrets.inject", { key: "k", command: "sh" });
    expect((await opResponse<ErrFrame>(connection, 3)).code).toBe("bad_request");

    // Legacy envVar alone still validates: the missing key decides.
    sendOp(connection, 4, "secrets.inject", {
      key: "definitely_absent",
      envVar: "OK",
      command: "sh",
    });
    expect((await opResponse<ErrFrame>(connection, 4)).code).toBe("not_found");
  });

  test("the env map shape is validated before any lookup", async () => {
    const connection = await connect();

    const badMaps: Record<string, unknown>[] = [
      {}, // empty
      {
        A: "password",
        ...Object.fromEntries(Array.from({ length: 16 }, (_, i) => [`V${i}`, "password"])),
      }, // 17 entries
      { LD_PRELOAD: "password" }, // denied env name
      { PATH: "value" }, // denied env name
      { "1BAD": "password" }, // bad syntax
      { OK: "bad field!" }, // invalid field name
      { OK: 42 }, // non-string field
      // Prototype member as an own env key (a decoded JSON body can carry it).
      JSON.parse('{"__proto__":"password"}'),
    ];
    let opId = 10;
    for (const env of badMaps) {
      sendOp(connection, opId, "secrets.inject", { key: "definitely_absent", env, command: "sh" });
      expect((await opResponse<ErrFrame>(connection, opId)).code).toBe("bad_request");
      opId += 1;
    }

    // Non-record env values.
    for (const env of [[["A", "password"]], "A", 42, null]) {
      sendOp(connection, opId, "secrets.inject", { key: "definitely_absent", env, command: "sh" });
      expect((await opResponse<ErrFrame>(connection, opId)).code).toBe("bad_request");
      opId += 1;
    }

    // A well-formed map (16 entries) passes validation: the missing key decides.
    sendOp(connection, opId, "secrets.inject", {
      key: "definitely_absent",
      env: Object.fromEntries(Array.from({ length: 16 }, (_, i) => [`V${i}`, "password"])),
      command: "sh",
    });
    expect((await opResponse<ErrFrame>(connection, opId)).code).toBe("not_found");
  });

  test("a duplicate env name in the raw body collapses to one key and cannot inject twice", async () => {
    const connection = await connect();
    // JSON keeps the last duplicate key, so the map is a single entry: the
    // request is well-formed and the absent key decides — it never becomes a
    // two-value injection.
    const body = `{"opId":30,"method":"secrets.inject","params":{"key":"definitely_absent","env":{"DUP":"username","DUP":"password"},"command":"sh"},"deadlineMs":${TEST_OP_DEADLINE_MS}}`;
    connection.sendRaw(body, MESSAGE_TYPE.OP);
    const frame = await opResponse<ErrFrame>(connection, 30);
    expect(frame.code).toBe("not_found");
  });
});
