import { describe, expect, test } from "bun:test";
import {
  EXECD_ERROR_CODES,
  EXECD_MAX_GRANT_ENVELOPE_BYTES,
  EXECD_PROTOCOL_VERSION,
  ExecdProtocolError,
  encodeExecdError,
  encodeExecdOk,
  isRetryableExecdError,
  parseExecdRequest,
} from "./protocol";

describe("parseExecdRequest", () => {
  test("parses every op with an object params payload", () => {
    for (const op of ["probe", "prepare", "exec", "cancel"] as const) {
      expect(parseExecdRequest(JSON.stringify({ id: 7, op, params: {} }))).toEqual({
        id: 7,
        op,
        params: {},
      });
    }
  });

  test("defaults missing params to an empty object", () => {
    expect(parseExecdRequest('{"id":1,"op":"probe"}')).toEqual({
      id: 1,
      op: "probe",
      params: {},
    });
  });

  test("rejects invalid JSON and non-object frames without an id", () => {
    for (const line of ["{", "null", "[]", '"x"', "42"]) {
      let caught: unknown;
      try {
        parseExecdRequest(line);
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(ExecdProtocolError);
      expect((caught as ExecdProtocolError).code).toBe("bad_request");
      expect((caught as ExecdProtocolError).id).toBeNull();
    }
  });

  test("echoes the id when only the op or params are wrong", () => {
    for (const line of [
      '{"id":3,"op":"nope"}',
      '{"id":3,"op":"probe","params":[]}',
      '{"id":3,"op":"probe","params":null}',
    ]) {
      let caught: unknown;
      try {
        parseExecdRequest(line);
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(ExecdProtocolError);
      expect((caught as ExecdProtocolError).id).toBe(3);
    }
  });

  test("rejects ids that are not non-negative safe integers", () => {
    for (const id of [-1, 1.5, "1", null, undefined]) {
      let caught: unknown;
      try {
        parseExecdRequest(JSON.stringify({ id, op: "probe", params: {} }));
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(ExecdProtocolError);
    }
  });
});

describe("frame encoders", () => {
  test("ok frames are one compact NDJSON line", () => {
    const line = encodeExecdOk(1, { ok: true });
    expect(line).toBe('{"id":1,"ok":true,"result":{"ok":true}}\n');
    expect(line.trimEnd().includes("\n")).toBe(false);
  });

  test("error frames carry a retryable flag from the code", () => {
    expect(JSON.parse(encodeExecdError(2, "executor_busy", "busy"))).toEqual({
      id: 2,
      ok: false,
      code: "executor_busy",
      message: "busy",
      retryable: true,
    });
    expect(JSON.parse(encodeExecdError(null, "policy_denied", "no"))).toEqual({
      id: 0,
      ok: false,
      code: "policy_denied",
      message: "no",
      retryable: false,
    });
  });

  test("details are omitted unless provided", () => {
    expect(JSON.parse(encodeExecdError(3, "bad_request", "x")).details).toBeUndefined();
    expect(JSON.parse(encodeExecdError(3, "bad_request", "x", { reason: "id" })).details).toEqual({
      reason: "id",
    });
  });
});

describe("error vocabulary", () => {
  test("only executor_busy is retryable", () => {
    const retryable = EXECD_ERROR_CODES.filter(isRetryableExecdError);
    expect(retryable).toEqual(["executor_busy"]);
  });

  test("caps are the documented ones", () => {
    expect(EXECD_PROTOCOL_VERSION).toBe("1.0.0");
    expect(EXECD_MAX_GRANT_ENVELOPE_BYTES).toBe(16 * 1024);
  });
});
