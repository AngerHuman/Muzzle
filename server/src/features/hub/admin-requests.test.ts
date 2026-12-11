import { describe, expect, test } from "bun:test";
import { OPS_METHOD_CHARS } from "../logs";
import {
  ADMIN_RESYNC_MIN_INTERVAL_MS,
  EXCLAVE_ID_MAX_CHARS,
  parseAdminRequest,
  REQ_ID_MAX_CHARS,
} from "./admin-requests";

describe("parseAdminRequest", () => {
  test("resync is accepted and ignores extra fields", () => {
    expect(parseAdminRequest({ type: "resync", junk: [1, 2] })).toEqual({
      ok: true,
      request: { kind: "resync" },
    });
  });

  test("resync echoes a reqId so the client can correlate the snapshot", () => {
    expect(parseAdminRequest({ type: "resync", reqId: 7 })).toEqual({
      ok: true,
      request: { kind: "resync", reqId: 7 },
    });
    expect(parseAdminRequest({ type: "resync", reqId: "tab-2" })).toEqual({
      ok: true,
      request: { kind: "resync", reqId: "tab-2" },
    });
  });

  test("unknown types are ignored, never answered", () => {
    // `null` = silent ignore. A client typo must not become an error storm,
    // and `ping` is answered by the transport, never the domain.
    expect(parseAdminRequest({ type: "bogus" })).toBeNull();
    expect(parseAdminRequest({ type: "ping" })).toBeNull();
    expect(parseAdminRequest({})).toBeNull();
  });

  test("the removed RPC frames are now unknown, not errors", () => {
    // Paging and session history moved to REST; an old cached bundle sending
    // them must be ignored, never answered with an error it cannot use.
    expect(parseAdminRequest({ type: "sessions.get", exclaveId: "ex_1" })).toBeNull();
    expect(parseAdminRequest({ type: "logs.subscribe", limit: 200 })).toBeNull();
    expect(parseAdminRequest({ type: "logs.more", before: 10 })).toBeNull();
  });

  test("logs.watch accepts the full filter and treats null/empty as all", () => {
    expect(parseAdminRequest({ type: "logs.watch", exclaveId: "ex_1", status: "err" })).toEqual({
      ok: true,
      request: { kind: "logs.watch", filter: { exclaveId: "ex_1", status: "err" } },
    });
    expect(parseAdminRequest({ type: "logs.watch", exclaveId: "", status: null })).toEqual({
      ok: true,
      request: { kind: "logs.watch", filter: {} },
    });
    expect(parseAdminRequest({ type: "logs.watch" })).toEqual({
      ok: true,
      request: { kind: "logs.watch", filter: {} },
    });
    expect(parseAdminRequest({ type: "logs.watch", exclaveId: null, reqId: "w1" })).toEqual({
      ok: true,
      request: { kind: "logs.watch", filter: {}, reqId: "w1" },
    });
  });

  test("logs.watch accepts a method filter and treats null/empty as all", () => {
    expect(parseAdminRequest({ type: "logs.watch", method: "secrets.get" })).toEqual({
      ok: true,
      request: { kind: "logs.watch", filter: { method: "secrets.get" } },
    });
    expect(parseAdminRequest({ type: "logs.watch", method: "" })).toEqual({
      ok: true,
      request: { kind: "logs.watch", filter: {} },
    });
    expect(parseAdminRequest({ type: "logs.watch", method: null })).toEqual({
      ok: true,
      request: { kind: "logs.watch", filter: {} },
    });
    // A method filter composes with the other fields.
    expect(
      parseAdminRequest({ type: "logs.watch", method: "secrets.inject", status: "err" }),
    ).toEqual({
      ok: true,
      request: { kind: "logs.watch", filter: { method: "secrets.inject", status: "err" } },
    });
  });

  test("logs.watch rejects a malformed method", () => {
    expect(parseAdminRequest({ type: "logs.watch", method: 42 })).toMatchObject({
      ok: false,
      for: "logs.watch",
      code: "bad_request",
    });
    expect(
      parseAdminRequest({ type: "logs.watch", method: "m".repeat(OPS_METHOD_CHARS + 1) }),
    ).toMatchObject({
      ok: false,
      for: "logs.watch",
      code: "bad_request",
      message: expect.stringContaining(String(OPS_METHOD_CHARS)),
    });
  });

  test("logs.watch rejects unknown status and malformed ids", () => {
    const rejects: Record<string, unknown>[] = [
      { type: "logs.watch", status: "pending" },
      { type: "logs.watch", status: 1 },
      { type: "logs.watch", exclaveId: 42 },
      { type: "logs.watch", exclaveId: " ".repeat(129) },
    ];
    for (const payload of rejects) {
      expect(parseAdminRequest(payload)).toMatchObject({
        ok: false,
        for: "logs.watch",
        code: "bad_request",
      });
    }
  });

  test("logs.watch echoes a usable reqId on a rejected filter", () => {
    expect(parseAdminRequest({ type: "logs.watch", status: "nope", reqId: 9 })).toEqual({
      ok: false,
      for: "logs.watch",
      code: "bad_request",
      message: 'logs.watch status must be "ok" or "err".',
      reqId: 9,
    });
  });

  test("logs.unwatch parses and needs nothing else", () => {
    expect(parseAdminRequest({ type: "logs.unwatch" })).toEqual({
      ok: true,
      request: { kind: "logs.unwatch" },
    });
  });

  test("a malformed reqId is a bad_request answered without an echo", () => {
    const bad: unknown[] = [{}, [], 1.5, -1, "", "x".repeat(REQ_ID_MAX_CHARS + 1), true, null];
    for (const reqId of [undefined, ...bad]) {
      const payload = { type: "resync", ...(reqId === undefined ? {} : { reqId }) };
      const parsed = parseAdminRequest(payload);
      if (reqId === undefined || reqId === null) {
        expect(parsed).toEqual({ ok: true, request: { kind: "resync" } });
        continue;
      }
      expect(parsed).toMatchObject({ ok: false, for: "resync", code: "bad_request" });
      expect(parsed && "reqId" in parsed ? parsed.reqId : undefined).toBeUndefined();
    }
  });

  test("resync throttle is a positive window", () => {
    expect(ADMIN_RESYNC_MIN_INTERVAL_MS).toBeGreaterThan(0);
  });
});

describe("parseAdminRequest field edges", () => {
  test("only the filter keys that were set survive, unknown keys are stripped", () => {
    expect(parseAdminRequest({ type: "logs.watch", status: "ok" })).toEqual({
      ok: true,
      request: { kind: "logs.watch", filter: { status: "ok" } },
    });
    expect(parseAdminRequest({ type: "logs.watch", exclaveId: "ex_1" })).toEqual({
      ok: true,
      request: { kind: "logs.watch", filter: { exclaveId: "ex_1" } },
    });
    expect(parseAdminRequest({ type: "logs.watch", junk: [1], status: "err" })).toEqual({
      ok: true,
      request: { kind: "logs.watch", filter: { status: "err" } },
    });
    // `toEqual` ignores undefined values, so assert the key set explicitly:
    // "absent" must mean "no key", not "a key holding undefined".
    const noReqId = parseAdminRequest({ type: "resync" });
    if (!noReqId?.ok) throw new Error("resync must parse");
    expect(Object.keys(noReqId.request)).toEqual(["kind"]);
  });

  test("exclaveId is 1..EXCLAVE_ID_MAX_CHARS characters; only the empty string is blank", () => {
    const oneChar = parseAdminRequest({ type: "logs.watch", exclaveId: " " });
    expect(oneChar).toEqual({
      ok: true,
      request: { kind: "logs.watch", filter: { exclaveId: " " } },
    });

    const longest = "x".repeat(EXCLAVE_ID_MAX_CHARS);
    expect(parseAdminRequest({ type: "logs.watch", exclaveId: longest })).toEqual({
      ok: true,
      request: { kind: "logs.watch", filter: { exclaveId: longest } },
    });

    const tooLong = "x".repeat(EXCLAVE_ID_MAX_CHARS + 1);
    expect(parseAdminRequest({ type: "logs.watch", exclaveId: tooLong })).toEqual({
      ok: false,
      for: "logs.watch",
      code: "bad_request",
      message: "logs.watch exclaveId must be a string of 1..128 chars.",
    });
  });

  test("a whitespace status is not blank, so it is rejected", () => {
    expect(parseAdminRequest({ type: "logs.watch", status: " " })).toEqual({
      ok: false,
      for: "logs.watch",
      code: "bad_request",
      message: 'logs.watch status must be "ok" or "err".',
    });
  });

  test("reqId 0 and MAX_SAFE_INTEGER are usable; fractions, NaN and overflow are not", () => {
    expect(parseAdminRequest({ type: "resync", reqId: 0 })).toEqual({
      ok: true,
      request: { kind: "resync", reqId: 0 },
    });
    expect(parseAdminRequest({ type: "resync", reqId: Number.MAX_SAFE_INTEGER })).toEqual({
      ok: true,
      request: { kind: "resync", reqId: Number.MAX_SAFE_INTEGER },
    });
    // "-1" is a *string* id and therefore valid; -1 the number is not.
    for (const reqId of [Number.NaN, Number.MAX_SAFE_INTEGER + 1, 0.5, -1]) {
      expect(parseAdminRequest({ type: "resync", reqId })).toMatchObject({
        ok: false,
        for: "resync",
        code: "bad_request",
      });
    }
  });

  test("a broken reqId is rejected before the filter, so it never echoes one", () => {
    // Both are wrong; the id decides, because an unmatched error frame would
    // leave the caller unable to tell which request it answers.
    expect(parseAdminRequest({ type: "logs.watch", reqId: "", status: "nope" })).toMatchObject({
      ok: false,
      for: "logs.watch",
      code: "bad_request",
      message: `reqId must be a string of 1..${REQ_ID_MAX_CHARS} chars or a non-negative integer.`,
    });
  });

  test("a rejected filter echoes a usable reqId, a null one is not echoed", () => {
    expect(parseAdminRequest({ type: "logs.watch", exclaveId: 42, reqId: "w2" })).toEqual({
      ok: false,
      for: "logs.watch",
      code: "bad_request",
      message: "logs.watch exclaveId must be a string of 1..128 chars.",
      reqId: "w2",
    });
    const nullId = parseAdminRequest({ type: "logs.watch", reqId: null, status: "nope" });
    expect(nullId).toMatchObject({ ok: false, for: "logs.watch", code: "bad_request" });
    expect(nullId && "reqId" in nullId ? nullId.reqId : undefined).toBeUndefined();
  });

  test("a non-string type is not an admin request", () => {
    for (const type of [null, 1, true, ["resync"], { type: "resync" }]) {
      expect(parseAdminRequest({ type })).toBeNull();
    }
  });
});
