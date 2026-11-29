import { describe, expect, test } from "bun:test";
import {
  ADMIN_RESYNC_MIN_INTERVAL_MS,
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
