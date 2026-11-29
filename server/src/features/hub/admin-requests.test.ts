import { describe, expect, test } from "bun:test";
import {
  ADMIN_REQUEST_WINDOW_MS,
  ADMIN_REQUESTS_PER_WINDOW,
  parseAdminRequest,
  pruneWindow,
  windowExceeded,
} from "./admin-requests";

describe("parseAdminRequest", () => {
  test("resync is accepted and ignores extra fields", () => {
    expect(parseAdminRequest({ type: "resync", junk: [1, 2] })).toEqual({
      ok: true,
      request: { kind: "resync" },
    });
  });

  test("unknown types are ignored, never answered", () => {
    // `null` = silent ignore. A client typo must not become an error storm,
    // and `ping` is answered by the transport, never the domain.
    expect(parseAdminRequest({ type: "bogus" })).toBeNull();
    expect(parseAdminRequest({ type: "ping" })).toBeNull();
    expect(parseAdminRequest({})).toBeNull();
  });

  test("sessions.get accepts an id within bounds", () => {
    expect(parseAdminRequest({ type: "sessions.get", exclaveId: "ex_1" })).toEqual({
      ok: true,
      request: { kind: "sessions.get", exclaveId: "ex_1" },
    });
  });

  test("sessions.get requires a bounded string id", () => {
    for (const exclaveId of [undefined, null, 42, "", " ".repeat(129), {}, []]) {
      const parsed = parseAdminRequest({ type: "sessions.get", exclaveId });
      expect(parsed).toMatchObject({ ok: false, for: "sessions.get", code: "bad_request" });
    }
  });

  test('logs.subscribe treats null/empty exclaveId as "all exclaves"', () => {
    expect(parseAdminRequest({ type: "logs.subscribe", exclaveId: "", status: null })).toEqual({
      ok: true,
      request: { kind: "logs.subscribe", filter: {}, limit: 200 },
    });
    expect(parseAdminRequest({ type: "logs.subscribe" })).toEqual({
      ok: true,
      request: { kind: "logs.subscribe", filter: {}, limit: 200 },
    });
  });

  test("logs.subscribe rejects unknown status and out-of-range limits", () => {
    const rejects: Record<string, unknown>[] = [
      { type: "logs.subscribe", status: "pending" },
      { type: "logs.subscribe", limit: "10" },
      { type: "logs.subscribe", limit: 0 },
      { type: "logs.subscribe", limit: 501 },
      { type: "logs.subscribe", limit: 1.5 },
      { type: "logs.subscribe", exclaveId: 42 },
    ];
    for (const payload of rejects) {
      expect(parseAdminRequest(payload)).toMatchObject({
        ok: false,
        for: payload.type,
        code: "bad_request",
      });
    }
  });

  test("logs.subscribe accepts a full valid filter", () => {
    expect(
      parseAdminRequest({
        type: "logs.subscribe",
        exclaveId: "ex_1",
        status: "err",
        limit: 50,
      }),
    ).toEqual({
      ok: true,
      request: {
        kind: "logs.subscribe",
        filter: { exclaveId: "ex_1", status: "err" },
        limit: 50,
      },
    });
  });

  test("logs.more requires a positive integer cursor and inherits its limit", () => {
    for (const before of [undefined, null, 0, -1, "5", 1.5]) {
      expect(parseAdminRequest({ type: "logs.more", before })).toMatchObject({
        ok: false,
        for: "logs.more",
        code: "bad_request",
      });
    }
    expect(parseAdminRequest({ type: "logs.more", before: 4211 })).toEqual({
      ok: true,
      request: { kind: "logs.more", before: 4211, limit: undefined },
    });
    expect(parseAdminRequest({ type: "logs.more", before: 4211, limit: "200" })).toMatchObject({
      ok: false,
      code: "bad_request",
    });
  });

  test("logs.unsubscribe parses", () => {
    expect(parseAdminRequest({ type: "logs.unsubscribe" })).toEqual({
      ok: true,
      request: { kind: "logs.unsubscribe" },
    });
  });

  test("an unknown type is ignored, not an error", () => {
    expect(parseAdminRequest({ type: "exclave.subscribe" })).toBeNull();
    expect(parseAdminRequest({ type: "ping" })).toBeNull();
    expect(parseAdminRequest({})).toBeNull();
  });
});

describe("admin request rate window", () => {
  test("pruneWindow drops entries that fell out of the window", () => {
    const now = 1_000_000;
    const inside = now - ADMIN_REQUEST_WINDOW_MS + 1;
    const outside = now - ADMIN_REQUEST_WINDOW_MS;
    expect(pruneWindow([outside, inside, now], now)).toEqual([inside, now]);
  });

  test("pruneWindow keeps the same array when nothing expired", () => {
    const now = 1_000_000;
    const timestamps = [now - 10, now - 5];
    expect(pruneWindow(timestamps, now)).toBe(timestamps);
  });

  test("windowExceeded trips at the configured cap", () => {
    const stamps = Array.from({ length: ADMIN_REQUESTS_PER_WINDOW }, (_unused, index) => index);
    expect(windowExceeded(stamps.slice(0, -1))).toBe(false);
    expect(windowExceeded(stamps)).toBe(true);
  });
});
