import { describe, expect, test } from "bun:test";
import {
  classifyClose,
  DUPLICATE_LIMIT,
  isUntrustedServerError,
  MAX_CLOSE_REASON_STALE_MS,
  parseStaleFromCloseReason,
  TERMINAL_MESSAGE,
  UNTRUSTED_SERVER_CODE,
  UNTRUSTED_SERVER_MESSAGE,
} from "./close";

describe("classifyClose", () => {
  test("4401/4402/4403 are terminal", () => {
    for (const code of [4401, 4402, 4403]) {
      const verdict = classifyClose(code, undefined, false);
      expect(verdict.action).toBe("terminal");
      expect(verdict.terminalCode).toBe(code);
    }
    expect(classifyClose(4401, undefined, false).message).toBe(TERMINAL_MESSAGE);
    expect(classifyClose(4403, undefined, false).message).toBe(TERMINAL_MESSAGE);
    expect(classifyClose(4402, undefined, false).message).toBe(UNTRUSTED_SERVER_MESSAGE);
  });

  test("a pinned-cert mismatch is terminal 4402 whatever the code says", () => {
    expect(classifyClose(1006, undefined, true)).toEqual({
      action: "terminal",
      terminalCode: UNTRUSTED_SERVER_CODE,
      message: UNTRUSTED_SERVER_MESSAGE,
    });
    expect(classifyClose(1000, "whatever", true).action).toBe("terminal");
  });

  test("4409 is the duplicate path and carries no terminal code", () => {
    expect(classifyClose(4409, undefined, false)).toEqual({ action: "duplicate" });
  });

  test("everything else is transient", () => {
    for (const code of [1000, 1001, 1002, 1006, 1009, 1011, 4408, 4410]) {
      expect(classifyClose(code, undefined, false)).toEqual({ action: "transient" });
    }
  });

  test("a silent 1006 whose error text looks like a certificate failure is 4402", () => {
    for (const text of [
      "certificate verify failed",
      "self-signed certificate in certificate chain",
      "TLS certificate pin mismatch",
    ]) {
      expect(classifyClose(1006, text, false)).toEqual({
        action: "terminal",
        terminalCode: UNTRUSTED_SERVER_CODE,
        message: UNTRUSTED_SERVER_MESSAGE,
      });
    }
  });

  test("a generic socket error keeps the 1006 close transient", () => {
    for (const text of ["ECONNRESET", "socket hang up", "EPIPE"]) {
      expect(classifyClose(1006, text, false)).toEqual({ action: "transient" });
    }
    // Only 1006 consults the error text; a 1001 with a scary message retries.
    expect(classifyClose(1001, "certificate verify failed", false)).toEqual({
      action: "transient",
    });
  });

  test("the duplicate limit is three consecutive conflicts", () => {
    expect(DUPLICATE_LIMIT).toBe(3);
  });
});

describe("isUntrustedServerError", () => {
  test("matches only certificate-flavoured messages", () => {
    expect(isUntrustedServerError(new Error("certificate verify failed"))).toBe(true);
    expect(isUntrustedServerError("SELF-SIGNED certificate")).toBe(true);
    expect(isUntrustedServerError(new Error("pin mismatch"))).toBe(true);
    expect(isUntrustedServerError(new Error("ECONNREFUSED"))).toBe(false);
    expect(isUntrustedServerError(undefined)).toBe(false);
    expect(isUntrustedServerError(42)).toBe(false);
  });
});

describe("parseStaleFromCloseReason", () => {
  test("reads the additive stale_ms field", () => {
    expect(parseStaleFromCloseReason("session_conflict;stale_ms=40")).toBe(40);
    expect(parseStaleFromCloseReason("stale_ms=60000")).toBe(60_000);
    expect(parseStaleFromCloseReason("session_conflict;stale_ms=1;extra=1")).toBe(1);
    expect(parseStaleFromCloseReason("a;b;stale_ms=7")).toBe(7);
  });

  test("rejects malformed, out-of-range and absent values", () => {
    for (const reason of [
      "",
      "session_conflict",
      "stale_ms=",
      "stale_ms=abc",
      "stale_ms=0",
      "stale_ms=-1",
      "stale_ms=1.5",
      `stale_ms=${MAX_CLOSE_REASON_STALE_MS + 1}`,
      "notstale_ms=40",
    ]) {
      expect(parseStaleFromCloseReason(reason)).toBeUndefined();
    }
  });

  test("accepts the upper bound itself", () => {
    expect(parseStaleFromCloseReason(`stale_ms=${MAX_CLOSE_REASON_STALE_MS}`)).toBe(
      MAX_CLOSE_REASON_STALE_MS,
    );
  });
});
