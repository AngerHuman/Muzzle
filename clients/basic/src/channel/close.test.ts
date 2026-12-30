import { describe, expect, test } from "bun:test";
import { WIRE_CLOSE_CODES } from "@muzzle/wire";
import {
  CLOSE_POLICY,
  classifyClose,
  DUPLICATE_LIMIT,
  isUntrustedServerError,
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

  test("every wire code has an explicit policy entry (SSOT-10)", () => {
    // The table is exhaustive over the wire vocabulary — no code is
    // classified only through the fallback.
    for (const code of WIRE_CLOSE_CODES) {
      expect(Object.hasOwn(CLOSE_POLICY, code)).toBe(true);
    }
  });

  test("the non-terminal, non-duplicate wire codes are transient (4410 included, explicitly)", () => {
    for (const code of WIRE_CLOSE_CODES) {
      if (CLOSE_POLICY[code].action !== "transient") continue;
      expect(classifyClose(code, undefined, false)).toEqual({ action: "transient" });
    }
    // 4410 superseded: transient by design (see close.ts) — the reconnect is
    // paced by the 4409 duplicate path while another holder is fresh.
    expect(CLOSE_POLICY[4410].action).toBe("transient");
    expect(classifyClose(4410, undefined, false)).toEqual({ action: "transient" });
    // 1006 (transport-local, not a wire code) stays transient without text.
    expect(classifyClose(1006, undefined, false)).toEqual({ action: "transient" });
  });

  test("a silent 1006 whose error text looks like a certificate failure is 4402", () => {
    for (const text of [
      "certificate verify failed",
      "self-signed certificate in certificate chain",
      "TLS certificate pin mismatch",
      "pin mismatch",
      "SELF-SIGNED certificate",
      "unable to verify the first certificate",
    ]) {
      expect(classifyClose(1006, text, false)).toEqual({
        action: "terminal",
        terminalCode: UNTRUSTED_SERVER_CODE,
        message: UNTRUSTED_SERVER_MESSAGE,
      });
    }
  });

  test("generic transient socket/TLS errors keep the 1006 close transient", () => {
    for (const text of [
      "ECONNRESET",
      "socket hang up",
      "EPIPE",
      "ECONNREFUSED",
      "TLS handshake timeout",
      "TLS handshake EOF",
      "read ECONNRESET",
      "write EPIPE",
      "network timeout",
      "connection reset by peer",
    ]) {
      expect(classifyClose(1006, text, false)).toEqual({ action: "transient" });
    }
  });

  test("non-1006 codes with scary messages stay transient", () => {
    // Only 1006 consults the error text; any other code with a
    // certificate-flavoured message retries.
    for (const code of [1000, 1001, 1002, 1009, 1011, 4408]) {
      expect(classifyClose(code, "certificate verify failed", false)).toEqual({
        action: "transient",
      });
      expect(classifyClose(code, "self-signed certificate", false)).toEqual({
        action: "transient",
      });
      expect(classifyClose(code, "pin mismatch", false)).toEqual({ action: "transient" });
    }
  });

  test("the duplicate limit is three consecutive conflicts", () => {
    expect(DUPLICATE_LIMIT).toBe(3);
  });
});

describe("isUntrustedServerError — compatibility adapter boundary", () => {
  test("matches only certificate/pin-flavoured messages", () => {
    // Matched: real certificate/pin failures → terminal 4402.
    expect(isUntrustedServerError(new Error("certificate verify failed"))).toBe(true);
    expect(isUntrustedServerError("SELF-SIGNED certificate")).toBe(true);
    expect(isUntrustedServerError(new Error("pin mismatch"))).toBe(true);
    expect(isUntrustedServerError(new Error("TLS certificate pin mismatch"))).toBe(true);
    expect(isUntrustedServerError("self-signed certificate in certificate chain")).toBe(true);
    expect(isUntrustedServerError("unable to verify the first certificate")).toBe(true);

    // Not matched: generic transient socket/TLS errors stay transient.
    expect(isUntrustedServerError(new Error("ECONNREFUSED"))).toBe(false);
    expect(isUntrustedServerError(new Error("ECONNRESET"))).toBe(false);
    expect(isUntrustedServerError(new Error("socket hang up"))).toBe(false);
    expect(isUntrustedServerError(new Error("EPIPE"))).toBe(false);
    expect(isUntrustedServerError(new Error("TLS handshake timeout"))).toBe(false);
    expect(isUntrustedServerError(new Error("TLS handshake EOF"))).toBe(false);
    expect(isUntrustedServerError(undefined)).toBe(false);
    expect(isUntrustedServerError(42)).toBe(false);
    expect(isUntrustedServerError(null)).toBe(false);
  });
});
