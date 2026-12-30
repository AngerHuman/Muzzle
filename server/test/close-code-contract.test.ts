import { describe, expect, test } from "bun:test";
import type { TunnelCloseInfo } from "@muzzle/tunnel";
import { isTerminalCloseCode, TERMINAL_CLOSE_CODES } from "@muzzle/tunnel";
import { DEFAULT_RECONNECT_POLICY } from "@muzzle/tunnel/exclave";
import { isWireCloseCode, WIRE_CLOSE_CODES } from "@muzzle/wire";
import { CLOSE_POLICY, classifyClose } from "../../clients/basic/src/channel/close";
import { CLOSE_CODES, closeReasonFor } from "../src/features/hub/close";
import type { CloseReason } from "../src/features/hub/types";

/**
 * Close-code policy contract (0.10.13 ticket 38, SSOT-10): ONE vocabulary
 * (`@muzzle/wire` WIRE_CLOSE_CODES) and an intentional, tested policy for
 * every code on every surface —
 *
 * - client: CLOSE_POLICY classifies every wire code explicitly (the Record
 *   keying fails to compile when a wire code is added unclassified);
 * - server: CLOSE_CODES only maps reasons to wire codes, and closeReasonFor
 *   classifies every observed code;
 * - tunnel: the default reconnect policy is terminal on exactly the shared
 *   TERMINAL_CLOSE_CODES set.
 *
 * The 4410 resolution: the wire vocabulary and the server treat 4410 as
 * `superseded` (the hub displaces a stale slot for a fresh challenger); the
 * client policy is EXPLICITLY transient — the reconnect is answered 4409
 * while the challenger is fresh and paced by the duplicate path, so two
 * holders converge instead of ping-ponging. This test pins that intended
 * policy on both surfaces.
 */

const closeInfo = (code: number): TunnelCloseInfo => ({
  code: code as TunnelCloseInfo["code"],
  reason: "contract",
  initiatedBy: "peer",
});

describe("wire close-code vocabulary", () => {
  test("the vocabulary is the documented RFC + application set", () => {
    expect([...WIRE_CLOSE_CODES]).toEqual([
      1000, 1001, 1002, 1009, 1011, 4401, 4402, 4403, 4408, 4409, 4410,
    ]);
    // 1006 is transport-local and never on the wire.
    expect(isWireCloseCode(1006)).toBe(false);
    expect(isWireCloseCode(4404)).toBe(false);
    for (const code of WIRE_CLOSE_CODES) expect(isWireCloseCode(code)).toBe(true);
  });
});

describe("client close policy (clients/basic/channel/close.ts)", () => {
  test("every wire code has an explicit table entry", () => {
    for (const code of WIRE_CLOSE_CODES) {
      expect(Object.hasOwn(CLOSE_POLICY, code)).toBe(true);
    }
  });

  test("the terminal entries are exactly the shared TERMINAL_CLOSE_CODES set", () => {
    const tableTerminal = WIRE_CLOSE_CODES.filter(
      (code) => CLOSE_POLICY[code].action === "terminal",
    );
    expect([...tableTerminal].sort()).toEqual([...TERMINAL_CLOSE_CODES].sort());
    for (const code of TERMINAL_CLOSE_CODES) expect(isTerminalCloseCode(code)).toBe(true);
    expect(isTerminalCloseCode(4410)).toBe(false);
    expect(isTerminalCloseCode(1006)).toBe(false);
  });

  test("classifyClose agrees with the table for every wire code", () => {
    for (const code of WIRE_CLOSE_CODES) {
      const verdict = classifyClose(code, undefined, false);
      const entry = CLOSE_POLICY[code];
      expect(verdict.action).toBe(entry.action);
      if (entry.action === "terminal") {
        expect(verdict.terminalCode).toBe(code);
        expect(verdict.message).toBe(entry.message);
      } else {
        expect(verdict.terminalCode).toBeUndefined();
      }
    }
  });

  test("4410 is explicitly transient on the client (documented intended policy)", () => {
    expect(CLOSE_POLICY[4410].action).toBe("transient");
    expect(classifyClose(4410, undefined, false)).toEqual({ action: "transient" });
  });

  test("non-wire codes take the documented fallback", () => {
    // 1006 transport death without a certificate text: transient.
    expect(classifyClose(1006, "socket hang up", false)).toEqual({ action: "transient" });
    // An unknown future code: transient until it joins the vocabulary (the
    // exhaustive table then fails to compile until classified).
    expect(classifyClose(4999, undefined, false)).toEqual({ action: "transient" });
    // A silent 1006 with certificate text: terminal 4402.
    expect(classifyClose(1006, "self-signed certificate", false).action).toBe("terminal");
  });
});

describe("server close reasons (server/features/hub/close.ts)", () => {
  test("every mapped reason code belongs to the wire vocabulary", () => {
    for (const reason of Object.keys(CLOSE_CODES) as CloseReason[]) {
      expect(isWireCloseCode(CLOSE_CODES[reason].code)).toBe(true);
    }
  });

  test("every reason round-trips through closeReasonFor", () => {
    for (const reason of Object.keys(CLOSE_CODES) as CloseReason[]) {
      const { code, reason: text } = CLOSE_CODES[reason];
      expect(closeReasonFor(code, text)).toBe(reason);
    }
  });

  test("every wire code has an intentional server classification", () => {
    const expected: Record<number, CloseReason> = {
      1000: "exclave_closed",
      1001: "server_shutdown",
      1002: "exclave_closed",
      1009: "exclave_closed",
      1011: "error",
      4401: "exclave_closed",
      4402: "exclave_closed",
      4403: "revoked",
      4408: "heartbeat_timeout",
      4409: "exclave_closed",
      4410: "superseded",
    };
    for (const code of WIRE_CLOSE_CODES) {
      expect(closeReasonFor(code, "contract")).toBe(expected[code] as CloseReason);
    }
    // The 1000 drain reasons map to the shutdown path.
    expect(closeReasonFor(1000, "drained")).toBe("server_shutdown");
    expect(closeReasonFor(1001, "server_restart")).toBe("server_restart");
  });

  test("4410 is superseded on the server (the other half of the resolution)", () => {
    expect(CLOSE_CODES.superseded.code).toBe(4410);
    expect(closeReasonFor(4410, "superseded")).toBe("superseded");
  });
});

describe("tunnel default reconnect policy (packages/tunnel/exclave.ts)", () => {
  test("terminal on exactly the shared set, backoff otherwise", () => {
    for (const code of WIRE_CLOSE_CODES) {
      const delay = DEFAULT_RECONNECT_POLICY.nextDelayMs(0, closeInfo(code));
      if (isTerminalCloseCode(code)) {
        expect(delay).toBeNull();
      } else {
        expect(delay).toBe(250);
      }
    }
    // 1006 (transport-local) is retried by the default policy.
    expect(DEFAULT_RECONNECT_POLICY.nextDelayMs(0, closeInfo(1006))).toBe(250);
  });
});
