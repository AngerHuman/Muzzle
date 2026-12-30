import { describe, expect, test } from "bun:test";
import { isWireCloseCode, WIRE_CLOSE_CODES, WIRE_CLOSE_REASON_MAX_BYTES } from "./close";

/**
 * The canonical close-code vocabulary (SSOT-10): the server, the tunnel and
 * the exclave client all derive or explicitly map their close policies from
 * this list (pinned cross-surface by server/test/close-code-contract.test.ts).
 */
describe("wire close-code vocabulary", () => {
  test("the vocabulary is the documented RFC + application set", () => {
    expect([...WIRE_CLOSE_CODES]).toEqual([
      1000, 1001, 1002, 1009, 1011, 4401, 4402, 4403, 4408, 4409, 4410,
    ]);
  });

  test("isWireCloseCode accepts exactly the vocabulary", () => {
    for (const code of WIRE_CLOSE_CODES) expect(isWireCloseCode(code)).toBe(true);
    // 1006 is transport-local and never travels on the wire.
    expect(isWireCloseCode(1006)).toBe(false);
    expect(isWireCloseCode(4404)).toBe(false);
    expect(isWireCloseCode(0)).toBe(false);
    expect(isWireCloseCode("4403")).toBe(false);
    expect(isWireCloseCode(undefined)).toBe(false);
  });

  test("the reason cap is 1024 UTF-8 bytes", () => {
    expect(WIRE_CLOSE_REASON_MAX_BYTES).toBe(1024);
  });
});
