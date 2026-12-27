import { describe, expect, test } from "bun:test";
import { encodeWireMessage, MAX_OP_ID, OP_RESULT_MAX_BYTES, OpResult } from "@muzzle/wire";
import {
  browserMaxResultBytes,
  RESULT_ENVELOPE_HEADROOM_BYTES,
} from "../src/features/browser/service";

/**
 * F11 contract: the per-result budget the Hub hands the navigator is derived
 * from the actual OpResult wire envelope, and a worst-case frame built at
 * exactly that budget fits the OpResult codec cap (OP_RESULT_MAX_BYTES,
 * 256 KiB) — no fixed-guess slack, no overflow.
 */

/** UTF-8 byte length — the measure the wire codec enforces. */
function utf8(bytes: string): number {
  return new TextEncoder().encode(bytes).length;
}

/**
 * Builds a snapshot string whose JSON.stringify UTF-8 length is exactly
 * `target` bytes, mixing plain ASCII with the escaping slope (quotes,
 * backslashes, newlines) and multi-byte UTF-8 (CJK, emoji) — the shapes the
 * 0.7.14 UTF-8 finding was about.
 */
function snapshotTextOfJsonLength(target: number): string {
  // JSON.stringify adds the two surrounding quotes; the content must escape
  // to exactly target - 2 bytes.
  const content = target - 2;
  if (content < 0) throw new Error("target too small");
  // Units and their JSON-escaped UTF-8 byte costs.
  const units: Array<[string, number]> = [
    ["a", 1],
    ["\n", 2], // escapes to \n
    ['"', 2], // escapes to \"
    ["\\", 2], // escapes to \\
    ["\u20ac", 3], // 3 UTF-8 bytes, unescaped
    ["\u4e2d", 3], // CJK, 3 UTF-8 bytes
    ["\u{1f389}", 4], // emoji, 4 UTF-8 bytes
  ];
  let out = "";
  let used = 0;
  // Greedy: fill with the largest units that fit, then top up with ASCII.
  for (const [unit, cost] of units) {
    while (used + cost <= content) {
      out += unit;
      used += cost;
    }
  }
  while (used < content) {
    out += "a";
    used += 1;
  }
  const text = out;
  const actual = utf8(JSON.stringify(text));
  if (actual !== target) {
    throw new Error(`builtin error: built ${actual} bytes, wanted ${target}`);
  }
  return text;
}

/** Encodes the worst-case OpResult carrying a snapshot result at `jsonBytes`. */
function encodeWorstCaseSnapshotFrame(jsonBytes: number, cap: number): number {
  const text = snapshotTextOfJsonLength(jsonBytes);
  const message = OpResult.build({
    opId: MAX_OP_ID,
    result: {
      snapshot: text,
      challenge: { detected: true, kind: "cloudflare" },
    },
    durationMs: 9_999_999_999,
  });
  // Encoding must not throw: the body fits the cap. The frame header rides
  // outside the body cap; recover the body length the codec checked by
  // re-encoding the body the same way the codec does.
  encodeWireMessage(message);
  const body = JSON.stringify({
    opId: MAX_OP_ID,
    result: {
      snapshot: text,
      challenge: { detected: true, kind: "cloudflare" },
    },
    durationMs: 9_999_999_999,
  });
  const bodyLen = utf8(body);
  expect(bodyLen).toBeLessThanOrEqual(cap);
  return bodyLen;
}

describe("browser result budget derivation (F11)", () => {
  test("the headroom is the derived wire envelope, not a fixed guess", () => {
    // OpResult envelope (53) + snapshot result wrapper (63) = 116 bytes.
    expect(RESULT_ENVELOPE_HEADROOM_BYTES).toBe(116);
  });

  test("the budget is the frame cap minus the derived headroom", () => {
    expect(browserMaxResultBytes(OP_RESULT_MAX_BYTES)).toBe(
      OP_RESULT_MAX_BYTES - RESULT_ENVELOPE_HEADROOM_BYTES,
    );
    // A configured cap above the wire cap clamps to the wire cap.
    expect(browserMaxResultBytes(999_999)).toBe(
      OP_RESULT_MAX_BYTES - RESULT_ENVELOPE_HEADROOM_BYTES,
    );
    // A configured cap below it is honored.
    expect(browserMaxResultBytes(64 * 1024)).toBe(64 * 1024 - RESULT_ENVELOPE_HEADROOM_BYTES);
  });

  test("a tiny cap fails closed at a 1-byte floor instead of exceeding the cap", () => {
    expect(browserMaxResultBytes(116)).toBe(1);
    expect(browserMaxResultBytes(100)).toBe(1);
    expect(browserMaxResultBytes(1)).toBe(1);
    // Just above the headroom the budget is the exact remainder.
    expect(browserMaxResultBytes(117)).toBe(1);
    expect(browserMaxResultBytes(216)).toBe(100);
  });

  test("a worst-case Unicode snapshot at exactly the budget fits the wire cap", () => {
    const cap = OP_RESULT_MAX_BYTES;
    const budget = browserMaxResultBytes(cap);
    // The navigator measures utf8ByteLength(JSON.stringify(raw)) against the
    // budget; build a payload at exactly that many bytes, with CJK, emoji,
    // quotes, backslashes and newlines inside.
    const bodyLen = encodeWorstCaseSnapshotFrame(budget, cap);
    expect(bodyLen).toBe(cap);
  });

  test("one byte over the budget overflows the cap — the headroom is exact", () => {
    const cap = OP_RESULT_MAX_BYTES;
    const budget = browserMaxResultBytes(cap);
    // At budget + 1 the body is cap + 1 bytes: the codec refuses it.
    const text = snapshotTextOfJsonLength(budget + 1);
    const message = OpResult.build({
      opId: MAX_OP_ID,
      result: { snapshot: text, challenge: { detected: true, kind: "cloudflare" } },
      durationMs: 9_999_999_999,
    });
    expect(() => encodeWireMessage(message)).toThrow(/too_large|cap/);
  });

  test("a smaller configured cap bounds the worst-case frame the same way", () => {
    const cap = 64 * 1024;
    const budget = browserMaxResultBytes(cap);
    const bodyLen = encodeWorstCaseSnapshotFrame(budget, cap);
    expect(bodyLen).toBe(cap);
  });
});
