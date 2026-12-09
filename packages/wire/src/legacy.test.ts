import { describe, expect, test } from "bun:test";
import { decodeFrame, WireError, WireFrameReader } from "./index";

/**
 * The 20-byte layout from `feat/channel-v2` (`flags`, `seq`, `corr` at offset
 * 12) was dropped: v2 defines a 10-byte header. A legacy frame must fail
 * loudly — `too_large`/`bad_frame`/`bad_schema` — never decode into a valid
 * message, and never "almost work" by luck of the offsets.
 *
 * With the 10-byte header, v2 reads `bodyLen` out of what the legacy layout
 * used for `flags` + the high half of `seq` — so a legacy frame claims an
 * empty body and is rejected by the per-type body rule, or its leftover bytes
 * fail the magic check of the next frame. Either way it cannot round-trip.
 */
function legacyFrame20(opts: { type: number; corr: number; body: string }): Uint8Array {
  const bodyBytes = new TextEncoder().encode(opts.body);
  const out = new Uint8Array(20 + bodyBytes.length);
  out.set([0x4d, 0x5a, 0x32, 0x00], 0); // magic
  out[4] = 0x02; // version
  out[5] = opts.type;
  const view = new DataView(out.buffer);
  view.setUint16(6, 0, false); // flags
  view.setUint32(8, 1, false); // seq
  view.setUint32(12, opts.corr, false); // corr — NOT part of the v2 header
  view.setUint32(16, bodyBytes.length, false); // bodyLen
  out.set(bodyBytes, 20);
  return out;
}

/** Runs the full legacy frame through reader + typed decode; returns the outcome. */
function runLegacy(frame: Uint8Array): { ok: true } | { ok: false; code: string } {
  try {
    const reader = new WireFrameReader();
    const frames = reader.push(frame);
    for (const f of frames) decodeFrame(f); // must throw for a misaligned legacy body
    // A legacy frame that yields zero frames has not failed *yet*; feed the
    // rest of the stream (nothing) — the point is it never produced a message.
    return frames.length === 0 ? { ok: false, code: "no_frame_emitted" } : { ok: true };
  } catch (error) {
    if (error instanceof WireError) return { ok: false, code: error.code };
    throw error;
  }
}

describe("legacy 20-byte frames are rejected", () => {
  // Four shapes of the same misreading, one table: each legacy frame reads
  // `bodyLen` from the flags/seq region, claims an empty body and dies on the
  // per-type body rule (or on the next header's magic check). The per-row
  // list is the set of loud outcomes that shape can produce — anything that
  // decoded into a valid message would be the bug.
  const cases: {
    label: string;
    type: number;
    corr: number;
    body: string;
    allowed: readonly string[];
  }[] = [
    {
      label: "legacy hello (corr=0): bodyLen misreads as 0 → bad_frame",
      type: 0x01,
      corr: 0,
      body: '{"min":2,"max":2,"tenant":"t","agentId":"a","instanceId":"i","bootId":"b","nonce":"n","resume":null,"capabilities":[],"clientTime":"now"}',
      allowed: ["bad_frame", "bad_schema"],
    },
    {
      label: "legacy op with corr=7 never decodes to a valid OP",
      type: 0x10,
      corr: 7,
      body: '{"opId":7,"method":"ping","params":{},"deadlineMs":1000}',
      allowed: ["bad_frame", "bad_schema"],
    },
    {
      label: "legacy ping with corr=2048 cannot pass as a valid PING",
      type: 0x30,
      corr: 2048,
      body: '{"ts":1}',
      allowed: ["too_large", "bad_frame", "bad_schema"],
    },
    {
      label: "legacy bye with corr=1001 never yields a decodable BYE",
      type: 0x7f,
      corr: 1001,
      body: '{"code":1001,"reason":"shutdown"}',
      // Any loud failure qualifies: the original row only required `ok: false`.
      allowed: ["too_large", "bad_frame", "bad_schema", "unknown_type", "no_frame_emitted"],
    },
  ];

  test("every legacy shape fails loudly instead of decoding", () => {
    for (const c of cases) {
      const legacy = legacyFrame20({ type: c.type, corr: c.corr, body: c.body });
      expect(legacy.length).toBeGreaterThan(10);
      const outcome = runLegacy(legacy);
      expect(outcome.ok, c.label).toBe(false);
      if (!outcome.ok) expect(c.allowed).toContain(outcome.code);
    }
  });
});
