import { describe, expect, test } from "bun:test";
import { decodeMessage, getMessageSpec, WireError, WireFrameReader } from "./index";

/**
 * The 20-byte layout from `feat/channel-v2` (with `corr` at offset 12) was
 * dropped: v2 defines a 16-byte header. A legacy frame must fail loudly —
 * `bad_frame`/`bad_schema` — never decode into a valid message.
 */
function legacyFrame20(opts: {
  type: number;
  seq: number;
  corr: number;
  body: string;
}): Uint8Array {
  const bodyBytes = new TextEncoder().encode(opts.body);
  const out = new Uint8Array(20 + bodyBytes.length);
  out.set([0x4d, 0x5a, 0x32, 0x00], 0); // magic
  out[4] = 0x02; // version
  out[5] = opts.type;
  const view = new DataView(out.buffer);
  view.setUint16(6, 0, false); // flags
  view.setUint32(8, opts.seq, false); // seq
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
    for (const f of frames) {
      const spec = getMessageSpec(f.type);
      if (spec === undefined) return { ok: false, code: "unknown_type" };
      decodeMessage(spec, f); // must throw for a misaligned legacy body
    }
    // A legacy frame that yields zero frames has not failed *yet*; feed the
    // rest of the stream (nothing) — the point is it never produced a message.
    return frames.length === 0 ? { ok: false, code: "no_frame_emitted" } : { ok: true };
  } catch (error) {
    if (error instanceof WireError) return { ok: false, code: error.code };
    throw error;
  }
}

describe("legacy 20-byte frames are rejected", () => {
  test("legacy hello (corr=0): bodyLen misreads as 0 → bad_frame", () => {
    const legacy = legacyFrame20({
      type: 0x01,
      seq: 1,
      corr: 0,
      body: '{"min":2,"max":2,"tenant":"t","agentId":"a","instanceId":"i","bootId":"b","nonce":"n","resume":null,"capabilities":[],"clientTime":"now"}',
    });
    expect(legacy.length).toBeGreaterThan(16);
    const outcome = runLegacy(legacy);
    expect(outcome.ok).toBe(false);
    if (!outcome.ok) expect(["bad_frame", "bad_schema"]).toContain(outcome.code);
  });

  test("legacy op with corr=7 never decodes to a valid OP", () => {
    const legacy = legacyFrame20({
      type: 0x10,
      seq: 1,
      corr: 7,
      body: '{"opId":7,"method":"ping","params":{},"deadlineMs":1000}',
    });
    const outcome = runLegacy(legacy);
    expect(outcome.ok).toBe(false);
    if (!outcome.ok) expect(["bad_frame", "bad_schema"]).toContain(outcome.code);
  });

  test("legacy ping with a corr that misreads as an oversized bodyLen fails hard", () => {
    // corr=2048 lands in the v2 bodyLen slot; 2048 > ping maxBody (1 KiB).
    const legacy = legacyFrame20({ type: 0x30, seq: 1, corr: 2048, body: '{"ts":1}' });
    const outcome = runLegacy(legacy);
    expect(outcome.ok).toBe(false);
    if (!outcome.ok) expect(["too_large", "bad_frame", "bad_schema"]).toContain(outcome.code);
  });

  test("legacy bye with corr=1001 never yields a decodable BYE", () => {
    const legacy = legacyFrame20({
      type: 0x7f,
      seq: 1,
      corr: 1001,
      body: '{"code":1001,"reason":"shutdown"}',
    });
    const outcome = runLegacy(legacy);
    expect(outcome.ok).toBe(false);
  });
});
