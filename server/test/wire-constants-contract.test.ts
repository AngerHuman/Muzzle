import { describe, expect, test } from "bun:test";
import { MAX_UPDATE_CHUNK_BYTES, type UpdateChunk } from "@muzzle/protocol/update";
import {
  MAX_INT31,
  MAX_OP_ID as PROTOCOL_MAX_OP_ID,
  MAX_TIMER_DELAY_MS as PROTOCOL_MAX_TIMER_DELAY_MS,
} from "@muzzle/protocol/vocabulary";
import {
  encodeWireMessage,
  MAX_OP_ID,
  MAX_TIMER_DELAY_MS,
  MAX_U32,
  OP_REQUEST_MAX_BYTES,
  OP_RESULT_MAX_BYTES,
  OpResult,
} from "@muzzle/wire";

/**
 * Cross-package constant contract (SSOT F20): `@muzzle/wire` must stay
 * dependency-free (the kernel layer), so it cannot import the protocol
 * vocabulary — instead this test pins the two owners of the shared values to
 * the same number, so a change on either side fails loudly here.
 *
 * These are intentional NUMERIC anchors: the wire caps are the contract every
 * layer (Hub config, welcome, navigator budget, client fallback, docs) is
 * pinned against, so the exact byte values are asserted here rather than
 * imported. Behavioral tests elsewhere import the constants instead of
 * duplicating the magic numbers.
 */
describe("wire/protocol constant contract", () => {
  test("MAX_OP_ID is the same 2^31-1 window in both owners", () => {
    expect(PROTOCOL_MAX_OP_ID).toBe(MAX_INT31);
    expect(MAX_OP_ID).toBe(PROTOCOL_MAX_OP_ID);
    expect(MAX_OP_ID).toBe(0x7fffffff);
  });

  test("MAX_TIMER_DELAY_MS is the same 2^31-1 setTimeout cap in both owners (DRY-18)", () => {
    // Every re-arm/backoff loop (tunnel exclave, navigator sessions and
    // session pool, exclave egress manager) bounds its delay by this
    // constant instead of mirroring the literal.
    expect(PROTOCOL_MAX_TIMER_DELAY_MS).toBe(MAX_INT31);
    expect(MAX_TIMER_DELAY_MS).toBe(PROTOCOL_MAX_TIMER_DELAY_MS);
    expect(MAX_TIMER_DELAY_MS).toBe(0x7fffffff);
  });

  test("the Op request cap is 128 KiB and the OpResult result cap is 256 KiB", () => {
    // server/src/core/config.ts defaults MUZZLE_OPS_FRAME_BYTES to the result
    // cap and clamps per direction (core/ops.ts clampOpRequestBytes /
    // clampOpResultBytes); the welcome advertises the request clamp; the
    // exclave client's fallback limit (clients/basic/src/channel/limits.ts)
    // reads the same request constant.
    expect(OP_REQUEST_MAX_BYTES).toBe(131_072);
    expect(OP_RESULT_MAX_BYTES).toBe(262_144);
    expect(MAX_U32).toBe(0xffffffff);
  });

  test("a maximal update chunk (base64 + wrapper) fits the OpResult cap", () => {
    // update.fetch answers one OpResult carrying an UpdateChunk whose
    // dataBase64 encodes up to MAX_UPDATE_CHUNK_BYTES raw bytes. The worst
    // case — a full chunk at the largest offset/eof/size values inside the
    // largest OpResult envelope — must fit OP_RESULT_MAX_BYTES, so a chunk
    // answer can never hard-close the tunnel.
    const dataBase64 = "A".repeat(4 * Math.ceil(MAX_UPDATE_CHUNK_BYTES / 3));
    const chunk: UpdateChunk = {
      offset: 0x7fffffff,
      dataBase64,
      eof: true,
      sizeBytes: 0x7fffffff,
    };
    const message = OpResult.build({
      opId: MAX_OP_ID,
      result: chunk,
      durationMs: 9_999_999_999,
    });
    // Encoding must not throw: the body fits the codec cap.
    encodeWireMessage(message);
    const body = JSON.stringify({
      opId: MAX_OP_ID,
      result: chunk,
      durationMs: 9_999_999_999,
    });
    expect(Buffer.byteLength(body, "utf8")).toBeLessThanOrEqual(OP_RESULT_MAX_BYTES);
  });
});
