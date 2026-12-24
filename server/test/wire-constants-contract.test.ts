import { describe, expect, test } from "bun:test";
import { MAX_INT31, MAX_OP_ID as PROTOCOL_MAX_OP_ID } from "@muzzle/protocol/vocabulary";
import { MAX_U32, OP_FRAME_MAX_BYTES, MAX_OP_ID as WIRE_MAX_OP_ID } from "@muzzle/wire";

/**
 * Cross-package constant contract (SSOT F20): `@muzzle/wire` must stay
 * dependency-free (the kernel layer), so it cannot import the protocol
 * vocabulary — instead this test pins the two owners of the shared values to
 * the same number, so a change on either side fails loudly here.
 */
describe("wire/protocol constant contract", () => {
  test("MAX_OP_ID is the same 2^31-1 window in both owners", () => {
    expect(PROTOCOL_MAX_OP_ID).toBe(MAX_INT31);
    expect(WIRE_MAX_OP_ID).toBe(PROTOCOL_MAX_OP_ID);
    expect(WIRE_MAX_OP_ID).toBe(0x7fffffff);
  });

  test("the op frame cap is the wire owner's value the Hub config defaults to", () => {
    // server/src/core/config.ts defaults MUZZLE_OPS_FRAME_BYTES to
    // OP_FRAME_MAX_BYTES and the welcome clamps maxBody to it; the exclave
    // client's fallback limit (clients/basic/src/channel/limits.ts) reads the
    // same constant.
    expect(OP_FRAME_MAX_BYTES).toBe(128 * 1024);
    expect(MAX_U32).toBe(0xffffffff);
  });
});
