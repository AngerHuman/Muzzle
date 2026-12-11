import { describe, expect, test } from "bun:test";
import * as protocol from "./index";

describe("@muzzle/protocol barrel", () => {
  test("re-exports the x509 helpers", () => {
    expect(typeof protocol.createSelfSignedEd25519Cert).toBe("function");
    expect(typeof protocol.tlsSigalgsForCerts).toBe("function");
    expect(typeof protocol.TLS_SIGALGS_WITH_MLDSA).toBe("string");
  });

  test("re-exports the vocabulary", () => {
    expect(Array.isArray(protocol.FIELD_MARKERS)).toBe(true);
    expect(protocol.OP_STATUSES).toContain("ok");
  });

  test("the v1 frame module is gone: the exclave channel is v2 now", () => {
    expect("encodeFrame" in protocol).toBe(false);
    expect("FrameParser" in protocol).toBe(false);
    expect("FRAME_WELCOME" in protocol).toBe(false);
    expect("WIRE_FRAME_CAP" in protocol).toBe(false);
  });
});
