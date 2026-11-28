import { describe, expect, test } from "bun:test";
import * as protocol from "./index";

describe("@muzzle/protocol barrel", () => {
  test("re-exports the frame and x509 helpers", () => {
    expect(typeof protocol.encodeFrame).toBe("function");
    expect(typeof protocol.FrameParser).toBe("function");
    expect(typeof protocol.createSelfSignedEd25519Cert).toBe("function");
    expect(protocol.FRAME_WELCOME).toBe(0x01);
  });
});
