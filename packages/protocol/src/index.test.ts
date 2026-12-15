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
    // The inject env-name policy is one shared source of truth: the Hub and the
    // exclave both read it from here.
    expect(typeof protocol.isAllowedInjectEnvVar).toBe("function");
    expect(typeof protocol.isDeniedInjectEnvVar).toBe("function");
    expect(protocol.ENV_VAR_RE.test("TOKEN")).toBe(true);
  });

  test("re-exports the sudo contract", () => {
    expect(typeof protocol.isValidPosture).toBe("function");
    expect(typeof protocol.canPostureElevate).toBe("function");
    expect(typeof protocol.isExclaveSudoState).toBe("function");
    expect(typeof protocol.isSudoRequestRecord).toBe("function");
    expect(protocol.SUDO_REQUEST_LIMITS.maxGrantTtlSec).toBe(60);
    expect(protocol.OPS_METHOD_NAMES).toContain("sudo.request");
  });

  test("the v1 frame module is gone: the exclave channel is v2 now", () => {
    expect("encodeFrame" in protocol).toBe(false);
    expect("FrameParser" in protocol).toBe(false);
    expect("FRAME_WELCOME" in protocol).toBe(false);
    expect("WIRE_FRAME_CAP" in protocol).toBe(false);
  });
});
