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

  test("re-exports the sudo contract", () => {
    expect(typeof protocol.isValidPosture).toBe("function");
    expect(typeof protocol.canPostureElevate).toBe("function");
    expect(typeof protocol.isExclaveSudoState).toBe("function");
    expect(typeof protocol.isSudoRequestRecord).toBe("function");
    expect(protocol.SUDO_REQUEST_LIMITS.maxGrantTtlSec).toBe(60);
    expect(protocol.OPS_METHOD_NAMES).toContain("sudo.request");
  });

  test("re-exports the operations contract", () => {
    expect(typeof protocol.computeOperationRequestHash).toBe("function");
    expect(typeof protocol.isOperationSnapshot).toBe("function");
    expect(protocol.OPERATIONS_CAPABILITY).toBe("operations.v1");
    expect(protocol.OPS_METHOD_NAMES).toContain("operations.get");
    expect(protocol.OPS_METHOD_NAMES).toContain("operations.wait");
    expect(protocol.OPS_METHOD_NAMES).toContain("operations.claim");
    expect(protocol.OPS_METHOD_NAMES).toContain("operations.cancel");
    expect(protocol.OPERATION_LIMITS.maxActivePerExclave).toBe(10);
  });

  test("the legacy frame module is gone: the exclave channel uses the tunnel wire", () => {
    expect("encodeFrame" in protocol).toBe(false);
    expect("FrameParser" in protocol).toBe(false);
    expect("FRAME_WELCOME" in protocol).toBe(false);
    expect("WIRE_FRAME_CAP" in protocol).toBe(false);
  });

  test("re-exports the secrets.list wire contract", () => {
    // Type-level contract (checked by typecheck): the canonical summary shapes
    // compile against the barrel, markers included.
    const summary: protocol.SecretSummary = {
      key: "k",
      modes: { plain: true, inject: false, browser: false },
      type: "login",
      fields: { username: protocol.FIELD_PRESENT, password: protocol.FIELD_EMPTY },
      uris: [{ uri: "https://host.test/path", match: "host" }],
      note: "host annotation",
    };
    const list: protocol.SecretSummaryList = { secrets: [summary], total: 1, truncated: false };
    const marker: protocol.FieldMarker = protocol.FIELD_PRESENT;
    expect(list.secrets[0]?.fields?.username).toBe(marker);
    expect(protocol.FIELD_MARKERS).toContain(protocol.FIELD_EMPTY);
  });
});
