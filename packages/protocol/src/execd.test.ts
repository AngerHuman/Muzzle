import { describe, expect, test } from "bun:test";
import {
  DEFAULT_EXECD_SOCKET_PATH,
  EXECD_ERROR_CODES,
  EXECD_MAX_GRANT_ENVELOPE_BYTES,
  EXECD_PROTOCOL_VERSION,
  ExecdProtocolError,
  encodeExecdError,
  encodeExecdOk,
  isExecdErrorPayload,
  isExecdExecResult,
  isExecdPrepareResult,
  isExecdProbeResult,
  isRetryableExecdError,
  parseExecdRequest,
} from "./execd";

describe("parseExecdRequest", () => {
  test("parses every op with an object params payload", () => {
    for (const op of ["probe", "prepare", "exec", "cancel"] as const) {
      expect(parseExecdRequest(JSON.stringify({ id: 7, op, params: {} }))).toEqual({
        id: 7,
        op,
        params: {},
      });
    }
  });

  test("defaults missing params to an empty object", () => {
    expect(parseExecdRequest('{"id":1,"op":"probe"}')).toEqual({
      id: 1,
      op: "probe",
      params: {},
    });
  });

  test("rejects invalid JSON and non-object frames without an id", () => {
    for (const line of ["{", "null", "[]", '"x"', "42"]) {
      let caught: unknown;
      try {
        parseExecdRequest(line);
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(ExecdProtocolError);
      expect((caught as ExecdProtocolError).code).toBe("bad_request");
      expect((caught as ExecdProtocolError).id).toBeNull();
    }
  });

  test("echoes the id when only the op or params are wrong", () => {
    for (const line of [
      '{"id":3,"op":"nope"}',
      '{"id":3,"op":"probe","params":[]}',
      '{"id":3,"op":"probe","params":null}',
    ]) {
      let caught: unknown;
      try {
        parseExecdRequest(line);
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(ExecdProtocolError);
      expect((caught as ExecdProtocolError).id).toBe(3);
    }
  });

  test("rejects ids that are not non-negative safe integers", () => {
    for (const id of [-1, 1.5, "1", null, undefined]) {
      let caught: unknown;
      try {
        parseExecdRequest(JSON.stringify({ id, op: "probe", params: {} }));
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(ExecdProtocolError);
    }
  });
});

describe("frame encoders", () => {
  test("ok frames are one compact NDJSON line", () => {
    const line = encodeExecdOk(1, { ok: true });
    expect(line).toBe('{"id":1,"ok":true,"result":{"ok":true}}\n');
    expect(line.trimEnd().includes("\n")).toBe(false);
  });

  test("error frames carry a retryable flag from the code", () => {
    expect(JSON.parse(encodeExecdError(2, "executor_busy", "busy"))).toEqual({
      id: 2,
      ok: false,
      code: "executor_busy",
      message: "busy",
      retryable: true,
    });
    expect(JSON.parse(encodeExecdError(null, "policy_denied", "no"))).toEqual({
      id: 0,
      ok: false,
      code: "policy_denied",
      message: "no",
      retryable: false,
    });
  });

  test("details are omitted unless provided", () => {
    expect(JSON.parse(encodeExecdError(3, "bad_request", "x")).details).toBeUndefined();
    expect(JSON.parse(encodeExecdError(3, "bad_request", "x", { reason: "id" })).details).toEqual({
      reason: "id",
    });
  });
});

describe("error vocabulary", () => {
  test("only executor_busy is retryable", () => {
    const retryable = EXECD_ERROR_CODES.filter(isRetryableExecdError);
    expect(retryable).toEqual(["executor_busy"]);
  });

  test("caps are the documented ones", () => {
    expect(EXECD_PROTOCOL_VERSION).toBe("1.0.0");
    expect(EXECD_MAX_GRANT_ENVELOPE_BYTES).toBe(16 * 1024);
    expect(DEFAULT_EXECD_SOCKET_PATH).toBe("/run/muzzle/exec.sock");
  });
});

describe("result guards", () => {
  const PROBE_RESULT = {
    available: true,
    version: "1.0.0",
    os: "linux",
    arch: "x86_64",
    hostId: "host_1",
    policyHash: "a".repeat(64),
    pinnedGrantKids: ["kid1"],
    callerUid: 1000,
    profiles: ["systemctl-app"],
  };

  test("isExecdProbeResult accepts a well-formed probe result", () => {
    expect(isExecdProbeResult(PROBE_RESULT)).toBe(true);
    expect(isExecdProbeResult({ ...PROBE_RESULT, policyHash: null })).toBe(true);
  });

  test("isExecdProbeResult rejects wrong shapes", () => {
    expect(isExecdProbeResult(null)).toBe(false);
    expect(isExecdProbeResult({ ...PROBE_RESULT, available: false })).toBe(false);
    expect(isExecdProbeResult({ ...PROBE_RESULT, version: 1 })).toBe(false);
    expect(isExecdProbeResult({ ...PROBE_RESULT, callerUid: "1000" })).toBe(false);
    expect(isExecdProbeResult({ ...PROBE_RESULT, pinnedGrantKids: ["kid1", 2] })).toBe(false);
    expect(isExecdProbeResult({ ...PROBE_RESULT, profiles: {} })).toBe(false);
  });

  const PREPARE_RESULT = {
    hostId: "host_1",
    callerUid: 1000,
    profile: "systemctl-app",
    command: "systemctl",
    execPath: "/usr/bin/systemctl",
    binarySha256: "b".repeat(64),
    argv: ["systemctl", "restart", "my-app.service"],
    cwd: "/",
    maxTimeoutMs: 30_000,
    maxOutputBytes: 262_144,
  };

  test("isExecdPrepareResult accepts a well-formed prepare result", () => {
    expect(isExecdPrepareResult(PREPARE_RESULT)).toBe(true);
  });

  test("isExecdPrepareResult rejects wrong shapes", () => {
    expect(isExecdPrepareResult(null)).toBe(false);
    expect(isExecdPrepareResult({ ...PREPARE_RESULT, argv: ["systemctl", 1] })).toBe(false);
    expect(isExecdPrepareResult({ ...PREPARE_RESULT, maxTimeoutMs: "30000" })).toBe(false);
    expect(isExecdPrepareResult({ ...PREPARE_RESULT, maxOutputBytes: null })).toBe(false);
  });

  const EXEC_RESULT = {
    jti: "jti_1",
    requestId: "sr_1",
    exitCode: 0,
    signal: null,
    durationMs: 42,
    stdout: "ok\n",
    stderr: "",
    stdoutBytes: 3,
    stderrBytes: 0,
    stdoutTruncated: false,
    stderrTruncated: false,
    outputSha256: "cd".repeat(32),
  };

  test("isExecdExecResult accepts a well-formed exec result", () => {
    expect(isExecdExecResult(EXEC_RESULT)).toBe(true);
    expect(isExecdExecResult({ ...EXEC_RESULT, exitCode: null, signal: "SIGTERM" })).toBe(true);
  });

  test("isExecdExecResult rejects wrong shapes", () => {
    expect(isExecdExecResult(null)).toBe(false);
    expect(isExecdExecResult({ ...EXEC_RESULT, jti: 7 })).toBe(false);
    expect(isExecdExecResult({ ...EXEC_RESULT, durationMs: Number.NaN })).toBe(false);
    expect(isExecdExecResult({ ...EXEC_RESULT, stdoutTruncated: "no" })).toBe(false);
    expect(isExecdExecResult({ ...EXEC_RESULT, outputSha256: null })).toBe(false);
  });

  test("isExecdErrorPayload accepts an error frame and rejects ok/malformed frames", () => {
    const frame = JSON.parse(encodeExecdError(2, "policy_denied", "denied", { scope: "bins" }));
    expect(isExecdErrorPayload(frame)).toBe(true);
    expect(isExecdErrorPayload(JSON.parse(encodeExecdError(2, "executor_busy", "busy")))).toBe(
      true,
    );
    // The `ok: true` frame is not an error payload.
    expect(isExecdErrorPayload(JSON.parse(encodeExecdOk(2, {})))).toBe(false);
    expect(isExecdErrorPayload(null)).toBe(false);
    expect(
      isExecdErrorPayload({ ok: false, code: "not_a_code", message: "x", retryable: false }),
    ).toBe(false);
    expect(
      isExecdErrorPayload({ ok: false, code: "policy_denied", message: 1, retryable: false }),
    ).toBe(false);
    expect(
      isExecdErrorPayload({ ok: false, code: "policy_denied", message: "x", retryable: "no" }),
    ).toBe(false);
    expect(
      isExecdErrorPayload({
        ok: false,
        code: "policy_denied",
        message: "x",
        retryable: true,
        details: 5,
      }),
    ).toBe(false);
  });
});
