import { describe, expect, test } from "bun:test";
import {
  compareSemVer,
  DEFAULT_EXECD_SOCKET_PATH,
  DEFAULT_EXECD_VERSION_ALLOWED,
  EXECD_ERROR_CODES,
  EXECD_MAX_GRANT_ENVELOPE_BYTES,
  EXECD_VERSION_RANGE_RE,
  EXECD_VERSION_RE,
  ExecdProtocolError,
  encodeExecdError,
  encodeExecdOk,
  execdVersionSatisfies,
  isExecdErrorPayload,
  isExecdExecResult,
  isExecdPrepareResult,
  isExecdProbeResult,
  isRetryableExecdError,
  parseExecdRequest,
  parseExecdVersionRange,
  parseSemVer,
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
    expect(JSON.parse(encodeExecdError(null, "protocol_mismatch", "no"))).toEqual({
      id: 0,
      ok: false,
      code: "protocol_mismatch",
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
    expect(EXECD_MAX_GRANT_ENVELOPE_BYTES).toBe(16 * 1024);
    expect(DEFAULT_EXECD_SOCKET_PATH).toBe("/run/muzzle/exec.sock");
  });
});

describe("execd SemVer and version ranges", () => {
  test("parseSemVer accepts bare and v-prefixed SemVer, rejects the rest", () => {
    expect(parseSemVer("2.1.0")).toEqual({ major: 2, minor: 1, patch: 0, prerelease: [] });
    expect(parseSemVer("v2.0.0")).toEqual({ major: 2, minor: 0, patch: 0, prerelease: [] });
    expect(parseSemVer("2.1.0-rc.1")).toEqual({
      major: 2,
      minor: 1,
      patch: 0,
      prerelease: ["rc", "1"],
    });
    expect(parseSemVer("2.1.0+build.5")?.prerelease).toEqual([]);
    expect(parseSemVer("2.1")).toBeNull();
    expect(parseSemVer("nightly")).toBeNull();
    expect(parseSemVer("02.1.0")).toBeNull();
  });

  test("compareSemVer orders by SemVer precedence and rejects non-SemVer", () => {
    expect(compareSemVer("2.0.0", "2.1.0")).toBeLessThan(0);
    expect(compareSemVer("2.1.0", "2.0.0")).toBeGreaterThan(0);
    expect(compareSemVer("2.1.0", "v2.1.0")).toBe(0);
    expect(compareSemVer("2.1.0-rc.1", "2.1.0")).toBeLessThan(0);
    expect(compareSemVer("2.1.0", "2.1.0-rc.1")).toBeGreaterThan(0);
    expect(compareSemVer("2.1.0+build.1", "2.1.0")).toBe(0);
    expect(compareSemVer("nightly", "2.1.0")).toBeNull();
  });

  test("the range syntax is '*', '^X.Y.Z' or an exact SemVer", () => {
    expect(EXECD_VERSION_RE.test("2.1.0")).toBe(true);
    expect(EXECD_VERSION_RANGE_RE.test("*")).toBe(true);
    expect(EXECD_VERSION_RANGE_RE.test("^2.1.0")).toBe(true);
    expect(EXECD_VERSION_RANGE_RE.test("^v2.1.0")).toBe(true);
    expect(EXECD_VERSION_RANGE_RE.test("2.1.0")).toBe(true);
    expect(EXECD_VERSION_RANGE_RE.test("v2.1.0")).toBe(true);
    expect(EXECD_VERSION_RANGE_RE.test("~2.1.0")).toBe(false);
    expect(EXECD_VERSION_RANGE_RE.test("2.1")).toBe(false);
    expect(EXECD_VERSION_RANGE_RE.test("")).toBe(false);
    expect(DEFAULT_EXECD_VERSION_ALLOWED).toBe("*");
  });

  test("parseExecdVersionRange classifies any / caret / exact", () => {
    expect(parseExecdVersionRange("*")).toEqual({ kind: "any" });
    expect(parseExecdVersionRange("^2.1.0")).toEqual({
      kind: "caret",
      min: { major: 2, minor: 1, patch: 0, prerelease: [] },
    });
    expect(parseExecdVersionRange("^v2.1.0")).toEqual({
      kind: "caret",
      min: { major: 2, minor: 1, patch: 0, prerelease: [] },
    });
    expect(parseExecdVersionRange("2.0.0")).toEqual({
      kind: "exact",
      version: { major: 2, minor: 0, patch: 0, prerelease: [] },
    });
    expect(parseExecdVersionRange("garbage")).toBeNull();
  });

  test("execdVersionSatisfies: '*' blocks nothing, caret keeps the major, exact is exact", () => {
    // The installed 2.0.0 is naturally older than the 2.1.0 release.
    expect(compareSemVer("2.0.0", "2.1.0")).toBeLessThan(0);
    expect(execdVersionSatisfies("2.0.0", "*")).toBe(true);
    expect(execdVersionSatisfies("nightly", "*")).toBe(true);
    expect(execdVersionSatisfies("2.0.0", "^2.1.0")).toBe(false);
    expect(execdVersionSatisfies("2.1.0", "^2.1.0")).toBe(true);
    expect(execdVersionSatisfies("2.1.0", "^v2.1.0")).toBe(true);
    expect(execdVersionSatisfies("2.9.9", "^2.1.0")).toBe(true);
    expect(execdVersionSatisfies("3.0.0", "^2.1.0")).toBe(false);
    expect(execdVersionSatisfies("2.1.0-rc.1", "^2.1.0")).toBe(false);
    expect(execdVersionSatisfies("2.1.0", "2.1.0")).toBe(true);
    expect(execdVersionSatisfies("2.0.0", "2.1.0")).toBe(false);
    expect(execdVersionSatisfies("nightly", "^2.1.0")).toBe(false);
    expect(execdVersionSatisfies("2.1.0", "garbage")).toBe(false);
  });
});

describe("result guards", () => {
  const PROBE_RESULT = {
    available: true,
    version: "2.0.0",
    os: "linux",
    arch: "x86_64",
    hostId: "host_1",
    pinnedGrantKids: ["kid1"],
    callerUid: 1000,
  };

  test("isExecdProbeResult accepts a well-formed probe result", () => {
    expect(isExecdProbeResult(PROBE_RESULT)).toBe(true);
  });

  test("isExecdProbeResult rejects wrong shapes", () => {
    expect(isExecdProbeResult(null)).toBe(false);
    expect(isExecdProbeResult({ ...PROBE_RESULT, available: false })).toBe(false);
    expect(isExecdProbeResult({ ...PROBE_RESULT, version: 1 })).toBe(false);
    expect(isExecdProbeResult({ ...PROBE_RESULT, callerUid: "1000" })).toBe(false);
    expect(isExecdProbeResult({ ...PROBE_RESULT, pinnedGrantKids: ["kid1", 2] })).toBe(false);
  });

  const PREPARE_RESULT = {
    hostId: "host_1",
    callerUid: 1000,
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
    const frame = JSON.parse(
      encodeExecdError(2, "protocol_mismatch", "v1 agent", { have: "1.0.0" }),
    );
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
      isExecdErrorPayload({ ok: false, code: "policy_denied", message: "x", retryable: false }),
    ).toBe(false);
    expect(
      isExecdErrorPayload({ ok: false, code: "protocol_mismatch", message: 1, retryable: false }),
    ).toBe(false);
    expect(
      isExecdErrorPayload({ ok: false, code: "protocol_mismatch", message: "x", retryable: "no" }),
    ).toBe(false);
    expect(
      isExecdErrorPayload({
        ok: false,
        code: "protocol_mismatch",
        message: "x",
        retryable: true,
        details: 5,
      }),
    ).toBe(false);
  });
});
