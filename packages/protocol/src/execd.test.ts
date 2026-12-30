import { describe, expect, test } from "bun:test";
import {
  compareSemVer,
  DEFAULT_EXECD_JTI_DB_PATH,
  DEFAULT_EXECD_SOCKET_GROUP,
  DEFAULT_EXECD_SOCKET_PATH,
  DEFAULT_EXECD_VERSION_ALLOWED,
  EXECD_ERROR_CODES,
  EXECD_MAX_GRANT_ENVELOPE_BYTES,
  EXECD_VERSION_RANGE_RE,
  EXECD_VERSION_RE,
  ExecdProtocolError,
  encodeExecdError,
  encodeExecdOk,
  encodeExecdRequest,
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
import { DEFAULT_EXECD_STATE_DIR } from "./host-state";

/** Runs the parser on one frame and returns the thrown error, asserting its type. */
function catchParse(line: string): ExecdProtocolError {
  let caught: unknown;
  try {
    parseExecdRequest(line);
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(ExecdProtocolError);
  return caught as ExecdProtocolError;
}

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
      const error = catchParse(line);
      expect(error.code).toBe("bad_request");
      expect(error.id).toBeNull();
    }
  });

  test("echoes the id when only the op or params are wrong", () => {
    for (const line of [
      '{"id":3,"op":"nope"}',
      '{"id":3,"op":"probe","params":[]}',
      '{"id":3,"op":"probe","params":null}',
    ]) {
      expect(catchParse(line).id).toBe(3);
    }
  });

  test("rejects ids that are not non-negative safe integers", () => {
    for (const id of [-1, 1.5, "1", null, undefined]) {
      catchParse(JSON.stringify({ id, op: "probe", params: {} }));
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
    expect(parseSemVer("2.1.0")).toEqual({ major: "2", minor: "1", patch: "0", prerelease: [] });
    expect(parseSemVer("v2.0.0")).toEqual({ major: "2", minor: "0", patch: "0", prerelease: [] });
    expect(parseSemVer("2.1.0-rc.1")).toEqual({
      major: "2",
      minor: "1",
      patch: "0",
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

  test("0.10.4 T8: components above MAX_SAFE_INTEGER compare without precision loss", () => {
    // Regression: Number() rounded both sides to the same double and the
    // comparator called distinct huge versions equal (or misordered them).
    const huge = "9007199254740993"; // MAX_SAFE_INTEGER + 2
    const huger = "9007199254740994";
    expect(compareSemVer(`${huge}.0.0`, `${huger}.0.0`)).toBeLessThan(0);
    expect(compareSemVer(`${huger}.0.0`, `${huge}.0.0`)).toBeGreaterThan(0);
    expect(compareSemVer(`${huge}.0.0`, `${huge}.0.0`)).toBe(0);
    expect(compareSemVer("1.0.0", `${huge}.0.0`)).toBeLessThan(0);
    // A 20-digit component still orders exactly.
    expect(compareSemVer("99999999999999999999.0.0", "100000000000000000000.0.0")).toBeLessThan(0);
    // Numeric pre-release identifiers above MAX_SAFE_INTEGER too.
    expect(compareSemVer(`1.0.0-${huge}`, `1.0.0-${huger}`)).toBeLessThan(0);
    // parseSemVer keeps the digits exactly.
    expect(parseSemVer(`${huge}.0.0`)?.major).toBe(huge);
    // Range checks stay exact as well.
    expect(execdVersionSatisfies(`${huger}.0.0`, `^${huge}.0.0`)).toBe(false);
    expect(execdVersionSatisfies(`${huge}.0.0`, `^${huge}.0.0`)).toBe(true);
  });

  test("0.10.4 review: numerically-equal prerelease identifiers keep comparing", () => {
    // Regression: the both-numeric branch returned compareNumericStrings'
    // result directly, so "01" vs "1" (equal after leading-zero stripping)
    // returned 0 early and short-circuited the remaining identifiers.
    expect(compareSemVer("1.0.0-01.a", "1.0.0-1.b")).toBeLessThan(0);
    expect(compareSemVer("1.0.0-1.b", "1.0.0-01.a")).toBeGreaterThan(0);
    expect(compareSemVer("1.0.0-01.a", "1.0.0-1.a")).toBe(0);
    // Identifiers that differ only by leading zeros compare equal.
    expect(compareSemVer("1.0.0-01", "1.0.0-1")).toBe(0);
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
      min: { major: "2", minor: "1", patch: "0", prerelease: [] },
    });
    expect(parseExecdVersionRange("^v2.1.0")).toEqual({
      kind: "caret",
      min: { major: "2", minor: "1", patch: "0", prerelease: [] },
    });
    expect(parseExecdVersionRange("2.0.0")).toEqual({
      kind: "exact",
      version: { major: "2", minor: "0", patch: "0", prerelease: [] },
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

/**
 * Asserts one result guard accepts every well-formed value and rejects every
 * malformed shape, so the three guards below stay in lockstep.
 */
function checkGuard(
  guard: (value: unknown) => boolean,
  accept: unknown[],
  reject: unknown[],
): void {
  for (const value of accept) expect(guard(value)).toBe(true);
  for (const value of reject) expect(guard(value)).toBe(false);
}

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

  test("isExecdProbeResult accepts a well-formed result and rejects wrong shapes", () => {
    checkGuard(
      isExecdProbeResult,
      [PROBE_RESULT],
      [
        null,
        { ...PROBE_RESULT, available: false },
        { ...PROBE_RESULT, version: 1 },
        { ...PROBE_RESULT, callerUid: "1000" },
        { ...PROBE_RESULT, pinnedGrantKids: ["kid1", 2] },
      ],
    );
  });

  test("isExecdPrepareResult accepts a well-formed result and rejects wrong shapes", () => {
    checkGuard(
      isExecdPrepareResult,
      [PREPARE_RESULT],
      [
        null,
        { ...PREPARE_RESULT, argv: ["systemctl", 1] },
        { ...PREPARE_RESULT, maxTimeoutMs: "30000" },
        { ...PREPARE_RESULT, maxOutputBytes: null },
      ],
    );
  });

  test("isExecdExecResult accepts well-formed results and rejects wrong shapes", () => {
    checkGuard(
      isExecdExecResult,
      [EXEC_RESULT, { ...EXEC_RESULT, exitCode: null, signal: "SIGTERM" }],
      [
        null,
        { ...EXEC_RESULT, jti: 7 },
        { ...EXEC_RESULT, durationMs: Number.NaN },
        { ...EXEC_RESULT, stdoutTruncated: "no" },
        { ...EXEC_RESULT, outputSha256: null },
      ],
    );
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

describe("shared execd install constants (SSOT-12)", () => {
  test("the socket group and replay-ledger path have one owner", () => {
    expect(DEFAULT_EXECD_SOCKET_GROUP).toBe("muzzle-sudo");
    expect(DEFAULT_EXECD_JTI_DB_PATH).toBe("/var/lib/muzzle-execd/jti.db");
    // Derived from the shared state directory, not a re-typed literal.
    expect(DEFAULT_EXECD_JTI_DB_PATH).toBe(`${DEFAULT_EXECD_STATE_DIR}/jti.db`);
  });
});

describe("encodeExecdRequest — the shared NDJSON request framing (0.10.14 T44)", () => {
  test("round-trips through parseExecdRequest", () => {
    const line = encodeExecdRequest(7, "prepare", { command: "/bin/echo", args: ["hi"] });
    expect(parseExecdRequest(line)).toEqual({
      id: 7,
      op: "prepare",
      params: { command: "/bin/echo", args: ["hi"] },
    });
  });

  test("is exactly one NDJSON line: no raw newline inside, one trailing newline", () => {
    const line = encodeExecdRequest(1, "probe", {});
    expect(line.endsWith("\n")).toBe(true);
    expect(line.slice(0, -1)).not.toContain("\n");
    expect(line.split("\n")).toHaveLength(2);
    // Params carrying newlines stay inside the JSON string, never raw bytes.
    const embedded = encodeExecdRequest(2, "exec", { grant: "line1\nline2" });
    expect(embedded.split("\n")).toHaveLength(2);
    expect(parseExecdRequest(embedded).params).toEqual({ grant: "line1\nline2" });
  });

  test("matches the byte shape the three clients used to hand-roll", () => {
    expect(encodeExecdRequest(3, "cancel", { id: 9 })).toBe(
      `${JSON.stringify({ id: 3, op: "cancel", params: { id: 9 } })}\n`,
    );
  });
});
