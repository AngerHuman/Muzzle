import { describe, expect, test } from "bun:test";
import {
  canPostureElevate,
  type ExclavePosture,
  type ExclaveSudoState,
  isExclaveSudoState,
  isSudoRequestRecord,
  isValidPosture,
  readGrantJti,
  SUDO_REQUEST_LIMITS,
  type SudoGrantEnvelope,
  type SudoRequestRecord,
} from "./sudo";
import { OPS_METHOD_NAMES } from "./vocabulary";

// The helpers take `object` overrides on purpose: the guards below are fed
// deliberately malformed rows, which a `Partial<T>` parameter would reject at
// compile time.

function linuxPosture(overrides: object = {}, os: ExclavePosture["os"] = "linux"): ExclavePosture {
  return {
    os,
    arch: "x64",
    agentUid: 1000,
    executor: {
      available: true,
      version: "2.0.0",
      hostId: "host-0001",
      pinnedGrantKids: ["kid1"],
      callerUid: 1000,
      ...overrides,
    } as ExclavePosture["executor"],
  };
}

function sudoState(overrides: object = {}): ExclaveSudoState {
  return {
    enabled: false,
    policy: "always",
    leaseExpiresAt: null,
    posture: null,
    lastPostureAt: null,
    ...overrides,
  } as ExclaveSudoState;
}

function sudoRecord(overrides: object = {}): SudoRequestRecord {
  return {
    id: "sr_1",
    exclaveId: "ex_1",
    sessionId: null,
    hostId: "host_1",
    callerUid: 1000,
    profile: null,
    command: "systemctl",
    execPath: "/usr/bin/systemctl",
    binarySha256: "b".repeat(64),
    argsCount: 0,
    argsPreview: "",
    args: [],
    cwd: "/srv",
    reason: "restart the unit",
    status: "approved",
    timeoutMs: 60_000,
    jti: "jti_1",
    grantExpiresAt: "2026-12-11T00:01:00.000Z",
    exitCode: null,
    signal: null,
    durationMs: null,
    stdoutBytes: null,
    stderrBytes: null,
    truncated: false,
    outputSha256: null,
    createdAt: "2026-12-11T00:00:00.000Z",
    reportedAt: null,
    ...overrides,
  } as SudoRequestRecord;
}

describe("sudo vocabulary", () => {
  test("the ops catalog advertises the sudo methods (sudo.status retired in 0.10.0 PR 2)", () => {
    expect(OPS_METHOD_NAMES).toContain("sudo.request");
    expect(OPS_METHOD_NAMES).not.toContain("sudo.status");
    expect(OPS_METHOD_NAMES).toContain("sudo.report");
  });

  test("the request limits pin the grant TTL, the output caps and the envelope cap", () => {
    expect(SUDO_REQUEST_LIMITS.minGrantTtlSec).toBe(5);
    expect(SUDO_REQUEST_LIMITS.maxGrantTtlSec).toBe(60);
    expect(SUDO_REQUEST_LIMITS.maxOutputBytes).toBe(1_048_576);
    expect(SUDO_REQUEST_LIMITS.maxGrantEnvelopeBytes).toBe(16 * 1024);
  });
});

describe("readGrantJti", () => {
  function grantWith(payload: unknown): SudoGrantEnvelope {
    return {
      payloadB64: Buffer.from(JSON.stringify(payload), "utf8").toString("base64url"),
      sigB64: "c2ln",
    };
  }

  test("reads the jti out of a valid base64url payload", () => {
    expect(readGrantJti(grantWith({ v: 1, kid: "kid-1", jti: "jti-1" }))).toBe("jti-1");
  });

  test("returns null for a broken payload or a missing, empty or non-string jti", () => {
    const cases: Array<[string, SudoGrantEnvelope]> = [
      ["a non-base64url payload", { payloadB64: "!!!not-base64!!!", sigB64: "c2ln" }],
      [
        "payload bytes that are not JSON",
        {
          payloadB64: Buffer.from("{not json", "utf8").toString("base64url"),
          sigB64: "c2ln",
        },
      ],
      ["a missing jti", grantWith({ v: 1, kid: "kid-1" })],
      ["an empty jti", grantWith({ jti: "" })],
      ["a non-string jti", grantWith({ jti: 42 })],
      ["a non-object payload", grantWith(["jti-1"])],
    ];
    for (const [label, envelope] of cases) {
      expect(readGrantJti(envelope), label).toBeNull();
    }
  });
});

describe("isValidPosture", () => {
  test("accepts a well-formed posture", () => {
    expect(isValidPosture(linuxPosture())).toBe(true);
  });

  test("rejects non-objects, missing shapes and wrongly-typed fields", () => {
    const cases: Array<[string, unknown]> = [
      ["null", null],
      ["a bare string", "linux"],
      ["no executor", { os: "linux", arch: "x64" }],
      ["a null executor", { os: "linux", arch: "x64", executor: null }],
      ["an unknown os", { ...linuxPosture(), os: "freebsd" }],
      ["a non-string arch", { ...linuxPosture(), arch: 42 }],
      ["a non-boolean available", linuxPosture({ available: "yes" })],
      ["a numeric version", linuxPosture({ version: 7 })],
      ["an undefined hostId", linuxPosture({ hostId: undefined })],
      // The pinned identity carries the shared HOST_ID_RE shape: too short,
      // wrong alphabet, or too long all fail closed.
      ["a too-short hostId", linuxPosture({ hostId: "host_1" })],
      ["a wrong-alphabet hostId", linuxPosture({ hostId: "host id!" })],
      ["a too-long hostId", linuxPosture({ hostId: "h".repeat(129) })],
      ["a non-array pinnedGrantKids", linuxPosture({ pinnedGrantKids: "kid1" })],
      ["a non-string pinnedGrantKids entry", linuxPosture({ pinnedGrantKids: [1] })],
      ["a string callerUid", linuxPosture({ callerUid: "1000" })],
      ["a fractional callerUid", linuxPosture({ callerUid: 1.5 })],
      ["a string agentUid", { ...linuxPosture(), agentUid: "1000" }],
      ["a fractional agentUid", { ...linuxPosture(), agentUid: 1.5 }],
      ["an undefined agentUid", { ...linuxPosture(), agentUid: undefined }],
    ];
    for (const [label, posture] of cases) {
      expect(isValidPosture(posture), label).toBe(false);
    }
  });

  test("accepts the nullable executor fields and agentUid as null", () => {
    expect(
      isValidPosture({
        ...linuxPosture({ version: null, hostId: null, callerUid: null }),
        agentUid: null,
      }),
    ).toBe(true);
  });
});

describe("canPostureElevate", () => {
  test("elevates a Linux posture with a fully pinned executor", () => {
    expect(canPostureElevate(linuxPosture())).toBe(true);
  });

  test("refuses every non-elevating posture", () => {
    const cases: Array<[string, ExclavePosture]> = [
      ["darwin", linuxPosture({}, "darwin")],
      ["win32", linuxPosture({}, "win32")],
      ["an unavailable executor", linuxPosture({ available: false })],
      ["an unpinned host identity", linuxPosture({ hostId: null })],
      ["an empty pinned grant kid list", linuxPosture({ pinnedGrantKids: [] })],
      ["a missing caller uid", linuxPosture({ callerUid: null })],
      ["a root caller uid", linuxPosture({ callerUid: 0 })],
    ];
    for (const [label, posture] of cases) {
      expect(canPostureElevate(posture), label).toBe(false);
    }
  });
});

describe("isExclaveSudoState", () => {
  test("accepts a well-formed state, with and without a posture", () => {
    expect(isExclaveSudoState(sudoState())).toBe(true);
    expect(
      isExclaveSudoState(
        sudoState({
          enabled: true,
          posture: linuxPosture(),
          lastPostureAt: "2026-12-11T00:00:00.000Z",
        }),
      ),
    ).toBe(true);
  });

  test("rejects non-objects, a wrong policy, bad timestamps and a malformed posture", () => {
    const cases: Array<[string, unknown]> = [
      ["null", null],
      ["an array", []],
      ["an unknown policy", sudoState({ policy: "instant" })],
      ["a non-boolean enabled", sudoState({ enabled: "yes" })],
      ["a numeric leaseExpiresAt", sudoState({ leaseExpiresAt: 42 })],
      ["a numeric lastPostureAt", sudoState({ lastPostureAt: 42 })],
      ["a malformed nested posture", sudoState({ posture: { os: "linux" } })],
      ["an undefined posture", sudoState({ posture: undefined })],
    ];
    for (const [label, state] of cases) {
      expect(isExclaveSudoState(state), label).toBe(false);
    }
  });
});

describe("isSudoRequestRecord", () => {
  test("accepts a well-formed record", () => {
    expect(isSudoRequestRecord(sudoRecord())).toBe(true);
    expect(
      isSudoRequestRecord(
        sudoRecord({
          status: "approved",
          exitCode: 0,
          durationMs: 12,
          stdoutBytes: 3,
          stderrBytes: 0,
          reportedAt: "2026-12-11T00:00:01.000Z",
        }),
      ),
    ).toBe(true);
  });

  test("rejects non-objects, missing ids, an unknown status and wrongly-typed fields", () => {
    const cases: Array<[string, unknown]> = [
      ["null", null],
      ["a number", 7],
      ["a missing id", { ...sudoRecord(), id: undefined }],
      ["an unknown status", sudoRecord({ status: "maybe" })],
      ["a fractional callerUid", sudoRecord({ callerUid: 1.5 })],
      ["a string timeoutMs", sudoRecord({ timeoutMs: "60000" })],
      ["a non-array args", sudoRecord({ args: "[]" })],
      ["a non-string args entry", sudoRecord({ args: [1] })],
      ["a string exitCode", sudoRecord({ exitCode: "0" })],
      ["a numeric truncated", sudoRecord({ truncated: 0 })],
      ["a numeric reportedAt", sudoRecord({ reportedAt: 42 })],
      ["a numeric signal", sudoRecord({ signal: 2 })],
    ];
    for (const [label, record] of cases) {
      expect(isSudoRequestRecord(record), label).toBe(false);
    }
  });
});
