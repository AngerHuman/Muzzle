import { describe, expect, test } from "bun:test";
import {
  canPostureElevate,
  type ExclavePosture,
  type ExclaveSudoColumns,
  type ExclaveSudoState,
  isExclaveSudoState,
  isSudoRequestRecord,
  isValidPosture,
  parseExclaveSudoState,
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
    executor: {
      available: true,
      version: "1.0.0",
      hostId: "host_1",
      policyHash: "a".repeat(64),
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
    allowedBins: [],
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
  test("the ops catalog advertises the three sudo methods", () => {
    expect(OPS_METHOD_NAMES).toContain("sudo.request");
    expect(OPS_METHOD_NAMES).toContain("sudo.status");
    expect(OPS_METHOD_NAMES).toContain("sudo.report");
  });

  test("the request limits pin the grant TTL and output caps", () => {
    expect(SUDO_REQUEST_LIMITS.minGrantTtlSec).toBe(5);
    expect(SUDO_REQUEST_LIMITS.maxGrantTtlSec).toBe(60);
    expect(SUDO_REQUEST_LIMITS.maxOutputBytes).toBe(1_048_576);
  });

  test("the request limits pin the scope and envelope caps", () => {
    expect(SUDO_REQUEST_LIMITS.maxAllowedBins).toBe(64);
    expect(SUDO_REQUEST_LIMITS.maxAllowedBinLength).toBe(128);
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

  test("returns null for broken JSON or a non-base64url payload", () => {
    expect(readGrantJti({ payloadB64: "!!!not-base64!!!", sigB64: "c2ln" })).toBeNull();
    expect(
      readGrantJti({
        payloadB64: Buffer.from("{not json", "utf8").toString("base64url"),
        sigB64: "c2ln",
      }),
    ).toBeNull();
  });

  test("returns null for a missing, empty or non-string jti", () => {
    expect(readGrantJti(grantWith({ v: 1, kid: "kid-1" }))).toBeNull();
    expect(readGrantJti(grantWith({ jti: "" }))).toBeNull();
    expect(readGrantJti(grantWith({ jti: 42 }))).toBeNull();
    expect(readGrantJti(grantWith(["jti-1"]))).toBeNull();
  });
});

describe("isValidPosture", () => {
  test("accepts a well-formed posture", () => {
    expect(isValidPosture(linuxPosture())).toBe(true);
  });

  test("rejects non-objects and missing shapes", () => {
    expect(isValidPosture(null)).toBe(false);
    expect(isValidPosture("linux")).toBe(false);
    expect(isValidPosture({ os: "linux", arch: "x64" })).toBe(false);
    expect(isValidPosture({ os: "linux", arch: "x64", executor: null })).toBe(false);
  });

  test("rejects an unknown os or a non-string arch", () => {
    expect(isValidPosture({ ...linuxPosture(), os: "freebsd" })).toBe(false);
    expect(isValidPosture({ ...linuxPosture(), arch: 42 })).toBe(false);
  });

  test("rejects wrongly-typed executor fields", () => {
    expect(isValidPosture(linuxPosture({ available: "yes" }))).toBe(false);
    expect(isValidPosture(linuxPosture({ version: 7 }))).toBe(false);
    expect(isValidPosture(linuxPosture({ hostId: undefined }))).toBe(false);
    expect(isValidPosture(linuxPosture({ policyHash: 1 }))).toBe(false);
    expect(isValidPosture(linuxPosture({ pinnedGrantKids: "kid1" }))).toBe(false);
    expect(isValidPosture(linuxPosture({ pinnedGrantKids: [1] }))).toBe(false);
    expect(isValidPosture(linuxPosture({ callerUid: "1000" }))).toBe(false);
    expect(isValidPosture(linuxPosture({ callerUid: 1.5 }))).toBe(false);
  });

  test("accepts the nullable executor fields as null", () => {
    expect(
      isValidPosture(
        linuxPosture({ version: null, hostId: null, policyHash: null, callerUid: null }),
      ),
    ).toBe(true);
  });
});

describe("canPostureElevate", () => {
  test("elevates a Linux posture with a fully pinned executor", () => {
    expect(canPostureElevate(linuxPosture())).toBe(true);
  });

  test("refuses darwin and win32", () => {
    expect(canPostureElevate(linuxPosture({}, "darwin"))).toBe(false);
    expect(canPostureElevate(linuxPosture({}, "win32"))).toBe(false);
  });

  test("refuses an unavailable executor", () => {
    expect(canPostureElevate(linuxPosture({ available: false }))).toBe(false);
  });

  test("refuses an unpinned host or policy identity", () => {
    expect(canPostureElevate(linuxPosture({ hostId: null }))).toBe(false);
    expect(canPostureElevate(linuxPosture({ policyHash: null }))).toBe(false);
  });

  test("refuses an empty pinned grant kid list", () => {
    expect(canPostureElevate(linuxPosture({ pinnedGrantKids: [] }))).toBe(false);
  });

  test("refuses a missing or root caller uid", () => {
    expect(canPostureElevate(linuxPosture({ callerUid: null }))).toBe(false);
    expect(canPostureElevate(linuxPosture({ callerUid: 0 }))).toBe(false);
  });
});

describe("isExclaveSudoState", () => {
  test("accepts a well-formed state, with and without a posture", () => {
    expect(isExclaveSudoState(sudoState())).toBe(true);
    expect(
      isExclaveSudoState(
        sudoState({
          enabled: true,
          allowedBins: ["*"],
          posture: linuxPosture(),
          lastPostureAt: "2026-12-11T00:00:00.000Z",
        }),
      ),
    ).toBe(true);
  });

  test("rejects non-objects", () => {
    expect(isExclaveSudoState(null)).toBe(false);
    expect(isExclaveSudoState([])).toBe(false);
  });

  test("rejects a wrong policy, bins or timestamps", () => {
    expect(isExclaveSudoState(sudoState({ policy: "instant" }))).toBe(false);
    expect(isExclaveSudoState(sudoState({ enabled: "yes" }))).toBe(false);
    expect(isExclaveSudoState(sudoState({ allowedBins: "*" }))).toBe(false);
    expect(isExclaveSudoState(sudoState({ leaseExpiresAt: 42 }))).toBe(false);
    expect(isExclaveSudoState(sudoState({ lastPostureAt: 42 }))).toBe(false);
  });

  test("rejects a malformed nested posture but accepts null", () => {
    expect(isExclaveSudoState(sudoState({ posture: { os: "linux" } }))).toBe(false);
    expect(isExclaveSudoState(sudoState({ posture: undefined }))).toBe(false);
  });

  test("accepts the corrupt-scope flag and rejects a non-boolean one", () => {
    expect(isExclaveSudoState(sudoState({ allowedBinsCorrupt: true }))).toBe(true);
    expect(isExclaveSudoState(sudoState({ allowedBinsCorrupt: false }))).toBe(true);
    expect(isExclaveSudoState(sudoState({ allowedBinsCorrupt: "yes" }))).toBe(false);
  });
});

describe("parseExclaveSudoState", () => {
  const POSTURE_JSON = JSON.stringify({
    os: "linux",
    arch: "x64",
    executor: {
      available: true,
      version: "1.0.0",
      hostId: "host_1",
      policyHash: "a".repeat(64),
      pinnedGrantKids: ["kid1"],
      callerUid: 1000,
    },
  });

  function columns(overrides: Partial<ExclaveSudoColumns> = {}): ExclaveSudoColumns {
    return {
      enabled: 1,
      policy: "always",
      allowedBinsJson: '["echo","*"]',
      leaseExpiresAt: null,
      postureJson: null,
      postureAt: null,
      ...overrides,
    };
  }

  test("decodes a healthy row without the corrupt flag", () => {
    const parsed = parseExclaveSudoState(
      columns({ postureJson: POSTURE_JSON, postureAt: "2026-12-11T00:00:00.000Z" }),
    );

    expect(parsed.allowedBinsCorrupt).toBe(false);
    expect(parsed.state).toEqual({
      enabled: true,
      policy: "always",
      allowedBins: ["echo", "*"],
      leaseExpiresAt: null,
      posture: linuxPosture(),
      lastPostureAt: "2026-12-11T00:00:00.000Z",
    });
    expect("allowedBinsCorrupt" in parsed.state).toBe(false);
  });

  test("an unknown policy falls back to always; a known one rides through", () => {
    expect(parseExclaveSudoState(columns({ policy: "whenever" })).state.policy).toBe("always");
    expect(parseExclaveSudoState(columns({ policy: "lease" })).state.policy).toBe("lease");
  });

  test("a corrupt bins blob degrades to [] and flags the corrupt scope", () => {
    // Not a JSON array at all, an array with a non-string entry, and broken
    // JSON: all three degrade to the empty scope, flagged on both levels.
    for (const blob of ['{"broken": true}', '["echo", 1]', "{not json"]) {
      const parsed = parseExclaveSudoState(columns({ allowedBinsJson: blob }));
      expect(parsed.allowedBinsCorrupt).toBe(true);
      expect(parsed.state.allowedBins).toEqual([]);
      expect(parsed.state.allowedBinsCorrupt).toBe(true);
    }
  });

  test("an absent or malformed posture reads as null", () => {
    expect(parseExclaveSudoState(columns({ postureJson: null })).state.posture).toBeNull();
    expect(parseExclaveSudoState(columns({ postureJson: "{broken" })).state.posture).toBeNull();
    // Valid JSON, wrong shape: dropped by the runtime guard.
    expect(
      parseExclaveSudoState(columns({ postureJson: '{"os":"linux"}' })).state.posture,
    ).toBeNull();
    expect(parseExclaveSudoState(columns({ postureJson: POSTURE_JSON })).state.posture).toEqual(
      linuxPosture(),
    );
  });

  test("enabled accepts the DB number and a boolean alike", () => {
    expect(parseExclaveSudoState(columns({ enabled: 1 })).state.enabled).toBe(true);
    expect(parseExclaveSudoState(columns({ enabled: 0 })).state.enabled).toBe(false);
    expect(parseExclaveSudoState(columns({ enabled: true })).state.enabled).toBe(true);
    expect(parseExclaveSudoState(columns({ enabled: false })).state.enabled).toBe(false);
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

  test("rejects non-objects and missing ids", () => {
    expect(isSudoRequestRecord(null)).toBe(false);
    expect(isSudoRequestRecord(7)).toBe(false);
    expect(isSudoRequestRecord({ ...sudoRecord(), id: undefined })).toBe(false);
  });

  test("rejects an unknown status", () => {
    expect(isSudoRequestRecord(sudoRecord({ status: "maybe" }))).toBe(false);
  });

  test("rejects wrongly-typed numerics and arrays", () => {
    expect(isSudoRequestRecord(sudoRecord({ callerUid: 1.5 }))).toBe(false);
    expect(isSudoRequestRecord(sudoRecord({ timeoutMs: "60000" }))).toBe(false);
    expect(isSudoRequestRecord(sudoRecord({ args: "[]" }))).toBe(false);
    expect(isSudoRequestRecord(sudoRecord({ args: [1] }))).toBe(false);
    expect(isSudoRequestRecord(sudoRecord({ exitCode: "0" }))).toBe(false);
    expect(isSudoRequestRecord(sudoRecord({ truncated: 0 }))).toBe(false);
  });

  test("rejects a malformed nullable audit field", () => {
    expect(isSudoRequestRecord(sudoRecord({ reportedAt: 42 }))).toBe(false);
    expect(isSudoRequestRecord(sudoRecord({ signal: 2 }))).toBe(false);
  });
});
