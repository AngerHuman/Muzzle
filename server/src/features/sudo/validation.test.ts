import { describe, expect, test } from "bun:test";
import { SUDO_REQUEST_STATUSES } from "@muzzle/protocol";
import { SudoError } from "./types";
import {
  encodeCursor,
  parseBeforeCursor,
  parseRequestsQuery,
  validateExecdDownloadTokenBody,
  validatePolicyPatch,
  validateRevokeBody,
  validateSudoExecdDownloadTokenParams,
  validateSudoReportParams,
  validateSudoRequestParams,
  validateSudoStatusParams,
} from "./validation";

/**
 * The sudo gate's validation contract: every rule the op params and REST
 * bodies answer with, one `SudoError("bad_request", ...)` per violation whose
 * `details.reason` names the offending field. Mirrors the wire limits in
 * `SUDO_REQUEST_LIMITS` (clamping `timeoutMs` instead of rejecting it).
 */

function expectSudoError(run: () => unknown, reason: string, message?: RegExp): SudoError {
  let thrown: unknown;
  try {
    run();
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(SudoError);
  const error = thrown as SudoError;
  expect(error.code).toBe("bad_request");
  expect(error.details?.reason).toBe(reason);
  if (message !== undefined) expect(error.message).toMatch(message);
  return error;
}

function validRequest(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    command: "systemctl",
    execPath: "/usr/bin/systemctl",
    binarySha256: "ab".repeat(32),
    hostId: "host-1234",
    callerUid: 1000,
    cwd: "/home/operator",
    reason: "restart the service",
    ...overrides,
  };
}

function validReport(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    requestId: "sr_1",
    exitCode: 0,
    durationMs: 120,
    stdoutBytes: 10,
    stderrBytes: 2,
    truncated: false,
    outputSha256: "cd".repeat(32),
    ...overrides,
  };
}

describe("validateSudoRequestParams", () => {
  test("accepts the minimal and the fully-loaded shape", () => {
    expect(validateSudoRequestParams(validRequest())).toEqual({
      command: "systemctl",
      execPath: "/usr/bin/systemctl",
      binarySha256: "ab".repeat(32),
      hostId: "host-1234",
      callerUid: 1000,
      cwd: "/home/operator",
      reason: "restart the service",
    });

    expect(
      validateSudoRequestParams(
        validRequest({
          args: ["--no-pager"],
          timeoutMs: 30_000,
          requestId: "req-1",
        }),
      ),
    ).toEqual({
      command: "systemctl",
      execPath: "/usr/bin/systemctl",
      binarySha256: "ab".repeat(32),
      hostId: "host-1234",
      callerUid: 1000,
      cwd: "/home/operator",
      reason: "restart the service",
      args: ["--no-pager"],
      timeoutMs: 30_000,
      requestId: "req-1",
    });
  });

  test("rejects a non-object params frame with the fieldless `params` reason", () => {
    expectSudoError(() => validateSudoRequestParams(null), "params");
    expectSudoError(() => validateSudoRequestParams("systemctl"), "params");
    expectSudoError(() => validateSudoRequestParams([]), "params");
  });

  test("command is a non-empty bare name within the cap", () => {
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ command: "usr/bin/systemctl" })),
      "command",
    );
    expectSudoError(() => validateSudoRequestParams(validRequest({ command: "" })), "command");
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ command: "x".repeat(1025) })),
      "command",
    );
    expectSudoError(() => validateSudoRequestParams(validRequest({ command: 42 })), "command");
  });

  test("execPath is absolute, `..`-free, control-char-free and basename-matched to command", () => {
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ execPath: "/usr/bin/../bin/systemctl" })),
      "execPath",
    );
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ execPath: "usr/bin/systemctl" })),
      "execPath",
    );
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ execPath: "/usr/bi\0n/systemctl" })),
      "execPath",
    );
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ execPath: "/usr/bin/sys\ttemctl" })),
      "execPath",
    );
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ execPath: `/${"x".repeat(1024)}` })),
      "execPath",
    );
    // The cross-field rule: the gate matches the allow-list on the bare name.
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ execPath: "/usr/bin/git" })),
      "basename_mismatch",
      /does not match command/,
    );
  });

  test("binarySha256 is a 64-char lowercase hex digest", () => {
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ binarySha256: "AB".repeat(32) })),
      "binarySha256",
    );
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ binarySha256: "a".repeat(63) })),
      "binarySha256",
    );
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ binarySha256: "z".repeat(64) })),
      "binarySha256",
    );
  });

  test("hostId is 8..128 chars of the allowed alphabet", () => {
    expectSudoError(() => validateSudoRequestParams(validRequest({ hostId: "host-1" })), "hostId");
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ hostId: "host id!" })),
      "hostId",
    );
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ hostId: "h".repeat(129) })),
      "hostId",
    );
    expect(validateSudoRequestParams(validRequest({ hostId: "host.name-1_2" })).hostId).toBe(
      "host.name-1_2",
    );
  });

  test("callerUid is a whole number >= 1", () => {
    expectSudoError(() => validateSudoRequestParams(validRequest({ callerUid: 0 })), "callerUid");
    expectSudoError(() => validateSudoRequestParams(validRequest({ callerUid: -1 })), "callerUid");
    expectSudoError(() => validateSudoRequestParams(validRequest({ callerUid: 1.5 })), "callerUid");
    expect(validateSudoRequestParams(validRequest({ callerUid: 1 })).callerUid).toBe(1);
  });

  test("cwd is absolute, `..`-free and within the cap", () => {
    expectSudoError(() => validateSudoRequestParams(validRequest({ cwd: "/home/../etc" })), "cwd");
    expectSudoError(() => validateSudoRequestParams(validRequest({ cwd: "home/operator" })), "cwd");
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ cwd: `/${"h".repeat(1024)}` })),
      "cwd",
    );
  });

  test("args is an array of at most 128 NUL-free strings within the per-arg cap", () => {
    expectSudoError(
      () =>
        validateSudoRequestParams(
          validRequest({ args: Array.from({ length: 129 }, (_, i) => `a${i}`) }),
        ),
      "args",
    );
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ args: ["x".repeat(1025)] })),
      "args",
    );
    expectSudoError(() => validateSudoRequestParams(validRequest({ args: ["bad\0arg"] })), "args");
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ args: "not-an-array" })),
      "args",
    );
    expectSudoError(() => validateSudoRequestParams(validRequest({ args: [42] })), "args");
    expect(
      validateSudoRequestParams(
        validRequest({ args: Array.from({ length: 128 }, (_, i) => `a${i}`) }),
      ).args,
    ).toHaveLength(128);
  });

  test("reason is non-empty and within the cap", () => {
    expectSudoError(() => validateSudoRequestParams(validRequest({ reason: "" })), "reason");
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ reason: "r".repeat(513) })),
      "reason",
    );
    const withoutReason = validRequest();
    delete withoutReason.reason;
    expectSudoError(() => validateSudoRequestParams(withoutReason), "reason");
  });

  test("timeoutMs clamps into 1000..600000 instead of rejecting", () => {
    expect(validateSudoRequestParams(validRequest({ timeoutMs: 500 })).timeoutMs).toBe(1_000);
    expect(validateSudoRequestParams(validRequest({ timeoutMs: 999_999_999 })).timeoutMs).toBe(
      600_000,
    );
    expect(validateSudoRequestParams(validRequest({ timeoutMs: 1_000 })).timeoutMs).toBe(1_000);
    expect(validateSudoRequestParams(validRequest({ timeoutMs: 600_000 })).timeoutMs).toBe(600_000);
    expect(validateSudoRequestParams(validRequest({ timeoutMs: 30_000 })).timeoutMs).toBe(30_000);
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ timeoutMs: 1500.5 })),
      "timeoutMs",
    );
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ timeoutMs: "30000" })),
      "timeoutMs",
    );
  });

  test("requestId honours its caps", () => {
    expectSudoError(() => validateSudoRequestParams(validRequest({ requestId: "" })), "requestId");
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ requestId: "r".repeat(129) })),
      "requestId",
    );
  });
});

describe("validateSudoStatusParams", () => {
  test("accepts one non-empty request id within the cap", () => {
    expect(validateSudoStatusParams({ requestId: "sr_1" })).toEqual({ requestId: "sr_1" });
    expectSudoError(() => validateSudoStatusParams({ requestId: "" }), "requestId");
    expectSudoError(() => validateSudoStatusParams({}), "requestId");
    expectSudoError(() => validateSudoStatusParams({ requestId: "r".repeat(129) }), "requestId");
    expectSudoError(() => validateSudoStatusParams(null), "params");
  });
});

describe("validateSudoReportParams", () => {
  test("accepts the full report and keeps absent optionals absent", () => {
    expect(
      validateSudoReportParams(validReport({ jti: "jti-1", signal: "TERM", truncated: true })),
    ).toEqual({
      requestId: "sr_1",
      exitCode: 0,
      durationMs: 120,
      stdoutBytes: 10,
      stderrBytes: 2,
      truncated: true,
      outputSha256: "cd".repeat(32),
      jti: "jti-1",
      signal: "TERM",
    });

    const minimal = validateSudoReportParams(
      validReport({ exitCode: null, signal: null, outputSha256: null, durationMs: 0 }),
    );
    expect(minimal).toEqual({
      requestId: "sr_1",
      exitCode: null,
      durationMs: 0,
      stdoutBytes: 10,
      stderrBytes: 2,
      truncated: false,
      outputSha256: null,
      signal: null,
    });
    expect("jti" in minimal).toBe(false);
  });

  test("every report field answers its own reason", () => {
    const withoutExitCode = validReport();
    delete withoutExitCode.exitCode;
    expectSudoError(() => validateSudoReportParams(withoutExitCode), "exitCode");
    expectSudoError(() => validateSudoReportParams(validReport({ exitCode: 1.5 })), "exitCode");
    expectSudoError(() => validateSudoReportParams(validReport({ exitCode: "0" })), "exitCode");
    expectSudoError(
      () => validateSudoReportParams(validReport({ signal: "s".repeat(65) })),
      "signal",
    );
    expectSudoError(() => validateSudoReportParams(validReport({ signal: 42 })), "signal");
    expectSudoError(() => validateSudoReportParams(validReport({ durationMs: -1 })), "durationMs");
    expectSudoError(() => validateSudoReportParams(validReport({ durationMs: 1.5 })), "durationMs");
    expectSudoError(
      () => validateSudoReportParams(validReport({ stdoutBytes: -1 })),
      "stdoutBytes",
    );
    expectSudoError(
      () => validateSudoReportParams(validReport({ stderrBytes: 1.5 })),
      "stderrBytes",
    );
    expectSudoError(() => validateSudoReportParams(validReport({ truncated: "yes" })), "truncated");
    expectSudoError(
      () => validateSudoReportParams(validReport({ outputSha256: "z".repeat(64) })),
      "outputSha256",
    );
    expectSudoError(
      () => validateSudoReportParams(validReport({ outputSha256: undefined })),
      "outputSha256",
    );
    expectSudoError(() => validateSudoReportParams(validReport({ requestId: "" })), "requestId");
    expectSudoError(() => validateSudoReportParams(null), "params");
  });
});

describe("validatePolicyPatch", () => {
  test("every field is optional; the v1 gate answers named for approve/lease", () => {
    expect(validatePolicyPatch({})).toEqual({});
    expect(validatePolicyPatch({ enabled: false })).toEqual({ enabled: false });
    expect(validatePolicyPatch({ enabled: true, policy: "always" })).toEqual({
      enabled: true,
      policy: "always",
    });

    expectSudoError(
      () => validatePolicyPatch({ policy: "approve" }),
      "policy_not_supported",
      /Only policy 'always' is enabled in v1/,
    );
    expectSudoError(() => validatePolicyPatch({ policy: "lease" }), "policy_not_supported");
    expectSudoError(() => validatePolicyPatch({ policy: "zombie" }), "policy");
    expectSudoError(() => validatePolicyPatch({ enabled: "yes" }), "enabled");
    expectSudoError(() => validatePolicyPatch(null), "params");
  });
});

describe("validateRevokeBody", () => {
  test("killInFlight defaults to true and stays boolean", () => {
    expect(validateRevokeBody({})).toEqual({ killInFlight: true });
    expect(validateRevokeBody({ killInFlight: true })).toEqual({ killInFlight: true });
    expect(validateRevokeBody({ killInFlight: false })).toEqual({ killInFlight: false });
    expectSudoError(() => validateRevokeBody({ killInFlight: "yes" }), "killInFlight");
    expectSudoError(() => validateRevokeBody(null), "params");
  });
});

describe("parseRequestsQuery", () => {
  test("defaults to limit 200 and treats empty params as absent", () => {
    expect(parseRequestsQuery(new URLSearchParams())).toEqual({ limit: 200 });
    expect(parseRequestsQuery(new URLSearchParams("exclaveId=&before=&limit="))).toEqual({
      limit: 200,
    });
  });

  test("parses the full filter set", () => {
    const before = encodeCursor({ createdAt: "2026-01-01T00:00:00.000Z", id: "sr_9" });
    expect(
      parseRequestsQuery(
        new URLSearchParams(`exclaveId=ex_1&status=approved&before=${before}&limit=50`),
      ),
    ).toEqual({
      exclaveId: "ex_1",
      status: "approved",
      before: { createdAt: "2026-01-01T00:00:00.000Z", id: "sr_9" },
      limit: 50,
    });
    for (const status of SUDO_REQUEST_STATUSES) {
      expect(parseRequestsQuery(new URLSearchParams(`status=${status}`)).status).toBe(status);
    }
  });

  test("limit is 1..200 (the page cap doubles as the payload cap, F63) and an out-of-range value is a bad_request, not a default", () => {
    expect(parseRequestsQuery(new URLSearchParams("limit=1")).limit).toBe(1);
    expect(parseRequestsQuery(new URLSearchParams("limit=200")).limit).toBe(200);
    expectSudoError(() => parseRequestsQuery(new URLSearchParams("limit=0")), "limit");
    expectSudoError(() => parseRequestsQuery(new URLSearchParams("limit=201")), "limit");
    expectSudoError(() => parseRequestsQuery(new URLSearchParams("limit=10.5")), "limit");
    expectSudoError(() => parseRequestsQuery(new URLSearchParams("limit=abc")), "limit");
    expectSudoError(() => parseRequestsQuery(new URLSearchParams("status=zombie")), "status");
  });

  test("requestId is the detail-read param: bounded, anything else is a named bad_request (F63)", () => {
    expect(parseRequestsQuery(new URLSearchParams("requestId=sr_1")).requestId).toBe("sr_1");
    expect(parseRequestsQuery(new URLSearchParams("")).requestId).toBeUndefined();
    expect(parseRequestsQuery(new URLSearchParams("requestId=")).requestId).toBeUndefined();
    const err = expectSudoError(
      () => parseRequestsQuery(new URLSearchParams(`requestId=${"x".repeat(129)}`)),
      "requestId",
    );
    expect(err.message).toBe("requestId must be a non-empty string of at most 128 chars.");
  });

  test("limit borders: Number() quirks survive coercion, blanks default, bounds reject with the exact message", () => {
    // Blank (missing, empty, whitespace-only) is the default, never 0.
    expect(parseRequestsQuery(new URLSearchParams("limit=")).limit).toBe(200);
    expect(parseRequestsQuery(new URLSearchParams("limit=%20%20")).limit).toBe(200);
    // Number() quirks: padding, hex, exponent.
    expect(parseRequestsQuery(new URLSearchParams("limit=%2030%20")).limit).toBe(30);
    expect(parseRequestsQuery(new URLSearchParams("limit=0x10")).limit).toBe(16);
    expect(parseRequestsQuery(new URLSearchParams("limit=1e2")).limit).toBe(100);
    for (const raw of ["0", "201", "10.5", "abc", "-1", "9".repeat(30), "1".repeat(10)]) {
      const err = expectSudoError(
        () => parseRequestsQuery(new URLSearchParams(`limit=${raw}`)),
        "limit",
      );
      expect(err.message).toBe("limit must be a whole number between 1 and 200.");
    }
  });

  test("status filter: exact message echoes the raw param; exclaveId is kept untrimmed", () => {
    const err = expectSudoError(
      () => parseRequestsQuery(new URLSearchParams("status=zombie")),
      "status",
    );
    expect(err.message).toBe('Unknown status filter "zombie".');
    expect(parseRequestsQuery(new URLSearchParams("exclaveId=%20ex%20")).exclaveId).toBe(" ex ");
    expect(parseRequestsQuery(new URLSearchParams("exclaveId=")).exclaveId).toBeUndefined();
  });
});

describe("before cursor", () => {
  const CURSOR = { createdAt: "2026-01-04T00:00:00.000Z", id: "sr_3" };

  /** The JSON-to-cursor encoding, for the malformed shapes below. */
  const encodeJson = (json: string): string => Buffer.from(json, "utf8").toString("base64url");

  test("encodeCursor is padding-free base64url of the JSON cursor and parses back", () => {
    const encoded = encodeCursor(CURSOR);
    // The wire alphabet: base64url without the `=` padding.
    expect(encoded).toMatch(/^[A-Za-z0-9_-]+$/u);
    expect(JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"))).toEqual(CURSOR);
    // The roundtrip: the encoded cursor survives the query parser unchanged.
    expect(parseRequestsQuery(new URLSearchParams(`before=${encoded}`)).before).toEqual(CURSOR);
    expect(parseBeforeCursor(encoded)).toEqual(CURSOR);
  });

  test("a before that is not a canonical cursor is one named bad_request", () => {
    // Noise: valid base64url characters, but not JSON once decoded.
    expectSudoError(() => parseRequestsQuery(new URLSearchParams("before=abc")), "before");
    // Outside the base64url alphabet: the decode lands on nothing parseable.
    expectSudoError(() => parseRequestsQuery(new URLSearchParams("before=not!base64!")), "before");
    // JSON, but missing or wrong-shaped fields.
    expectSudoError(
      () =>
        parseBeforeCursor(
          encodeJson(JSON.stringify({ createdAt: CURSOR.createdAt })), // no id
        ),
      "before",
    );
    expectSudoError(
      () => parseBeforeCursor(encodeJson(JSON.stringify({ id: CURSOR.id }))), // no createdAt
      "before",
    );
    expectSudoError(
      () =>
        parseBeforeCursor(
          encodeJson(JSON.stringify({ createdAt: CURSOR.createdAt, id: "" })), // empty id
        ),
      "before",
    );
    expectSudoError(
      () =>
        parseBeforeCursor(
          encodeJson(JSON.stringify({ createdAt: CURSOR.createdAt, id: 42 })), // non-string id
        ),
      "before",
    );
    // A non-ISO or non-canonical createdAt: `Date.parse` accepts both shapes,
    // the canonical re-encoding check rejects them.
    expectSudoError(
      () =>
        parseBeforeCursor(encodeJson(JSON.stringify({ createdAt: "2026-01-04", id: CURSOR.id }))),
      "before",
    );
    expectSudoError(
      () =>
        parseBeforeCursor(encodeJson(JSON.stringify({ createdAt: "not a date", id: CURSOR.id }))),
      "before",
    );
    // JSON that is not an object at all.
    expectSudoError(() => parseBeforeCursor(encodeJson("[1,2]")), "before");
    expectSudoError(() => parseBeforeCursor(encodeJson("42")), "before");
    expectSudoError(() => parseBeforeCursor(encodeJson('"sr_3"')), "before");
  });
});

describe("validateSudoExecdDownloadTokenParams", () => {
  test("an absent target defaults to the exclave's own; a known build target rides through", () => {
    expect(validateSudoExecdDownloadTokenParams({})).toEqual({});
    expect(validateSudoExecdDownloadTokenParams({ target: "bun-linux-x64" })).toEqual({
      target: "bun-linux-x64",
    });
    // A known but non-execd target passes the DTO; the service answers
    // target_mismatch / unsupported_target with the domain code.
    expect(validateSudoExecdDownloadTokenParams({ target: "bun-darwin-arm64" })).toEqual({
      target: "bun-darwin-arm64",
    });
  });

  test("garbage targets and wrong types are a bad_request naming the field", () => {
    expectSudoError(
      () => validateSudoExecdDownloadTokenParams({ target: "sparc-solaris" }),
      "target",
    );
    expectSudoError(() => validateSudoExecdDownloadTokenParams({ target: 42 }), "target");
    expectSudoError(() => validateSudoExecdDownloadTokenParams(null), "params");
  });
});

describe("validateExecdDownloadTokenBody", () => {
  test("requires one known build target", () => {
    expect(validateExecdDownloadTokenBody({ target: "bun-linux-x64" })).toEqual({
      target: "bun-linux-x64",
    });
    expectSudoError(() => validateExecdDownloadTokenBody({}), "target");
    expectSudoError(() => validateExecdDownloadTokenBody({ target: "" }), "target");
    expectSudoError(() => validateExecdDownloadTokenBody({ target: "sparc-solaris" }), "target");
    expectSudoError(() => validateExecdDownloadTokenBody(null), "params");
  });
});
