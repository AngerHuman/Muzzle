import { describe, expect, test } from "bun:test";
import { SUDO_REQUEST_STATUSES } from "@muzzle/protocol";
import { SudoError } from "./types";
import {
  encodeCursor,
  parseBeforeCursor,
  parseRequestsQuery,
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
    for (const params of [null, "systemctl", []]) {
      expectSudoError(() => validateSudoRequestParams(params), "params");
    }
  });

  test("command is a non-empty bare name within the cap", () => {
    for (const command of ["usr/bin/systemctl", "", "x".repeat(1025), 42]) {
      expectSudoError(() => validateSudoRequestParams(validRequest({ command })), "command");
    }
  });

  test("execPath is absolute, `..`-free, control-char-free and basename-matched to command", () => {
    for (const execPath of [
      "/usr/bin/../bin/systemctl",
      "usr/bin/systemctl",
      "/usr/bi\0n/systemctl",
      "/usr/bin/sys\ttemctl",
      `/${"x".repeat(1024)}`,
    ]) {
      expectSudoError(() => validateSudoRequestParams(validRequest({ execPath })), "execPath");
    }
    // The cross-field rule: the gate matches the allow-list on the bare name.
    expectSudoError(
      () => validateSudoRequestParams(validRequest({ execPath: "/usr/bin/git" })),
      "basename_mismatch",
      /does not match command/,
    );
  });

  test("binarySha256 is a 64-char lowercase hex digest", () => {
    for (const binarySha256 of ["AB".repeat(32), "a".repeat(63), "z".repeat(64)]) {
      expectSudoError(
        () => validateSudoRequestParams(validRequest({ binarySha256 })),
        "binarySha256",
      );
    }
  });

  test("hostId is 8..128 chars of the allowed alphabet", () => {
    for (const hostId of ["host-1", "host id!", "h".repeat(129)]) {
      expectSudoError(() => validateSudoRequestParams(validRequest({ hostId })), "hostId");
    }
    expect(validateSudoRequestParams(validRequest({ hostId: "host.name-1_2" })).hostId).toBe(
      "host.name-1_2",
    );
  });

  test("callerUid is a whole number >= 1", () => {
    for (const callerUid of [0, -1, 1.5]) {
      expectSudoError(() => validateSudoRequestParams(validRequest({ callerUid })), "callerUid");
    }
    expect(validateSudoRequestParams(validRequest({ callerUid: 1 })).callerUid).toBe(1);
  });

  test("cwd is absolute, `..`-free and within the cap", () => {
    for (const cwd of ["/home/../etc", "home/operator", `/${"h".repeat(1024)}`]) {
      expectSudoError(() => validateSudoRequestParams(validRequest({ cwd })), "cwd");
    }
  });

  test("args is an array of at most 128 NUL-free strings within the per-arg cap", () => {
    const badArgs: unknown[] = [
      Array.from({ length: 129 }, (_, i) => `a${i}`),
      ["x".repeat(1025)],
      ["bad\0arg"],
      "not-an-array",
      [42],
    ];
    for (const args of badArgs) {
      expectSudoError(() => validateSudoRequestParams(validRequest({ args })), "args");
    }
    expect(
      validateSudoRequestParams(
        validRequest({ args: Array.from({ length: 128 }, (_, i) => `a${i}`) }),
      ).args,
    ).toHaveLength(128);
  });

  test("reason is non-empty and within the cap", () => {
    for (const reason of ["", "r".repeat(513)]) {
      expectSudoError(() => validateSudoRequestParams(validRequest({ reason })), "reason");
    }
    const withoutReason = validRequest();
    delete withoutReason.reason;
    expectSudoError(() => validateSudoRequestParams(withoutReason), "reason");
  });

  test("timeoutMs clamps into 1000..600000 instead of rejecting", () => {
    const clamps: Array<[number, number]> = [
      [500, 1_000],
      [999_999_999, 600_000],
      [1_000, 1_000],
      [600_000, 600_000],
      [30_000, 30_000],
    ];
    for (const [timeoutMs, expected] of clamps) {
      expect(validateSudoRequestParams(validRequest({ timeoutMs })).timeoutMs).toBe(expected);
    }
    for (const timeoutMs of [1500.5, "30000"]) {
      expectSudoError(() => validateSudoRequestParams(validRequest({ timeoutMs })), "timeoutMs");
    }
  });

  test("requestId honours its caps", () => {
    for (const requestId of ["", "r".repeat(129)]) {
      expectSudoError(() => validateSudoRequestParams(validRequest({ requestId })), "requestId");
    }
  });
});

describe("validateSudoStatusParams", () => {
  test("accepts one non-empty request id within the cap", () => {
    expect(validateSudoStatusParams({ requestId: "sr_1" })).toEqual({ requestId: "sr_1" });
    const rejections: Array<[unknown, string]> = [
      [{ requestId: "" }, "requestId"],
      [{}, "requestId"],
      [{ requestId: "r".repeat(129) }, "requestId"],
      [null, "params"],
    ];
    for (const [params, reason] of rejections) {
      expectSudoError(() => validateSudoStatusParams(params), reason);
    }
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
    const cases: Array<[Record<string, unknown> | null, string]> = [
      [withoutExitCode, "exitCode"],
      [validReport({ exitCode: 1.5 }), "exitCode"],
      [validReport({ exitCode: "0" }), "exitCode"],
      [validReport({ signal: "s".repeat(65) }), "signal"],
      [validReport({ signal: 42 }), "signal"],
      [validReport({ durationMs: -1 }), "durationMs"],
      [validReport({ durationMs: 1.5 }), "durationMs"],
      [validReport({ stdoutBytes: -1 }), "stdoutBytes"],
      [validReport({ stderrBytes: 1.5 }), "stderrBytes"],
      [validReport({ truncated: "yes" }), "truncated"],
      [validReport({ outputSha256: "z".repeat(64) }), "outputSha256"],
      [validReport({ outputSha256: undefined }), "outputSha256"],
      [validReport({ requestId: "" }), "requestId"],
      [null, "params"],
    ];
    for (const [params, reason] of cases) {
      expectSudoError(() => validateSudoReportParams(params), reason);
    }
  });
});

describe("validatePolicyPatch", () => {
  test("every field is optional; the policy gate answers named for approve/lease", () => {
    expect(validatePolicyPatch({})).toEqual({});
    expect(validatePolicyPatch({ enabled: false })).toEqual({ enabled: false });
    expect(validatePolicyPatch({ enabled: true, policy: "always" })).toEqual({
      enabled: true,
      policy: "always",
    });

    const rejections: Array<[unknown, string, RegExp?]> = [
      [{ policy: "approve" }, "policy_not_supported", /Only policy 'always' is enabled/],
      [{ policy: "lease" }, "policy_not_supported"],
      [{ policy: "zombie" }, "policy"],
      [{ enabled: "yes" }, "enabled"],
      [null, "params"],
    ];
    for (const [body, reason, message] of rejections) {
      expectSudoError(() => validatePolicyPatch(body), reason, message);
    }
  });
});

describe("validateRevokeBody", () => {
  test("killInFlight defaults to true and stays boolean", () => {
    const accepts: Array<[Record<string, unknown>, ReturnType<typeof validateRevokeBody>]> = [
      [{}, { killInFlight: true }],
      [{ killInFlight: true }, { killInFlight: true }],
      [{ killInFlight: false }, { killInFlight: false }],
    ];
    for (const [body, expected] of accepts) {
      expect(validateRevokeBody(body)).toEqual(expected);
    }
    const rejections: Array<[unknown, string]> = [
      [{ killInFlight: "yes" }, "killInFlight"],
      [null, "params"],
    ];
    for (const [body, reason] of rejections) {
      expectSudoError(() => validateRevokeBody(body), reason);
    }
  });
});

describe("parseRequestsQuery", () => {
  test("defaults to limit 200 and treats empty params as absent", () => {
    for (const query of [new URLSearchParams(), new URLSearchParams("exclaveId=&before=&limit=")]) {
      expect(parseRequestsQuery(query)).toEqual({ limit: 200 });
    }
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
    for (const [raw, expected] of [
      ["1", 1],
      ["200", 200],
    ] as Array<[string, number]>) {
      expect(parseRequestsQuery(new URLSearchParams(`limit=${raw}`)).limit).toBe(expected);
    }
    const rejections: Array<[string, string]> = [
      ["limit=0", "limit"],
      ["limit=201", "limit"],
      ["limit=10.5", "limit"],
      ["limit=abc", "limit"],
      ["status=zombie", "status"],
    ];
    for (const [query, reason] of rejections) {
      expectSudoError(() => parseRequestsQuery(new URLSearchParams(query)), reason);
    }
  });

  test("requestId is the detail-read param: bounded, anything else is a named bad_request (F63)", () => {
    const reads: Array<[string, string | undefined]> = [
      ["requestId=sr_1", "sr_1"],
      ["", undefined],
      ["requestId=", undefined],
    ];
    for (const [query, expected] of reads) {
      expect(parseRequestsQuery(new URLSearchParams(query)).requestId).toBe(expected);
    }
    const err = expectSudoError(
      () => parseRequestsQuery(new URLSearchParams(`requestId=${"x".repeat(129)}`)),
      "requestId",
    );
    expect(err.message).toBe("requestId must be a non-empty string of at most 128 chars.");
  });

  test("limit borders: Number() quirks survive coercion, blanks default, bounds reject with the exact message", () => {
    // Blank (missing, empty, whitespace-only) is the default, never 0;
    // Number() quirks: padding, hex, exponent.
    const coercions: Array<[string, number]> = [
      ["limit=", 200],
      ["limit=%20%20", 200],
      ["limit=%2030%20", 30],
      ["limit=0x10", 16],
      ["limit=1e2", 100],
    ];
    for (const [query, expected] of coercions) {
      expect(parseRequestsQuery(new URLSearchParams(query)).limit).toBe(expected);
    }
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
    const cases: Array<() => unknown> = [
      // Noise: valid base64url characters, but not JSON once decoded.
      () => parseRequestsQuery(new URLSearchParams("before=abc")),
      // Outside the base64url alphabet: the decode lands on nothing parseable.
      () => parseRequestsQuery(new URLSearchParams("before=not!base64!")),
      // JSON, but missing or wrong-shaped fields.
      () => parseBeforeCursor(encodeJson(JSON.stringify({ createdAt: CURSOR.createdAt }))), // no id
      () => parseBeforeCursor(encodeJson(JSON.stringify({ id: CURSOR.id }))), // no createdAt
      () => parseBeforeCursor(encodeJson(JSON.stringify({ createdAt: CURSOR.createdAt, id: "" }))), // empty id
      () => parseBeforeCursor(encodeJson(JSON.stringify({ createdAt: CURSOR.createdAt, id: 42 }))), // non-string id
      // A non-ISO or non-canonical createdAt: `Date.parse` accepts both shapes,
      // the canonical re-encoding check rejects them.
      () =>
        parseBeforeCursor(encodeJson(JSON.stringify({ createdAt: "2026-01-04", id: CURSOR.id }))),
      () =>
        parseBeforeCursor(encodeJson(JSON.stringify({ createdAt: "not a date", id: CURSOR.id }))),
      // JSON that is not an object at all.
      () => parseBeforeCursor(encodeJson("[1,2]")),
      () => parseBeforeCursor(encodeJson("42")),
      () => parseBeforeCursor(encodeJson('"sr_3"')),
      // Wire-level corruption of an otherwise VALID cursor: Node's base64url
      // decoder silently ignores `=` padding and non-alphabet bytes, so these
      // used to decode to the canonical value; the byte-exact re-encode check
      // now refuses them (a broken paging loop must not silently continue
      // from a non-canonical string).
      () => parseBeforeCursor(`${encodeCursor(CURSOR)}=`),
      () => parseBeforeCursor(`${encodeCursor(CURSOR)}==`),
      () => {
        const clean = encodeCursor(CURSOR);
        return parseBeforeCursor(`${clean.slice(0, 4)}!${clean.slice(4)}`);
      },
    ];
    for (const run of cases) {
      expectSudoError(run, "before");
    }
  });
});

describe("validateSudoExecdDownloadTokenParams", () => {
  test("an absent target defaults to the exclave's own; a known build target rides through", () => {
    const accepts: Array<
      [Record<string, unknown>, ReturnType<typeof validateSudoExecdDownloadTokenParams>]
    > = [
      [{}, {}],
      [{ target: "bun-linux-x64" }, { target: "bun-linux-x64" }],
      // A known but non-execd target passes the DTO; the service answers
      // target_mismatch / unsupported_target with the domain code.
      [{ target: "bun-darwin-arm64" }, { target: "bun-darwin-arm64" }],
    ];
    for (const [params, expected] of accepts) {
      expect(validateSudoExecdDownloadTokenParams(params)).toEqual(expected);
    }
  });

  test("garbage targets and wrong types are a bad_request naming the field", () => {
    const rejections: Array<[unknown, string]> = [
      [{ target: "sparc-solaris" }, "target"],
      [{ target: 42 }, "target"],
      [null, "params"],
    ];
    for (const [params, reason] of rejections) {
      expectSudoError(() => validateSudoExecdDownloadTokenParams(params), reason);
    }
  });
});
