import { describe, expect, test } from "bun:test";
import { SUDO_REQUEST_LIMITS, type SudoGrantPayload } from "./sudo";
import {
  clampSudoTimeoutMs,
  decodeGrantPayload,
  GRANT_ENVELOPE_CARRY_MESSAGE,
  GRANT_JTI_RE,
  isBareCommandName,
  isSudoExecPath,
  isWellFormedGrantEnvelope,
  SUDO_ARGS_LIMITS,
  SudoGrantEnvelopeDto,
  SudoGrantPayloadDto,
} from "./sudo-dto";

/**
 * DRY-01 / DRY-15 (0.10.12): the shared sudo grant schema and field rules are
 * the ONE contract the Hub, the executor and the MCP client delegate to.
 * These tests pin the payload DTO, the envelope DTO, the hardening/decode
 * helpers and the field predicates so no caller can drift back to a local
 * copy.
 */

function validPayload(): SudoGrantPayload {
  return {
    v: 1,
    kid: "0123456789abcdef",
    alg: "ed25519",
    jti: "jti-test_1",
    requestId: "op_abc123",
    exclaveId: "ex_test",
    hostId: "host_test",
    callerUid: 1000,
    execPath: "/usr/bin/git",
    binarySha256: "ab".repeat(32),
    argv: ["status", "--short"],
    cwd: "/repo",
    runAsUid: 0,
    runAsGid: 0,
    timeoutMs: 60_000,
    maxOutputBytes: SUDO_REQUEST_LIMITS.maxOutputBytes,
    iat: 1_765_000_000,
    exp: 1_765_000_060,
  };
}

describe("SudoGrantPayloadDto — the shared signed-claim schema", () => {
  test("accepts a conforming claim", () => {
    const result = SudoGrantPayloadDto.validate(validPayload());
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.value).toEqual(validPayload());
  });

  test("rejects the malformed claims every boundary must refuse", () => {
    const base = validPayload();
    const cases: Array<[string, unknown]> = [
      ["v !== 1", { ...base, v: 2 }],
      ["unknown alg", { ...base, alg: "rsa" }],
      ["jti outside the alphabet", { ...base, jti: "bad jti" }],
      ["jti too long", { ...base, jti: "a".repeat(129) }],
      ["relative execPath", { ...base, execPath: "usr/bin/git" }],
      ["execPath with ..", { ...base, execPath: "/usr/../bin/git" }],
      ["bad binarySha256", { ...base, binarySha256: "AB".repeat(32) }],
      ["NUL in argv", { ...base, argv: ["a\0b"] }],
      ["too many argv items", { ...base, argv: Array.from({ length: 129 }, () => "x") }],
      ["over-long argv item", { ...base, argv: ["x".repeat(1025)] }],
      ["relative cwd", { ...base, cwd: "repo" }],
      ["callerUid below 1", { ...base, callerUid: 0 }],
      ["timeoutMs below the floor", { ...base, timeoutMs: 1 }],
      ["timeoutMs above the ceiling", { ...base, timeoutMs: 600_001 }],
      ["maxOutputBytes below 1024", { ...base, maxOutputBytes: 1 }],
      ["negative iat", { ...base, iat: -1 }],
      ["unknown key", { ...base, profile: "root" }],
    ];
    for (const [label, claim] of cases) {
      expect(SudoGrantPayloadDto.validate(claim).ok, label).toBe(false);
    }
  });

  test("rejects a missing required field and a non-object input", () => {
    const { cwd: _cwd, ...noCwd } = validPayload();
    expect(SudoGrantPayloadDto.validate(noCwd).ok).toBe(false);
    expect(SudoGrantPayloadDto.validate("nope").ok).toBe(false);
    expect(SudoGrantPayloadDto.validate(null).ok).toBe(false);
  });
});

describe("SudoGrantEnvelopeDto — the shared envelope shape", () => {
  test("carries the pinned refusal message and rejects unknown keys", () => {
    const missing = SudoGrantEnvelopeDto.validate({ payloadB64: "abc" });
    expect(missing.ok).toBe(false);
    if (!missing.ok) {
      expect(missing.issues[0]?.message).toBe(GRANT_ENVELOPE_CARRY_MESSAGE);
    }
    const wrongType = SudoGrantEnvelopeDto.validate({ payloadB64: 1, sigB64: "x" });
    expect(wrongType.ok).toBe(false);
    if (!wrongType.ok) {
      expect(wrongType.issues[0]?.message).toBe(GRANT_ENVELOPE_CARRY_MESSAGE);
    }
    expect(SudoGrantEnvelopeDto.validate({ payloadB64: "a", sigB64: "b", extra: 1 }).ok).toBe(
      false,
    );
    expect(SudoGrantEnvelopeDto.validate({ payloadB64: "a", sigB64: "b" }).ok).toBe(true);
  });
});

describe("isWellFormedGrantEnvelope — hardening before any decode", () => {
  test("accepts strict base64url halves within the size cap", () => {
    expect(isWellFormedGrantEnvelope({ payloadB64: "abc-DEF_123", sigB64: "x" })).toBe(true);
  });

  test("refuses bad alphabet, oversize, wrong types and non-objects", () => {
    const cap = SUDO_REQUEST_LIMITS.maxGrantEnvelopeBytes;
    expect(isWellFormedGrantEnvelope({ payloadB64: "not base64!", sigB64: "x" })).toBe(false);
    expect(isWellFormedGrantEnvelope({ payloadB64: "abc=", sigB64: "x" })).toBe(false);
    expect(isWellFormedGrantEnvelope({ payloadB64: "a".repeat(cap), sigB64: "x" })).toBe(false);
    expect(isWellFormedGrantEnvelope({ payloadB64: "a", sigB64: "b".repeat(cap) })).toBe(false);
    expect(isWellFormedGrantEnvelope({ payloadB64: 42, sigB64: "x" })).toBe(false);
    expect(isWellFormedGrantEnvelope({ payloadB64: "a" })).toBe(false);
    expect(isWellFormedGrantEnvelope(null)).toBe(false);
    expect(isWellFormedGrantEnvelope("x")).toBe(false);
    expect(isWellFormedGrantEnvelope(["a", "b"])).toBe(false);
  });
});

describe("decodeGrantPayload — UTF-8-safe base64url JSON decode", () => {
  function encode(value: unknown): string {
    return Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
  }

  test("round-trips ASCII and non-ASCII claims", () => {
    expect(decodeGrantPayload(encode({ a: 1 }))).toEqual({ a: 1 });
    // Non-ASCII argv/cwd must decode to the same strings the signer wrote —
    // a latin1 read would mojibake them while the signature still verified.
    // (Latin-script multi-byte UTF-8 only, per AGENTS.md.)
    const claim = { argv: ["prüfen", "naïve"], cwd: "/répertoire" };
    expect(decodeGrantPayload(encode(claim))).toEqual(claim);
  });

  test("answers null for corrupt input", () => {
    expect(decodeGrantPayload("!!!")).toBeNull();
    expect(decodeGrantPayload(Buffer.from("not json", "utf8").toString("base64url"))).toBeNull();
  });
});

describe("the shared sudo field rules (DRY-15)", () => {
  test("isBareCommandName refuses paths, NUL and the relative dots", () => {
    expect(isBareCommandName("systemctl")).toBe(true);
    expect(isBareCommandName("git")).toBe(true);
    // Emptiness is NOT this predicate's job — callers pair it with
    // @IsNotEmpty/@MinLength, exactly as before.
    for (const bad of ["usr/bin/git", "/bin/git", "a\0b", ".", "..", 42, null]) {
      expect(isBareCommandName(bad), JSON.stringify(bad)).toBe(false);
    }
  });

  test("isSudoExecPath is absolute, ..-free and control-char-free", () => {
    expect(isSudoExecPath("/usr/bin/git")).toBe(true);
    for (const bad of ["usr/bin/git", "/usr/../bin/git", "/usr/bi\0n/git", "/usr/bin/a\tb", 42]) {
      expect(isSudoExecPath(bad), JSON.stringify(bad)).toBe(false);
    }
  });

  test("SUDO_ARGS_LIMITS derives from SUDO_REQUEST_LIMITS", () => {
    expect(SUDO_ARGS_LIMITS).toEqual({
      maxSize: SUDO_REQUEST_LIMITS.maxArgs,
      itemMaxLength: SUDO_REQUEST_LIMITS.maxArgLength,
      itemNoNul: true,
    });
  });

  test("clampSudoTimeoutMs clamps into range and passes non-numbers through", () => {
    expect(clampSudoTimeoutMs(60_000)).toBe(60_000);
    expect(clampSudoTimeoutMs(1)).toBe(SUDO_REQUEST_LIMITS.minTimeoutMs);
    expect(clampSudoTimeoutMs(10_000_000)).toBe(SUDO_REQUEST_LIMITS.maxTimeoutMs);
    expect(clampSudoTimeoutMs(1.5)).toBe(1.5);
    expect(clampSudoTimeoutMs("5000")).toBe("5000");
    expect(clampSudoTimeoutMs(undefined)).toBeUndefined();
  });

  test("GRANT_JTI_RE is the unit-safe alphabet", () => {
    expect(GRANT_JTI_RE.test("jti-test_1")).toBe(true);
    expect(GRANT_JTI_RE.test("bad jti")).toBe(false);
    expect(GRANT_JTI_RE.test("a".repeat(129))).toBe(false);
  });
});
