import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  ACTIVE_OPERATION_STATUSES,
  canonicalOperationJson,
  computeOperationRequestHash,
  isOperationClaimResult,
  isOperationId,
  isOperationSnapshot,
  OPERATION_ERROR_CODES,
  OPERATION_EXPIRED_ERROR_CODE,
  OPERATION_ID_RE,
  OPERATION_KINDS,
  OPERATION_LIMITS,
  OPERATION_STAMPED_ERROR_CODES,
  OPERATION_STATUSES,
  OPERATIONS_CAPABILITY,
  OPERATIONS_METHODS,
  sha256HexSync,
  TERMINAL_OPERATION_STATUSES,
} from "./operations";
import { OPS_METHOD_NAMES } from "./vocabulary";

describe("sha256HexSync", () => {
  test("matches well-known SHA-256 vectors", () => {
    expect(sha256HexSync("")).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    expect(sha256HexSync("abc")).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    expect(sha256HexSync("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")).toBe(
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    );
  });

  test("matches node:crypto on multi-block and non-ASCII input", () => {
    const long = "x".repeat(1000) + "héllo wörld ✓";
    const expected = createHash("sha256").update(long, "utf8").digest("hex");
    expect(sha256HexSync(long)).toBe(expected);
  });
});

describe("canonicalOperationJson", () => {
  test("sorts object keys recursively", () => {
    expect(canonicalOperationJson({ b: 1, a: { d: 2, c: 3 } })).toBe('{"a":{"c":3,"d":2},"b":1}');
  });

  test("strips undefined object fields and undefined array items", () => {
    expect(canonicalOperationJson({ a: 1, b: undefined, c: [1, undefined, 2] })).toBe(
      '{"a":1,"c":[1,2]}',
    );
  });

  test("keeps null distinct from an absent field", () => {
    expect(canonicalOperationJson({ a: null })).toBe('{"a":null}');
    expect(canonicalOperationJson({})).toBe("{}");
  });
});

describe("computeOperationRequestHash", () => {
  test("is stable across key order and undefined-vs-omitted optionals", () => {
    const a = computeOperationRequestHash("sudo.exec", {
      command: "cat",
      args: ["-u"],
      cwd: "/root",
      timeoutMs: undefined,
    });
    const b = computeOperationRequestHash("sudo.exec", {
      cwd: "/root",
      args: ["-u"],
      command: "cat",
    });
    expect(a).toBe(b);
    expect(a).toMatch(/^[0-9a-f]{64}$/);
  });

  test("includes kind as a top-level field: different kinds never collide", () => {
    const payload = { command: "cat", cwd: "/root" };
    expect(computeOperationRequestHash("sudo.exec", payload)).not.toBe(
      computeOperationRequestHash("secret.plain", payload),
    );
  });

  test("different params produce different hashes (no replay across params)", () => {
    const base = computeOperationRequestHash("sudo.exec", { command: "cat", cwd: "/root" });
    expect(computeOperationRequestHash("sudo.exec", { command: "cat", cwd: "/etc" })).not.toBe(
      base,
    );
    expect(computeOperationRequestHash("sudo.exec", { command: "ls", cwd: "/root" })).not.toBe(
      base,
    );
    expect(
      computeOperationRequestHash("sudo.exec", { command: "cat", cwd: "/root", args: ["-u"] }),
    ).not.toBe(base);
  });

  test("legacy requestId exclusion: the helper hashes the payload it is given", () => {
    // The caller normalizes legacy fallbacks BEFORE hashing: a retry that
    // carried the key in `requestId` instead of the frame `idempotencyKey`
    // must hash identically, so `requestId` is excluded from the payload the
    // caller passes here. The helper itself treats its input as canonical.
    const withLegacyField = { command: "cat", cwd: "/root", requestId: "sr_abc" };
    const normalized = { command: "cat", cwd: "/root" };
    const { requestId: _excluded, ...withoutLegacy } = withLegacyField;
    expect(computeOperationRequestHash("sudo.exec", withoutLegacy)).toBe(
      computeOperationRequestHash("sudo.exec", normalized),
    );
    // ...and a payload that still carries requestId hashes differently — the
    // exclusion is the caller's contract, not the helper's guess.
    expect(computeOperationRequestHash("sudo.exec", withLegacyField)).not.toBe(
      computeOperationRequestHash("sudo.exec", normalized),
    );
  });

  test("matches an independent node:crypto computation of the canonical form", () => {
    const kind = "secret.inject";
    const payload = { key: "token", env: { B: "value", A: "value" }, command: "sh" };
    const canonical = canonicalOperationJson({ kind, payload });
    const expected = createHash("sha256").update(canonical, "utf8").digest("hex");
    expect(computeOperationRequestHash(kind, payload)).toBe(expected);
  });

  test("cyclic payloads are refused with a clear TypeError", () => {
    const cyclic: Record<string, unknown> = { command: "cat" };
    cyclic.self = cyclic;
    expect(() => computeOperationRequestHash("sudo.exec", cyclic)).toThrow(TypeError);
    expect(() => computeOperationRequestHash("sudo.exec", cyclic)).toThrow(/cyclic/);

    const a: Record<string, unknown> = {};
    const b: Record<string, unknown> = { a };
    a.b = b;
    expect(() => computeOperationRequestHash("sudo.exec", a)).toThrow(TypeError);

    // A pathological toJSON returning `this` is a cycle too.
    const pathological = {
      toJSON() {
        return this;
      },
    };
    expect(() => computeOperationRequestHash("sudo.exec", pathological)).toThrow(TypeError);
  });

  test("shared (non-cyclic) sub-objects hash fine — the guard tracks the path only", () => {
    const shared = { cwd: "/root" };
    const payload = { first: shared, second: shared };
    expect(() => computeOperationRequestHash("sudo.exec", payload)).not.toThrow();
    expect(computeOperationRequestHash("sudo.exec", payload)).toBe(
      computeOperationRequestHash("sudo.exec", {
        first: { cwd: "/root" },
        second: { cwd: "/root" },
      }),
    );
  });

  test("toJSON() objects normalize through it: an instance hashes like its JSON twin", () => {
    const date = new Date("2026-01-01T00:00:00.000Z");
    expect(computeOperationRequestHash("sudo.exec", { at: date })).toBe(
      computeOperationRequestHash("sudo.exec", { at: "2026-01-01T00:00:00.000Z" }),
    );

    const url = new URL("https://example.com/path?q=1");
    expect(computeOperationRequestHash("secret.browser", { url })).toBe(
      computeOperationRequestHash("secret.browser", { url: "https://example.com/path?q=1" }),
    );

    class Custom {
      constructor(private readonly value: string) {}
      toJSON() {
        return { wrapped: this.value };
      }
    }
    expect(computeOperationRequestHash("sudo.exec", { custom: new Custom("x") })).toBe(
      computeOperationRequestHash("sudo.exec", { custom: { wrapped: "x" } }),
    );
  });
});

describe("operation vocabulary", () => {
  test("the wire methods are in the shared OPS_METHOD_NAMES catalog", () => {
    for (const method of OPERATIONS_METHODS) {
      expect(OPS_METHOD_NAMES).toContain(method);
    }
  });

  test("OPERATIONS_METHODS is exactly the operations.* slice of the catalog (SSOT-04)", () => {
    const slice = OPS_METHOD_NAMES.filter((name) => name.startsWith("operations."));
    expect([...OPERATIONS_METHODS] as readonly string[]).toEqual(slice);
    // And the derivation is complete in both directions.
    expect(OPERATIONS_METHODS.length).toBe(slice.length);
  });

  test("the capability token is not a wire method", () => {
    expect(OPERATIONS_CAPABILITY).toBe("operations.v1");
    expect(OPS_METHOD_NAMES as readonly string[]).not.toContain(OPERATIONS_CAPABILITY);
  });

  test("active and terminal statuses partition the lifecycle", () => {
    expect([...ACTIVE_OPERATION_STATUSES, ...TERMINAL_OPERATION_STATUSES].sort()).toEqual(
      [...OPERATION_STATUSES].sort(),
    );
  });

  test("the kind list is the DTO-validated enum (no DB enum)", () => {
    expect(OPERATION_KINDS).toEqual([
      "sudo.exec",
      "secret.plain",
      "secret.inject",
      "secret.browser",
      "browser.takeover",
    ]);
  });

  test("the operation id shape is op_ + 48 lowercase hex (51 chars)", () => {
    expect(OPERATION_ID_RE.test(`op_${"a".repeat(48)}`)).toBe(true);
    expect(OPERATION_ID_RE.test(`op_${"a".repeat(47)}`)).toBe(false);
    expect(OPERATION_ID_RE.test(`op_${"A".repeat(48)}`)).toBe(false);
    expect(OPERATION_ID_RE.test(`sr_${"a".repeat(48)}`)).toBe(false);
    expect("op_" + "a".repeat(48)).toHaveLength(51);
  });

  test("the error-code list covers the contract codes", () => {
    for (const code of [
      "not_found",
      "operation_not_ready",
      "operation_already_consumed",
      "operation_already_terminal",
      "operation_terminal",
      "operation_failed",
      "operation_unsupported",
    ] as const) {
      expect(OPERATION_ERROR_CODES).toContain(code);
    }
  });

  test("the one error-code table contains every stamped code (SSOT-06)", () => {
    // The pre-0.10.13 gap: the server stamped operation_expired while the
    // advertised list omitted it. Every stamped code now belongs to the table.
    for (const code of Object.values(OPERATION_STAMPED_ERROR_CODES)) {
      expect(OPERATION_ERROR_CODES).toContain(code);
    }
    expect(OPERATION_ERROR_CODES).toContain("operation_expired");
    expect(OPERATION_EXPIRED_ERROR_CODE).toBe("operation_expired");
    expect(OPERATION_ERROR_CODES).toContain(OPERATION_EXPIRED_ERROR_CODE);
  });

  test("the stamped-code singletons keep their documented values", () => {
    expect(OPERATION_STAMPED_ERROR_CODES).toEqual({
      expired: "operation_expired",
      failed: "operation_failed",
      materializationFailed: "materialization_failed",
      exclaveRevoked: "exclave_revoked",
      sudoGateClosed: "sudo_gate_closed",
    });
  });

  test("the active limits match the ticket (10 per exclave / 50 global)", () => {
    expect(OPERATION_LIMITS.maxActivePerExclave).toBe(10);
    expect(OPERATION_LIMITS.maxActiveGlobal).toBe(50);
  });
});

describe("runtime guards", () => {
  test("isOperationId accepts only the op_<48hex> shape", () => {
    expect(isOperationId(`op_${"0123456789abcdef".repeat(3)}`)).toBe(true);
    expect(isOperationId("op_xyz")).toBe(false);
    expect(isOperationId(42)).toBe(false);
    expect(isOperationId(null)).toBe(false);
  });

  test("isOperationSnapshot validates the structured snapshot shape", () => {
    const snapshot = {
      operationId: `op_${"a".repeat(48)}`,
      kind: "sudo.exec",
      status: "waiting_human",
      requiresApproval: true,
      summary: "Run cat",
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
      expiresAt: "2026-01-01T00:05:00.000Z",
    };
    expect(isOperationSnapshot(snapshot)).toBe(true);
    expect(isOperationSnapshot({ ...snapshot, status: "bogus" })).toBe(false);
    expect(isOperationSnapshot({ ...snapshot, requiresApproval: "yes" })).toBe(false);
    expect(isOperationSnapshot(null)).toBe(false);
  });

  test("isOperationClaimResult requires operationId and kind", () => {
    expect(isOperationClaimResult({ operationId: "op_x", kind: "sudo.exec" })).toBe(true);
    expect(isOperationClaimResult({ operationId: "op_x" })).toBe(false);
    expect(isOperationClaimResult("nope")).toBe(false);
  });
});
