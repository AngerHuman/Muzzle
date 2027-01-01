import { describe, expect, test } from "bun:test";
import { OPERATION_LIMITS } from "@muzzle/protocol/operations";
import { OperationsError } from "./types";
import {
  validateOperationIdempotencyKey,
  validateOperationKind,
  validateOperationSummary,
  validateOperationsCancelParams,
  validateOperationsClaimParams,
  validateOperationsGetParams,
  validateOperationsWaitParams,
} from "./validation";

/**
 * The operations validation DTOs: the op_<48hex> id shape, the waitMs bounds,
 * strict unknown-key rejection, and the adapter-facing kind/summary/
 * idempotency-key validators. Every violation lifts to
 * `OperationsError("bad_request", <message>, { reason: <field> })`.
 */

const VALID_ID = `op_${"0123456789abcdef".repeat(3)}`;

/** Runs the validator, expecting an OperationsError; returns it. */
function catchBadRequest(fn: () => unknown): OperationsError {
  try {
    fn();
  } catch (error) {
    if (error instanceof OperationsError) return error;
    throw error;
  }
  throw new Error("expected an OperationsError, but validation succeeded");
}

describe("operation id params DTOs", () => {
  test("accepts a well-formed op_<48hex> id for get/claim/cancel", () => {
    expect(validateOperationsGetParams({ operationId: VALID_ID }).operationId).toBe(VALID_ID);
    expect(validateOperationsClaimParams({ operationId: VALID_ID }).operationId).toBe(VALID_ID);
    expect(validateOperationsCancelParams({ operationId: VALID_ID }).operationId).toBe(VALID_ID);
  });

  test("rejects malformed ids with reason operationId", () => {
    for (const bad of [
      "op_abc",
      `op_${"A".repeat(48)}`,
      `sr_${"a".repeat(48)}`,
      `op_${"a".repeat(47)}`,
      `op_${"a".repeat(49)}`,
      "",
      42,
      null,
    ]) {
      const error = catchBadRequest(() => validateOperationsGetParams({ operationId: bad }));
      expect(error.code).toBe("bad_request");
      expect(error.details?.reason).toBe("operationId");
    }
  });

  test("rejects unknown keys (STRICT)", () => {
    const error = catchBadRequest(() =>
      validateOperationsGetParams({ operationId: VALID_ID, operation_id: VALID_ID }),
    );
    expect(error.code).toBe("bad_request");
  });

  test("rejects a non-object params shape with reason params", () => {
    const error = catchBadRequest(() => validateOperationsGetParams("nope"));
    expect(error.code).toBe("bad_request");
    expect(error.details?.reason).toBe("params");
  });
});

describe("operations.wait params DTO", () => {
  test("accepts the id alone and with an in-range waitMs", () => {
    expect(validateOperationsWaitParams({ operationId: VALID_ID })).toEqual({
      operationId: VALID_ID,
    });
    expect(validateOperationsWaitParams({ operationId: VALID_ID, waitMs: 5_000 })).toEqual({
      operationId: VALID_ID,
      waitMs: 5_000,
    });
  });

  test("rejects out-of-range and non-integer waitMs", () => {
    for (const bad of [0, 999, OPERATION_LIMITS.maxWaitMs + 1, 1.5, "5000"]) {
      const error = catchBadRequest(() =>
        validateOperationsWaitParams({ operationId: VALID_ID, waitMs: bad }),
      );
      expect(error.code).toBe("bad_request");
      expect(error.details?.reason).toBe("waitMs");
    }
  });

  test("accepts the boundary values", () => {
    expect(
      validateOperationsWaitParams({
        operationId: VALID_ID,
        waitMs: OPERATION_LIMITS.minWaitMs,
      }).waitMs,
    ).toBe(OPERATION_LIMITS.minWaitMs);
    expect(
      validateOperationsWaitParams({
        operationId: VALID_ID,
        waitMs: OPERATION_LIMITS.maxWaitMs,
      }).waitMs,
    ).toBe(OPERATION_LIMITS.maxWaitMs);
  });
});

describe("adapter-facing validators", () => {
  test("kind accepts the listed kinds and rejects anything else", () => {
    for (const kind of [
      "sudo.exec",
      "secret.plain",
      "secret.inject",
      "secret.browser",
      "browser.takeover",
    ] as const) {
      expect(validateOperationKind(kind)).toBe(kind);
    }
    for (const bad of ["browser.unknown", "sudo", "", 42, null, ["sudo.exec"]]) {
      const error = catchBadRequest(() => validateOperationKind(bad));
      expect(error.code).toBe("bad_request");
    }
  });

  test("summary must be a non-empty bounded string", () => {
    expect(validateOperationSummary("Run cat as root")).toBe("Run cat as root");
    expect(catchBadRequest(() => validateOperationSummary("")).code).toBe("bad_request");
    expect(
      catchBadRequest(() =>
        validateOperationSummary("x".repeat(OPERATION_LIMITS.maxSummaryLength + 1)),
      ).code,
    ).toBe("bad_request");
    expect(catchBadRequest(() => validateOperationSummary(42)).code).toBe("bad_request");
  });

  test("idempotency key must be a non-empty bounded string", () => {
    expect(validateOperationIdempotencyKey("key-1")).toBe("key-1");
    expect(catchBadRequest(() => validateOperationIdempotencyKey("")).code).toBe("bad_request");
    expect(
      catchBadRequest(() =>
        validateOperationIdempotencyKey("x".repeat(OPERATION_LIMITS.maxIdempotencyKeyLength + 1)),
      ).code,
    ).toBe("bad_request");
  });
});
