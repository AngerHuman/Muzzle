import { describe, expect, test } from "bun:test";
import { IsInt, IsOptional, Max, Min, STRICT_VALIDATE_OPTIONS, Validator } from "@muzzle/validator";
import { OPERATION_LIMITS } from "./operations";
import {
  OPERATION_ID_MESSAGE,
  OperationIdBaseDto,
  OperationIdRefBaseDto,
  OperationWaitBaseDto,
  operationWaitMessage,
} from "./operations-dto";

const VALID_ID = `op_${"a".repeat(48)}`;

describe("operation id base DTO (DRY-14)", () => {
  test("accepts the op_<48hex> shape and rejects malformed ids with the shared message", () => {
    expect(OperationIdBaseDto.validate({ operationId: VALID_ID }).ok).toBe(true);
    const bad = OperationIdBaseDto.validate({ operationId: "op_abc" });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.issues[0]?.message).toBe(OPERATION_ID_MESSAGE);
    expect(OperationIdBaseDto.validate({ operationId: 42 }).ok).toBe(false);
    expect(OperationIdBaseDto.validate({}).ok).toBe(false);
  });

  test("default options strip unknown keys; a strict subclass rejects them", () => {
    // The lenient base strips (audit reads).
    const lenient = OperationIdBaseDto.validate({ operationId: VALID_ID, extra: true });
    expect(lenient.ok).toBe(true);
    if (lenient.ok) expect(lenient.value).toEqual({ operationId: VALID_ID });

    class StrictIdDto extends OperationIdBaseDto {
      static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
    }
    expect(StrictIdDto.validate({ operationId: VALID_ID, extra: true }).ok).toBe(false);
    expect(StrictIdDto.validate({ operationId: VALID_ID }).ok).toBe(true);
  });
});

describe("operation wait base DTO (DRY-14)", () => {
  test("waitMs is optional and bounded by OPERATION_LIMITS with the shared message", () => {
    expect(OperationWaitBaseDto.validate({ operationId: VALID_ID }).ok).toBe(true);
    expect(
      OperationWaitBaseDto.validate({
        operationId: VALID_ID,
        waitMs: OPERATION_LIMITS.minWaitMs,
      }).ok,
    ).toBe(true);
    expect(
      OperationWaitBaseDto.validate({
        operationId: VALID_ID,
        waitMs: OPERATION_LIMITS.maxWaitMs,
      }).ok,
    ).toBe(true);

    const tooSmall = OperationWaitBaseDto.validate({
      operationId: VALID_ID,
      waitMs: OPERATION_LIMITS.minWaitMs - 1,
    });
    expect(tooSmall.ok).toBe(false);
    if (!tooSmall.ok) expect(tooSmall.issues[0]?.message).toBe(operationWaitMessage("waitMs"));

    expect(
      OperationWaitBaseDto.validate({
        operationId: VALID_ID,
        waitMs: OPERATION_LIMITS.maxWaitMs + 1,
      }).ok,
    ).toBe(false);
    expect(OperationWaitBaseDto.validate({ operationId: VALID_ID, waitMs: 1.5 }).ok).toBe(false);
  });

  test("the wait message is parameterized by the surface field name", () => {
    expect(operationWaitMessage("waitMs")).toBe(
      `waitMs must be a whole number of milliseconds between ${OPERATION_LIMITS.minWaitMs} and ${OPERATION_LIMITS.maxWaitMs}.`,
    );
    expect(operationWaitMessage("timeoutMs")).toContain("timeoutMs must be");
  });

  test("a subclass adds its own field name without redeclaring the inherited id", () => {
    // The MCP shape: inherited operationId + a locally named wait field.
    class McpWaitDto extends OperationIdBaseDto {
      @Max(OPERATION_LIMITS.maxWaitMs, operationWaitMessage("timeoutMs"))
      @Min(OPERATION_LIMITS.minWaitMs, operationWaitMessage("timeoutMs"))
      @IsInt(operationWaitMessage("timeoutMs"))
      @IsOptional()
      timeoutMs?: number;
    }
    expect(McpWaitDto.validate({ operationId: VALID_ID, timeoutMs: 5_000 }).ok).toBe(true);
    // The wire name is NOT accepted on the MCP-shaped DTO (strict subclass).
    class StrictMcpWaitDto extends McpWaitDto {
      static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
    }
    expect(StrictMcpWaitDto.validate({ operationId: VALID_ID, waitMs: 5_000 }).ok).toBe(false);
    expect(StrictMcpWaitDto.validate({ operationId: VALID_ID, timeoutMs: 500 }).ok).toBe(false);
  });
});

describe("operation id ref base DTO (lenient audit read)", () => {
  test("the id is optional and a malformed id fails without throwing", () => {
    expect(OperationIdRefBaseDto.validate({}).ok).toBe(true);
    expect(OperationIdRefBaseDto.validate({ operationId: VALID_ID }).ok).toBe(true);
    expect(OperationIdRefBaseDto.validate({ operationId: "bad" }).ok).toBe(false);
    // Unknown keys are stripped, not rejected (default options).
    const parsed = OperationIdRefBaseDto.validate({ operationId: VALID_ID, waitMs: 1 });
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(parsed.value).toEqual({ operationId: VALID_ID });
  });
});

describe("base DTO inheritance contract", () => {
  test("the bases extend Validator and inherit the static validate API", () => {
    expect(OperationIdBaseDto.prototype instanceof Validator).toBe(true);
    expect(OperationWaitBaseDto.prototype instanceof OperationIdBaseDto).toBe(true);
    expect(typeof OperationIdBaseDto.validate).toBe("function");
    expect(typeof OperationWaitBaseDto.validatePartial).toBe("function");
  });
});
