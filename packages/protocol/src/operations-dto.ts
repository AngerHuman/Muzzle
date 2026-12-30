/**
 * The shared operation-ID and wait-field DTO bases (0.10.13 DRY-14): ONE
 * owner for the `op_<48hex>` id rule and the bounded wait-slice rule that
 * the Hub wire surface (server/src/features/operations/validation.ts,
 * ops.ts) and the MCP tools (clients/basic/src/tools/operations.ts) used to
 * redeclare independently. The regex and the bounds come from
 * `@muzzle/protocol/operations`; this module owns the decorator stacks and
 * the refusal texts, so the surfaces cannot drift apart.
 *
 * Surfaces subclass the bases and add only what is genuinely theirs:
 * strict unknown-key options, an MCP root message, or the MCP field name
 * (`timeoutMs` next to the wire `waitMs` — declared on the subclass because
 * a field name cannot be inherited under a different name). Field callbacks
 * merge across the prototype chain by key, so a subclass must never
 * redeclare an inherited field.
 *
 * Runtime-pure (no node:/bun: imports), like the rest of
 * `@muzzle/protocol`.
 */

import { IsInt, IsOptional, IsString, Matches, Max, Min, Validator } from "@muzzle/validator";
import { OPERATION_ID_RE, OPERATION_LIMITS } from "./operations";

/** The one operation-id refusal text every surface shares. */
export const OPERATION_ID_MESSAGE = "operationId must match op_<48 lowercase hex chars>.";

/**
 * The one wait-bounds refusal text, parameterized by the surface's field
 * name (`waitMs` on the wire, `timeoutMs` on the MCP tool).
 */
export function operationWaitMessage(field: string): string {
  return `${field} must be a whole number of milliseconds between ${OPERATION_LIMITS.minWaitMs} and ${OPERATION_LIMITS.maxWaitMs}.`;
}

/**
 * Base DTO carrying the shared operation-id rule: `operationId` must be a
 * string matching `op_<48 lowercase hex>`. Default (lenient) options strip
 * unknown keys; strict surfaces override `validateOptions`.
 */
export class OperationIdBaseDto extends Validator {
  @Matches(OPERATION_ID_RE, OPERATION_ID_MESSAGE)
  @IsString(OPERATION_ID_MESSAGE)
  operationId: string;
}

/**
 * Base DTO adding the bounded wait slice under its wire name: `waitMs` is
 * an optional whole number of milliseconds inside `OPERATION_LIMITS`
 * (minWaitMs..maxWaitMs).
 */
export class OperationWaitBaseDto extends OperationIdBaseDto {
  @Max(OPERATION_LIMITS.maxWaitMs, operationWaitMessage("waitMs"))
  @Min(OPERATION_LIMITS.minWaitMs, operationWaitMessage("waitMs"))
  @IsInt(operationWaitMessage("waitMs"))
  @IsOptional()
  waitMs?: number;
}

/**
 * Lenient base for audit-side reads: the id is optional and a malformed id
 * simply yields no metadata (default options strip unknown keys, so the same
 * DTO reads get/wait/claim/cancel params).
 */
export class OperationIdRefBaseDto extends Validator {
  @Matches(OPERATION_ID_RE, OPERATION_ID_MESSAGE)
  @IsString(OPERATION_ID_MESSAGE)
  @IsOptional()
  operationId?: string;
}
