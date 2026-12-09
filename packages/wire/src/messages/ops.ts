import {
  IsBoolean,
  IsDefined,
  IsInt,
  IsNullable,
  IsNumber,
  IsOptional,
  IsString,
  Max,
  Min,
} from "@muzzle/validator";
import { MAX_OP_ID, MAX_U32, MESSAGE_TYPE } from "./constants";
import { defineMessage, type MessageEntry } from "./entry";
import { NoNegativeZero } from "./fields";

/** Operation messages. `params`/`result`/`details` are opaque JSON. */

class OpDto {
  @Max(MAX_OP_ID)
  @Min(1)
  @IsInt()
  opId: number;

  @IsString()
  method: string;

  /** Present but unconstrained: the method decides what it means. */
  @IsDefined()
  @IsNullable()
  params: unknown;

  @Max(MAX_U32)
  @Min(1)
  @IsInt()
  deadlineMs: number;

  @IsString()
  @IsOptional()
  idempotencyKey?: string;
}

export interface Op extends OpDto {
  type: "op";
}

class OpResultDto {
  @Max(MAX_OP_ID)
  @Min(1)
  @IsInt()
  opId: number;

  @IsDefined()
  @IsNullable()
  result: unknown;

  @IsNumber()
  @Min(0)
  @NoNegativeZero
  durationMs: number;
}

export interface OpResult extends OpResultDto {
  type: "result";
}

class ErrorDto {
  /** `null` means "not tied to an op" (a handshake or transport failure). */
  @Max(MAX_OP_ID)
  @Min(0)
  @IsInt()
  @NoNegativeZero
  @IsNullable()
  opId: number | null;

  @IsString()
  code: string;

  @IsString()
  message: string;

  @IsBoolean()
  retryable: boolean;

  @IsOptional()
  @IsNullable()
  details?: unknown;

  @IsString()
  @IsOptional()
  requestId?: string;
}

export interface ErrorMessage extends ErrorDto {
  type: "error";
}

export const opEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.OP,
  kind: "op",
  name: "OP",
  maxBody: 128 * 1024,
  dto: OpDto,
});

export const resultEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.RESULT,
  kind: "result",
  name: "RESULT",
  maxBody: 128 * 1024,
  dto: OpResultDto,
});

export const errorEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.ERROR,
  kind: "error",
  name: "ERROR",
  maxBody: 16 * 1024,
  dto: ErrorDto,
});
