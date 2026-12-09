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
import { WireMessage } from "./decorate";
import type { BaseWireMessage } from "./entry";
import { NoNegativeZero } from "./fields";

/** Operation messages. `params`/`result`/`details` are opaque JSON. */

@WireMessage({ maxBody: 128 * 1024 })
export class Op implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.OP;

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

@WireMessage({ maxBody: 128 * 1024 })
export class OpResult implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.RESULT;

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

@WireMessage({ maxBody: 16 * 1024 })
export class ErrorMessage implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.ERROR;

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
