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
import { WireMessageBase } from "./base";
import { MAX_OP_ID, MAX_U32, MESSAGE_TYPE } from "./constants";
import { WireMessage } from "./decorate";
import { NoNegativeZero } from "./fields";

/** Operation messages. `params`/`result`/`details` are opaque JSON. */

/**
 * The wire cap on an `Op` (request) body: 128 KiB. The codec rejects larger
 * bodies regardless of any advertised limit, so hosts (the server's welcome
 * `limits.maxBody`) clamp their configured cap to it. Requests deliberately
 * stay at 128 KiB — the inbound DoS boundary for the Hub does not grow with
 * the result cap below.
 */
export const OP_REQUEST_MAX_BYTES = 128 * 1024;

/**
 * The wire cap on an `OpResult` (result) body: 256 KiB. Results carry browser
 * snapshots and screenshots, so the Hub -> exclave direction gets a larger
 * cap than the request direction; still well under the global `WIRE_MAX_BODY`
 * (512 KiB, packages/wire/src/header.ts), so a maximal `OpResult` frame always
 * fits the frame layer.
 */
export const OP_RESULT_MAX_BYTES = 256 * 1024;

@WireMessage({ maxBody: OP_REQUEST_MAX_BYTES })
export class Op extends WireMessageBase {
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

@WireMessage({ maxBody: OP_RESULT_MAX_BYTES })
export class OpResult extends WireMessageBase {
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

/**
 * OP_CANCEL (T21): cancels one in-flight op by id. Capability-gated
 * (`op_cancel.v1` in the welcome/ready capabilities): a peer that did not
 * advertise it never receives one, and the optional-range type byte means
 * an unaware peer skips the frame instead of killing the tunnel.
 *
 * The body is deliberately minimal — the opId is the whole correlation.
 */
@WireMessage({ maxBody: 64 })
export class OpCancel extends WireMessageBase {
  readonly type = MESSAGE_TYPE.OP_CANCEL;

  @Max(MAX_OP_ID)
  @Min(1)
  @IsInt()
  opId: number;
}

/**
 * The wire cap on an `ErrorMessage` body: 16 KiB. Exported so hosts that
 * pre-encode error frames (the frame-budget reply path) measure against the
 * same constant the codec enforces.
 */
export const ERROR_MESSAGE_MAX_BYTES = 16 * 1024;

@WireMessage({ maxBody: ERROR_MESSAGE_MAX_BYTES })
export class ErrorMessage extends WireMessageBase {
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
