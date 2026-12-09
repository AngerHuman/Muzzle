import {
  IsIn,
  IsInt,
  IsNullable,
  IsNumber,
  IsOptional,
  IsString,
  Max,
  MaxBytes,
  Min,
} from "@muzzle/validator";
import { WIRE_CLOSE_CODES, WIRE_CLOSE_REASON_MAX_BYTES, type WireCloseCode } from "../close";
import { MAX_U32, MESSAGE_TYPE } from "./constants";
import { WireMessage } from "./decorate";
import type { BaseWireMessage } from "./entry";
import { NoNegativeZero } from "./fields";

/** Kernel-plane control frames: ping/pong keepalives, drain, close. */

@WireMessage({ maxBody: 1 * 1024 })
export class Ping implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.PING;

  /** Sender clock in ms; any finite non-negative number. */
  @IsNumber()
  @Min(0)
  @NoNegativeZero
  ts: number;
}

@WireMessage({ maxBody: 1 * 1024 })
export class Pong implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.PONG;

  /** When this pong was sent, on the responder's clock. */
  @IsNumber()
  @Min(0)
  @NoNegativeZero
  ts: number;

  /** The `ts` of the ping this pong answers: the pinger's correlation token. */
  @IsNumber()
  @Min(0)
  @NoNegativeZero
  echo: number;
}

@WireMessage({ maxBody: 2 * 1024 })
export class Drain implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.DRAIN;

  @Max(MAX_U32)
  @Min(1)
  @IsInt()
  deadlineMs: number;

  @IsString()
  reason: string;

  @Max(MAX_U32)
  @Min(0)
  @IsInt()
  @NoNegativeZero
  @IsOptional()
  retryAfterMs?: number;
}

@WireMessage({ maxBody: 1 * 1024 })
export class DrainAck implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.DRAIN_ACK;

  @Max(MAX_U32)
  @Min(0)
  @IsInt()
  @NoNegativeZero
  inFlight: number;
}

/**
 * The close frame. `code` is restricted to `WIRE_CLOSE_CODES`: 1006 means "the
 * transport died without a close handshake" and is never sent. `reason` is
 * capped at 1024 UTF-8 bytes so a farewell cannot be used as a data channel.
 *
 * Step 3 derives the kernel's table from this one
 * (`TunnelCloseCode = WireCloseCode | 1006`) — the codec only knows the codes
 * that are legal on the wire.
 */
@WireMessage({ maxBody: 2 * 1024 })
export class Bye implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.BYE;

  @IsIn(WIRE_CLOSE_CODES)
  code: WireCloseCode;

  @MaxBytes(WIRE_CLOSE_REASON_MAX_BYTES)
  @IsString()
  reason: string;

  @Max(MAX_U32)
  @Min(0)
  @IsInt()
  @NoNegativeZero
  @IsOptional()
  retryAfterMs?: number;

  @IsOptional()
  @IsNullable()
  details?: unknown;
}
