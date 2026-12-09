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
import { MAX_U32, MESSAGE_KIND, MESSAGE_MAX_BODY, MESSAGE_TYPE } from "./constants";
import { defineMessage, type MessageEntry } from "./entry";
import { NoNegativeZero } from "./fields";

/** Kernel-plane control frames: ping/pong keepalives, drain, close. */

class PingDto {
  /** Sender clock in ms; any finite non-negative number. */
  @IsNumber()
  @Min(0)
  @NoNegativeZero
  ts: number;
}

export interface Ping extends PingDto {
  type: "ping";
}

class PongDto {
  @IsNumber()
  @Min(0)
  @NoNegativeZero
  ts: number;

  @IsOptional()
  @IsNullable()
  echo?: unknown;
}

export interface Pong extends PongDto {
  type: "pong";
}

class DrainDto {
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

export interface Drain extends DrainDto {
  type: "drain";
}

class DrainAckDto {
  @Max(MAX_U32)
  @Min(0)
  @IsInt()
  @NoNegativeZero
  inFlight: number;
}

export interface DrainAck extends DrainAckDto {
  type: "drainAck";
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
class ByeDto {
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

export interface Bye extends ByeDto {
  type: "bye";
}

/**
 * `ping`/`pong` are the only types whose body may be empty: the frame reader
 * accepts a zero-length body for them, and these defaults stand in for the
 * omitted JSON object.
 */
export const pingEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.PING,
  kind: MESSAGE_KIND.PING,
  name: "PING",
  plane: "kernel",
  maxBody: MESSAGE_MAX_BODY.PING,
  dto: PingDto,
  empty: () => ({ type: MESSAGE_KIND.PING, ts: 0 }),
});

export const pongEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.PONG,
  kind: MESSAGE_KIND.PONG,
  name: "PONG",
  plane: "kernel",
  maxBody: MESSAGE_MAX_BODY.PONG,
  dto: PongDto,
  empty: () => ({ type: MESSAGE_KIND.PONG, ts: 0 }),
});

export const drainEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.DRAIN,
  kind: MESSAGE_KIND.DRAIN,
  name: "DRAIN",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.DRAIN,
  dto: DrainDto,
});

export const drainAckEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.DRAIN_ACK,
  kind: MESSAGE_KIND.DRAIN_ACK,
  name: "DRAIN_ACK",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.DRAIN_ACK,
  dto: DrainAckDto,
});

export const byeEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.BYE,
  kind: MESSAGE_KIND.BYE,
  name: "BYE",
  plane: "kernel",
  maxBody: MESSAGE_MAX_BODY.BYE,
  dto: ByeDto,
});
