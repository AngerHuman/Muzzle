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
  kind: "ping",
  name: "PING",
  maxBody: 1 * 1024,
  dto: PingDto,
  empty: () => ({ type: "ping", ts: 0 }),
});

export const pongEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.PONG,
  kind: "pong",
  name: "PONG",
  maxBody: 1 * 1024,
  dto: PongDto,
  empty: () => ({ type: "pong", ts: 0 }),
});

export const drainEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.DRAIN,
  kind: "drain",
  name: "DRAIN",
  maxBody: 2 * 1024,
  dto: DrainDto,
});

export const drainAckEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.DRAIN_ACK,
  kind: "drainAck",
  name: "DRAIN_ACK",
  maxBody: 1 * 1024,
  dto: DrainAckDto,
});

export const byeEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.BYE,
  kind: "bye",
  name: "BYE",
  maxBody: 2 * 1024,
  dto: ByeDto,
});
