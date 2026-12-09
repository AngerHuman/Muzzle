import { IsDefined, IsInt, IsNullable, IsString, Max, Min } from "@muzzle/validator";
import { MAX_OP_ID, MESSAGE_TYPE } from "./constants";
import { defineMessage, type MessageEntry } from "./entry";

/** Host-facing events: the kernel routes them, the hosts interpret them. */

class EventDto {
  @Max(MAX_OP_ID)
  @Min(1)
  @IsInt()
  eventId: number;

  @IsString()
  kind: string;

  @IsDefined()
  @IsNullable()
  payload: unknown;
}

export interface Event extends EventDto {
  type: "event";
}

class EventAckDto {
  @Max(MAX_OP_ID)
  @Min(1)
  @IsInt()
  eventId: number;
}

export interface EventAck extends EventAckDto {
  type: "eventAck";
}

export const eventEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.EVENT,
  kind: "event",
  name: "EVENT",
  maxBody: 8 * 1024,
  dto: EventDto,
});

export const eventAckEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.EVENT_ACK,
  kind: "eventAck",
  name: "EVENT_ACK",
  maxBody: 1 * 1024,
  dto: EventAckDto,
});
