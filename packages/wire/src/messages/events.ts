import { IsDefined, IsInt, IsNullable, IsString, Max, Min } from "@muzzle/validator";
import { MAX_OP_ID, MESSAGE_TYPE } from "./constants";
import { WireMessage } from "./decorate";
import type { BaseWireMessage } from "./entry";

/** Host-facing events: the kernel routes them, the hosts interpret them. */

@WireMessage({ maxBody: 8 * 1024 })
export class Event implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.EVENT;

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

@WireMessage({ maxBody: 1 * 1024 })
export class EventAck implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.EVENT_ACK;

  @Max(MAX_OP_ID)
  @Min(1)
  @IsInt()
  eventId: number;
}
