import { IsDefined, IsInt, IsNullable, IsString, Max, Min } from "@muzzle/validator";
import { WireMessageBase } from "./base";
import { MAX_OP_ID, MESSAGE_TYPE } from "./constants";
import { WireMessage } from "./decorate";

/** Host-facing events: the kernel routes them, the hosts interpret them. */

@WireMessage({ maxBody: 8 * 1024 })
export class Event extends WireMessageBase {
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
export class EventAck extends WireMessageBase {
  readonly type = MESSAGE_TYPE.EVENT_ACK;

  @Max(MAX_OP_ID)
  @Min(1)
  @IsInt()
  eventId: number;
}
