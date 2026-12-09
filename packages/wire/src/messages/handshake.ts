import {
  IsArrayOf,
  IsBoolean,
  IsInt,
  IsNullable,
  IsObject,
  IsOptional,
  IsString,
  Max,
  Min,
  Type,
  ValidateNested,
} from "@muzzle/validator";
import { MAX_U32, MESSAGE_TYPE } from "./constants";
import { WireMessage } from "./decorate";
import type { BaseWireMessage } from "./entry";
import { NoNegativeZero } from "./fields";

/**
 * Handshake messages. The `type` discriminant is not part of any schema: the
 * class carries it as its own field, the frame header carries the same byte,
 * and the codec adds it from the registry entry after validation — the body
 * never repeats it.
 */

/** `resume` in HELLO: `null`, or a token minted by a previous WELCOME. */
class ResumeRequestDto {
  @IsString()
  token: string;
}

@WireMessage({ maxBody: 8 * 1024 })
export class Hello implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.HELLO;

  @Max(0xffff)
  @Min(1)
  @IsInt()
  min: number;

  @Max(0xffff)
  @Min(1)
  @IsInt()
  max: number;

  @IsString()
  tenant: string;

  @IsString()
  agentId: string;

  @IsString()
  instanceId: string;

  @IsString()
  bootId: string;

  @IsString()
  nonce: string;

  @ValidateNested({ message: "resume must be null or {token}" })
  @Type(() => ResumeRequestDto)
  @IsNullable()
  resume: ResumeRequestDto | null;

  @IsArrayOf("string")
  capabilities: string[];

  @IsString()
  clientTime: string;
}

class WelcomeLimitsDto {
  @Max(MAX_U32)
  @Min(0)
  @IsInt()
  @NoNegativeZero
  maxBody: number;

  @Max(MAX_U32)
  @Min(1)
  @IsInt()
  maxInflight: number;

  @Max(MAX_U32)
  @Min(1)
  @IsInt()
  opsPerWindow: number;

  @Max(MAX_U32)
  @Min(1)
  @IsInt()
  windowMs: number;

  @Max(MAX_U32)
  @Min(0)
  @IsInt()
  @NoNegativeZero
  sendWindowBytes: number;

  @Max(MAX_U32)
  @Min(0)
  @IsInt()
  @NoNegativeZero
  eventWindow: number;
}

export interface WelcomeLimits extends WelcomeLimitsDto {}

@WireMessage({ maxBody: 8 * 1024 })
export class Welcome implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.WELCOME;

  @Max(0xffff)
  @Min(1)
  @IsInt()
  version: number;

  @IsString()
  sessionId: string;

  @IsString()
  serverNonce: string;

  @Max(MAX_U32)
  @Min(1)
  @IsInt()
  heartbeatMs: number;

  @Max(MAX_U32)
  @Min(1)
  @IsInt()
  ackEvery: number;

  @Max(MAX_U32)
  @Min(0)
  @IsInt()
  @NoNegativeZero
  trustEpoch: number;

  @IsBoolean()
  resume: boolean;

  @IsString()
  @IsOptional()
  resumeToken?: string;

  @IsString()
  @IsOptional()
  resumeExpiresAt?: string;

  @ValidateNested()
  @Type(() => WelcomeLimitsDto)
  limits: WelcomeLimits;

  @IsArrayOf("string")
  capabilities: string[];

  @IsString()
  serverTime: string;
}

@WireMessage({ maxBody: 16 * 1024 })
export class Attest implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.ATTEST;

  @IsArrayOf("string")
  pins: string[];

  @IsObject()
  posture: Record<string, unknown>;

  @IsString()
  binaryVersion: string;

  @IsOptional()
  @IsNullable()
  inventory?: unknown;
}

@WireMessage({ maxBody: 4 * 1024 })
export class Ready implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.READY;

  @IsArrayOf("string")
  capabilities: string[];

  @IsBoolean()
  sudoEnabled: boolean;

  @IsString()
  expiresAt: string;

  /** Exclave trust epoch (Step 3); optional for peers that predate identity. */
  @Max(MAX_U32)
  @Min(0)
  @IsInt()
  @NoNegativeZero
  @IsOptional()
  trustEpoch?: number;
}
