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
import { WireMessageBase } from "./base";
import { MAX_U32, MESSAGE_TYPE } from "./constants";
import { WireMessage } from "./decorate";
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

/**
 * HELLO carries no protocol range: there is one product version and one wire
 * revision (the frame header byte, see `version.ts`), so a peer never proposes
 * a min/max and the Hub never negotiates. `capabilities` stays — it is the
 * advertised ops method list, not a feature negotiation.
 */
@WireMessage({ maxBody: 8 * 1024 })
export class Hello extends WireMessageBase {
  readonly type = MESSAGE_TYPE.HELLO;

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

/**
 * WELCOME: the admission answer. It deliberately carries no `version` — `0.2.0`
 * removed the old HELLO `min`/`max` + WELCOME `version` pair outright, a
 * breaking wire change: every exclave is rebuilt and redeployed with the Hub,
 * so there is nothing to negotiate. The frame header byte in `version.ts` is
 * the only wire revision left.
 */
@WireMessage({ maxBody: 8 * 1024 })
export class Welcome extends WireMessageBase {
  readonly type = MESSAGE_TYPE.WELCOME;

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
export class Attest extends WireMessageBase {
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
export class Ready extends WireMessageBase {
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
