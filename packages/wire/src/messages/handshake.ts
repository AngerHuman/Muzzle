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
import { MAX_U32, MESSAGE_KIND, MESSAGE_MAX_BODY, MESSAGE_TYPE } from "./constants";
import { defineMessage, type MessageEntry } from "./entry";
import { NoNegativeZero } from "./fields";

/**
 * Handshake messages. The `type` discriminant is not a DTO field: it lives in
 * the frame header and the codec adds it after validation.
 */

/** `resume` in HELLO: `null`, or a token minted by a previous WELCOME. */
class ResumeRequestDto {
  @IsString()
  token: string;
}

export interface ResumeRequest extends ResumeRequestDto {}

class HelloDto {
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

export interface Hello extends HelloDto {
  type: "hello";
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

class WelcomeDto {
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
  limits: WelcomeLimitsDto;

  @IsArrayOf("string")
  capabilities: string[];

  @IsString()
  serverTime: string;
}

export interface Welcome extends WelcomeDto {
  type: "welcome";
}

class AttestDto {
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

export interface Attest extends AttestDto {
  type: "attest";
}

class ReadyDto {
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

export interface Ready extends ReadyDto {
  type: "ready";
}

export const helloEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.HELLO,
  kind: MESSAGE_KIND.HELLO,
  name: "HELLO",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.HELLO,
  dto: HelloDto,
});

export const welcomeEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.WELCOME,
  kind: MESSAGE_KIND.WELCOME,
  name: "WELCOME",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.WELCOME,
  dto: WelcomeDto,
});

export const attestEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.ATTEST,
  kind: MESSAGE_KIND.ATTEST,
  name: "ATTEST",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.ATTEST,
  dto: AttestDto,
});

export const readyEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.READY,
  kind: MESSAGE_KIND.READY,
  name: "READY",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.READY,
  dto: ReadyDto,
});
