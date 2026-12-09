import { IsArrayOf, IsInt, IsString, Max, Min } from "@muzzle/validator";
import { MAX_U32, MESSAGE_KIND, MESSAGE_MAX_BODY, MESSAGE_TYPE } from "./constants";
import { defineMessage, type MessageEntry } from "./entry";
import { NoNegativeZero } from "./fields";

/**
 * Enrollment and certificate-renewal messages. `rotate` (0x54) is a reserved
 * id with no entry and is not registered here.
 */

class EnrollDto {
  @IsString()
  token: string;

  @IsString()
  certPem: string;

  @IsString()
  instanceId: string;

  @IsString()
  hostname: string;
}

export interface Enroll extends EnrollDto {
  type: "enroll";
}

class EnrollResultDto {
  @IsString()
  agentId: string;

  @IsString()
  tenantId: string;

  @IsArrayOf("string")
  pins: string[];

  @Max(MAX_U32)
  @Min(0)
  @IsInt()
  @NoNegativeZero
  epoch: number;
}

export interface EnrollResult extends EnrollResultDto {
  type: "enrollResult";
}

class RenewDto {
  @IsString()
  newCertPem: string;

  @IsString()
  nonce: string;
}

export interface Renew extends RenewDto {
  type: "renew";
}

class CertNextDto {
  @IsString()
  notAfter: string;

  @IsString()
  overlapUntil: string;
}

export interface CertNext extends CertNextDto {
  type: "certNext";
}

export const enrollEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.ENROLL,
  kind: MESSAGE_KIND.ENROLL,
  name: "ENROLL",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.ENROLL,
  dto: EnrollDto,
});

export const enrollResultEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.ENROLL_RESULT,
  kind: MESSAGE_KIND.ENROLL_RESULT,
  name: "ENROLL_RESULT",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.ENROLL_RESULT,
  dto: EnrollResultDto,
});

export const renewEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.RENEW,
  kind: MESSAGE_KIND.RENEW,
  name: "RENEW",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.RENEW,
  dto: RenewDto,
});

export const certNextEntry: MessageEntry = defineMessage({
  type: MESSAGE_TYPE.CERT_NEXT,
  kind: MESSAGE_KIND.CERT_NEXT,
  name: "CERT_NEXT",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.CERT_NEXT,
  dto: CertNextDto,
});
