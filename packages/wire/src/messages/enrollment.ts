import { IsArrayOf, IsInt, IsString, Max, Min } from "@muzzle/validator";
import { MAX_U32, MESSAGE_TYPE } from "./constants";
import { WireMessage } from "./decorate";
import type { BaseWireMessage } from "./entry";
import { NoNegativeZero } from "./fields";

/**
 * Enrollment and certificate-renewal messages. `rotate` (0x54) is a reserved
 * id with no entry and is not registered here.
 */

@WireMessage({ maxBody: 16 * 1024 })
export class Enroll implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.ENROLL;

  @IsString()
  token: string;

  @IsString()
  certPem: string;

  @IsString()
  instanceId: string;

  @IsString()
  hostname: string;
}

@WireMessage({ maxBody: 8 * 1024 })
export class EnrollResult implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.ENROLL_RESULT;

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

@WireMessage({ maxBody: 16 * 1024 })
export class Renew implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.RENEW;

  @IsString()
  newCertPem: string;

  @IsString()
  nonce: string;
}

@WireMessage({ maxBody: 8 * 1024 })
export class CertNext implements BaseWireMessage {
  readonly type = MESSAGE_TYPE.CERT_NEXT;

  @IsString()
  notAfter: string;

  @IsString()
  overlapUntil: string;
}
