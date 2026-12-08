import {
  decodeRecordBody,
  encodeMessageValue,
  MAX_U32,
  readInteger,
  readString,
  readStringArray,
} from "./common";
import { MESSAGE_KIND, MESSAGE_MAX_BODY, MESSAGE_TYPE } from "./constants";
import { defineMessage, type MessageSpec } from "./spec";

/**
 * Enrollment and certificate-renewal messages. `rotate` (0x54) is a reserved
 * id with no v2 spec and is not registered here.
 */

export interface Enroll {
  type: "enroll";
  token: string;
  certPem: string;
  instanceId: string;
  hostname: string;
}

export interface EnrollResult {
  type: "enrollResult";
  agentId: string;
  tenantId: string;
  pins: string[];
  epoch: number;
}

export interface Renew {
  type: "renew";
  newCertPem: string;
  nonce: string;
}

export interface CertNext {
  type: "certNext";
  notAfter: string;
  overlapUntil: string;
}

function decodeEnroll(body: Uint8Array): Enroll {
  const record = decodeRecordBody(body, "ENROLL");
  return {
    type: MESSAGE_KIND.ENROLL,
    token: readString(record, "token"),
    certPem: readString(record, "certPem"),
    instanceId: readString(record, "instanceId"),
    hostname: readString(record, "hostname"),
  };
}

function decodeEnrollResult(body: Uint8Array): EnrollResult {
  const record = decodeRecordBody(body, "ENROLL_RESULT");
  return {
    type: MESSAGE_KIND.ENROLL_RESULT,
    agentId: readString(record, "agentId"),
    tenantId: readString(record, "tenantId"),
    pins: readStringArray(record, "pins"),
    epoch: readInteger(record, "epoch", "epoch", { min: 0, max: MAX_U32 }),
  };
}

function decodeRenew(body: Uint8Array): Renew {
  const record = decodeRecordBody(body, "RENEW");
  return {
    type: MESSAGE_KIND.RENEW,
    newCertPem: readString(record, "newCertPem"),
    nonce: readString(record, "nonce"),
  };
}

function decodeCertNext(body: Uint8Array): CertNext {
  const record = decodeRecordBody(body, "CERT_NEXT");
  return {
    type: MESSAGE_KIND.CERT_NEXT,
    notAfter: readString(record, "notAfter"),
    overlapUntil: readString(record, "overlapUntil"),
  };
}

export const enrollSpec: MessageSpec<Enroll> = defineMessage({
  type: MESSAGE_TYPE.ENROLL,
  kind: MESSAGE_KIND.ENROLL,
  name: "ENROLL",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.ENROLL,
  optional: false,
  decode: decodeEnroll,
  encode: encodeMessageValue,
});

export const enrollResultSpec: MessageSpec<EnrollResult> = defineMessage({
  type: MESSAGE_TYPE.ENROLL_RESULT,
  kind: MESSAGE_KIND.ENROLL_RESULT,
  name: "ENROLL_RESULT",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.ENROLL_RESULT,
  optional: false,
  decode: decodeEnrollResult,
  encode: encodeMessageValue,
});

export const renewSpec: MessageSpec<Renew> = defineMessage({
  type: MESSAGE_TYPE.RENEW,
  kind: MESSAGE_KIND.RENEW,
  name: "RENEW",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.RENEW,
  optional: false,
  decode: decodeRenew,
  encode: encodeMessageValue,
});

export const certNextSpec: MessageSpec<CertNext> = defineMessage({
  type: MESSAGE_TYPE.CERT_NEXT,
  kind: MESSAGE_KIND.CERT_NEXT,
  name: "CERT_NEXT",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.CERT_NEXT,
  optional: false,
  decode: decodeCertNext,
  encode: encodeMessageValue,
});
