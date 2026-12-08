import { WireError } from "../errors";
import {
  decodeRecordBody,
  encodeMessageValue,
  isPlainObject,
  readBoolean,
  readInteger,
  readOptionalInteger,
  readOptionalString,
  readOptionalValue,
  readRecord,
  readString,
  readStringArray,
  readValue,
} from "./common";
import { MESSAGE_MAX_BODY, MESSAGE_TYPE } from "./constants";
import { defineMessage, type MessageSpec } from "./spec";

/** `resume` in HELLO: `null`, or a token minted by a previous WELCOME. */
export interface ResumeRequest {
  token: string;
}

export interface Hello {
  min: number;
  max: number;
  tenant: string;
  agentId: string;
  instanceId: string;
  bootId: string;
  nonce: string;
  resume: ResumeRequest | null;
  capabilities: string[];
  clientTime: string;
}

export interface WelcomeLimits {
  maxBody: number;
  maxInflight: number;
  opsPerWindow: number;
  windowMs: number;
  sendWindowBytes: number;
  eventWindow: number;
}

export interface Welcome {
  version: number;
  sessionId: string;
  serverNonce: string;
  heartbeatMs: number;
  ackEvery: number;
  trustEpoch: number;
  resume: boolean;
  resumeToken?: string;
  resumeExpiresAt?: string;
  limits: WelcomeLimits;
  capabilities: string[];
  serverTime: string;
}

export interface Attest {
  pins: string[];
  posture: Record<string, unknown>;
  binaryVersion: string;
  inventory?: unknown;
}

export interface Ready {
  capabilities: string[];
  sudoEnabled: boolean;
  expiresAt: string;
  /** Exclave trust epoch (Step 3); optional for peers that predate identity. */
  trustEpoch?: number;
}

function decodeHello(body: Uint8Array): Hello {
  const record = decodeRecordBody(body, "HELLO");

  const rawResume = readValue(record, "resume");
  let resume: ResumeRequest | null;
  if (rawResume === null) {
    resume = null;
  } else if (isPlainObject(rawResume)) {
    resume = { token: readString(rawResume, "token", "resume.token") };
  } else {
    throw new WireError("bad_schema", "resume must be null or {token}", false, {
      path: "resume",
    });
  }

  return {
    min: readInteger(record, "min", "min", { min: 1, max: 0xffff }),
    max: readInteger(record, "max", "max", { min: 1, max: 0xffff }),
    tenant: readString(record, "tenant"),
    agentId: readString(record, "agentId"),
    instanceId: readString(record, "instanceId"),
    bootId: readString(record, "bootId"),
    nonce: readString(record, "nonce"),
    resume,
    capabilities: readStringArray(record, "capabilities"),
    clientTime: readString(record, "clientTime"),
  };
}

function decodeWelcomeLimits(value: Record<string, unknown>): WelcomeLimits {
  return {
    maxBody: readInteger(value, "maxBody", "limits.maxBody", { min: 0 }),
    maxInflight: readInteger(value, "maxInflight", "limits.maxInflight", { min: 1 }),
    opsPerWindow: readInteger(value, "opsPerWindow", "limits.opsPerWindow", { min: 1 }),
    windowMs: readInteger(value, "windowMs", "limits.windowMs", { min: 1 }),
    sendWindowBytes: readInteger(value, "sendWindowBytes", "limits.sendWindowBytes", { min: 0 }),
    eventWindow: readInteger(value, "eventWindow", "limits.eventWindow", { min: 0 }),
  };
}

function decodeWelcome(body: Uint8Array): Welcome {
  const record = decodeRecordBody(body, "WELCOME");
  const welcome: Welcome = {
    version: readInteger(record, "version", "version", { min: 1 }),
    sessionId: readString(record, "sessionId"),
    serverNonce: readString(record, "serverNonce"),
    heartbeatMs: readInteger(record, "heartbeatMs", "heartbeatMs", { min: 1 }),
    ackEvery: readInteger(record, "ackEvery", "ackEvery", { min: 1 }),
    trustEpoch: readInteger(record, "trustEpoch", "trustEpoch", { min: 0 }),
    resume: readBoolean(record, "resume"),
    limits: decodeWelcomeLimits(readRecord(record, "limits")),
    capabilities: readStringArray(record, "capabilities"),
    serverTime: readString(record, "serverTime"),
  };

  const resumeToken = readOptionalString(record, "resumeToken");
  if (resumeToken !== undefined) welcome.resumeToken = resumeToken;
  const resumeExpiresAt = readOptionalString(record, "resumeExpiresAt");
  if (resumeExpiresAt !== undefined) welcome.resumeExpiresAt = resumeExpiresAt;
  return welcome;
}

function decodeAttest(body: Uint8Array): Attest {
  const record = decodeRecordBody(body, "ATTEST");
  const attest: Attest = {
    pins: readStringArray(record, "pins"),
    posture: readRecord(record, "posture"),
    binaryVersion: readString(record, "binaryVersion"),
  };
  if (Object.hasOwn(record, "inventory")) {
    attest.inventory = readOptionalValue(record, "inventory");
  }
  return attest;
}

function decodeReady(body: Uint8Array): Ready {
  const record = decodeRecordBody(body, "READY");
  const ready: Ready = {
    capabilities: readStringArray(record, "capabilities"),
    sudoEnabled: readBoolean(record, "sudoEnabled"),
    expiresAt: readString(record, "expiresAt"),
  };
  const trustEpoch = readOptionalInteger(record, "trustEpoch", "trustEpoch", { min: 0 });
  if (trustEpoch !== undefined) ready.trustEpoch = trustEpoch;
  return ready;
}

export const helloSpec: MessageSpec<Hello> = defineMessage({
  type: MESSAGE_TYPE.HELLO,
  name: "HELLO",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.HELLO,
  optional: false,
  decode: decodeHello,
  encode: encodeMessageValue,
});

export const welcomeSpec: MessageSpec<Welcome> = defineMessage({
  type: MESSAGE_TYPE.WELCOME,
  name: "WELCOME",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.WELCOME,
  optional: false,
  decode: decodeWelcome,
  encode: encodeMessageValue,
});

export const attestSpec: MessageSpec<Attest> = defineMessage({
  type: MESSAGE_TYPE.ATTEST,
  name: "ATTEST",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.ATTEST,
  optional: false,
  decode: decodeAttest,
  encode: encodeMessageValue,
});

export const readySpec: MessageSpec<Ready> = defineMessage({
  type: MESSAGE_TYPE.READY,
  name: "READY",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.READY,
  optional: false,
  decode: decodeReady,
  encode: encodeMessageValue,
});
