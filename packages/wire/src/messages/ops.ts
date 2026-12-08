import { WireError } from "../errors";
import {
  decodeRecordBody,
  encodeMessageValue,
  MAX_U32,
  readBoolean,
  readFiniteNumber,
  readInteger,
  readOptionalString,
  readOptionalValue,
  readString,
  readValue,
} from "./common";
import { MESSAGE_KIND, MESSAGE_MAX_BODY, MESSAGE_TYPE } from "./constants";
import { defineMessage, type MessageSpec } from "./spec";

export const MAX_OP_ID = 0x7fffffff;

export interface Op {
  type: "op";
  opId: number;
  method: string;
  params: unknown;
  deadlineMs: number;
  idempotencyKey?: string;
}

export interface OpResult {
  type: "result";
  opId: number;
  result: unknown;
  durationMs: number;
}

export interface ErrorMessage {
  type: "error";
  opId: number | null;
  code: string;
  message: string;
  retryable: boolean;
  details?: unknown;
  requestId?: string;
}

function decodeOp(body: Uint8Array): Op {
  const record = decodeRecordBody(body, "OP");
  const op: Op = {
    type: MESSAGE_KIND.OP,
    opId: readInteger(record, "opId", "opId", { min: 1, max: MAX_OP_ID }),
    method: readString(record, "method"),
    params: readValue(record, "params"),
    deadlineMs: readInteger(record, "deadlineMs", "deadlineMs", { min: 1, max: MAX_U32 }),
  };
  const idempotencyKey = readOptionalString(record, "idempotencyKey");
  if (idempotencyKey !== undefined) op.idempotencyKey = idempotencyKey;
  return op;
}

function decodeResult(body: Uint8Array): OpResult {
  const record = decodeRecordBody(body, "RESULT");
  return {
    type: MESSAGE_KIND.RESULT,
    opId: readInteger(record, "opId", "opId", { min: 1, max: MAX_OP_ID }),
    result: readValue(record, "result"),
    durationMs: readFiniteNumber(record, "durationMs", "durationMs", { min: 0 }),
  };
}

function decodeError(body: Uint8Array): ErrorMessage {
  const record = decodeRecordBody(body, "ERROR");
  const rawOpId = record.opId;
  let opId: number | null;
  if (rawOpId === null) {
    opId = null;
  } else if (typeof rawOpId === "number" && Number.isSafeInteger(rawOpId)) {
    if (rawOpId < 0 || rawOpId > MAX_OP_ID) {
      throw new WireError("bad_schema", "opId is out of range", false, {
        path: "opId",
      });
    }
    opId = rawOpId;
  } else {
    throw new WireError("bad_schema", "opId must be null or an integer", false, {
      path: "opId",
    });
  }

  const error: ErrorMessage = {
    type: MESSAGE_KIND.ERROR,
    opId,
    code: readString(record, "code"),
    message: readString(record, "message"),
    retryable: readBoolean(record, "retryable"),
  };
  if (Object.hasOwn(record, "details")) error.details = readOptionalValue(record, "details");
  const requestId = readOptionalString(record, "requestId");
  if (requestId !== undefined) error.requestId = requestId;
  return error;
}

export const opSpec: MessageSpec<Op> = defineMessage({
  type: MESSAGE_TYPE.OP,
  kind: MESSAGE_KIND.OP,
  name: "OP",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.OP,
  optional: false,
  decode: decodeOp,
  encode: encodeMessageValue,
});

export const resultSpec: MessageSpec<OpResult> = defineMessage({
  type: MESSAGE_TYPE.RESULT,
  kind: MESSAGE_KIND.RESULT,
  name: "RESULT",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.RESULT,
  optional: false,
  decode: decodeResult,
  encode: encodeMessageValue,
});

export const errorSpec: MessageSpec<ErrorMessage> = defineMessage({
  type: MESSAGE_TYPE.ERROR,
  kind: MESSAGE_KIND.ERROR,
  name: "ERROR",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.ERROR,
  optional: false,
  decode: decodeError,
  encode: encodeMessageValue,
});
