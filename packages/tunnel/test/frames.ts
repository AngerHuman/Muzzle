/**
 * Shared wire-message factories for the tunnel test suites (CR15-09).
 *
 * hub.test.ts, exclave.test.ts, hosts-e2e.test.ts, hosts-bun-e2e.test.ts and
 * tunnel.test.ts each defined the same "valid wire message" builders; the
 * bodies are collected here so a wire-format change is made in one place.
 * Factories with suite-specific shapes stay local to their suite:
 * - exclave.test.ts wraps makeReady with a live (dynamic) expiry default —
 *   the shared fixed default is a past timestamp and the exclave suite
 *   asserts expiry behavior against the current time;
 * - tunnel.test.ts keeps its own makeResult (result { ok: true },
 *   durationMs 1) because its assertions pin those exact values.
 */
import { MESSAGE_TYPE } from "@muzzle/wire";
import type {
  Attest,
  CertNext,
  Enroll,
  EnrollResult,
  ErrorMessage,
  Event,
  Hello,
  Op,
  OpResult,
  Ready,
  Renew,
  Welcome,
} from "../src/types";

/** The fixed READY expiry the hub-side suites assert against. */
export const FIXED_READY_EXPIRES_AT = "2026-01-01T01:00:00Z";

export function makeHello(): Hello {
  return {
    type: MESSAGE_TYPE.HELLO,
    tenant: "tenant-1",
    agentId: "agent-1",
    instanceId: "instance-1",
    bootId: "boot-1",
    nonce: "nonce-1",
    resume: null,
    capabilities: [],
    clientTime: "2026-01-01T00:00:00Z",
  };
}

export function makeWelcome(limits?: Partial<Welcome["limits"]>): Welcome {
  const welcome: Welcome = {
    type: MESSAGE_TYPE.WELCOME,
    sessionId: "session-1",
    serverNonce: "server-nonce",
    heartbeatMs: 15_000,
    ackEvery: 1,
    trustEpoch: 0,
    resume: false,
    limits: {
      maxBody: 4096,
      maxInflight: 2,
      opsPerWindow: 100,
      windowMs: 1000,
      sendWindowBytes: 0,
      eventWindow: 0,
    },
    capabilities: [],
    serverTime: "2026-01-01T00:00:00Z",
  };
  if (limits !== undefined) welcome.limits = { ...welcome.limits, ...limits };
  return welcome;
}

export function makeAttest(): Attest {
  return { type: MESSAGE_TYPE.ATTEST, pins: [], posture: {}, binaryVersion: "1.0.0" };
}

export function makeReady(expiresAt = FIXED_READY_EXPIRES_AT): Ready {
  return { type: MESSAGE_TYPE.READY, capabilities: [], sudoEnabled: false, expiresAt };
}

export function makeOp(opId: number, method = "test.method"): Op {
  return {
    type: MESSAGE_TYPE.OP,
    opId,
    method,
    params: { i: opId },
    deadlineMs: 5000,
  };
}

export function makeOpResult(opId: number): OpResult {
  return { type: MESSAGE_TYPE.RESULT, opId, result: null, durationMs: 0 };
}

export function makeEnroll(): Enroll {
  return {
    type: MESSAGE_TYPE.ENROLL,
    token: "token-1",
    certPem: "cert-pem",
    instanceId: "instance-1",
    hostname: "host-1",
  };
}

export function makeEnrollResult(): EnrollResult {
  return {
    type: MESSAGE_TYPE.ENROLL_RESULT,
    agentId: "agent-1",
    tenantId: "tenant-1",
    pins: [],
    epoch: 0,
  };
}

export function makeErrorMessage(): ErrorMessage {
  return {
    type: MESSAGE_TYPE.ERROR,
    opId: null,
    code: "test_error",
    message: "boom",
    retryable: false,
  };
}

export function makeEvent(eventId: number): Event {
  return { type: MESSAGE_TYPE.EVENT, eventId, kind: "test.event", payload: null };
}

export function makeRenew(): Renew {
  return { type: MESSAGE_TYPE.RENEW, newCertPem: "pem", nonce: "nonce" };
}

export function makeCertNext(): CertNext {
  return {
    type: MESSAGE_TYPE.CERT_NEXT,
    notAfter: "2026-02-01T00:00:00Z",
    overlapUntil: "2026-01-15T00:00:00Z",
  };
}
