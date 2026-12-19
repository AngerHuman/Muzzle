import { act } from "react";
import type {
  ExclavePosture,
  ExclaveRecord,
  ExclaveSession,
  ExclaveSudoState,
  OpLogEntry,
  SudoRequestListItem,
  SudoRequestRecord,
} from "../src/shared/types";

/**
 * Shared test records. Every factory returns a complete wire record — a test
 * overrides only the fields it cares about — so a record crossing a guard or
 * a page state can never be half-built.
 */

export function exclave(overrides: Partial<ExclaveRecord> = {}): ExclaveRecord {
  return {
    id: "ex_1",
    name: "laptop",
    token: "ex_live_abcdef1234567890",
    baseUrl: "http://127.0.0.1:8081",
    target: "bun-linux-x64",
    createdAt: "2026-11-20T10:00:00.000Z",
    status: "active",
    sizeBytes: 1024,
    downloads: 1,
    connected: true,
    activeSessions: 1,
    lastSeenAt: "2026-11-27T09:00:00.000Z",
    conflictCount: 0,
    lastConflictAt: null,
    binaryVersion: "0.1.5",
    binaryVersionOutdated: false,
    ...overrides,
  };
}

export function exclaveSession(overrides: Partial<ExclaveSession> = {}): ExclaveSession {
  return {
    id: "sess-1",
    exclaveId: "ex_1",
    exclaveName: "laptop",
    connectedAt: "2026-11-27T09:00:00.000Z",
    disconnectedAt: null,
    lastHeartbeatAt: "2026-11-28T09:59:00.000Z",
    remoteAddr: "127.0.0.1:54321",
    userAgent: "muzzle-exclave/1.0",
    closeReason: null,
    durationSeconds: null,
    ...overrides,
  };
}

export function opLogEntry(overrides: Partial<OpLogEntry> = {}): OpLogEntry {
  return {
    id: 30,
    ts: "2026-11-28T10:01:00.000Z",
    exclaveId: "ex_1",
    exclaveName: "laptop",
    sessionId: "sess-1",
    opId: 42,
    method: "secrets.get",
    params: "{}",
    paramsTruncated: false,
    status: "ok",
    errorCode: null,
    durationMs: 4,
    sourceId: null,
    ...overrides,
  };
}

/** A linux host posture that passes `canPostureElevate` (the sudo-ready shape). */
export function posture(overrides: Partial<ExclavePosture> = {}): ExclavePosture {
  return {
    os: "linux",
    arch: "x64",
    agentUid: 1000,
    executor: {
      available: true,
      version: "2.0.0",
      hostId: "host_test_0001",
      pinnedGrantKids: ["a1b2c3d4e5f60708"],
      callerUid: 1000,
    },
    ...overrides,
  };
}

/** An enabled `always`-policy sudo gate on top of the sudo-ready posture. */
export function sudoState(overrides: Partial<ExclaveSudoState> = {}): ExclaveSudoState {
  return {
    enabled: true,
    policy: "always",
    leaseExpiresAt: null,
    posture: posture(),
    lastPostureAt: "2026-01-01T00:00:00.000Z",
    ...overrides,
  };
}

/** A fetch Response carrying a JSON body. */
export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status });
}

/**
 * A complete approved-and-reported sudo record; a test overrides only the
 * fields it cares about. Shared by the logs page, model and inspector tests
 * so the fixture cannot drift between them. A record is also a valid list
 * row (`SudoRequestRecord extends SudoRequestListItem`).
 */
export function sudoRequest(overrides: Partial<SudoRequestRecord> = {}): SudoRequestRecord {
  return {
    id: "sreq_01",
    exclaveId: "ex_1",
    sessionId: "sess-1",
    hostId: "host-prod-01",
    callerUid: 1000,
    profile: "default",
    command: "systemctl",
    execPath: "/usr/bin/systemctl",
    binarySha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    argsCount: 2,
    argsPreview: "restart nginx",
    args: ["restart", "nginx"],
    cwd: "/srv/app",
    reason: "Reload nginx after cert update",
    status: "approved",
    timeoutMs: 30_000,
    jti: "jti_01",
    grantExpiresAt: "2026-12-12T10:00:30.000Z",
    exitCode: 0,
    signal: null,
    durationMs: 84,
    stdoutBytes: 64,
    stderrBytes: 0,
    truncated: false,
    outputSha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    createdAt: "2026-12-12T09:59:00.000Z",
    reportedAt: "2026-12-12T09:59:00.084Z",
    ...overrides,
  };
}

/** Newest first: `createdAt DESC, id DESC` — the order the sudo API pages in. */
export function byNewestSudo(a: SudoRequestListItem, b: SudoRequestListItem): number {
  const byTime = Date.parse(b.createdAt) - Date.parse(a.createdAt);
  return byTime !== 0 ? byTime : b.id.localeCompare(a.id);
}

/** Flushes timers and effects so fetch callbacks and renders settle. */
export async function settle(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}
