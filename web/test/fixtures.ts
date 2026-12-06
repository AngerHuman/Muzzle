import { act } from "react";
import type { ExclaveRecord, ExclaveSession, OpLogEntry } from "../src/shared/types";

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

/** A fetch Response carrying a JSON body. */
export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status });
}

/** Flushes timers and effects so fetch callbacks and renders settle. */
export async function settle(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}
