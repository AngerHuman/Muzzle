import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { createOperation, handleOperationsWait } from "./service";
import type { OperationsServiceDeps } from "./types";
import { WaiterHub } from "./waiter";

/**
 * T21: `operations.wait` stops waiting when the Hub's op-cancellation signal
 * aborts (server/src/features/operations/service.ts handleOperationsWait —
 * the signal arrives via the ops layer from the hub-internal payload). The
 * wait must answer the current structured snapshot promptly instead of
 * hanging out its full long-poll slice for a dead op.
 */

const EXCLAVE_A = "ex_op_a";
const T0 = Date.parse("2026-01-01T00:00:00.000Z");

interface Harness {
  db: Database;
  deps: OperationsServiceDeps;
  hub: WaiterHub;
}

function makeHarness(): Harness {
  const db = openDatabase(":memory:");
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const hub = new WaiterHub();
  const deps: OperationsServiceDeps = {
    db,
    config,
    hub,
    now: () => T0,
  };
  return { db, deps, hub };
}

/** Creates one active (waiting_human) operation of exclave A. */
function createWaiting(h: Harness): string {
  const outcome = createOperation(h.deps, {
    exclaveId: EXCLAVE_A,
    sessionId: "sess-1",
    kind: "sudo.exec",
    requiresApproval: true,
    requestPayload: { command: "cat" },
    summary: "Run cat as root",
    details: { command: "cat" },
    initialStatus: "waiting_human",
  } as Parameters<typeof createOperation>[1]);
  return outcome.operation.id;
}

describe("handleOperationsWait (T21 abort)", () => {
  test("an aborted signal stops the long-poll and answers the current snapshot", async () => {
    const h = makeHarness();
    const operationId = createWaiting(h);
    const controller = new AbortController();

    const started = Date.now();
    const waiting = handleOperationsWait(
      h.deps,
      EXCLAVE_A,
      { operationId, waitMs: 60_000 },
      60_000,
      controller.signal,
    );
    await Bun.sleep(20);
    expect(h.hub.size).toBe(1);

    controller.abort();
    const snapshot = await waiting;
    // Answered promptly — not after the full 60 s slice.
    expect(Date.now() - started).toBeLessThan(10_000);
    expect(snapshot.status).toBe("waiting_human");
    expect(snapshot.operationId).toBe(operationId);
    // The waiter slot was released.
    expect(h.hub.size).toBe(0);
  });

  test("an already-aborted signal answers immediately without registering a waiter", async () => {
    const h = makeHarness();
    const operationId = createWaiting(h);
    const controller = new AbortController();
    controller.abort();

    const started = Date.now();
    const snapshot = await handleOperationsWait(
      h.deps,
      EXCLAVE_A,
      { operationId, waitMs: 60_000 },
      60_000,
      controller.signal,
    );
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(snapshot.status).toBe("waiting_human");
    expect(h.hub.size).toBe(0);
  });

  test("without a signal the wait still hangs out its slice and answers on notify", async () => {
    const h = makeHarness();
    const operationId = createWaiting(h);

    const waiting = handleOperationsWait(
      h.deps,
      EXCLAVE_A,
      { operationId, waitMs: 60_000 },
      60_000,
    );
    await Bun.sleep(20);
    expect(h.hub.size).toBe(1);
    h.hub.notify(operationId);
    const snapshot = await waiting;
    expect(snapshot.status).toBe("waiting_human");
    expect(h.hub.size).toBe(0);
  });
});
