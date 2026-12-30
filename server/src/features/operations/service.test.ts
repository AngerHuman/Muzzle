import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { OPERATION_ID_RE, OPERATION_LIMITS } from "@muzzle/protocol/operations";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { getOperationForExclave, transitionOperationStatus } from "./repository";
import {
  createOperation,
  expireDueOperations,
  handleOperationsCancel,
  handleOperationsClaim,
  handleOperationsGet,
  handleOperationsWait,
  pruneOperations,
  revokeExclaveOperations,
} from "./service";
import {
  type OperationMaterializer,
  OperationMaterializerRegistry,
  OperationsError,
  type OperationsServiceDeps,
} from "./types";
import { WaiterHub } from "./waiter";

/**
 * The operations domain service against an in-memory database: the creation
 * seam (id shape, idempotency matrix, active limits), the scoped reads
 * (anti-IDOR), lazy expiry and the sweeper under a fake clock, the bounded
 * wait with supersede-previous waiters, the two-phase atomic claim (race,
 * fail-closed unregistered kind, pre/post-consume failures), cancel, the
 * revocation cascade with post-commit waiter wake, the terminal-only
 * retention prune, and the Hub-restart semantics (waiters dropped, active
 * rows follow their normal TTL — no hub_restarted sweep).
 */

const EXCLAVE_A = "ex_op_a";
const EXCLAVE_B = "ex_op_b";
const T0 = Date.parse("2026-01-01T00:00:00.000Z");

interface Harness {
  db: Database;
  deps: OperationsServiceDeps;
  hub: WaiterHub;
  materializers: OperationMaterializerRegistry;
  /** Advances the fake clock. */
  advance(ms: number): void;
  setNow(ms: number): void;
}

function makeHarness(): Harness {
  const db = openDatabase(":memory:");
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const hub = new WaiterHub();
  const materializers = new OperationMaterializerRegistry();
  let now = T0;
  const deps: OperationsServiceDeps = {
    db,
    config,
    hub,
    materializers,
    now: () => now,
  };
  return {
    db,
    deps,
    hub,
    materializers,
    advance: (ms) => {
      now += ms;
    },
    setNow: (ms) => {
      now = ms;
    },
  };
}

/** Creates one waiting_human operation of exclave A with a stable payload. */
function createWaiting(h: Harness, overrides: Record<string, unknown> = {}) {
  return createOperation(h.deps, {
    exclaveId: EXCLAVE_A,
    sessionId: "sess-1",
    kind: "sudo.exec",
    requiresApproval: true,
    requestPayload: { command: "cat", cwd: "/root" },
    summary: "Run cat as root",
    details: { command: "cat" },
    ...overrides,
  } as Parameters<typeof createOperation>[1]);
}

/** Moves one operation to `ready` through the repository guard (the PR 2 decide seam). */
function markReady(h: Harness, operationId: string, exclaveId = EXCLAVE_A): void {
  const nowIso = new Date(T0 + 1000).toISOString();
  const changes = transitionOperationStatus(
    h.db,
    operationId,
    ["waiting_human", "pending"],
    "ready",
    {
      decisionActor: "admin:test",
      decidedAt: nowIso,
      expiresAt: new Date(T0 + 61_000).toISOString(),
    },
    nowIso,
  );
  expect(changes).toBe(1);
  h.hub.notify(operationId);
  expect(getOperationForExclave(h.db, exclaveId, operationId)?.status).toBe("ready");
}

/** A fake materializer that records its calls and returns a stable result. */
function fakeMaterializer(kind = "sudo.exec"): OperationMaterializer & { calls: string[] } {
  const calls: string[] = [];
  return {
    kind,
    calls,
    async beforeConsume() {
      calls.push("beforeConsume");
    },
    async materialize(ctx) {
      calls.push("materialize");
      return { artifact: `materialized-${ctx.operation.id}` };
    },
  };
}

/** Runs fn, expecting an OperationsError; returns it for code/details assertions. */
function catchOpsError(fn: () => unknown): OperationsError {
  try {
    fn();
  } catch (error) {
    if (error instanceof OperationsError) return error;
    throw error;
  }
  throw new Error("expected an OperationsError, but the call succeeded");
}

/** Awaits a promise, expecting an OperationsError rejection; returns it. */
async function catchOpsErrorAsync(promise: Promise<unknown>): Promise<OperationsError> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof OperationsError) return error;
    throw error;
  }
  throw new Error("expected an OperationsError rejection, but the promise resolved");
}

describe("createOperation", () => {
  test("mints a Hub-generated op_<48hex> id and stores the request hash", () => {
    const h = makeHarness();
    const { operation, created } = createWaiting(h);
    expect(created).toBe(true);
    expect(OPERATION_ID_RE.test(operation.id)).toBe(true);
    expect(operation.id).toHaveLength(51);
    expect(operation.status).toBe("waiting_human");
    expect(operation.requires_approval).toBe(1);
    expect(operation.request_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(operation.expires_at).not.toBeNull();
  });

  test("same key + same hash + active returns the existing operation (no duplicate)", () => {
    const h = makeHarness();
    const first = createWaiting(h, { idempotencyKey: "key-1" });
    const second = createWaiting(h, { idempotencyKey: "key-1" });
    expect(second.created).toBe(false);
    expect(second.operation.id).toBe(first.operation.id);
    const count = h.db.query("SELECT COUNT(*) AS c FROM operations").get() as { c: number };
    expect(count.c).toBe(1);
  });

  test("same key + different hash answers bad_request idempotency_mismatch", () => {
    const h = makeHarness();
    createWaiting(h, { idempotencyKey: "key-1" });
    const error = catchOpsError(() =>
      createWaiting(h, {
        idempotencyKey: "key-1",
        requestPayload: { command: "ls", cwd: "/root" },
      }),
    );
    expect(error.code).toBe("bad_request");
    expect(error.details?.reason).toBe("idempotency_mismatch");
  });

  test("same key + different kind never collides (kind is in the hash)", () => {
    const h = makeHarness();
    createWaiting(h, { idempotencyKey: "key-1" });
    const error = catchOpsError(() =>
      createOperation(h.deps, {
        exclaveId: EXCLAVE_A,
        sessionId: null,
        kind: "secret.plain",
        requiresApproval: true,
        idempotencyKey: "key-1",
        requestPayload: { command: "cat", cwd: "/root" },
        summary: "Reveal secret",
      }),
    );
    expect(error.code).toBe("bad_request");
    expect(error.details?.reason).toBe("idempotency_mismatch");
  });

  test("terminal replay: consumed answers operation_already_consumed, never re-creates", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h, { idempotencyKey: "key-1" });
    markReady(h, operation.id);
    h.materializers.register(fakeMaterializer());
    await handleOperationsClaim(h.deps, EXCLAVE_A, operation.id);
    const error = catchOpsError(() => createWaiting(h, { idempotencyKey: "key-1" }));
    expect(error.code).toBe("operation_already_consumed");
    expect(error.details?.operationId).toBe(operation.id);
    const count = h.db.query("SELECT COUNT(*) AS c FROM operations").get() as { c: number };
    expect(count.c).toBe(1);
  });

  test("terminal replay: denied answers operation_already_terminal with metadata", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h, { idempotencyKey: "key-1" });
    const nowIso = new Date(T0 + 1000).toISOString();
    transitionOperationStatus(
      h.db,
      operation.id,
      ["waiting_human"],
      "denied",
      { decisionActor: "admin:test", decisionNote: "not allowed", decidedAt: nowIso },
      nowIso,
    );
    const error = catchOpsError(() => createWaiting(h, { idempotencyKey: "key-1" }));
    expect(error.code).toBe("operation_already_terminal");
    expect(error.details?.status).toBe("denied");
    expect(error.details?.decisionNote).toBe("not allowed");
  });

  test("the per-exclave active limit (10) rejects with rate_limited", () => {
    const h = makeHarness();
    for (let i = 0; i < OPERATION_LIMITS.maxActivePerExclave; i += 1) {
      createWaiting(h, { requestPayload: { command: `cmd-${i}`, cwd: "/root" } });
    }
    const error = catchOpsError(() => createWaiting(h));
    expect(error.code).toBe("rate_limited");
    expect(error.details?.reason).toBe("active_limit_per_exclave");
    // A terminal row frees quota: cancel one, then creation succeeds.
    const rows = h.db.query("SELECT id FROM operations LIMIT 1").all() as { id: string }[];
    handleOperationsCancel(h.deps, EXCLAVE_A, rows[0]?.id ?? "");
    expect(createWaiting(h).created).toBe(true);
  });

  test("expired-but-unreaped rows do not transiently rate-limit before the sweeper", () => {
    const h = makeHarness();
    // Fill the exclave to the active cap with short-TTL operations.
    for (let i = 0; i < OPERATION_LIMITS.maxActivePerExclave; i += 1) {
      createWaiting(h, {
        requestPayload: { command: `cmd-${i}`, cwd: "/root" },
        waitTtlMs: 60_000,
      });
    }
    expect(catchOpsError(() => createWaiting(h)).code).toBe("rate_limited");
    // The clock passes every TTL: the rows are expired-but-unreaped (the
    // sweeper has not run). The active-limit counts exclude them, so a new
    // operation is admitted instead of transiently rate-limited.
    h.advance(61_000);
    expect(createWaiting(h).created).toBe(true);
  });

  test("the global active limit (50) rejects with rate_limited", () => {
    const h = makeHarness();
    // 5 exclaves x 10 active each = 50 global.
    for (let e = 0; e < 5; e += 1) {
      for (let i = 0; i < OPERATION_LIMITS.maxActivePerExclave; i += 1) {
        createOperation(h.deps, {
          exclaveId: `ex_global_${e}`,
          sessionId: null,
          kind: "sudo.exec",
          requiresApproval: true,
          requestPayload: { command: `cmd-${e}-${i}`, cwd: "/root" },
          summary: "Run command",
        });
      }
    }
    const error = catchOpsError(() =>
      createOperation(h.deps, {
        exclaveId: "ex_global_new",
        sessionId: null,
        kind: "sudo.exec",
        requiresApproval: true,
        requestPayload: { command: "cmd", cwd: "/root" },
        summary: "Run command",
      }),
    );
    expect(error.code).toBe("rate_limited");
    expect(error.details?.reason).toBe("active_limit_global");
  });

  test("an unknown kind is rejected by the validator (the DB has no enum)", () => {
    const h = makeHarness();
    const error = catchOpsError(() =>
      createOperation(h.deps, {
        exclaveId: EXCLAVE_A,
        sessionId: null,
        kind: "browser.takeover" as "sudo.exec",
        requiresApproval: true,
        requestPayload: {},
        summary: "Take over",
      }),
    );
    expect(error.code).toBe("bad_request");
  });
});

describe("operations.get (scoped read + lazy expiry)", () => {
  test("returns the structured snapshot of the caller's own operation", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const snapshot = handleOperationsGet(h.deps, EXCLAVE_A, operation.id);
    expect(snapshot.operationId).toBe(operation.id);
    expect(snapshot.kind).toBe("sudo.exec");
    expect(snapshot.status).toBe("waiting_human");
    expect(snapshot.requiresApproval).toBe(true);
    expect(snapshot.summary).toBe("Run cat as root");
    expect(snapshot.details).toEqual({ command: "cat" });
  });

  test("anti-IDOR: a foreign exclave's id answers not_found (never 403)", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    expect(catchOpsError(() => handleOperationsGet(h.deps, EXCLAVE_B, operation.id)).code).toBe(
      "not_found",
    );
    expect(
      catchOpsError(() => handleOperationsGet(h.deps, EXCLAVE_A, `op_${"f".repeat(48)}`)).code,
    ).toBe("not_found");
  });

  test("lazy expiry: an active row past expires_at reads expired with the stable code", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h, { waitTtlMs: 60_000 });
    h.advance(61_000);
    const snapshot = handleOperationsGet(h.deps, EXCLAVE_A, operation.id);
    expect(snapshot.status).toBe("expired");
    expect(snapshot.errorCode).toBe("operation_expired");
  });
});

describe("operations.wait", () => {
  test("a terminal operation answers its snapshot immediately", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    handleOperationsCancel(h.deps, EXCLAVE_A, operation.id);
    const snapshot = await handleOperationsWait(
      h.deps,
      EXCLAVE_A,
      { operationId: operation.id },
      25_000,
    );
    expect(snapshot.status).toBe("cancelled");
  });

  test("a wait after consumed returns the consumed snapshot with no artifact", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    markReady(h, operation.id);
    h.materializers.register(fakeMaterializer());
    await handleOperationsClaim(h.deps, EXCLAVE_A, operation.id);
    const snapshot = await handleOperationsWait(
      h.deps,
      EXCLAVE_A,
      { operationId: operation.id },
      25_000,
    );
    expect(snapshot.status).toBe("consumed");
    expect(snapshot.consumedAt).toBeDefined();
    expect(JSON.stringify(snapshot)).not.toContain("materialized-");
  });

  test("an active operation waits out the slice and answers the current snapshot (not an error)", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const started = Date.now();
    const snapshot = await handleOperationsWait(
      h.deps,
      EXCLAVE_A,
      { operationId: operation.id, waitMs: 50 },
      25_000,
    );
    expect(Date.now() - started).toBeGreaterThanOrEqual(40);
    expect(snapshot.status).toBe("waiting_human");
    expect(snapshot.operationId).toBe(operation.id);
  });

  test("a state transition wakes the waiter immediately (post-commit notify)", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const waiting = handleOperationsWait(
      h.deps,
      EXCLAVE_A,
      { operationId: operation.id, waitMs: 60_000 },
      60_000,
    );
    // Let the waiter register, then cancel from another "connection".
    await Bun.sleep(20);
    handleOperationsCancel(h.deps, EXCLAVE_A, operation.id);
    const snapshot = await waiting;
    expect(snapshot.status).toBe("cancelled");
  });

  test("supersede-previous: a second wait resolves the first benignly, no conflict", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const first = handleOperationsWait(
      h.deps,
      EXCLAVE_A,
      { operationId: operation.id, waitMs: 60_000 },
      60_000,
    );
    await Bun.sleep(20);
    const second = handleOperationsWait(
      h.deps,
      EXCLAVE_A,
      { operationId: operation.id, waitMs: 50 },
      60_000,
    );
    // The first waiter was superseded: it wakes with the current state.
    const firstSnapshot = await first;
    expect(firstSnapshot.status).toBe("waiting_human");
    const secondSnapshot = await second;
    expect(secondSnapshot.status).toBe("waiting_human");
    expect(h.hub.size).toBe(0);
  });

  test("anti-IDOR: waiting on a foreign operation answers not_found", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const error = await catchOpsErrorAsync(
      handleOperationsWait(h.deps, EXCLAVE_B, { operationId: operation.id }, 1000),
    );
    expect(error.code).toBe("not_found");
  });
});

describe("operations.claim (two-phase atomic one-shot)", () => {
  test("a waiting_human operation answers operation_not_ready", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const error = await catchOpsErrorAsync(handleOperationsClaim(h.deps, EXCLAVE_A, operation.id));
    expect(error.code).toBe("operation_not_ready");
    expect(error.details?.status).toBe("waiting_human");
  });

  test("no materializer registered: fail closed operation_unsupported, row NOT consumed", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    markReady(h, operation.id);
    const error = await catchOpsErrorAsync(handleOperationsClaim(h.deps, EXCLAVE_A, operation.id));
    expect(error.code).toBe("operation_unsupported");
    expect(error.details?.reason).toBe("no_materializer");
    expect(getOperationForExclave(h.db, EXCLAVE_A, operation.id)?.status).toBe("ready");
  });

  test("a registered materializer claims atomically and merges its result", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    markReady(h, operation.id);
    const materializer = fakeMaterializer();
    h.materializers.register(materializer);
    const result = await handleOperationsClaim(h.deps, EXCLAVE_A, operation.id);
    expect(result.operationId).toBe(operation.id);
    expect(result.kind).toBe("sudo.exec");
    expect(result.artifact).toBe(`materialized-${operation.id}`);
    expect(materializer.calls).toEqual(["beforeConsume", "materialize"]);
    const row = getOperationForExclave(h.db, EXCLAVE_A, operation.id);
    expect(row?.status).toBe("consumed");
    expect(row?.consumed_at).not.toBeNull();
  });

  test("concurrent claims: exactly one winner, the loser answers operation_already_consumed", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    markReady(h, operation.id);
    h.materializers.register(fakeMaterializer());
    const [first, second] = await Promise.allSettled([
      handleOperationsClaim(h.deps, EXCLAVE_A, operation.id),
      handleOperationsClaim(h.deps, EXCLAVE_A, operation.id),
    ]);
    const fulfilled = [first, second].filter((r) => r.status === "fulfilled");
    const rejected = [first, second].filter((r) => r.status === "rejected");
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    const loser = rejected[0] as PromiseRejectedResult;
    expect((loser.reason as OperationsError).code).toBe("operation_already_consumed");
  });

  test("a repeat claim answers operation_already_consumed and never re-materializes", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    markReady(h, operation.id);
    const materializer = fakeMaterializer();
    h.materializers.register(materializer);
    await handleOperationsClaim(h.deps, EXCLAVE_A, operation.id);
    const error = await catchOpsErrorAsync(handleOperationsClaim(h.deps, EXCLAVE_A, operation.id));
    expect(error.code).toBe("operation_already_consumed");
    expect(materializer.calls).toEqual(["beforeConsume", "materialize"]);
  });

  test("anti-IDOR: claiming a foreign operation answers not_found", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    markReady(h, operation.id);
    h.materializers.register(fakeMaterializer());
    const error = await catchOpsErrorAsync(handleOperationsClaim(h.deps, EXCLAVE_B, operation.id));
    expect(error.code).toBe("not_found");
    expect(getOperationForExclave(h.db, EXCLAVE_A, operation.id)?.status).toBe("ready");
  });

  test("pre-consume failure: beforeConsume operation_failed transitions ready -> failed", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    markReady(h, operation.id);
    h.materializers.register({
      kind: "sudo.exec",
      async beforeConsume() {
        throw new OperationsError("operation_failed", "posture changed", {
          reason: "posture_changed",
        });
      },
      async materialize() {
        return {};
      },
    });
    const error = await catchOpsErrorAsync(handleOperationsClaim(h.deps, EXCLAVE_A, operation.id));
    expect(error.code).toBe("operation_failed");
    const row = getOperationForExclave(h.db, EXCLAVE_A, operation.id);
    expect(row?.status).toBe("failed");
    expect(row?.error_code).toBe("operation_failed");
  });

  test("post-consume failure: materialize failure never reverts consumed", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    markReady(h, operation.id);
    h.materializers.register({
      kind: "sudo.exec",
      async materialize() {
        throw new Error("signing key unavailable");
      },
    });
    const error = await catchOpsErrorAsync(handleOperationsClaim(h.deps, EXCLAVE_A, operation.id));
    expect(error.code).toBe("operation_failed");
    expect(error.details?.reason).toBe("materialization_failed");
    const row = getOperationForExclave(h.db, EXCLAVE_A, operation.id);
    expect(row?.status).toBe("consumed");
    expect(row?.error_code).toBe("materialization_failed");
  });

  test("an expired ready operation answers operation_terminal (lazy expiry first)", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h, { waitTtlMs: 60_000 });
    markReady(h, operation.id);
    h.materializers.register(fakeMaterializer());
    h.advance(120_000);
    const error = await catchOpsErrorAsync(handleOperationsClaim(h.deps, EXCLAVE_A, operation.id));
    expect(error.code).toBe("operation_terminal");
    expect(error.details?.status).toBe("expired");
    // The missed claim names the 60 s claim window and the remediation
    // instead of a bare "terminal" (the 60 s TTL itself is unchanged).
    expect(error.message).toContain("60 s claim window after approval");
    expect(error.message).toContain("Request a fresh operation");
    expect(error.details?.errorCode).toBe("operation_expired");
  });

  test("a claim against an operation that expired while waiting names the wait window", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h, { waitTtlMs: 60_000 });
    h.materializers.register(fakeMaterializer());
    // Never approved: the wait window elapsed, so the message must not blame
    // the claim window.
    h.advance(120_000);
    const error = await catchOpsErrorAsync(handleOperationsClaim(h.deps, EXCLAVE_A, operation.id));
    expect(error.code).toBe("operation_terminal");
    expect(error.details?.status).toBe("expired");
    expect(error.message).toContain("expired while waiting for a human decision");
    expect(error.message).toContain("Request a fresh operation");
    expect(error.details?.errorCode).toBe("operation_expired");
  });

  test("a ready row with no expires_at is claimable (predicate aligned with cancel)", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    // Transition to ready with expires_at NULL (the decide seam can clear it).
    const nowIso = new Date(T0 + 1000).toISOString();
    const changes = transitionOperationStatus(
      h.db,
      operation.id,
      ["waiting_human"],
      "ready",
      { decisionActor: "admin:test", decidedAt: nowIso, expiresAt: null },
      nowIso,
    );
    expect(changes).toBe(1);
    h.materializers.register(fakeMaterializer());
    const result = await handleOperationsClaim(h.deps, EXCLAVE_A, operation.id);
    expect(result.operationId).toBe(operation.id);
    expect(getOperationForExclave(h.db, EXCLAVE_A, operation.id)?.status).toBe("consumed");
  });
});

/**
 * 0.10.7 T4 — operations materialization truth: a post-consume materialization
 * failure leaves the row `consumed` with `error_code`/`error_message` stamped,
 * and every replay/cancel/claim/get projection of that row must surface the
 * failure truthfully — never as a clean consumption.
 */
describe("materialization-failure truth (0.10.7 T4)", () => {
  /**
   * Creates, approves and claims one operation whose materializer throws,
   * leaving a consumed row with the failure stamped. Returns the operation
   * and the materializer (for call-count assertions).
   */
  async function claimFailing(h: Harness, idempotencyKey?: string) {
    const { operation } = createWaiting(h, idempotencyKey !== undefined ? { idempotencyKey } : {});
    markReady(h, operation.id);
    const materializer = fakeMaterializer();
    materializer.materialize = async () => {
      materializer.calls.push("materialize");
      throw new Error("signing key unavailable");
    };
    h.materializers.register(materializer);
    const error = await catchOpsErrorAsync(handleOperationsClaim(h.deps, EXCLAVE_A, operation.id));
    expect(error.code).toBe("operation_failed");
    expect(error.details?.reason).toBe("materialization_failed");
    return { operation, materializer };
  }

  test("the consumed row's snapshot exposes errorCode/errorMessage", async () => {
    const h = makeHarness();
    const { operation } = await claimFailing(h);
    const row = getOperationForExclave(h.db, EXCLAVE_A, operation.id);
    expect(row?.status).toBe("consumed");
    expect(row?.error_code).toBe("materialization_failed");
    const snapshot = handleOperationsGet(h.deps, EXCLAVE_A, operation.id);
    expect(snapshot.status).toBe("consumed");
    expect(snapshot.errorCode).toBe("materialization_failed");
    expect(snapshot.errorMessage).toBe("signing key unavailable");
  });

  test("an idempotent replay surfaces the failure, never a clean consumed", async () => {
    const h = makeHarness();
    const { operation } = await claimFailing(h, "key-matfail");
    const error = catchOpsError(() => createWaiting(h, { idempotencyKey: "key-matfail" }));
    // The one-shot guard still answers (never a re-create or re-mint)…
    expect(error.code).toBe("operation_already_consumed");
    expect(error.details?.operationId).toBe(operation.id);
    // …but the failure is surfaced truthfully in the message and details.
    expect(error.message).toContain("materialization failed");
    expect(error.message).toContain("materialization_failed");
    expect(error.details?.errorCode).toBe("materialization_failed");
    expect(error.details?.errorMessage).toBe("signing key unavailable");
    // Not retried as if cleanly consumed: still exactly one row.
    const count = h.db.query("SELECT COUNT(*) AS c FROM operations").get() as { c: number };
    expect(count.c).toBe(1);
  });

  test("a repeat claim surfaces the failure and never re-materializes", async () => {
    const h = makeHarness();
    const { operation, materializer } = await claimFailing(h);
    const error = await catchOpsErrorAsync(handleOperationsClaim(h.deps, EXCLAVE_A, operation.id));
    expect(error.code).toBe("operation_already_consumed");
    expect(error.message).toContain("materialization failed");
    expect(error.details?.errorCode).toBe("materialization_failed");
    expect(error.details?.errorMessage).toBe("signing key unavailable");
    // The one-shot guard held: the materializer never ran a second time.
    expect(materializer.calls).toEqual(["beforeConsume", "materialize"]);
  });

  test("a cancel of the failed row surfaces the failure metadata", async () => {
    const h = makeHarness();
    const { operation } = await claimFailing(h);
    const error = catchOpsError(() => handleOperationsCancel(h.deps, EXCLAVE_A, operation.id));
    expect(error.code).toBe("operation_already_consumed");
    expect(error.message).toContain("materialization failed");
    expect(error.details?.errorCode).toBe("materialization_failed");
    expect(error.details?.errorMessage).toBe("signing key unavailable");
  });

  test("a cleanly consumed row still answers the plain one-shot guard (no regression)", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h, { idempotencyKey: "key-clean" });
    markReady(h, operation.id);
    h.materializers.register(fakeMaterializer());
    await handleOperationsClaim(h.deps, EXCLAVE_A, operation.id);
    const error = catchOpsError(() => createWaiting(h, { idempotencyKey: "key-clean" }));
    expect(error.code).toBe("operation_already_consumed");
    expect(error.message).toBe("Operation was already consumed.");
    expect(error.details?.errorCode).toBeUndefined();
    expect(error.details?.errorMessage).toBeUndefined();
    const repeat = await catchOpsErrorAsync(handleOperationsClaim(h.deps, EXCLAVE_A, operation.id));
    expect(repeat.code).toBe("operation_already_consumed");
    expect(repeat.details?.errorCode).toBeUndefined();
  });
});

describe("operations.cancel", () => {
  test("cancels the caller's own active operation and returns the snapshot", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const snapshot = handleOperationsCancel(h.deps, EXCLAVE_A, operation.id);
    expect(snapshot.status).toBe("cancelled");
    expect(snapshot.operationId).toBe(operation.id);
  });

  test("a terminal row answers the deterministic terminal error", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    handleOperationsCancel(h.deps, EXCLAVE_A, operation.id);
    const error = catchOpsError(() => handleOperationsCancel(h.deps, EXCLAVE_A, operation.id));
    expect(error.code).toBe("operation_already_terminal");
    expect(error.details?.status).toBe("cancelled");
  });

  test("anti-IDOR: cancelling a foreign operation answers not_found and changes nothing", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const error = catchOpsError(() => handleOperationsCancel(h.deps, EXCLAVE_B, operation.id));
    expect(error.code).toBe("not_found");
    expect(getOperationForExclave(h.db, EXCLAVE_A, operation.id)?.status).toBe("waiting_human");
  });
});

describe("revocation cascade", () => {
  test("revoking an exclave revokes its active operations and wakes their waiters post-commit", async () => {
    const h = makeHarness();
    const first = createWaiting(h, { requestPayload: { command: "a", cwd: "/root" } });
    const second = createWaiting(h, { requestPayload: { command: "b", cwd: "/root" } });
    // A terminal row of the same exclave is untouched.
    handleOperationsCancel(h.deps, EXCLAVE_A, second.operation.id);
    const third = createWaiting(h, { requestPayload: { command: "c", cwd: "/root" } });

    const waiting = handleOperationsWait(
      h.deps,
      EXCLAVE_A,
      { operationId: first.operation.id, waitMs: 60_000 },
      60_000,
    );
    await Bun.sleep(20);
    const revoked = revokeExclaveOperations(h.deps, EXCLAVE_A);
    expect(revoked.sort()).toEqual([first.operation.id, third.operation.id].sort());

    const snapshot = await waiting;
    expect(snapshot.status).toBe("revoked");
    expect(getOperationForExclave(h.db, EXCLAVE_A, second.operation.id)?.status).toBe("cancelled");
    // Another exclave's operations are untouched.
    const other = createOperation(h.deps, {
      exclaveId: EXCLAVE_B,
      sessionId: null,
      kind: "sudo.exec",
      requiresApproval: true,
      requestPayload: { command: "x", cwd: "/root" },
      summary: "Other exclave op",
    });
    revokeExclaveOperations(h.deps, EXCLAVE_A);
    expect(getOperationForExclave(h.db, EXCLAVE_B, other.operation.id)?.status).toBe(
      "waiting_human",
    );
  });
});

describe("expiry sweeper and retention prune (fake clock)", () => {
  test("the sweeper expires active rows past expires_at and wakes waiters", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h, { waitTtlMs: 60_000 });
    const waiting = handleOperationsWait(
      h.deps,
      EXCLAVE_A,
      { operationId: operation.id, waitMs: 60_000 },
      60_000,
    );
    await Bun.sleep(20);
    h.advance(61_000);
    const expired = expireDueOperations(h.deps);
    expect(expired).toBe(1);
    const snapshot = await waiting;
    expect(snapshot.status).toBe("expired");
    expect(snapshot.errorCode).toBe("operation_expired");
  });

  test("the retention prune deletes only terminal rows past 30 days", () => {
    const h = makeHarness();
    const active = createWaiting(h, { requestPayload: { command: "active", cwd: "/root" } });
    const terminal = createWaiting(h, { requestPayload: { command: "terminal", cwd: "/root" } });
    handleOperationsCancel(h.deps, EXCLAVE_A, terminal.operation.id);

    // 31 days later: the terminal row is pruned, the active row is NOT.
    h.advance(31 * 24 * 60 * 60_000);
    const pruned = pruneOperations(h.deps);
    expect(pruned).toBe(1);
    expect(getOperationForExclave(h.db, EXCLAVE_A, terminal.operation.id)).toBeUndefined();
    expect(getOperationForExclave(h.db, EXCLAVE_A, active.operation.id)?.status).toBe(
      "waiting_human",
    );
  });

  test("after the retention prune the idempotency key is free again", () => {
    const h = makeHarness();
    const first = createWaiting(h, { idempotencyKey: "key-prune" });
    handleOperationsCancel(h.deps, EXCLAVE_A, first.operation.id);
    h.advance(31 * 24 * 60 * 60_000);
    pruneOperations(h.deps);
    const second = createWaiting(h, { idempotencyKey: "key-prune" });
    expect(second.created).toBe(true);
    expect(second.operation.id).not.toBe(first.operation.id);
  });
});

describe("Hub restart semantics (no resume guarantee)", () => {
  test("dropping the in-memory waiters loses them; active rows follow their normal TTL", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h, { waitTtlMs: 60_000 });
    const waiting = handleOperationsWait(
      h.deps,
      EXCLAVE_A,
      { operationId: operation.id, waitMs: 60_000 },
      60_000,
    );
    await Bun.sleep(20);
    // Simulate the Hub restart: the in-process waiter hub is gone.
    h.hub.dropAll();
    const snapshot = await waiting;
    // The dropped waiter wakes benignly with the current (still active) state.
    expect(snapshot.status).toBe("waiting_human");

    // NO hub_restarted sweep: the row is untouched and follows its own TTL.
    expect(getOperationForExclave(h.db, EXCLAVE_A, operation.id)?.status).toBe("waiting_human");
    expect(getOperationForExclave(h.db, EXCLAVE_A, operation.id)?.error_code).toBeNull();

    // A reconnected client waits again; past the TTL the normal lazy expiry
    // (not a boot sweep) expires the row.
    h.advance(61_000);
    const after = handleOperationsGet(h.deps, EXCLAVE_A, operation.id);
    expect(after.status).toBe("expired");
    expect(after.errorCode).toBe("operation_expired");
  });
});
