import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import type {
  ExclaveOpsHandler,
  OpAuditContext,
  OpAuditPolicy,
  OpAuditRow,
  OpAuditSink,
  OpOutcome,
  OpsPeer,
} from "../../core/ops";
import { composeExclaveOps } from "../../core/ops";
import { createExclaveUpdateOpsHandler, UPDATE_FETCH_OPS_PER_WINDOW } from "./update-ops";

/**
 * The `update.*` ops handler's rate-window contract (`docs/design/self-update.md`):
 * one artifact is thousands of `update.fetch` chunks, so the method runs on its
 * own isolated per-exclave window instead of the shared tool-ops budget, while
 * `update.check` keeps spending the shared window like every other op.
 */

function testConfig(overrides: Partial<ReturnType<typeof loadConfig>> = {}) {
  return loadConfig({ dbPath: ":memory:", ...overrides }, {});
}

function makePeer(exclaveId = "ex_1") {
  const frames: Array<Record<string, unknown>> = [];
  const peer: OpsPeer = {
    identity: { exclaveId },
    send(payload) {
      frames.push(payload as Record<string, unknown>);
      return true;
    },
  };
  return { peer, frames };
}

describe("update ops descriptor", () => {
  test("declares an isolated window for update.fetch and none for update.check", () => {
    const db = openDatabase(":memory:");
    const handler = createExclaveUpdateOpsHandler(db, testConfig());
    const described = handler.describe();

    expect(UPDATE_FETCH_OPS_PER_WINDOW).toBe(4096);
    expect(described.capabilities).toEqual(["update.check", "update.fetch"]);
    expect(described.methodRateLimits).toEqual({
      "update.fetch": { limit: UPDATE_FETCH_OPS_PER_WINDOW },
    });
    // The feature-owned audit policies ride the descriptor out to the hub's
    // recorder; no wire capability is added for them.
    expect(Object.keys(described.auditPolicies ?? {}).sort()).toEqual([
      "update.check",
      "update.fetch",
    ]);

    db.close();
  });

  test("describe() hands out the same policy instances on every call", () => {
    const db = openDatabase(":memory:");
    const handler = createExclaveUpdateOpsHandler(db, testConfig());
    const first = handler.describe().auditPolicies;
    const second = handler.describe().auditPolicies;
    expect(first?.["update.fetch"]).toBe(second?.["update.fetch"]);
    expect(first?.["update.check"]).toBe(second?.["update.check"]);
    db.close();
  });
});

describe("update.fetch isolated rate window", () => {
  test("chunk ops never spend the shared budget; update.check still does", async () => {
    const db = openDatabase(":memory:");
    // A shared budget of one op: any shared spend is visible immediately.
    const config = testConfig({ opsLimit: 1, opsWindowMs: 10_000 });
    const composed = composeExclaveOps([createExclaveUpdateOpsHandler(db, config)], config);

    // Chunk ops reach the handler (no artifact row, so not_found — never
    // rate_limited) and leave the shared window untouched.
    for (let opId = 1; opId <= 3; opId += 1) {
      const { peer, frames } = makePeer();
      const outcome = await composed.handle(peer, {
        opId,
        method: "update.fetch",
        params: { offset: 0, length: 48 * 1024 },
      });
      expect(outcome).toEqual({ status: "err", errorCode: "not_found" });
      expect(frames[0]).toMatchObject({ type: "err", code: "not_found" });
    }

    // The shared budget is still whole: the first update.check is admitted.
    const first = makePeer();
    expect(
      (await composed.handle(first.peer, { opId: 4, method: "update.check", params: {} })).status,
    ).toBe("ok");

    // The second update.check spends the shared window and is rate_limited.
    const second = makePeer();
    const limited = await composed.handle(second.peer, {
      opId: 5,
      method: "update.check",
      params: {},
    });
    expect(limited).toMatchObject({ status: "err", errorCode: "rate_limited" });
    expect(limited.retryAfterMs).toBeGreaterThan(0);
    const details = second.frames[0]?.details as { retryAfterMs: number };
    expect(details.retryAfterMs).toBeGreaterThan(0);
    expect(details.retryAfterMs).toBeLessThanOrEqual(10_000);

    // update.fetch still owns a whole window of its own.
    const fetch = makePeer();
    expect(
      (
        await composed.handle(fetch.peer, {
          opId: 6,
          method: "update.fetch",
          params: { offset: 0, length: 1024 },
        })
      ).errorCode,
    ).toBe("not_found");

    db.close();
  });

  test("the isolated update.fetch window is per exclave", async () => {
    const db = openDatabase(":memory:");
    const config = testConfig({ opsLimit: 1, opsWindowMs: 10_000 });
    const handler = createExclaveUpdateOpsHandler(db, config);
    // A tiny isolated limit, so the boundary is reachable in a test.
    const composed = composeExclaveOps(
      [
        {
          ...handler,
          describe: () => ({
            ...handler.describe(),
            methodRateLimits: { "update.fetch": { limit: 1 } },
          }),
        },
      ],
      config,
    );

    const first = makePeer("ex_1");
    expect(
      (
        await composed.handle(first.peer, {
          opId: 1,
          method: "update.fetch",
          params: { offset: 0, length: 1024 },
        })
      ).errorCode,
    ).toBe("not_found");

    const limited = makePeer("ex_1");
    expect(
      (
        await composed.handle(limited.peer, {
          opId: 2,
          method: "update.fetch",
          params: { offset: 0, length: 1024 },
        })
      ).errorCode,
    ).toBe("rate_limited");

    // A different exclave owns its own isolated window.
    const other = makePeer("ex_2");
    expect(
      (
        await composed.handle(other.peer, {
          opId: 3,
          method: "update.fetch",
          params: { offset: 0, length: 1024 },
        })
      ).errorCode,
    ).toBe("not_found");

    db.close();
  });
});

// ---------------------------------------------------------------------------
// Audit policies
// ---------------------------------------------------------------------------

const SHA_A = "a".repeat(64);
const SHA_B = "b".repeat(64);

const MANIFEST_A = {
  version: "1.2.3",
  sha256: SHA_A,
  sizeBytes: 144,
  allowDowngrade: false,
};

interface EmittedRow {
  exclaveId: string;
  sessionId: string | null;
  method: string;
  row: OpAuditRow;
}

interface AuditRig {
  db: ReturnType<typeof openDatabase>;
  handler: ExclaveOpsHandler;
  fetchPolicy: OpAuditPolicy;
  checkPolicy: OpAuditPolicy;
  /** Rows the policy emitted outside an op call (idle timers, teardown). */
  emitted: EmittedRow[];
  timers: Array<{ callback: () => void; delay: number; cleared: boolean }>;
  advance(ms: number): void;
  /** Invokes every still-armed timer callback (the idle timeout). */
  fireTimers(): void;
  close(): void;
}

/**
 * Drives the real policies off `describe()` with an injected monotonic clock
 * and injectable timers, so the idle timeout is tested without wall-clock
 * sleeps. Optionally seeds an exclave row with a real artifact file, so
 * handler outcomes can feed the policies end to end.
 */
function makeAuditRig(
  options: {
    idleTimeoutMs?: number;
    artifact?: { size: number; version: string | null; sha256: string | null };
  } = {},
): AuditRig {
  const db = openDatabase(":memory:");
  let dir: string | null = null;
  if (options.artifact) {
    dir = mkdtempSync(join(tmpdir(), "muzzle-update-ops-test-"));
    const artifactPath = join(dir, "artifact.bin");
    writeFileSync(artifactPath, new Uint8Array(options.artifact.size).fill(7));
    db.query(
      `INSERT INTO exclaves
        (id, name, token_hash, token_prefix, base_url, target, artifact_path,
         artifact_size, artifact_version, artifact_sha256, downloads, created_at)
       VALUES ('ex_1', 'alpha', 'hash-a', 'aaaa1111', 'http://127.0.0.1:8081',
               'bun-linux-x64', ?, ?, ?, ?, 0, '2026-01-01T00:00:00.000Z')`,
    ).run(artifactPath, options.artifact.size, options.artifact.version, options.artifact.sha256);
  }

  let now = 1_000;
  const timers: AuditRig["timers"] = [];
  const emitted: EmittedRow[] = [];
  const handler = createExclaveUpdateOpsHandler(db, testConfig(), {
    idleTimeoutMs: options.idleTimeoutMs ?? 60_000,
    now: () => now,
    setTimer: (callback, ms) => {
      const timer = { callback, delay: ms, cleared: false };
      timers.push(timer);
      return timer;
    },
    clearTimer: (handle) => {
      (handle as { cleared: boolean }).cleared = true;
    },
  });
  const policies = handler.describe().auditPolicies ?? {};
  const fetchPolicy = policies["update.fetch"];
  const checkPolicy = policies["update.check"];
  if (fetchPolicy === undefined || checkPolicy === undefined) {
    throw new Error("expected both update audit policies on the descriptor");
  }
  const sink: OpAuditSink = { record: (entry) => emitted.push(entry) };
  fetchPolicy.bind?.(sink);

  return {
    db,
    handler,
    fetchPolicy,
    checkPolicy,
    emitted,
    timers,
    advance: (ms) => {
      now += ms;
    },
    fireTimers: () => {
      for (const timer of timers) if (!timer.cleared) timer.callback();
    },
    close: () => {
      db.close();
      if (dir !== null) rmSync(dir, { recursive: true, force: true });
    },
  };
}

function fetchCtx(outcome: OpOutcome, overrides: Partial<OpAuditContext> = {}): OpAuditContext {
  return {
    exclaveId: "ex_1",
    sessionId: "sess-1",
    method: "update.fetch",
    opId: 1,
    params: { offset: 0, length: 48 },
    outcome,
    startedAt: 1_000,
    ...overrides,
  };
}

function checkCtx(outcome: OpOutcome, opId = 1): OpAuditContext {
  return {
    exclaveId: "ex_1",
    sessionId: "sess-1",
    method: "update.check",
    opId,
    params: {},
    outcome,
    startedAt: 1_000,
  };
}

/** A successful chunk outcome carrying the handler's sanitized observation. */
function chunkOk(overrides: Record<string, unknown> = {}): OpOutcome {
  return {
    status: "ok",
    errorCode: null,
    audit: {
      offset: 0,
      eof: false,
      chunkBytes: 48,
      sizeBytes: 144,
      version: "1.2.3",
      sha256: SHA_A,
      path: "/tmp/artifact",
      ...overrides,
    },
  };
}

function checkOk(manifest: unknown): OpOutcome {
  return { status: "ok", errorCode: null, audit: { manifest } };
}

/** The `transferId` of a start row; fails loudly on any other shape. */
function transferIdOf(row: OpAuditRow | undefined): string {
  const params = row?.params as { transferId?: unknown } | undefined;
  if (typeof params?.transferId !== "string") throw new Error("expected a start row");
  return params.transferId;
}

describe("update.fetch audit policy", () => {
  test("a multi-chunk download produces exactly two rows: start + finish", () => {
    const rig = makeAuditRig();
    try {
      const start = rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 0 })));
      expect(start).toHaveLength(1);
      expect(start[0]).toMatchObject({ opId: null, status: "ok", errorCode: null });
      expect(start[0]?.params).toMatchObject({
        v: 1,
        event: "start",
        version: "1.2.3",
        sha256: SHA_A,
        sizeBytes: 144,
      });
      const transferId = transferIdOf(start[0]);

      // Subsequent successful chunks produce no rows.
      rig.advance(50);
      expect(rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 48 }), { opId: 2 }))).toHaveLength(0);

      rig.advance(50);
      const finish = rig.fetchPolicy.onOp(
        fetchCtx(chunkOk({ offset: 96, eof: true }), { opId: 3 }),
      );
      expect(finish).toHaveLength(1);
      expect(finish[0]).toMatchObject({ opId: null, status: "ok", errorCode: null });
      expect(finish[0]?.params).toMatchObject({
        v: 1,
        event: "finish",
        transferId,
        status: "served",
        reason: "eof",
        bytesServed: 144,
      });
      expect(finish[0]?.durationMs).toBe(100);
      // Op-time rows are returned, not emitted through the sink.
      expect(rig.emitted).toHaveLength(0);
    } finally {
      rig.close();
    }
  });

  test("a single chunk with offset=0 and eof=true emits start + finish in one call", () => {
    const rig = makeAuditRig();
    try {
      const rows = rig.fetchPolicy.onOp(
        fetchCtx(chunkOk({ offset: 0, eof: true, chunkBytes: 144 })),
      );
      expect(rows).toHaveLength(2);
      expect(rows[0]?.params).toMatchObject({ event: "start" });
      const transferId = transferIdOf(rows[0]);
      expect(rows[1]?.params).toMatchObject({
        event: "finish",
        transferId,
        status: "served",
        reason: "eof",
        bytesServed: 144,
      });
      expect(rows[1]?.status).toBe("ok");
    } finally {
      rig.close();
    }
  });

  test("rate_limited during an active transfer is suppressed and extends the idle deadline", () => {
    const rig = makeAuditRig();
    try {
      const start = rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 0 })));
      const transferId = transferIdOf(start[0]);

      const limited = rig.fetchPolicy.onOp(
        fetchCtx({ status: "err", errorCode: "rate_limited", retryAfterMs: 5_000 }, { opId: 2 }),
      );
      expect(limited).toHaveLength(0);
      // The idle deadline moved out by the backoff (clock frozen): the
      // rescheduled timer waits idle window + retryAfterMs.
      const lastTimer = rig.timers[rig.timers.length - 1];
      expect(lastTimer?.delay).toBe(60_000 + 5_000);

      // State kept: the next chunk continues the same attempt — no new start.
      expect(rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 48 }), { opId: 3 }))).toHaveLength(0);
      rig.advance(10);
      const finish = rig.fetchPolicy.onOp(
        fetchCtx(chunkOk({ offset: 96, eof: true }), { opId: 4 }),
      );
      expect(finish).toHaveLength(1);
      expect(finish[0]?.params).toMatchObject({ transferId, status: "served" });
    } finally {
      rig.close();
    }
  });

  test("rate_limited before the first chunk records the ordinary error row", () => {
    const rig = makeAuditRig();
    try {
      const rows = rig.fetchPolicy.onOp(
        fetchCtx({ status: "err", errorCode: "rate_limited", retryAfterMs: 1_000 }),
      );
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({
        opId: 1,
        params: { offset: 0, length: 48 },
        status: "err",
        errorCode: "rate_limited",
      });
    } finally {
      rig.close();
    }
  });

  test("a terminal error after start finishes the attempt as failed, exactly once", () => {
    const rig = makeAuditRig();
    try {
      const start = rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 0 })));
      const transferId = transferIdOf(start[0]);

      rig.advance(30);
      const rows = rig.fetchPolicy.onOp(
        fetchCtx({ status: "err", errorCode: "not_found" }, { opId: 2 }),
      );
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({ opId: null, status: "err", errorCode: "not_found" });
      expect(rows[0]?.params).toMatchObject({
        v: 1,
        event: "finish",
        transferId,
        status: "failed",
        reason: "not_found",
        bytesServed: 48,
      });
      expect(rows[0]?.durationMs).toBe(30);

      // The attempt is gone: a further error is an ordinary row, not a
      // second finish.
      const again = rig.fetchPolicy.onOp(
        fetchCtx({ status: "err", errorCode: "not_found" }, { opId: 3 }),
      );
      expect(again).toHaveLength(1);
      expect(again[0]?.opId).toBe(3);
    } finally {
      rig.close();
    }
  });

  test("an error before the first successful chunk records the ordinary row only", () => {
    const rig = makeAuditRig();
    try {
      const rows = rig.fetchPolicy.onOp(fetchCtx({ status: "err", errorCode: "not_found" }));
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({
        opId: 1,
        params: { offset: 0, length: 48 },
        status: "err",
        errorCode: "not_found",
      });
      expect(rig.emitted).toHaveLength(0);
    } finally {
      rig.close();
    }
  });

  test("session teardown emits exactly one finish, idempotently, and tombstones the session", () => {
    const rig = makeAuditRig();
    try {
      const start = rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 0 })));
      const transferId = transferIdOf(start[0]);
      rig.advance(20);

      rig.fetchPolicy.onTeardown?.({
        exclaveId: "ex_1",
        sessionId: "sess-1",
        reason: "exclave_closed",
      });
      expect(rig.emitted).toHaveLength(1);
      expect(rig.emitted[0]).toMatchObject({
        exclaveId: "ex_1",
        sessionId: "sess-1",
        method: "update.fetch",
      });
      expect(rig.emitted[0]?.row).toMatchObject({
        opId: null,
        status: "err",
        errorCode: "exclave_closed",
      });
      expect(rig.emitted[0]?.row.params).toMatchObject({
        event: "finish",
        transferId,
        status: "interrupted",
        reason: "exclave_closed",
        bytesServed: 48,
      });
      expect(rig.emitted[0]?.row.durationMs).toBe(20);

      // Idempotent: a second teardown for the same session emits nothing.
      rig.fetchPolicy.onTeardown?.({
        exclaveId: "ex_1",
        sessionId: "sess-1",
        reason: "exclave_closed",
      });
      expect(rig.emitted).toHaveLength(1);

      // A late in-flight chunk after the close opens no new attempt.
      expect(rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 48 }), { opId: 2 }))).toHaveLength(0);
      expect(
        rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 0, eof: true }), { opId: 3 })),
      ).toHaveLength(0);
      expect(rig.emitted).toHaveLength(1);
    } finally {
      rig.close();
    }
  });

  test("every teardown reason finishes the attempt as interrupted with that reason", () => {
    for (const reason of ["superseded", "revoked", "server_shutdown", "heartbeat_timeout"]) {
      const rig = makeAuditRig();
      try {
        rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 0 })));
        rig.fetchPolicy.onTeardown?.({ exclaveId: "ex_1", sessionId: "sess-1", reason });
        expect(rig.emitted).toHaveLength(1);
        expect(rig.emitted[0]?.row.params).toMatchObject({
          event: "finish",
          status: "interrupted",
          reason,
        });
        expect(rig.emitted[0]?.row.errorCode).toBe(reason);
      } finally {
        rig.close();
      }
    }
  });

  test("the idle timeout finishes the attempt as interrupted with reason idle_timeout", () => {
    const rig = makeAuditRig();
    try {
      const start = rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 0 })));
      const transferId = transferIdOf(start[0]);
      // Exactly one timer is scheduled for a new attempt (startAttempt does
      // not double-schedule; onChunk arms it once).
      expect(rig.timers).toHaveLength(1);
      expect(rig.timers.filter((timer) => !timer.cleared)).toHaveLength(1);

      rig.advance(60_000);
      rig.fireTimers();
      expect(rig.emitted).toHaveLength(1);
      expect(rig.emitted[0]?.row.params).toMatchObject({
        event: "finish",
        transferId,
        status: "interrupted",
        reason: "idle_timeout",
        bytesServed: 48,
      });
      expect(rig.emitted[0]?.row.status).toBe("err");
      expect(rig.emitted[0]?.row.errorCode).toBe("idle_timeout");

      // Firing again is a no-op: the attempt is finished and gone.
      rig.fireTimers();
      expect(rig.emitted).toHaveLength(1);
    } finally {
      rig.close();
    }
  });

  test("finishing an attempt clears its idle timer", () => {
    const rig = makeAuditRig();
    try {
      rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 0 })));
      rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 96, eof: true }), { opId: 2 }));
      expect(rig.timers.every((timer) => timer.cleared)).toBe(true);
      rig.fireTimers();
      expect(rig.emitted).toHaveLength(0);
    } finally {
      rig.close();
    }
  });

  test("offset=0 while a transfer is active finishes the old attempt and starts a new one", () => {
    const rig = makeAuditRig();
    try {
      const first = rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 0 })));
      const firstId = transferIdOf(first[0]);
      expect(rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 48 }), { opId: 2 }))).toHaveLength(0);

      rig.advance(10);
      const rows = rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 0 }), { opId: 3 }));
      expect(rows).toHaveLength(2);
      expect(rows[0]?.params).toMatchObject({
        event: "finish",
        transferId: firstId,
        status: "interrupted",
        reason: "retry_offset_zero",
      });
      expect(rows[0]?.status).toBe("err");
      expect(rows[1]?.params).toMatchObject({ event: "start" });
      const secondId = transferIdOf(rows[1]);
      expect(secondId).not.toBe(firstId);

      // A reset chunk that is also eof finishes the new attempt in the same call.
      const resetEof = rig.fetchPolicy.onOp(
        fetchCtx(chunkOk({ offset: 0, eof: true, chunkBytes: 144 }), { opId: 4 }),
      );
      expect(resetEof).toHaveLength(3);
      expect(resetEof[0]?.params).toMatchObject({
        event: "finish",
        transferId: secondId,
        status: "interrupted",
        reason: "retry_offset_zero",
      });
      expect(resetEof[1]?.params).toMatchObject({ event: "start" });
      expect(resetEof[2]?.params).toMatchObject({
        event: "finish",
        status: "served",
        reason: "eof",
      });
    } finally {
      rig.close();
    }
  });

  test("an artifact change finishes the old attempt and starts a new one", () => {
    const rig = makeAuditRig();
    try {
      const first = rig.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 0, sha256: SHA_A })));
      const firstId = transferIdOf(first[0]);

      const rows = rig.fetchPolicy.onOp(
        fetchCtx(chunkOk({ offset: 48, sha256: SHA_B }), { opId: 2 }),
      );
      expect(rows).toHaveLength(2);
      expect(rows[0]?.params).toMatchObject({
        event: "finish",
        transferId: firstId,
        status: "interrupted",
        reason: "artifact_changed",
      });
      expect(rows[1]?.params).toMatchObject({ event: "start", sha256: SHA_B });
      expect(transferIdOf(rows[1])).not.toBe(firstId);
    } finally {
      rig.close();
    }
  });

  test("a legacy artifact without version/sha256 correlates by a path/size snapshot", () => {
    const rig = makeAuditRig();
    try {
      const legacy = { version: null, sha256: null, path: "/tmp/legacy", sizeBytes: 100 };
      const start = rig.fetchPolicy.onOp(fetchCtx(chunkOk({ ...legacy, offset: 0 })));
      expect(start).toHaveLength(1);
      expect(start[0]?.params).toMatchObject({
        event: "start",
        version: null,
        sha256: null,
        sizeBytes: 100,
      });

      // Same snapshot: the attempt continues, no rows.
      expect(
        rig.fetchPolicy.onOp(fetchCtx(chunkOk({ ...legacy, offset: 48 }), { opId: 2 })),
      ).toHaveLength(0);

      // A rebuilt legacy artifact (new size) is an artifact change.
      const rows = rig.fetchPolicy.onOp(
        fetchCtx(chunkOk({ ...legacy, sizeBytes: 200, offset: 0 }), { opId: 3 }),
      );
      expect(rows).toHaveLength(2);
      expect(rows[0]?.params).toMatchObject({
        event: "finish",
        status: "interrupted",
        reason: "artifact_changed",
      });
      expect(rows[1]?.params).toMatchObject({ event: "start", sizeBytes: 200 });
    } finally {
      rig.close();
    }
  });

  test("a Hub restart loses state: the next download starts fresh, no finish is synthesized", () => {
    const before = makeAuditRig();
    let orphanId: string;
    try {
      const start = before.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 0 })));
      orphanId = transferIdOf(start[0]);
    } finally {
      before.close();
    }

    const after = makeAuditRig();
    try {
      const rows = after.fetchPolicy.onOp(fetchCtx(chunkOk({ offset: 0 })));
      expect(rows).toHaveLength(1);
      expect(rows[0]?.params).toMatchObject({ event: "start" });
      expect(transferIdOf(rows[0])).not.toBe(orphanId);
      // No startup-synthesized finish for the orphaned start.
      expect(after.emitted).toHaveLength(0);
    } finally {
      after.close();
    }
  });

  test("real handler outcomes drive the policy: a two-chunk download writes start + finish", async () => {
    const rig = makeAuditRig({ artifact: { size: 100, version: "1.2.3", sha256: SHA_A } });
    try {
      const { peer } = makePeer();
      const first = await rig.handler.handle(peer, {
        opId: 1,
        method: "update.fetch",
        params: { offset: 0, length: 48 },
      });
      expect(first.status).toBe("ok");
      const startRows = rig.fetchPolicy.onOp(
        fetchCtx(first, { params: { offset: 0, length: 48 } }),
      );
      expect(startRows).toHaveLength(1);
      expect(startRows[0]?.params).toMatchObject({ event: "start", sizeBytes: 100 });

      const second = await rig.handler.handle(peer, {
        opId: 2,
        method: "update.fetch",
        params: { offset: 48, length: 52 },
      });
      const finishRows = rig.fetchPolicy.onOp(
        fetchCtx(second, { opId: 2, params: { offset: 48, length: 52 } }),
      );
      expect(finishRows).toHaveLength(1);
      expect(finishRows[0]?.params).toMatchObject({
        event: "finish",
        status: "served",
        reason: "eof",
        bytesServed: 100,
      });
    } finally {
      rig.close();
    }
  });
});

describe("update.check audit policy", () => {
  test("suppresses a repeated identical success, logs a changed manifest", () => {
    const rig = makeAuditRig();
    try {
      const first = rig.checkPolicy.onOp(checkCtx(checkOk(MANIFEST_A)));
      expect(first).toHaveLength(1);
      // Ordinary row: opId set, raw request params.
      expect(first[0]).toMatchObject({ opId: 1, params: {}, status: "ok" });

      expect(rig.checkPolicy.onOp(checkCtx(checkOk(MANIFEST_A), 2))).toHaveLength(0);

      const changed = rig.checkPolicy.onOp(
        checkCtx(checkOk({ ...MANIFEST_A, version: "1.2.4" }), 3),
      );
      expect(changed).toHaveLength(1);
      expect(changed[0]?.opId).toBe(3);
    } finally {
      rig.close();
    }
  });

  test("every error is logged and resets the fingerprint, so recovery is logged again", () => {
    const rig = makeAuditRig();
    try {
      expect(rig.checkPolicy.onOp(checkCtx(checkOk(MANIFEST_A)))).toHaveLength(1);
      expect(rig.checkPolicy.onOp(checkCtx(checkOk(MANIFEST_A), 2))).toHaveLength(0);

      const error = rig.checkPolicy.onOp(checkCtx({ status: "err", errorCode: "server_error" }, 3));
      expect(error).toHaveLength(1);
      expect(error[0]).toMatchObject({ opId: 3, status: "err", errorCode: "server_error" });

      // The same manifest as before the error is logged again after recovery.
      expect(rig.checkPolicy.onOp(checkCtx(checkOk(MANIFEST_A), 4))).toHaveLength(1);
      expect(rig.checkPolicy.onOp(checkCtx(checkOk(MANIFEST_A), 5))).toHaveLength(0);
    } finally {
      rig.close();
    }
  });

  test("a null manifest is a valid fingerprint: first logged, repeat suppressed", () => {
    const rig = makeAuditRig();
    try {
      expect(rig.checkPolicy.onOp(checkCtx(checkOk(null)))).toHaveLength(1);
      expect(rig.checkPolicy.onOp(checkCtx(checkOk(null), 2))).toHaveLength(0);
      // A manifest appearing after nulls is a change and is logged.
      expect(rig.checkPolicy.onOp(checkCtx(checkOk(MANIFEST_A), 3))).toHaveLength(1);
      // And back to null is a change again.
      expect(rig.checkPolicy.onOp(checkCtx(checkOk(null), 4))).toHaveLength(1);
    } finally {
      rig.close();
    }
  });

  test("the handler attaches the sanitized manifest observation to update.check", async () => {
    const rig = makeAuditRig({ artifact: { size: 100, version: "1.2.3", sha256: SHA_A } });
    try {
      const { peer } = makePeer();
      const outcome = await rig.handler.handle(peer, {
        opId: 1,
        method: "update.check",
        params: {},
      });
      expect(outcome.status).toBe("ok");
      expect(outcome.audit).toEqual({
        manifest: { version: "1.2.3", sha256: SHA_A, sizeBytes: 100, allowDowngrade: false },
      });
    } finally {
      rig.close();
    }
  });

  test("the handler attaches chunk metadata — never the payload — to update.fetch", async () => {
    const rig = makeAuditRig({ artifact: { size: 100, version: "1.2.3", sha256: SHA_A } });
    try {
      const { peer } = makePeer();
      const outcome = await rig.handler.handle(peer, {
        opId: 1,
        method: "update.fetch",
        params: { offset: 0, length: 48 },
      });
      expect(outcome.status).toBe("ok");
      expect(outcome.audit).toMatchObject({
        offset: 0,
        eof: false,
        chunkBytes: 48,
        sizeBytes: 100,
        version: "1.2.3",
        sha256: SHA_A,
      });
      expect(JSON.stringify(outcome.audit)).not.toContain("dataBase64");

      // Errors carry no observation.
      const missing = await rig.handler.handle(makePeer("ex_nope").peer, {
        opId: 2,
        method: "update.fetch",
        params: { offset: 0, length: 48 },
      });
      expect(missing).toEqual({ status: "err", errorCode: "not_found" });
    } finally {
      rig.close();
    }
  });
});
