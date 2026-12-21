import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { UpdateManifest } from "@muzzle/protocol/update";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import type {
  ExclaveOpsHandler,
  OpAuditContext,
  OpAuditEmit,
  OpAuditPolicy,
  OpAuditRow,
  OpOutcome,
  OpsPeer,
} from "../../core/ops";
import { composeExclaveOps } from "../../core/ops";
import {
  CheckObservation,
  createExclaveUpdateOpsHandler,
  FetchChunkObservation,
  UPDATE_FETCH_OPS_PER_WINDOW,
} from "./update-ops";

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

  test("describe() registers one audit hook under both method keys, on every call", () => {
    const db = openDatabase(":memory:");
    const handler = createExclaveUpdateOpsHandler(db, testConfig());
    const first = handler.describe().auditPolicies;
    const second = handler.describe().auditPolicies;
    // One shared hook object: the in-memory state is never recreated per call.
    expect(first?.["update.fetch"]).toBe(first?.["update.check"]);
    expect(second?.["update.fetch"]).toBe(first?.["update.fetch"]);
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
// Audit hook (update.fetch attempts + update.check dedupe)
// ---------------------------------------------------------------------------

const SHA_A = "a".repeat(64);
const SHA_B = "b".repeat(64);

const MANIFEST_A: UpdateManifest = {
  version: "1.2.3",
  sha256: SHA_A,
  sizeBytes: 144,
  allowDowngrade: false,
};

interface EmittedRow {
  method: string;
  row: OpAuditRow;
}

interface AuditRig {
  handler: ExclaveOpsHandler;
  audit: OpAuditPolicy;
  emit: OpAuditEmit;
  /** Rows the hook emitted outside an op call (idle timers, teardown). */
  emitted: EmittedRow[];
  timers: Array<{ callback: () => void; delay: number; cleared: boolean }>;
  advance(ms: number): void;
  /** Fires every armed timer once (a real timer fires once); re-arms wait for the next pass. */
  fireTimers(): void;
  close(): void;
}

const rigs: AuditRig[] = [];
afterEach(() => {
  for (const rig of rigs.splice(0)) rig.close();
});

/**
 * Drives the real hook off `describe()` with an injected monotonic clock and
 * timers, so the idle timeout is tested without wall-clock sleeps. Optionally
 * seeds an exclave row with a real artifact file, so handler outcomes can feed
 * the hook end to end.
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
  const audit = policies["update.fetch"];
  if (audit === undefined || policies["update.check"] !== audit) {
    throw new Error("expected one audit hook registered under both method keys");
  }
  const emit: OpAuditEmit = (method, row) => emitted.push({ method, row });

  const rig: AuditRig = {
    handler,
    audit,
    emit,
    emitted,
    timers,
    advance: (ms) => {
      now += ms;
    },
    fireTimers: () => {
      for (const timer of [...timers]) {
        if (timer.cleared) continue;
        timer.cleared = true;
        timer.callback();
      }
    },
    close: () => {
      db.close();
      if (dir !== null) rmSync(dir, { recursive: true, force: true });
    },
  };
  rigs.push(rig);
  return rig;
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

interface ChunkFields {
  offset: number;
  eof: boolean;
  chunkBytes: number;
  sizeBytes: number;
  version: string | null;
  sha256: string | null;
  path: string;
}

const CHUNK_DEFAULTS: ChunkFields = {
  offset: 0,
  eof: false,
  chunkBytes: 48,
  sizeBytes: 144,
  version: "1.2.3",
  sha256: SHA_A,
  path: "/tmp/artifact",
};

/** A successful chunk outcome carrying the handler's sanitized observation. */
function chunkOk(overrides: Partial<ChunkFields> = {}): OpOutcome {
  const f = { ...CHUNK_DEFAULTS, ...overrides };
  return {
    status: "ok",
    errorCode: null,
    audit: new FetchChunkObservation(
      f.offset,
      f.eof,
      f.chunkBytes,
      f.sizeBytes,
      f.version,
      f.sha256,
      f.path,
    ),
  };
}

function checkOk(manifest: UpdateManifest | null): OpOutcome {
  return { status: "ok", errorCode: null, audit: new CheckObservation(manifest) };
}

/** The `transferId` of a start row; fails loudly on any other shape. */
function transferIdOf(row: OpAuditRow | undefined): string {
  const params = row?.params as { transferId?: unknown } | undefined;
  if (typeof params?.transferId !== "string") throw new Error("expected a start row");
  return params.transferId;
}

describe("update.fetch audit hook", () => {
  test("a multi-chunk download produces exactly two rows: start + finish", () => {
    const rig = makeAuditRig();
    const start = rig.audit.onOp(fetchCtx(chunkOk()), rig.emit);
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
    expect(rig.audit.onOp(fetchCtx(chunkOk({ offset: 48 }), { opId: 2 }), rig.emit)).toHaveLength(
      0,
    );

    rig.advance(50);
    const finish = rig.audit.onOp(
      fetchCtx(chunkOk({ offset: 96, eof: true }), { opId: 3 }),
      rig.emit,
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
    // Op-time rows are returned, not emitted.
    expect(rig.emitted).toHaveLength(0);
  });

  test("a single chunk with offset=0 and eof=true emits start + finish in one call", () => {
    const rig = makeAuditRig();
    const rows = rig.audit.onOp(fetchCtx(chunkOk({ eof: true, chunkBytes: 144 })), rig.emit);
    expect(rows).toHaveLength(2);
    expect(rows[0]?.params).toMatchObject({ event: "start" });
    expect(rows[1]?.params).toMatchObject({
      event: "finish",
      transferId: transferIdOf(rows[0]),
      status: "served",
      reason: "eof",
      bytesServed: 144,
    });
    expect(rows[1]?.status).toBe("ok");
  });

  test("rate_limited during an active transfer is suppressed and keeps the attempt", () => {
    const rig = makeAuditRig();
    const start = rig.audit.onOp(fetchCtx(chunkOk()), rig.emit);
    const transferId = transferIdOf(start[0]);

    expect(
      rig.audit.onOp(
        fetchCtx({ status: "err", errorCode: "rate_limited", retryAfterMs: 5_000 }, { opId: 2 }),
        rig.emit,
      ),
    ).toHaveLength(0);

    // State kept: the next chunks continue the same attempt, no new start.
    expect(rig.audit.onOp(fetchCtx(chunkOk({ offset: 48 }), { opId: 3 }), rig.emit)).toHaveLength(
      0,
    );
    const finish = rig.audit.onOp(
      fetchCtx(chunkOk({ offset: 96, eof: true }), { opId: 4 }),
      rig.emit,
    );
    expect(finish).toHaveLength(1);
    expect(finish[0]?.params).toMatchObject({ transferId, status: "served" });
  });

  test("a backoff inside the idle window does not move the deadline", () => {
    const rig = makeAuditRig();
    rig.audit.onOp(fetchCtx(chunkOk()), rig.emit); // deadline = 1000 + 60000
    rig.advance(10_000);
    rig.audit.onOp(
      fetchCtx({ status: "err", errorCode: "rate_limited", retryAfterMs: 5_000 }, { opId: 2 }),
      rig.emit,
    );
    // max(61000, 11000 + 5000) = 61000: unchanged, no blind accumulation.
    rig.advance(50_000); // t = 61000
    rig.fireTimers();
    expect(rig.emitted).toHaveLength(1);
    expect(rig.emitted[0]?.row.params).toMatchObject({ event: "finish", reason: "idle_timeout" });
  });

  test("a backoff beyond the idle window extends the deadline to now + retryAfterMs", () => {
    const rig = makeAuditRig();
    rig.audit.onOp(fetchCtx(chunkOk()), rig.emit); // deadline 61000
    rig.advance(10_000); // t = 11000
    rig.audit.onOp(
      fetchCtx({ status: "err", errorCode: "rate_limited", retryAfterMs: 120_000 }, { opId: 2 }),
      rig.emit,
    );
    // deadline = max(61000, 131000) = 131000 — not old deadline + 120000.
    rig.advance(50_000); // t = 61000, past the original deadline
    rig.fireTimers(); // fires early: re-arms for the remaining 70000, no finish
    expect(rig.emitted).toHaveLength(0);
    rig.advance(70_000); // t = 131000
    rig.fireTimers();
    expect(rig.emitted).toHaveLength(1);
    expect(rig.emitted[0]?.row.params).toMatchObject({ reason: "idle_timeout" });
  });

  test("errors before the first chunk record the ordinary row; a terminal error mid-attempt finishes it as failed", () => {
    const rig = makeAuditRig();
    // Before any chunk: ordinary error row (opId set, raw params), nothing invented.
    const early = rig.audit.onOp(fetchCtx({ status: "err", errorCode: "not_found" }), rig.emit);
    expect(early).toHaveLength(1);
    expect(early[0]).toMatchObject({
      opId: 1,
      params: { offset: 0, length: 48 },
      status: "err",
      errorCode: "not_found",
    });
    // rate_limited before the first chunk is an ordinary error row too.
    expect(
      rig.audit.onOp(
        fetchCtx({ status: "err", errorCode: "rate_limited", retryAfterMs: 1_000 }, { opId: 2 }),
        rig.emit,
      ),
    ).toHaveLength(1);

    // Mid-attempt terminal error: one finish row, no ordinary row for the chunk.
    const start = rig.audit.onOp(fetchCtx(chunkOk(), { opId: 3 }), rig.emit);
    const transferId = transferIdOf(start[0]);
    rig.advance(30);
    const failed = rig.audit.onOp(
      fetchCtx({ status: "err", errorCode: "not_found" }, { opId: 4 }),
      rig.emit,
    );
    expect(failed).toHaveLength(1);
    expect(failed[0]).toMatchObject({ opId: null, status: "err", errorCode: "not_found" });
    expect(failed[0]?.params).toMatchObject({
      event: "finish",
      transferId,
      status: "failed",
      reason: "not_found",
      bytesServed: 48,
    });
    expect(failed[0]?.durationMs).toBe(30);

    // Exactly one finish: a further error finds no attempt and records ordinarily.
    const again = rig.audit.onOp(
      fetchCtx({ status: "err", errorCode: "not_found" }, { opId: 5 }),
      rig.emit,
    );
    expect(again).toHaveLength(1);
    expect(again[0]?.opId).toBe(5);
  });

  test("the idle timeout finishes the attempt as interrupted, via one timer armed at start", () => {
    const rig = makeAuditRig();
    const start = rig.audit.onOp(fetchCtx(chunkOk()), rig.emit);
    const transferId = transferIdOf(start[0]);
    expect(rig.timers).toHaveLength(1);

    rig.advance(60_000);
    rig.fireTimers();
    expect(rig.emitted).toHaveLength(1);
    expect(rig.emitted[0]?.method).toBe("update.fetch");
    expect(rig.emitted[0]?.row).toMatchObject({
      opId: null,
      status: "err",
      errorCode: "idle_timeout",
    });
    expect(rig.emitted[0]?.row.params).toMatchObject({
      event: "finish",
      transferId,
      status: "interrupted",
      reason: "idle_timeout",
      bytesServed: 48,
    });

    // A timer fires once; firing again is a no-op.
    rig.fireTimers();
    expect(rig.emitted).toHaveLength(1);
  });

  test("a timer that fires early re-arms; a stale callback cannot finish the attempt", () => {
    const rig = makeAuditRig();
    rig.audit.onOp(fetchCtx(chunkOk()), rig.emit); // t=1000, deadline 61000, timer delay 60000
    rig.advance(30_000); // t = 31000
    rig.audit.onOp(fetchCtx(chunkOk({ offset: 48 }), { opId: 2 }), rig.emit); // deadline → 91000
    expect(rig.timers).toHaveLength(1); // chunks never churn the timer

    rig.advance(30_000); // t = 61000, the timer's fire time
    rig.fireTimers(); // remaining 30000 → re-arm, no finish
    expect(rig.emitted).toHaveLength(0);
    expect(rig.timers).toHaveLength(2);

    // The cleared first timer's callback, invoked directly: generation mismatch.
    rig.timers[0]?.callback();
    expect(rig.emitted).toHaveLength(0);

    rig.advance(30_000); // t = 91000
    rig.fireTimers();
    expect(rig.emitted).toHaveLength(1);
    expect(rig.emitted[0]?.row.params).toMatchObject({ reason: "idle_timeout" });
  });

  test("after an idle timeout a late offset>0 chunk opens nothing; a fresh offset=0 chunk starts a new attempt", () => {
    const rig = makeAuditRig();
    const start = rig.audit.onOp(fetchCtx(chunkOk()), rig.emit);
    const firstId = transferIdOf(start[0]);
    rig.advance(60_000);
    rig.fireTimers();
    expect(rig.emitted).toHaveLength(1);

    expect(rig.audit.onOp(fetchCtx(chunkOk({ offset: 48 }), { opId: 2 }), rig.emit)).toHaveLength(
      0,
    );
    expect(
      rig.audit.onOp(fetchCtx(chunkOk({ offset: 96, eof: true }), { opId: 3 }), rig.emit),
    ).toHaveLength(0);
    expect(rig.emitted).toHaveLength(1);

    const restarted = rig.audit.onOp(fetchCtx(chunkOk(), { opId: 4 }), rig.emit);
    expect(restarted).toHaveLength(1);
    expect(transferIdOf(restarted[0])).not.toBe(firstId);
  });

  test("finishing an attempt clears its idle timer", () => {
    const rig = makeAuditRig();
    rig.audit.onOp(fetchCtx(chunkOk()), rig.emit);
    rig.audit.onOp(fetchCtx(chunkOk({ offset: 96, eof: true }), { opId: 2 }), rig.emit);
    expect(rig.timers.every((timer) => timer.cleared)).toBe(true);
    rig.fireTimers();
    expect(rig.emitted).toHaveLength(0);
  });

  test("session teardown emits exactly one finish, idempotently, and tombstones the session", () => {
    const rig = makeAuditRig();
    const start = rig.audit.onOp(fetchCtx(chunkOk()), rig.emit);
    const transferId = transferIdOf(start[0]);
    rig.advance(20);

    rig.audit.onTeardown?.(
      { exclaveId: "ex_1", sessionId: "sess-1", reason: "exclave_closed" },
      rig.emit,
    );
    expect(rig.emitted).toHaveLength(1);
    expect(rig.emitted[0]?.method).toBe("update.fetch");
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
    rig.audit.onTeardown?.(
      { exclaveId: "ex_1", sessionId: "sess-1", reason: "exclave_closed" },
      rig.emit,
    );
    expect(rig.emitted).toHaveLength(1);

    // Late in-flight chunks after the close open no new attempt (tombstone).
    expect(rig.audit.onOp(fetchCtx(chunkOk({ offset: 48 }), { opId: 2 }), rig.emit)).toHaveLength(
      0,
    );
    expect(
      rig.audit.onOp(fetchCtx(chunkOk({ eof: true, chunkBytes: 144 }), { opId: 3 }), rig.emit),
    ).toHaveLength(0);
    expect(rig.emitted).toHaveLength(1);
  });

  test("offset=0 while a transfer is active finishes the old attempt and starts a new one", () => {
    const rig = makeAuditRig();
    const first = rig.audit.onOp(fetchCtx(chunkOk()), rig.emit);
    const firstId = transferIdOf(first[0]);
    expect(rig.audit.onOp(fetchCtx(chunkOk({ offset: 48 }), { opId: 2 }), rig.emit)).toHaveLength(
      0,
    );

    rig.advance(10);
    const rows = rig.audit.onOp(fetchCtx(chunkOk(), { opId: 3 }), rig.emit);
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
    const resetEof = rig.audit.onOp(
      fetchCtx(chunkOk({ eof: true, chunkBytes: 144 }), { opId: 4 }),
      rig.emit,
    );
    expect(resetEof).toHaveLength(3);
    expect(resetEof[0]?.params).toMatchObject({
      event: "finish",
      transferId: secondId,
      status: "interrupted",
      reason: "retry_offset_zero",
    });
    expect(resetEof[1]?.params).toMatchObject({ event: "start" });
    expect(resetEof[2]?.params).toMatchObject({ event: "finish", status: "served", reason: "eof" });
  });

  test("an artifact change finishes the old attempt; a new one starts only from offset 0", () => {
    const rig = makeAuditRig();
    const first = rig.audit.onOp(fetchCtx(chunkOk({ sha256: SHA_A })), rig.emit);
    const firstId = transferIdOf(first[0]);

    // Mid-download chunk of the new artifact (offset > 0): old attempt finished, no new start.
    const midDownload = rig.audit.onOp(
      fetchCtx(chunkOk({ offset: 48, sha256: SHA_B }), { opId: 2 }),
      rig.emit,
    );
    expect(midDownload).toHaveLength(1);
    expect(midDownload[0]?.params).toMatchObject({
      event: "finish",
      transferId: firstId,
      status: "interrupted",
      reason: "artifact_changed",
    });

    // The client restarts the download for the new artifact at offset 0.
    const restarted = rig.audit.onOp(fetchCtx(chunkOk({ sha256: SHA_B }), { opId: 3 }), rig.emit);
    expect(restarted).toHaveLength(1);
    expect(restarted[0]?.params).toMatchObject({ event: "start", sha256: SHA_B });
    expect(transferIdOf(restarted[0])).not.toBe(firstId);
  });

  test("a legacy artifact without version/sha256 correlates by a path/size snapshot", () => {
    const rig = makeAuditRig();
    const legacy = { version: null, sha256: null, path: "/tmp/legacy", sizeBytes: 100 };
    const start = rig.audit.onOp(fetchCtx(chunkOk(legacy)), rig.emit);
    expect(start).toHaveLength(1);
    expect(start[0]?.params).toMatchObject({
      event: "start",
      version: null,
      sha256: null,
      sizeBytes: 100,
    });

    // Same snapshot: the attempt continues, no rows.
    expect(
      rig.audit.onOp(fetchCtx(chunkOk({ ...legacy, offset: 48 }), { opId: 2 }), rig.emit),
    ).toHaveLength(0);

    // A rebuilt legacy artifact (new size) at offset 0 is an artifact change.
    const rows = rig.audit.onOp(
      fetchCtx(chunkOk({ ...legacy, sizeBytes: 200 }), { opId: 3 }),
      rig.emit,
    );
    expect(rows).toHaveLength(2);
    expect(rows[0]?.params).toMatchObject({
      event: "finish",
      status: "interrupted",
      reason: "artifact_changed",
    });
    expect(rows[1]?.params).toMatchObject({ event: "start", sizeBytes: 200 });
  });

  test("a Hub restart loses state: the next download starts fresh, no finish is synthesized", () => {
    const before = makeAuditRig();
    const orphanId = transferIdOf(before.audit.onOp(fetchCtx(chunkOk()), before.emit)[0]);

    const after = makeAuditRig();
    const rows = after.audit.onOp(fetchCtx(chunkOk()), after.emit);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.params).toMatchObject({ event: "start" });
    expect(transferIdOf(rows[0])).not.toBe(orphanId);
    // No startup-synthesized finish for the orphaned start.
    expect(after.emitted).toHaveLength(0);
  });

  test("a success with a malformed observation falls back to the ordinary row", () => {
    const rig = makeAuditRig();
    const rows = rig.audit.onOp(
      fetchCtx({ status: "ok", errorCode: null, audit: { offset: 0 } }),
      rig.emit,
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]?.opId).toBe(1); // ordinary row, not a synthetic start
  });
});

describe("update.check audit hook", () => {
  test("suppresses a repeated identical success, logs a changed manifest", () => {
    const rig = makeAuditRig();
    const first = rig.audit.onOp(checkCtx(checkOk(MANIFEST_A)), rig.emit);
    expect(first).toHaveLength(1);
    // Ordinary row: opId set, raw request params.
    expect(first[0]).toMatchObject({ opId: 1, params: {}, status: "ok" });

    expect(rig.audit.onOp(checkCtx(checkOk(MANIFEST_A), 2), rig.emit)).toHaveLength(0);

    const changed = rig.audit.onOp(
      checkCtx(checkOk({ ...MANIFEST_A, version: "1.2.4" }), 3),
      rig.emit,
    );
    expect(changed).toHaveLength(1);
    expect(changed[0]?.opId).toBe(3);
  });

  test("every error is logged and resets the fingerprint, so recovery is logged again", () => {
    const rig = makeAuditRig();
    expect(rig.audit.onOp(checkCtx(checkOk(MANIFEST_A)), rig.emit)).toHaveLength(1);
    expect(rig.audit.onOp(checkCtx(checkOk(MANIFEST_A), 2), rig.emit)).toHaveLength(0);

    const error = rig.audit.onOp(
      checkCtx({ status: "err", errorCode: "server_error" }, 3),
      rig.emit,
    );
    expect(error).toHaveLength(1);
    expect(error[0]).toMatchObject({ opId: 3, status: "err", errorCode: "server_error" });

    // The same manifest as before the error is logged again after recovery.
    expect(rig.audit.onOp(checkCtx(checkOk(MANIFEST_A), 4), rig.emit)).toHaveLength(1);
    expect(rig.audit.onOp(checkCtx(checkOk(MANIFEST_A), 5), rig.emit)).toHaveLength(0);
  });

  test("a null manifest is a valid fingerprint: first logged, repeat suppressed", () => {
    const rig = makeAuditRig();
    expect(rig.audit.onOp(checkCtx(checkOk(null)), rig.emit)).toHaveLength(1);
    expect(rig.audit.onOp(checkCtx(checkOk(null), 2), rig.emit)).toHaveLength(0);
    // A manifest appearing after nulls is a change and is logged.
    expect(rig.audit.onOp(checkCtx(checkOk(MANIFEST_A), 3), rig.emit)).toHaveLength(1);
    // And back to null is a change again.
    expect(rig.audit.onOp(checkCtx(checkOk(null), 4), rig.emit)).toHaveLength(1);
  });

  test("the handler attaches sanitized class observations — never the payload", async () => {
    const rig = makeAuditRig({ artifact: { size: 100, version: "1.2.3", sha256: SHA_A } });
    const { peer } = makePeer();

    const check = await rig.handler.handle(peer, { opId: 1, method: "update.check", params: {} });
    expect(check.audit).toBeInstanceOf(CheckObservation);
    expect((check.audit as CheckObservation).manifest?.version).toBe("1.2.3");

    const fetch = await rig.handler.handle(peer, {
      opId: 2,
      method: "update.fetch",
      params: { offset: 0, length: 48 },
    });
    expect(fetch.audit).toBeInstanceOf(FetchChunkObservation);
    expect(fetch.audit).toMatchObject({ offset: 0, chunkBytes: 48, sizeBytes: 100, sha256: SHA_A });
    expect(JSON.stringify(fetch.audit)).not.toContain("dataBase64");

    // Errors carry no observation.
    const missing = await rig.handler.handle(makePeer("ex_nope").peer, {
      opId: 3,
      method: "update.fetch",
      params: { offset: 0, length: 48 },
    });
    expect(missing).toEqual({ status: "err", errorCode: "not_found" });
  });
});
