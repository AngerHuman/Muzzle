/**
 * The admin snapshot's pending-approval queue (0.10.0 PR 2): the bus projects
 * the approvals source's bounded rows into `snapshot.pendingApprovals`, capped
 * by count AND by bytes (a dense queue must not push the snapshot past what
 * the socket's send window takes whole). An unwired bus keeps the exact
 * legacy snapshot shape.
 */

import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import type { AdminOperationProjection, OpLogEntry } from "@muzzle/protocol/admin";
import { ADMIN_EVENT_MAX_BYTES } from "@muzzle/protocol/admin";
import { createHubCore, FakeAdminChannel } from "../../../test/hub-test-support";
import { type AdminApprovalsSource, AdminBus, PENDING_APPROVALS_SNAPSHOT_CAP } from "./admin-bus";
import { Presence } from "./presence";
import { SlotRegistry } from "./slot-registry";

function makeBus(approvals?: AdminApprovalsSource): { bus: AdminBus; db: Database } {
  // Only the in-memory db is needed here: no Auth, and no Hub — a constructed
  // Hub starts heartbeat intervals this suite never stops.
  const core = createHubCore({ auth: false, hub: false });
  const db = core.db;
  const presence = new Presence(db, new SlotRegistry());
  return { bus: new AdminBus(db, presence, approvals), db };
}

function projection(seed: { id: string; summary?: string }): AdminOperationProjection {
  return {
    operationId: seed.id,
    exclaveId: "ex_1",
    kind: "sudo.exec",
    status: "waiting_human",
    requiresApproval: true,
    summary: seed.summary ?? "sudo systemctl restart nginx",
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    expiresAt: "2026-01-01T00:05:00.000Z",
  };
}

describe("admin bus snapshot: pendingApprovals", () => {
  test("the snapshot carries the source's pending approvals", () => {
    const rows = [projection({ id: "op_1" }), projection({ id: "op_2" })];
    const { bus, db } = makeBus({ listPendingApprovals: () => rows });
    try {
      const channel = new FakeAdminChannel();
      bus.subscribe(channel);
      const snapshot = channel.frames[0] as Record<string, unknown>;
      expect(snapshot.type).toBe("snapshot");
      expect(snapshot.pendingApprovals).toEqual(rows);
    } finally {
      bus.shutdown();
      db.close();
    }
  });

  test("an unwired bus keeps the legacy snapshot shape (no pendingApprovals key)", () => {
    const { bus, db } = makeBus();
    try {
      const channel = new FakeAdminChannel();
      bus.subscribe(channel);
      const snapshot = channel.frames[0] as Record<string, unknown>;
      expect("pendingApprovals" in snapshot).toBe(false);
    } finally {
      bus.shutdown();
      db.close();
    }
  });

  test("the source is asked for at most the snapshot cap", () => {
    let askedLimit = 0;
    const rows = Array.from({ length: PENDING_APPROVALS_SNAPSHOT_CAP }, (_, index) =>
      projection({ id: `op_${index}` }),
    );
    const { bus, db } = makeBus({
      listPendingApprovals: (limit) => {
        askedLimit = limit;
        return rows;
      },
    });
    try {
      const channel = new FakeAdminChannel();
      bus.subscribe(channel);
      expect(askedLimit).toBe(PENDING_APPROVALS_SNAPSHOT_CAP);
      const snapshot = channel.frames[0] as { pendingApprovals: unknown[] };
      expect(snapshot.pendingApprovals).toHaveLength(PENDING_APPROVALS_SNAPSHOT_CAP);
    } finally {
      bus.shutdown();
      db.close();
    }
  });

  test("a dense queue is byte-capped so the snapshot stays inside the frame budget", () => {
    // 100 projections with 2 000-char summaries would assemble ~200 KB — far
    // past the admin frame cap. The bus keeps only what fits its byte budget.
    const rows = Array.from({ length: PENDING_APPROVALS_SNAPSHOT_CAP }, (_, index) =>
      projection({ id: `op_${index}`, summary: "s".repeat(2_000) }),
    );
    const { bus, db } = makeBus({ listPendingApprovals: () => rows });
    try {
      const channel = new FakeAdminChannel();
      bus.subscribe(channel);
      const snapshot = channel.frames[0] as { pendingApprovals: AdminOperationProjection[] };
      const assembled = snapshot.pendingApprovals;
      expect(assembled.length).toBeGreaterThan(0);
      expect(assembled.length).toBeLessThan(PENDING_APPROVALS_SNAPSHOT_CAP);
      expect(Buffer.byteLength(JSON.stringify(assembled), "utf8")).toBeLessThanOrEqual(
        Math.floor(65_536 / 2),
      );
      // The whole snapshot frame still fits the admin event cap.
      expect(Buffer.byteLength(JSON.stringify(snapshot), "utf8")).toBeLessThanOrEqual(65_536);
    } finally {
      bus.shutdown();
      db.close();
    }
  });

  test("an empty queue rides as an empty array", () => {
    const { bus, db } = makeBus({ listPendingApprovals: () => [] });
    try {
      const channel = new FakeAdminChannel();
      bus.subscribe(channel);
      const snapshot = channel.frames[0] as Record<string, unknown>;
      expect(snapshot.pendingApprovals).toEqual([]);
    } finally {
      bus.shutdown();
      db.close();
    }
  });
});

describe("admin bus frame budget (T20)", () => {
  test("an oversized snapshot is trimmed to the admin frame cap, not evicted", () => {
    const { bus, db } = makeBus();
    try {
      // One exclave with 100 sessions whose user agents blow the assembled
      // snapshot far past the admin frame cap.
      db.query(
        `INSERT INTO exclaves
          (id, name, token_hash, token_prefix, base_url, target, artifact_path,
           artifact_size, downloads, created_at, revoked_at)
         VALUES ('ex_1', 'laptop', 'hash', 'ex_1', 'http://127.0.0.1:8081',
                 'bun-linux-x64', NULL, 0, 0, '2026-01-01T00:00:00.000Z', NULL)`,
      ).run();
      const insert = db.query(
        `INSERT INTO sessions (id, exclave_id, connected_at, last_heartbeat_at, remote_addr, user_agent)
         VALUES (?, 'ex_1', ?, '2026-01-01T00:00:00.000Z', '127.0.0.1', ?)`,
      );
      for (let i = 0; i < 100; i++) {
        insert.run(
          `sess_${String(i).padStart(3, "0")}`,
          `2026-01-01T00:00:${String(i % 60).padStart(2, "0")}.000Z`,
          "ua".repeat(1000),
        );
      }

      const channel = new FakeAdminChannel();
      bus.subscribe(channel);

      // Exactly one snapshot, inside the cap, and the channel stays open:
      // trimming replaced the old send-and-evict behavior.
      expect(channel.frames).toHaveLength(1);
      const snapshot = channel.frames[0] as { type: string; sessions: unknown[] };
      expect(snapshot.type).toBe("snapshot");
      expect(Buffer.byteLength(JSON.stringify(snapshot), "utf8")).toBeLessThanOrEqual(
        ADMIN_EVENT_MAX_BYTES,
      );
      expect(snapshot.sessions.length).toBeGreaterThan(0);
      expect(snapshot.sessions.length).toBeLessThan(100);
      expect(channel.closed).toBeNull();
    } finally {
      db.close();
    }
  });

  test("an oversized logs.entry is dropped with a log, not sent into the window", () => {
    const { bus, db } = makeBus();
    const warnings: string[] = [];
    const original = console.warn;
    console.warn = (...args: unknown[]) => {
      warnings.push(args.map(String).join(" "));
    };
    try {
      const channel = new FakeAdminChannel();
      bus.subscribe(channel);
      bus.request(channel, { type: "logs.watch" });
      channel.frames = [];

      const entry: OpLogEntry = {
        id: 1,
        ts: "2026-01-01T00:00:00.000Z",
        exclaveId: "ex_1",
        exclaveName: null,
        sessionId: null,
        opId: 7,
        method: "secrets.list",
        params: "p".repeat(ADMIN_EVENT_MAX_BYTES),
        paramsTruncated: false,
        status: "ok",
        errorCode: null,
        durationMs: 1,
        sourceId: null,
        trafficTag: null,
      };
      bus.broadcastLogEntry(entry);

      // Dropped before the send: no eviction storm on a healthy channel.
      expect(channel.frames).toEqual([]);
      expect(channel.closed).toBeNull();
      expect(warnings.some((line) => line.includes("dropping oversized logs.entry"))).toBe(true);

      // A small entry still flows on the same channel afterwards.
      bus.broadcastLogEntry({ ...entry, params: "{}" });
      expect(channel.frames).toHaveLength(1);
    } finally {
      console.warn = original;
      db.close();
    }
  });
});

describe("admin bus snapshot: activeTakeovers (HITP Phase 1 PR 4)", () => {
  function makeBusWithTakeovers(count: () => number): { bus: AdminBus; db: Database } {
    const core = createHubCore({ auth: false, hub: false });
    const db = core.db;
    const presence = new Presence(db, new SlotRegistry());
    return { bus: new AdminBus(db, presence, undefined, count), db };
  }

  test("a wired bus carries the source's active takeover count", () => {
    const { bus, db } = makeBusWithTakeovers(() => 3);
    try {
      const channel = new FakeAdminChannel();
      bus.subscribe(channel);
      const snapshot = channel.frames[0] as Record<string, unknown>;
      expect(snapshot.type).toBe("snapshot");
      expect(snapshot.activeTakeovers).toBe(3);
    } finally {
      db.close();
    }
  });

  test("an unwired bus keeps the legacy snapshot shape (no activeTakeovers key)", () => {
    const { bus, db } = makeBus();
    try {
      const channel = new FakeAdminChannel();
      bus.subscribe(channel);
      const snapshot = channel.frames[0] as Record<string, unknown>;
      expect("activeTakeovers" in snapshot).toBe(false);
    } finally {
      db.close();
    }
  });

  test("the count is read fresh on every snapshot (a resync re-reads the source)", () => {
    let count = 1;
    const { bus, db } = makeBusWithTakeovers(() => count);
    try {
      const channel = new FakeAdminChannel();
      bus.subscribe(channel);
      count = 2;
      bus.request(channel, { type: "resync" });
      const snapshots = channel.ofType("snapshot");
      expect(snapshots[snapshots.length - 1]).toMatchObject({ activeTakeovers: 2 });
    } finally {
      db.close();
    }
  });
});
