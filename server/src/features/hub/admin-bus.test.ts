import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import type { AdminOperationProjection } from "@muzzle/protocol/admin";
import { openDatabase } from "../../core/db";
import { type AdminApprovalsSource, AdminBus, PENDING_APPROVALS_SNAPSHOT_CAP } from "./admin-bus";
import type { AdminChannel } from "./ports";
import { Presence } from "./presence";
import { SlotRegistry } from "./slot-registry";

/**
 * The admin snapshot's pending-approval queue (0.10.0 PR 2): the bus projects
 * the approvals source's bounded rows into `snapshot.pendingApprovals`, capped
 * by count AND by bytes (a dense queue must not push the snapshot past what
 * the socket's send window takes whole). An unwired bus keeps the exact
 * legacy snapshot shape.
 */

class FakeAdminChannel implements AdminChannel {
  frames: Record<string, unknown>[] = [];
  closed: { code: number; reason: string } | null = null;

  send(payload: unknown): boolean {
    this.frames.push(payload as Record<string, unknown>);
    return true;
  }

  close(code: number, reason: string): void {
    this.closed = { code, reason };
  }

  ping(): void {}
}

function makeBus(approvals?: AdminApprovalsSource): { bus: AdminBus; db: Database } {
  const db = openDatabase(":memory:");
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
