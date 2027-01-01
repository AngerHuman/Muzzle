import type { Database } from "bun:sqlite";
import type {
  ExclaveOpsDescriptor,
  OpAuditContext,
  OpAuditEmit,
  OpAuditPolicy,
  OpAuditRow,
} from "../../core/ops";
import { ordinaryAuditRow } from "../../core/ops";
import { insertOpLog } from "../logs";
import type { Hub } from "./service";

/**
 * The single place every op audit row is inserted and broadcast — shared by
 * `onOp` and `onEphemeralOp` and by feature-owned audit hooks, which the
 * recorder delegates to when the composed descriptor declares one for the
 * op's method. Neutral: it names no feature methods. A hook replaces the
 * ordinary row with the rows its `onOp` returns (zero suppresses); a throw
 * falls back to the ordinary row and never breaks the op response. Rows a
 * hook emits outside an op call (timers, teardown) go through the same path
 * via the `emit` handed to every hook call.
 */
export class OpAuditRecorder {
  private readonly policies: Readonly<Record<string, OpAuditPolicy>>;

  constructor(
    private readonly db: Database,
    private readonly hub: Hub,
    descriptor: ExclaveOpsDescriptor,
  ) {
    this.policies = descriptor.auditPolicies ?? {};
  }

  /** The one insert + broadcast every audit row goes through; never throws. */
  private insert(entry: {
    ts: string;
    exclaveId: string;
    sessionId: string | null;
    method: string;
    row: OpAuditRow;
    sourceId?: string | null;
    trafficTag?: string | null;
  }): void {
    try {
      const record = insertOpLog(this.db, {
        ts: entry.ts,
        exclaveId: entry.exclaveId,
        sessionId: entry.sessionId,
        opId: entry.row.opId,
        method: entry.method,
        params: entry.row.params,
        status: entry.row.status,
        errorCode: entry.row.errorCode,
        durationMs: entry.row.durationMs,
        sourceId: entry.sourceId ?? null,
        trafficTag: entry.trafficTag ?? null,
      });
      this.hub.broadcastLogEntry(record);
    } catch (error) {
      console.warn("[ops-log] failed to record op:", (error as Error).message);
    }
  }

  /**
   * Records one settled op. Methods with no hook record exactly as before; a
   * method with a hook records the rows the hook returns instead.
   */
  recordOp(ctx: OpAuditContext, ts: string): void {
    const policy = this.policies[ctx.method];
    let rows: OpAuditRow[];
    if (policy === undefined) {
      rows = [ordinaryAuditRow(ctx)];
    } else {
      // Rows the hook emits later (its timers) land in this op's session.
      const emit: OpAuditEmit = (method, row) =>
        this.insert({
          ts: new Date().toISOString(),
          exclaveId: ctx.exclaveId,
          sessionId: ctx.sessionId,
          method,
          row,
          sourceId: ctx.outcome.sourceId,
          trafficTag: ctx.trafficTag ?? null,
        });
      try {
        rows = policy.onOp(ctx, emit);
      } catch (error) {
        console.warn(
          `[ops-log] audit hook for ${ctx.method} threw; recording the ordinary row:`,
          (error as Error).message,
        );
        rows = [ordinaryAuditRow(ctx)];
      }
    }
    for (const row of rows) {
      this.insert({
        ts,
        exclaveId: ctx.exclaveId,
        sessionId: ctx.sessionId,
        method: ctx.method,
        row,
        sourceId: ctx.outcome.sourceId,
        trafficTag: ctx.trafficTag ?? null,
      });
    }
  }

  /**
   * Session-end notification (close, supersede, evict, shutdown). One hook
   * object may be registered under several method keys; each distinct hook is
   * notified once. A throwing hook never breaks teardown.
   */
  notifySessionEnd(exclaveId: string, sessionId: string | null, reason: string): void {
    const emit: OpAuditEmit = (method, row) =>
      this.insert({ ts: new Date().toISOString(), exclaveId, sessionId, method, row });
    const seen = new Set<OpAuditPolicy>();
    for (const policy of Object.values(this.policies)) {
      if (policy.onTeardown === undefined || seen.has(policy)) continue;
      seen.add(policy);
      try {
        policy.onTeardown({ exclaveId, sessionId, reason }, emit);
      } catch (error) {
        console.warn("[ops-log] audit hook threw on session end:", (error as Error).message);
      }
    }
  }
}
