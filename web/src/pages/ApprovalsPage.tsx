import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiErrorMessage, listApprovals } from "../api";
import { ApprovalDetailDialog } from "../components/ApprovalDetailDialog";
import { Button } from "../components/Button";
import { type Column, DataTable } from "../components/DataTable";
import { Panel, PanelHead } from "../components/Panel";
import type { Notify } from "../components/Toast";
import { EmptyState, InlineError, PageHeader } from "../components/Ui";
import { clipPreview, formatDateTime } from "../format";
import { useAdminLive } from "../shared/admin-live";
import { approvalKindBadgeClass, approvalKindInfo } from "../shared/approval-kind";
import {
  isFailedMaterialization,
  operationStatusLabel,
  operationStatusTone,
} from "../shared/operation-status";
import { type AdminOperationProjection, isAdminOperationProjection } from "../shared/types";

/** The queue views; Pending is the default tab. */
type Tab = "pending" | "history";

/** The live countdown to `expiresAt` as `m:ss`; past due reads "expired". */
function countdownText(expiresAt: string | null, now: number): string {
  if (expiresAt === null) return "—";
  const remaining = new Date(expiresAt).getTime() - now;
  if (Number.isNaN(remaining)) return "—";
  if (remaining <= 0) return "expired";
  const totalSeconds = Math.ceil(remaining / 1000);
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${minutes}:${String(seconds).padStart(2, "0")}`;
}

/** The expiry cell: live countdown while pending, absolute local time in History. */
function expiresCell(operation: AdminOperationProjection, now: number) {
  if (operation.expiresAt === null) return "—";
  if (operation.status === "waiting_human") {
    return (
      <time dateTime={operation.expiresAt} title={formatDateTime(operation.expiresAt)}>
        {countdownText(operation.expiresAt, now)}
      </time>
    );
  }
  return (
    <time dateTime={operation.expiresAt} title={operation.expiresAt}>
      {formatDateTime(operation.expiresAt)}
    </time>
  );
}

/**
 * True when `candidate` should replace `existing` for the same operationId.
 * ISO timestamps order lexicographically; on an exact tie a decided state
 * outranks a stale `waiting_human` read, so an old pending snapshot can never
 * overwrite a newer terminal row (PR 4 review).
 */
function preferOperation(
  candidate: AdminOperationProjection,
  existing: AdminOperationProjection,
): boolean {
  if (candidate.updatedAt !== existing.updatedAt) return candidate.updatedAt > existing.updatedAt;
  return candidate.status !== "waiting_human" && existing.status === "waiting_human";
}

/**
 * The approval queue (0.10.0 PR 4): every operation that requested a human
 * decision, newest first. Pending (default) holds the `waiting_human` rows
 * with a live countdown to their expiry; History holds everything decided or
 * finished (approved/ready, consumed, denied, expired, cancelled, revoked,
 * failed). The list is read over REST and kept current by the admin socket's
 * `operation.created`/`operation.updated` events — filtered to
 * `requiresApproval === true`, so sync `always` sudo never appears here.
 *
 * Honesty rules: a failed first read replaces the table with the error; a
 * failed refresh keeps the last read under a banner; a decide that lost a
 * race (409) refreshes the queue and states the conflict inline; a 401 rides
 * the shared global redirect. A `consumed` row that carries an `errorCode`
 * is a post-consume materialization failure (0.10.7 T4) — it renders as an
 * error labeled "failed", never as a clean "ok" consumption. Reads merge by
 * newest `updatedAt` under a monotonic sequence, so a slow earlier read or a stale pending snapshot can
 * never overwrite fresher rows — including ones that arrived over the socket
 * mid-read — and a snapshot after a reconnect triggers a reconciling read.
 *
 * Pagination: each tab keeps its own opaque `nextBefore` cursor (the pending
 * tab pages the status-filtered read, History the unfiltered one). Load older
 * fetches the next page under that cursor and merges it into the same map —
 * keyset paging on `(created_at, id)` means live socket rows (always newer)
 * never disturb an older page, and the merge keeps the freshest state of any
 * row both sources carry. A full read (refresh, reconnect, post-decide)
 * resets both cursors to the fresh first page and retires any in-flight
 * older-page read.
 */
export function ApprovalsPage({ notify }: { notify: Notify }) {
  const live = useAdminLive();
  const [tab, setTab] = useState<Tab>("pending");
  /** operationId → projection; null until any data (read or event) arrived. */
  const [rows, setRows] = useState<Map<string, AdminOperationProjection> | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  /** Inline conflict notice (a decide lost its race); cleared on the next read. */
  const [notice, setNotice] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  /** Ticking clock for the countdown column. */
  const [now, setNow] = useState(() => Date.now());
  /** True while a Load older page read is in flight (the table keeps its rows). */
  const [paging, setPaging] = useState(false);
  /**
   * The opaque `nextBefore` cursor of each tab's last read page; `null` means
   * the list ends there (no Load older button). Reset by every full read.
   */
  const [cursors, setCursors] = useState<{ pending: string | null; history: string | null }>({
    pending: null,
    history: null,
  });
  /**
   * Monotonic read sequence: a slower, earlier load must never overwrite a
   * newer one (PR 4 review). Every load takes the next number and only the
   * current number may paint.
   */
  const loadSeq = useRef(0);
  /**
   * The older-page read sequence: a full read retires any in-flight Load
   * older (it re-reads the first pages and resets the cursors), and only the
   * newest older-page read may paint.
   */
  const olderSeq = useRef(0);
  /** True once the first read settled; snapshots after that mean reconnect. */
  const loadedOnce = useRef(false);

  const load = useCallback(async (): Promise<boolean> => {
    const seq = ++loadSeq.current;
    // A full read re-reads the first pages and resets the cursors, so it
    // retires any in-flight older-page read (which must not paint or advance
    // a cursor over the fresher baseline).
    olderSeq.current += 1;
    setPaging(false);
    setLoading(true);
    try {
      // Two reads: the pending queue under its status filter (so pending
      // rows older than the newest 200 history rows still show) and the
      // unfiltered first page for history. Both carry the same projection.
      const [pending, all] = await Promise.all([
        listApprovals({ status: "waiting_human" }),
        listApprovals({}),
      ]);
      if (seq !== loadSeq.current) return false;
      const fetched = new Map<string, AdminOperationProjection>();
      for (const operation of [...all.approvals, ...pending.approvals]) {
        if (!isAdminOperationProjection(operation)) continue;
        const existing = fetched.get(operation.operationId);
        if (existing === undefined || preferOperation(operation, existing)) {
          fetched.set(operation.operationId, operation);
        }
      }
      setRows((current) => {
        // Merge into the live map rather than replacing it: rows that arrived
        // over the socket while this read was in flight keep their fresher
        // state, and a stale pending snapshot cannot overwrite a terminal row.
        const next = new Map(current ?? []);
        for (const [id, operation] of fetched) {
          const existing = next.get(id);
          if (existing === undefined || preferOperation(operation, existing)) {
            next.set(id, operation);
          }
        }
        return next;
      });
      // The fresh first pages own the cursors again.
      setCursors({ pending: pending.nextBefore, history: all.nextBefore });
      loadedOnce.current = true;
      setError(null);
      setNotice(null);
      return true;
    } catch (cause) {
      if (seq !== loadSeq.current) return false;
      setError(apiErrorMessage(cause, "The approval queue could not be loaded."));
      return false;
    } finally {
      if (seq === loadSeq.current) setLoading(false);
    }
  }, []);

  /**
   * Load older: the next page under the current tab's cursor, merged into
   * the same live map. Keyset paging on `(created_at, id)` keeps the cursor
   * stable against live socket rows (always newer), and the preferOperation
   * merge keeps the freshest state of any row both the page and the socket
   * carry — a socket update that lands mid-read is never overwritten.
   */
  const loadOlder = useCallback(async (): Promise<void> => {
    const key = tab === "pending" ? "pending" : "history";
    const cursor = cursors[key];
    if (cursor === null) return;
    const seq = ++olderSeq.current;
    setPaging(true);
    try {
      const page =
        tab === "pending"
          ? await listApprovals({ status: "waiting_human", before: cursor })
          : await listApprovals({ before: cursor });
      if (seq !== olderSeq.current) return;
      setRows((current) => {
        const next = new Map(current ?? []);
        for (const operation of page.approvals) {
          if (!isAdminOperationProjection(operation)) continue;
          const existing = next.get(operation.operationId);
          if (existing === undefined || preferOperation(operation, existing)) {
            next.set(operation.operationId, operation);
          }
        }
        return next;
      });
      setCursors((current) => ({ ...current, [key]: page.nextBefore }));
    } catch (cause) {
      if (seq !== olderSeq.current) return;
      setError(apiErrorMessage(cause, "Older approvals could not be loaded."));
    } finally {
      if (seq === olderSeq.current) setPaging(false);
    }
  }, [tab, cursors]);

  useEffect(() => {
    void load();
  }, [load]);

  // Live updates: every lifecycle transition of an approval-gated operation
  // upserts its row; the tab derives from the status, so a decided row moves
  // to History on its own. Sync `always` operations never enter the map.
  useEffect(() => {
    return live.subscribe((event) => {
      if (event.type === "snapshot") {
        // A snapshot after the first read means the socket reconnected after
        // an outage: reconcile with a fresh read so rows missed while down
        // come back (PR 4 review). The mount read owns the first paint.
        if (loadedOnce.current) void load();
        return;
      }
      if (event.type !== "operation.created" && event.type !== "operation.updated") return;
      const operation = event.operation;
      if (!isAdminOperationProjection(operation)) return;
      if (operation.requiresApproval !== true) return;
      setRows((current) => {
        const next = new Map(current ?? []);
        const existing = next.get(operation.operationId);
        if (existing === undefined || preferOperation(operation, existing)) {
          next.set(operation.operationId, operation);
        }
        return next;
      });
    });
  }, [live.subscribe, load]);

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1_000);
    return () => window.clearInterval(timer);
  }, []);

  const all = useMemo(() => {
    if (rows === null) return null;
    return [...rows.values()].sort((a, b) =>
      a.createdAt === b.createdAt
        ? b.operationId.localeCompare(a.operationId)
        : b.createdAt.localeCompare(a.createdAt),
    );
  }, [rows]);

  const pending = useMemo(
    () => (all ?? []).filter((operation) => operation.status === "waiting_human"),
    [all],
  );
  const history = useMemo(
    () => (all ?? []).filter((operation) => operation.status !== "waiting_human"),
    [all],
  );
  const shown = tab === "pending" ? pending : history;

  // One name map for the exclave column; an unknown id renders verbatim.
  const names = useMemo(() => {
    const map = new Map<string, string>();
    for (const exclave of live.exclaves ?? []) map.set(exclave.id, exclave.name);
    return map;
  }, [live.exclaves]);

  const columns = useMemo<Column<AdminOperationProjection>[]>(
    () => [
      {
        key: "kind",
        header: "Kind",
        render: (operation) => (
          <span className={approvalKindBadgeClass(operation.kind)} title={operation.kind}>
            {approvalKindInfo(operation.kind).label}
          </span>
        ),
      },
      {
        key: "exclave",
        header: "Exclave",
        render: (operation) => names.get(operation.exclaveId) ?? operation.exclaveId,
      },
      {
        key: "summary",
        header: "Summary",
        render: (operation) => (
          <span title={operation.summary}>{clipPreview(operation.summary, 80)}</span>
        ),
      },
      {
        key: "expires",
        header: tab === "pending" ? "Expires in" : "Expires at",
        headerTitle:
          tab === "pending"
            ? "Live countdown to the operation's expiry"
            : "Local time when the request expired or its claim window closes",
        render: (operation) => expiresCell(operation, now),
      },
      {
        key: "status",
        header: "Status",
        render: (operation) => (
          // 0.10.7 T4: a consumed row that carries an errorCode is a
          // post-consume materialization failure — it renders as an error
          // labeled "failed", never as a clean "ok" consumption. The tooltip
          // names the error code so the queue row itself tells the truth.
          <span
            className={`status-pill status-pill--${operationStatusTone(operation.status, operation.errorCode)}`}
            title={
              isFailedMaterialization(operation.status, operation.errorCode)
                ? operation.errorCode
                : undefined
            }
          >
            <span className="status-dot" />
            {operationStatusLabel(operation.status, operation.errorCode)}
          </span>
        ),
      },
      {
        key: "review",
        header: "Review",
        render: (operation) => (
          // A real button, not just the pointer-only row activation: keyboard
          // and screen-reader users open the detail dialog through it (PR 4
          // review). The accessible name names the operation.
          <Button
            variant="quiet"
            size="small"
            aria-label={`Review operation ${operation.operationId}`}
            onClick={() => setSelectedId(operation.operationId)}
          >
            Review
          </Button>
        ),
      },
    ],
    [names, now, tab],
  );

  const selected = useMemo(
    () => (all ?? []).find((operation) => operation.operationId === selectedId) ?? null,
    [all, selectedId],
  );

  const showSkeleton = rows === null;
  const empty =
    tab === "pending" ? (
      <EmptyState
        icon="check-circle"
        title="No pending approvals"
        description="When an exclave requests sudo or secret access that policy gates behind a human decision, it waits here."
      />
    ) : (
      <EmptyState
        icon="clock"
        title="No decisions yet"
        description="Approved, denied, expired and cancelled requests collect here."
      />
    );

  return (
    <div className="page">
      <PageHeader
        eyebrow="Human in the loop"
        title="Approvals"
        description="Operations that policy gates behind a human decision — sudo elevations and secret access — wait here for an approve or deny."
        actions={
          <Button
            variant="quiet"
            size="small"
            icon="refresh"
            onClick={() => void load()}
            disabled={loading}
            title="Re-read the approval queue"
          >
            Refresh
          </Button>
        }
      />

      <fieldset className="filter-chips">
        <legend className="visually-hidden">Approval queue view</legend>
        <button
          type="button"
          className={`filter-chip ${tab === "pending" ? "is-active" : ""}`}
          aria-pressed={tab === "pending"}
          onClick={() => setTab("pending")}
        >
          Pending
          <span title="Loaded rows">{pending.length}</span>
        </button>
        <button
          type="button"
          className={`filter-chip ${tab === "history" ? "is-active" : ""}`}
          aria-pressed={tab === "history"}
          onClick={() => setTab("history")}
        >
          History
          <span title="Loaded rows">{history.length}</span>
        </button>
      </fieldset>

      {notice !== null ? (
        <p className="logs-scope-line logs-scope-line--conflict" role="status">
          {notice}
        </p>
      ) : null}

      <Panel>
        <PanelHead
          title={tab === "pending" ? "Pending queue" : "Decision history"}
          count={all === null ? "—" : `${shown.length} loaded`}
          toolbar
        />

        {error !== null && rows === null ? (
          <InlineError message={error} onRetry={() => void load()} />
        ) : (
          <>
            {error !== null ? (
              <InlineError message={error} onRetry={() => void load()} stale />
            ) : null}
            <DataTable
              columns={columns}
              rows={shown}
              rowKey={(operation) => operation.operationId}
              loading={showSkeleton}
              empty={error === null ? empty : null}
              onRowActivate={(operation) => setSelectedId(operation.operationId)}
            />
            {cursors[tab] !== null ? (
              <div className="data-foot">
                <Button
                  variant="quiet"
                  size="small"
                  icon="chevron-down"
                  loading={paging}
                  onClick={() => void loadOlder()}
                >
                  {paging ? "Loading…" : "Load older"}
                </Button>
              </div>
            ) : null}
          </>
        )}
      </Panel>

      <ApprovalDetailDialog
        operationId={selectedId}
        exclaveName={
          selected !== null ? (names.get(selected.exclaveId) ?? selected.exclaveId) : undefined
        }
        onClose={() => setSelectedId(null)}
        onDecided={(snapshot) => {
          notify(
            snapshot.status === "ready" ? "Operation approved" : "Operation denied",
            snapshot.summary,
            "success",
          );
          void load();
        }}
        onConflict={() => {
          // State the conflict only once the refresh has settled: the read
          // itself clears older notices, so setting it before would erase it.
          void load().then((refreshed) => {
            setNotice(
              refreshed
                ? "That operation was already decided or expired; the queue was refreshed."
                : "That operation was already decided or expired.",
            );
          });
        }}
      />
    </div>
  );
}
