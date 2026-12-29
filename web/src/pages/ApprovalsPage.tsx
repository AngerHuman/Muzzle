import { useCallback, useEffect, useMemo, useState } from "react";
import { apiErrorMessage, listApprovals } from "../api";
import { ApprovalDetailDialog } from "../components/ApprovalDetailDialog";
import { Button } from "../components/Button";
import { type Column, DataTable } from "../components/DataTable";
import { Panel, PanelHead } from "../components/Panel";
import type { Notify } from "../components/Toast";
import { EmptyState, InlineError, PageHeader } from "../components/Ui";
import { clipPreview } from "../format";
import { useAdminLive } from "../shared/admin-live";
import { type AdminOperationProjection, isAdminOperationProjection } from "../shared/types";

/** The queue views; Pending is the default tab. */
type Tab = "pending" | "history";

/** Console labels per operation kind (unknown kinds render their wire name). */
const KIND_LABELS: Record<string, string> = {
  "sudo.exec": "Sudo",
  "secret.plain": "Secret plain",
  "secret.inject": "Secret inject",
  "secret.browser": "Secret browser",
};

/** The status pill tone per operation status. */
const STATUS_TONE: Record<string, string> = {
  pending: "warn",
  waiting_human: "warn",
  ready: "active",
  consumed: "ok",
  denied: "err",
  failed: "err",
  expired: "offline",
  cancelled: "offline",
  revoked: "revoked",
};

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
 * the shared global redirect.
 */
export function ApprovalsPage({ notify }: { notify: Notify }) {
  const live = useAdminLive();
  const [tab, setTab] = useState<Tab>("pending");
  /** operationId → projection; null until the first read settles. */
  const [rows, setRows] = useState<Map<string, AdminOperationProjection> | null>(null);
  const [error, setError] = useState<string | null>(null);
  /** Inline conflict notice (a decide lost its race); cleared on the next read. */
  const [notice, setNotice] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  /** Ticking clock for the countdown column. */
  const [now, setNow] = useState(() => Date.now());

  const load = useCallback(async (): Promise<boolean> => {
    try {
      // Two reads: the pending queue under its status filter (so pending
      // rows older than the newest 200 history rows still show) and the
      // unfiltered first page for history. Both carry the same projection.
      const [pending, all] = await Promise.all([
        listApprovals({ status: "waiting_human" }),
        listApprovals({}),
      ]);
      const map = new Map<string, AdminOperationProjection>();
      for (const operation of [...all.approvals, ...pending.approvals]) {
        if (isAdminOperationProjection(operation)) {
          map.set(operation.operationId, operation);
        }
      }
      setRows(map);
      setError(null);
      setNotice(null);
      return true;
    } catch (cause) {
      setError(apiErrorMessage(cause, "The approval queue could not be loaded."));
      return false;
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // Live updates: every lifecycle transition of an approval-gated operation
  // upserts its row; the tab derives from the status, so a decided row moves
  // to History on its own. Sync `always` operations never enter the map.
  useEffect(() => {
    return live.subscribe((event) => {
      if (event.type !== "operation.created" && event.type !== "operation.updated") return;
      const operation = event.operation;
      if (!isAdminOperationProjection(operation)) return;
      if (operation.requiresApproval !== true) return;
      setRows((current) => {
        // A read in flight owns the first paint; its answer is newer.
        if (current === null) return current;
        const next = new Map(current);
        next.set(operation.operationId, operation);
        return next;
      });
    });
  }, [live.subscribe]);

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
          <span className="type-badge">{KIND_LABELS[operation.kind] ?? operation.kind}</span>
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
        key: "countdown",
        header: "Expires in",
        headerTitle: "Live countdown to the operation's expiry",
        render: (operation) =>
          operation.status === "waiting_human" ? countdownText(operation.expiresAt, now) : "—",
      },
      {
        key: "status",
        header: "Status",
        render: (operation) => (
          <span
            className={`status-pill status-pill--${STATUS_TONE[operation.status] ?? "offline"}`}
          >
            <span className="status-dot" />
            {operation.status}
          </span>
        ),
      },
    ],
    [names, now],
  );

  const selected = useMemo(
    () => (all ?? []).find((operation) => operation.operationId === selectedId) ?? null,
    [all, selectedId],
  );

  const loading = rows === null && error === null;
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
          <span>{pending.length}</span>
        </button>
        <button
          type="button"
          className={`filter-chip ${tab === "history" ? "is-active" : ""}`}
          aria-pressed={tab === "history"}
          onClick={() => setTab("history")}
        >
          History
          <span>{history.length}</span>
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
          count={all === null ? "—" : String(shown.length)}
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
              loading={loading}
              empty={error === null ? empty : null}
              onRowActivate={(operation) => setSelectedId(operation.operationId)}
            />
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
