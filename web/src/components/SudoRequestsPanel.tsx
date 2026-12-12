import { type ReactElement, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiErrorMessage, listSudoRequests } from "../api";
import { formatRelative, isoOf } from "../format";
import { useAdminLive } from "../shared/admin-live";
import {
  isSudoRequestListItem,
  isSudoRequestRecord,
  isSudoRequestsResponse,
  SUDO_REQUEST_STATUSES,
  type SudoRequestListItem,
  type SudoRequestRecord,
  type SudoRequestStatus,
} from "../shared/types";
import { Button } from "./Button";
import { DateCell, IdentityCell, TokenBadge } from "./cells";
import { type Column, DataTable } from "./DataTable";
import { Panel, PanelError, PanelHead, PanelPadded } from "./Panel";
import { SelectWrap } from "./SelectWrap";
import {
  formatSudoBytes,
  formatSudoDuration,
  SudoRequestDetailDialog,
} from "./SudoRequestDetailDialog";
import { EmptyState, PhasePill } from "./Ui";

/** Page size for `GET /api/sudo/requests`; the server cap is 200. */
const PAGE_LIMIT = 200;
/** Hard ceiling on kept rows: the history is deep, the browser is not. */
const MAX_ROWS = 2_000;
/** Argument characters the Command cell previews; the tooltip carries the rest. */
const ARGS_PREVIEW = 48;

const EMPTY_FILTER: Readonly<SudoFilter> = { exclaveId: "", status: "" };

interface SudoFilter {
  exclaveId: string;
  status: "" | SudoRequestStatus;
}

/**
 * The table's row type: the list item. The list carries `argsCount` +
 * `argsPreview` only (F63); the full argv is fetched per detail dialog.
 */
type SudoRequestRow = SudoRequestListItem;

/**
 * The pill tone per lifecycle status, the same mapping the detail dialog
 * uses: approved → ok, pending → warn, denied/revoked → err, expired → offline.
 */
const STATUS_TONES: Record<SudoRequestStatus, "ok" | "warn" | "err" | "offline"> = {
  approved: "ok",
  pending: "warn",
  denied: "err",
  revoked: "err",
  expired: "offline",
};

/** Newest first: `createdAt DESC, id DESC` — the order the API pages in. */
function byNewest(a: SudoRequestRow, b: SudoRequestRow): number {
  const byTime = Date.parse(b.createdAt) - Date.parse(a.createdAt);
  return byTime !== 0 ? byTime : b.id.localeCompare(a.id);
}

/**
 * Fold a page into the kept rows by id. The incoming record wins on
 * collision: a `pending` row that resolved while its page was on screen comes
 * back approved-and-reported, and a refresh must refresh the row in place.
 */
function mergeRows(current: SudoRequestRow[], incoming: SudoRequestRow[]): SudoRequestRow[] {
  const byId = new Map(current.map((row) => [row.id, row]));
  for (const row of incoming) byId.set(row.id, row);
  return [...byId.values()].sort(byNewest).slice(0, MAX_ROWS);
}

export interface SudoRequestsPanelProps {
  onViewExclaveOps: (exclaveId: string) => void;
  /** Lets LogsPage route its shared Refresh button here. */
  onRefreshChange?: (refresh: (() => void) | null) => void;
}

/**
 * Sudo elevation history: every `sudo_requests` row the gateway kept — which
 * exclave asked to run what, how the grant was decided, and what came back.
 *
 * Reads are REST (`GET /api/sudo/requests`, newest first, opaque `before`
 * cursor), so a page loads and pages even when the socket is down; the admin
 * socket carries only nudges (`sudo.resolved` triggers a silent first-page
 * merge so a resolved row's outcome folds in by id).
 *
 * Honesty rules: a row of another filter never stands under the current
 * label; a malformed reply is an error, not a silently empty history; a
 * failed refresh keeps the last successful read under a stale banner; after
 * the feed returns the table is rebuilt from a fresh page, because rows
 * merged across an outage could hide a silent middle gap.
 */
export function SudoRequestsPanel({
  onViewExclaveOps,
  onRefreshChange,
}: SudoRequestsPanelProps): ReactElement {
  const live = useAdminLive();
  const exclaves = live.exclaves;
  const phase = live.phase;

  const [requests, setRequests] = useState<SudoRequestRow[] | null>(null);
  const [nextBefore, setNextBefore] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [paging, setPaging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // What the table claims to show. The state is the source of truth; the ref
  // is the synchronous content guard a filter change updates before any
  // response can land (a row of the old filter can arrive in between).
  const [filter, setFilter] = useState<SudoFilter>(EMPTY_FILTER);
  const filterRef = useRef<SudoFilter>(EMPTY_FILTER);
  // Every first-page read takes a generation; a slower, older answer must not
  // paint over a newer one. The page knows which of its own requests is current.
  const gen = useRef(0);
  // The same fact as `loading`, readable from the socket listener's closure.
  const loadingRef = useRef(true);
  const [selected, setSelected] = useState<SudoRequestRecord | null>(null);
  const [detailOpen, setDetailOpen] = useState(false);

  /**
   * Opens the detail dialog: the list row carries only `argsCount` /
   * `argsPreview` (F63), so the full record — the one surface with the
   * complete argv — is fetched by id before the dialog opens.
   */
  const openDetail = useCallback(async (row: SudoRequestRow) => {
    try {
      const reply = await listSudoRequests({ requestId: row.id, limit: 1 });
      if (!isSudoRequestsResponse(reply)) {
        setError("The sudo request detail came back malformed.");
        return;
      }
      const [item] = reply.requests;
      if (item === undefined || !isSudoRequestRecord(item)) {
        setError("The sudo request detail came back malformed.");
        return;
      }
      setSelected(item);
      setDetailOpen(true);
    } catch (detailError) {
      setError(apiErrorMessage(detailError, "The sudo request detail is unavailable."));
    }
  }, []);

  /**
   * First-page read. `baseline` replaces the kept rows — the honest response
   * to a filter change or a healed outage. `merge` keeps whatever is loaded
   * and folds the page in by id, so an operator Refresh or a `sudo.resolved`
   * nudge updates rows in place instead of resetting the table.
   */
  const fetchFirst = useCallback(async (mode: "baseline" | "merge") => {
    const sequence = ++gen.current;
    const active = filterRef.current;
    loadingRef.current = true;
    setLoading(true);

    try {
      const reply = await listSudoRequests({
        exclaveId: active.exclaveId || undefined,
        status: active.status || undefined,
        limit: PAGE_LIMIT,
      });
      if (sequence !== gen.current) return;

      if (!isSudoRequestsResponse(reply)) {
        // A protocol anomaly is not "no sudo requests".
        setError("The sudo request history came back malformed.");
        return;
      }
      const valid = reply.requests.filter(isSudoRequestListItem);
      if (reply.requests.length > 0 && valid.length === 0) {
        setError("The sudo request history came back malformed.");
        return;
      }
      const page = valid.slice(0, PAGE_LIMIT);
      setRequests((currentRows) =>
        mode === "baseline" ? page : mergeRows(currentRows ?? [], page),
      );
      setNextBefore(reply.nextBefore);
      setError(null);
    } catch (readError) {
      if (sequence !== gen.current) return;
      setError(apiErrorMessage(readError, "The sudo request history is unavailable."));
    } finally {
      if (sequence === gen.current) {
        loadingRef.current = false;
        setLoading(false);
        // A first-page read also retires an in-flight older page it
        // superseded: that page's own `finally` sees the stale generation
        // and must not be the one to flip `paging` back.
        setPaging(false);
      }
    }
  }, []);

  /** The header's Refresh: a silent first-page merge; loaded rows are kept. */
  const refresh = useCallback(() => {
    void fetchFirst("merge");
  }, [fetchFirst]);

  // Hand the stable refresh to the parent (LogsPage routes its shared Refresh
  // button here) and take it back on unmount. The callback sits behind a ref
  // so the parent's callback identity never re-runs this effect — the parent
  // gets one hand-off per mount, not one per render.
  const onRefreshChangeRef = useRef(onRefreshChange);
  useEffect(() => {
    onRefreshChangeRef.current = onRefreshChange;
  });
  useEffect(() => {
    onRefreshChangeRef.current?.(refresh);
    return () => {
      onRefreshChangeRef.current?.(null);
    };
  }, [refresh]);

  // The initial read. It never waits for the socket: REST is the history's
  // transport from the first paint.
  useEffect(() => {
    void fetchFirst("baseline");
  }, [fetchFirst]);

  // The transition back to live rebuilds the table from a fresh page: rows
  // merged across the outage could hide a silent middle gap, and the fresh
  // page is the honest baseline. `previous !== "live"` also covers the very
  // first snapshot — the mount read may have raced it.
  const prevPhaseRef = useRef(phase);
  useEffect(() => {
    const previous = prevPhaseRef.current;
    prevPhaseRef.current = phase;
    if (previous !== phase && previous !== "live" && phase === "live") {
      void fetchFirst("baseline");
    }
  }, [phase, fetchFirst]);

  // `sudo.resolved` is a nudge, not a payload: re-read the first page and
  // merge, so a resolved row's status and outcome fold in by id. It is
  // ignored while a read is already in flight — that answer contains the
  // resolution. `sudo.requested` and `exclave.updated` are none of this
  // table's business and fall through.
  useEffect(() => {
    return live.subscribe((event) => {
      if (event.type !== "sudo.resolved") return;
      if (loadingRef.current) return;
      void fetchFirst("merge");
    });
  }, [live.subscribe, fetchFirst]);

  /**
   * One filter change, however many fields it touches. The intent goes into
   * the ref synchronously — a response of the old filter can land in the
   * window before the re-render — the table is cleared (old rows must not
   * stand under the new label), and the new read takes a fresh generation,
   * so any in-flight answer of the old filter is dropped.
   */
  const changeFilter = useCallback(
    (patch: Partial<SudoFilter>) => {
      const next = { ...filterRef.current, ...patch };
      filterRef.current = next;
      setFilter(next);
      setRequests(null);
      setNextBefore(null);
      setError(null);
      void fetchFirst("baseline");
    },
    [fetchFirst],
  );

  /** The older page, folded in by id under the current cursor. */
  const loadMore = useCallback(() => {
    const current = requests;
    if (paging || nextBefore === null || current === null || current.length >= MAX_ROWS) return;

    const sequence = gen.current;
    const active = filterRef.current;
    setPaging(true);

    void listSudoRequests({
      exclaveId: active.exclaveId || undefined,
      status: active.status || undefined,
      before: nextBefore,
      limit: PAGE_LIMIT,
    })
      .then((reply) => {
        // A newer first-page read superseded this page: its rows and its
        // cursor describe a different (or refreshed) table.
        if (sequence !== gen.current) return;
        if (!isSudoRequestsResponse(reply)) {
          setError("The sudo request history came back malformed.");
          return;
        }
        const valid = reply.requests.filter(isSudoRequestListItem);
        if (reply.requests.length > 0 && valid.length === 0) {
          setError("The sudo request history came back malformed.");
          return;
        }
        setRequests((currentRows) => mergeRows(currentRows ?? [], valid.slice(0, PAGE_LIMIT)));
        setNextBefore(reply.nextBefore);
        setError(null);
      })
      .catch((readError: unknown) => {
        if (sequence !== gen.current) return;
        setError(apiErrorMessage(readError, "Older sudo requests are unavailable."));
      })
      .finally(() => {
        if (sequence === gen.current) setPaging(false);
      });
  }, [requests, nextBefore, paging]);

  // Exclave names for the Identity cells and the detail dialog; the fallback
  // for a deleted exclave is the same one the ops table uses.
  const exclaveNames = useMemo(
    () => new Map((exclaves ?? []).map((exclave) => [exclave.id, exclave.name])),
    [exclaves],
  );
  const nameOf = useCallback(
    (exclaveId: string) => exclaveNames.get(exclaveId) ?? "deleted exclave",
    [exclaveNames],
  );

  const shown = requests ?? [];
  const filtered = filter.exclaveId !== "" || filter.status !== "";

  const columns: Column<SudoRequestRow>[] = [
    {
      key: "time",
      header: "Time",
      render: (row) => <DateCell at={row.createdAt} />,
    },
    {
      key: "exclave",
      header: "Exclave",
      render: (row) => (
        <IdentityCell icon="terminal" name={nameOf(row.exclaveId)} id={row.exclaveId} />
      ),
    },
    {
      key: "command",
      header: "Command",
      className: "col-command",
      render: (row) => <CommandCell row={row} />,
    },
    {
      key: "status",
      header: "Status",
      render: (row) => (
        <span className={`status-pill status-pill--${STATUS_TONES[row.status]}`}>
          <span className="status-dot" />
          {row.status}
        </span>
      ),
    },
    {
      key: "exit",
      header: "Exit / Signal",
      render: (row) => <OutcomeCell row={row} />,
    },
    {
      key: "duration",
      header: "Duration",
      render: (row) => formatSudoDuration(row.durationMs),
    },
    {
      key: "output",
      header: "Output",
      className: "col-output",
      render: (row) => <OutputCell row={row} />,
    },
    {
      key: "reported",
      header: "Reported / Grant",
      render: (row) => <ReportedCell row={row} />,
    },
    {
      key: "details",
      header: <span className="visually-hidden">Actions</span>,
      render: (row) => (
        <Button variant="quiet" size="small" onClick={() => void openDetail(row)}>
          Details
        </Button>
      ),
    },
  ];

  return (
    <Panel>
      <PanelHead
        title="Sudo requests"
        count={requests ? `${shown.length}${nextBefore ? "+" : ""}` : "—"}
        status={
          <PhasePill
            phase={phase}
            connectingTitle="Waiting for the first snapshot from the hub. Sudo history loads over REST meanwhile."
            offlineTitle="Live updates are paused; sudo history still loads and pages over REST."
          />
        }
        toolbar
      >
        <div className="logs-filters">
          <SelectWrap
            iconSize={14}
            aria-label="Filter sudo requests by exclave"
            value={filter.exclaveId}
            onChange={(event) => changeFilter({ exclaveId: event.target.value })}
          >
            <option value="">All exclaves</option>
            {(exclaves ?? []).map((exclave) => (
              <option key={exclave.id} value={exclave.id}>
                {exclave.name}
              </option>
            ))}
          </SelectWrap>
          <SelectWrap
            iconSize={14}
            aria-label="Filter sudo requests by status"
            value={filter.status}
            onChange={(event) =>
              changeFilter({ status: event.target.value as "" | SudoRequestStatus })
            }
          >
            <option value="">All statuses</option>
            {SUDO_REQUEST_STATUSES.map((status) => (
              <option key={status} value={status}>
                {status}
              </option>
            ))}
          </SelectWrap>
        </div>
      </PanelHead>

      {error ? <PanelError message={error} onRetry={refresh} stale={shown.length > 0} /> : null}

      <DataTable
        tableClassName="sudo-table"
        columns={columns}
        rows={shown}
        rowKey={(row) => row.id}
        loading={loading && !requests}
        loadingRows={5}
        onRowActivate={(row) => {
          void openDetail(row);
        }}
        empty={
          /* With an error the panel above already says what is wrong;
             claiming "no sudo requests" underneath a failure would be two
             stories at once. */
          !error ? (
            filtered ? (
              <EmptyState
                icon="shield"
                title="No matching sudo requests"
                description="Try clearing the exclave or status filter to see more requests."
                action={
                  <Button
                    variant="quiet"
                    size="small"
                    onClick={() => changeFilter({ exclaveId: "", status: "" })}
                  >
                    Clear filters
                  </Button>
                }
              />
            ) : (
              <EmptyState
                icon="shield"
                title="No sudo requests yet"
                description="When an exclave requests elevated execution, its lifecycle shows up here."
              />
            )
          ) : null
        }
      />

      {nextBefore !== null && shown.length < MAX_ROWS ? (
        <PanelPadded>
          <Button
            variant="quiet"
            size="small"
            icon="chevron-down"
            loading={paging}
            onClick={loadMore}
          >
            {paging ? "Loading…" : "Load older"}
          </Button>
        </PanelPadded>
      ) : null}

      <SudoRequestDetailDialog
        open={detailOpen}
        record={selected}
        exclaveName={selected ? nameOf(selected.exclaveId) : ""}
        onClose={() => setDetailOpen(false)}
        onViewExclaveOps={(exclaveId) => {
          onViewExclaveOps(exclaveId);
          setDetailOpen(false);
        }}
      />
    </Panel>
  );
}

/**
 * The command badge plus the clipped args preview. Args are exclave-supplied
 * text — clipped to `ARGS_PREVIEW` characters, with the full command and args
 * in the tooltip, never HTML.
 */
function CommandCell({ row }: { row: SudoRequestRow }): ReactElement {
  // The list row carries a bounded preview, not the argv (F63); the tooltip
  // shows what the row has.
  const argsText = row.argsPreview;
  const full = row.argsCount > 0 ? `${row.command} ${argsText}` : row.command;
  return (
    <>
      <TokenBadge icon="shield" title={full}>
        {row.command}
      </TokenBadge>
      {row.argsCount === 0 ? null : (
        <span className="sudo-args" title={full}>
          {argsText.length > ARGS_PREVIEW ? `${argsText.slice(0, ARGS_PREVIEW)}…` : argsText}
        </span>
      )}
    </>
  );
}

/**
 * The outcome as the report states it: the signal verbatim (mono, amber),
 * `exit 0` (green) or `exit N` (red) — or a dash while nothing was reported.
 */
function OutcomeCell({ row }: { row: SudoRequestRow }): ReactElement {
  if (row.signal !== null) {
    return <span className="sudo-signal">{row.signal}</span>;
  }
  if (row.exitCode !== null) {
    return (
      <span className={`mono-muted ${row.exitCode === 0 ? "sudo-exit--ok" : "sudo-exit--err"}`}>
        {row.exitCode === 0 ? "exit 0" : `exit ${row.exitCode}`}
      </span>
    );
  }
  return <>—</>;
}

/**
 * Byte counts with zero as a real measurement (`0 B`, never the null dash).
 * The gateway stores no output text; the truncated tag says the gateway cut
 * what it did count.
 */
function OutputCell({ row }: { row: SudoRequestRow }): ReactElement {
  if (row.stdoutBytes === null && row.stderrBytes === null) return <>—</>;
  return (
    <>
      <span className="mono-muted">
        out {formatSudoBytes(row.stdoutBytes)} / err {formatSudoBytes(row.stderrBytes)}
      </span>
      {row.truncated ? <span className="sudo-truncated-tag">truncated</span> : null}
    </>
  );
}

/**
 * When the exclave reported — or, while an approved grant is still unspent,
 * when the grant expires. Neither is fabricated: a pending or denied request
 * has neither a report nor a grant.
 */
function ReportedCell({ row }: { row: SudoRequestRow }): ReactElement {
  if (row.reportedAt !== null) {
    return (
      <span title={`Reported: ${isoOf(row.reportedAt) ?? row.reportedAt}`}>
        <DateCell at={row.reportedAt} plain />
      </span>
    );
  }
  if (row.status === "approved" && row.grantExpiresAt !== null) {
    return (
      <span
        className="mono-muted"
        title={`Grant expires: ${isoOf(row.grantExpiresAt) ?? row.grantExpiresAt}`}
      >
        Grant exp. {formatRelative(row.grantExpiresAt)}
      </span>
    );
  }
  return <>—</>;
}
