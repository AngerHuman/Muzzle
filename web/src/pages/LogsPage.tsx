import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, listLogs } from "../api";
import { EmptyState, InlineError, PageHeader, TableLoading } from "../components/Ui";
import { formatDate, formatRelative } from "../format";
import { Icon } from "../icons";
import { useAdminLive } from "../shared/admin-live";
import { isOpLogEntry, type OpLogEntry, type OpLogStatus } from "../shared/types";

/** Page size for `GET /api/logs`; the REST ceiling is 1000. */
const PAGE_LIMIT = 200;
/** Hard ceiling on kept rows: the history is deep, the browser is not. */
const MAX_ROWS = 2_000;

interface LogFilter {
  exclaveId: string;
  status: string;
}

function matchesFilter(filter: LogFilter, entry: OpLogEntry): boolean {
  if (filter.exclaveId && entry.exclaveId !== filter.exclaveId) return false;
  if (filter.status && entry.status !== filter.status) return false;
  return true;
}

/**
 * Recent-ops tab: ops an exclave made against the gateway — which exclave,
 * which method, with what params, and the outcome.
 *
 * Reads are REST (`GET /api/logs`, newest first, exclusive `before` cursor),
 * so a page loads and pages even when the socket is down; the admin socket
 * carries only the live tail (`logs.watch` filter in, `logs.entry` rows out).
 * History from a page and rows from the tail are merged by id: ids are
 * immutable and monotonic, so a duplicate is the same row, never a newer one.
 *
 * Honesty rules: `live` is claimed only by the hub's first snapshot; a row of
 * another filter never stands under the current label; a refusal is an error,
 * not a silently empty log; after a reconnect the table is rebuilt from a
 * fresh page, because older retained rows would hide a silent middle gap.
 *
 * History is kept for 30 days (up to 1 GB) per exclave. Secret values are never stored;
 * `params` are shown as the exclave sent them (up to 4 KiB, `secrets.inject`
 * therefore shows `command`/`args`).
 */
export function LogsPage() {
  const live = useAdminLive();
  const exclaves = live.exclaves;
  const phase = live.phase;

  const [logs, setLogs] = useState<OpLogEntry[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [paging, setPaging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [exclaveFilter, setExclaveFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState<"" | OpLogStatus>("");
  // What the table claims to show. Updated synchronously by the filter
  // handlers (a row from the old filter can land before the effect flush) and
  // by the sync effect for everything else.
  const filterRef = useRef<LogFilter>({ exclaveId: "", status: "" });
  // Every first-page read takes a generation; a slower, older answer must not
  // paint over a newer one. This replaces the old wire-level echo: the page
  // knows which of its own requests is current.
  const gen = useRef(0);
  // Set whenever the feed is not live; the next live transition rebuilds the
  // table from a fresh page instead of merging across the outage.
  const missedWhileDown = useRef(false);
  const filterKeyRef = useRef<string | null>(null);

  const mergeEntries = useCallback((current: OpLogEntry[], incoming: OpLogEntry[]) => {
    const known = new Set(current.map((entry) => entry.id));
    const fresh = incoming.filter((entry) => !known.has(entry.id));
    if (fresh.length === 0) return current;
    return [...current, ...fresh].sort((a, b) => b.id - a.id).slice(0, MAX_ROWS);
  }, []);

  /**
   * First-page read. `baseline` keeps only tail rows newer than the page (an
   * entry that arrived while the read was in flight cannot be in it) and
   * drops older retained history — the honest response to "the socket was
   * away, the middle of the list may be missing". `merge` keeps whatever was
   * already loaded and folds the page in by id.
   */
  const fetchFirst = useCallback(
    async (mode: "baseline" | "merge") => {
      const sequence = ++gen.current;
      const filter = filterRef.current;
      setLoading(true);

      try {
        const rows = await listLogs({
          exclaveId: filter.exclaveId || undefined,
          status: (filter.status || undefined) as OpLogStatus | undefined,
          limit: PAGE_LIMIT + 1,
        });
        if (sequence !== gen.current) return;

        const valid = rows.filter(isOpLogEntry);
        if (rows.length > 0 && valid.length === 0) {
          // A protocol anomaly is not "no ops logged".
          setError("The log history came back malformed.");
          return;
        }
        const page = valid.slice(0, PAGE_LIMIT);
        const more = valid.length > PAGE_LIMIT;

        if (mode === "baseline") {
          const newest = page[0]?.id ?? 0;
          setLogs((current) => {
            const tail = (current ?? []).filter((entry) => entry.id > newest);
            return mergeEntries(tail, page);
          });
        } else {
          setLogs((current) => mergeEntries(current ?? [], page));
        }
        setHasMore(more);
        setError(null);
      } catch (readError) {
        if (sequence !== gen.current) return;
        setError(
          readError instanceof ApiError ? readError.message : "The log history is unavailable.",
        );
      } finally {
        if (sequence === gen.current) {
          setLoading(false);
          setPaging(false);
        }
      }
    },
    [mergeEntries],
  );

  const refresh = useCallback(() => {
    void fetchFirst("merge");
  }, [fetchFirst]);

  // The socket only carries the tail: ask it to keep this filter, and stop
  // asking when the page goes away (no consumer, no traffic).
  useEffect(() => {
    if (phase !== "live") return;
    live.send({
      type: "logs.watch",
      exclaveId: exclaveFilter || null,
      status: statusFilter || null,
    });
  }, [phase, exclaveFilter, statusFilter, live.send]);

  useEffect(() => {
    return () => {
      live.send({ type: "logs.unwatch" });
    };
  }, [live.send]);

  // Tail rows and the one refusal that concerns this page.
  useEffect(() => {
    return live.subscribe((event) => {
      if (event.type === "logs.entry") {
        if (!isOpLogEntry(event.entry)) return;
        if (!matchesFilter(filterRef.current, event.entry)) return;
        setLogs((current) => mergeEntries(current ?? [], [event.entry]));
        return;
      }
      if (event.type === "admin.error" && event.for === "logs.watch") {
        setError(event.message);
      }
    });
  }, [live.subscribe, mergeEntries]);

  // Any moment off the feed is a moment rows can be missed.
  useEffect(() => {
    if (phase !== "live") missedWhileDown.current = true;
  }, [phase]);

  // The single read/write decision point: runs on mount, on a filter change
  // (baseline) and on the transition back to live (baseline, healing the
  // outage). It deliberately does not run on live → degraded: the rows on
  // screen are still the last honest read.
  useEffect(() => {
    const filter = { exclaveId: exclaveFilter, status: statusFilter };
    filterRef.current = filter;

    const key = `${filter.exclaveId}|${filter.status}`;
    const changed = filterKeyRef.current !== key;
    filterKeyRef.current = key;

    if (changed) {
      setLogs(null);
      setHasMore(false);
      setError(null);
    }

    const rejoined = phase === "live" && missedWhileDown.current;
    if (!changed && !rejoined) return;
    if (rejoined) missedWhileDown.current = false;
    void fetchFirst("baseline");
  }, [exclaveFilter, statusFilter, phase, fetchFirst]);

  const loadMore = useCallback(() => {
    const current = logs;
    const oldest = current && current.length > 0 ? current[current.length - 1]?.id : undefined;
    if (paging || !hasMore || oldest === undefined || (current?.length ?? 0) >= MAX_ROWS) return;

    const sequence = gen.current;
    const filter = filterRef.current;
    setPaging(true);

    void listLogs({
      exclaveId: filter.exclaveId || undefined,
      status: (filter.status || undefined) as OpLogStatus | undefined,
      before: oldest,
      limit: PAGE_LIMIT + 1,
    })
      .then((rows) => {
        // A newer first-page read superseded this page: its rows and its
        // cursor describe a different (or refreshed) table.
        if (sequence !== gen.current) return;
        const valid = rows.filter(isOpLogEntry);
        if (rows.length > 0 && valid.length === 0) {
          setError("The log history came back malformed.");
          return;
        }
        const page = valid.slice(0, PAGE_LIMIT);
        setLogs((prev) => mergeEntries(prev ?? [], page));
        setHasMore(valid.length > PAGE_LIMIT);
      })
      .catch((readError: unknown) => {
        if (sequence !== gen.current) return;
        setError(
          readError instanceof ApiError ? readError.message : "Older entries are unavailable.",
        );
      })
      .finally(() => {
        if (sequence === gen.current) setPaging(false);
      });
  }, [logs, hasMore, paging, mergeEntries]);

  const changeExclaveFilter = useCallback((value: string) => {
    // Synchronous intent first: an entry of the old filter can arrive in the
    // window between this handler and the passive-effect flush, and the
    // content guard must already see the new intent.
    filterRef.current = { exclaveId: value, status: filterRef.current.status };
    setExclaveFilter(value);
    setLogs(null);
    setHasMore(false);
    setError(null);
  }, []);

  const changeStatusFilter = useCallback((value: "" | OpLogStatus) => {
    filterRef.current = { exclaveId: filterRef.current.exclaveId, status: value };
    setStatusFilter(value);
    setLogs(null);
    setHasMore(false);
    setError(null);
  }, []);

  const shown = logs ?? [];

  return (
    <div className="page">
      <PageHeader
        eyebrow="Activity"
        title="Logs"
        description="Recent ops requests from exclaves — method, params and outcome. History is kept for 30 days (up to 1 GB) per exclave. Secret values are never stored; params are shown as sent, up to 4 KiB."
        actions={
          <button
            className="button button--quiet button--small"
            type="button"
            onClick={refresh}
            disabled={loading}
          >
            <Icon name="refresh" size={14} />
            Refresh
          </button>
        }
      />

      <section className="panel">
        <div className="panel__head panel__head--toolbar">
          <div className="panel__title">
            Recent ops
            <span className="count-pill">
              {logs ? `${shown.length}${hasMore ? "+" : ""}` : "—"}
            </span>
            {phase === "connecting" ? (
              <span
                className="status-pill status-pill--offline"
                title="Waiting for the first snapshot from the hub. Rows load over REST meanwhile."
              >
                <span className="status-dot" />
                Connecting…
              </span>
            ) : phase === "degraded" ? (
              <span
                className="status-pill status-pill--offline"
                title="The live tail dropped; the table keeps the last read and pages still load over REST."
              >
                <span className="status-dot" />
                Reconnecting…
              </span>
            ) : null}
          </div>
          <div className="logs-filters">
            <div className="select-wrap">
              <select
                className="select"
                aria-label="Filter by exclave"
                value={exclaveFilter}
                onChange={(event) => changeExclaveFilter(event.target.value)}
              >
                <option value="">All exclaves</option>
                {(exclaves ?? []).map((exclave) => (
                  <option key={exclave.id} value={exclave.id}>
                    {exclave.name}
                  </option>
                ))}
              </select>
              <Icon name="chevron-down" size={14} />
            </div>
            <div className="select-wrap">
              <select
                className="select"
                aria-label="Filter by status"
                value={statusFilter}
                onChange={(event) => changeStatusFilter(event.target.value as "" | OpLogStatus)}
              >
                <option value="">All statuses</option>
                <option value="ok">ok</option>
                <option value="err">err</option>
              </select>
              <Icon name="chevron-down" size={14} />
            </div>
          </div>
        </div>

        {error ? (
          <div className="panel__padded">
            <InlineError
              message={shown.length > 0 ? `${error} Showing the last successful read.` : error}
              onRetry={refresh}
            />
          </div>
        ) : null}

        <div className="table-wrap">
          <table className="data-table logs-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Exclave</th>
                <th>Method</th>
                <th>Params</th>
                <th>Result</th>
              </tr>
            </thead>
            <tbody>
              {loading && !logs ? (
                <TableLoading columns={5} rows={5} />
              ) : shown.length > 0 ? (
                shown.map((entry) => (
                  <tr key={entry.id}>
                    <td>
                      <span className="date-cell" title={entry.ts}>
                        {formatDate(entry.ts)}
                        <span>{formatRelative(entry.ts)}</span>
                      </span>
                    </td>
                    <td>
                      <div className="exclave-cell">
                        <span className="exclave-cell__icon">
                          <Icon name="terminal" size={17} />
                        </span>
                        <span className="exclave-cell__copy">
                          <span className="exclave-cell__name">
                            {entry.exclaveName ?? "deleted exclave"}
                          </span>
                          <span className="exclave-cell__id">{entry.exclaveId}</span>
                        </span>
                      </div>
                    </td>
                    <td>
                      <span className="mono-muted">{entry.method ?? "—"}</span>
                      {entry.opId !== null ? (
                        <span className="mono-muted mono-muted--dim">#{entry.opId}</span>
                      ) : null}
                    </td>
                    <td className="col-params">{paramsCell(entry)}</td>
                    <td>
                      <span className={`status-pill status-pill--${entry.status}`}>
                        <span className="status-dot" />
                        {entry.status}
                        {entry.errorCode ? ` · ${entry.errorCode}` : null}
                      </span>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5}>
                    {/* With an error the panel above already says what is
                        wrong; claiming "no ops logged" underneath a failure
                        would be two stories at once. */}
                    {!error ? (
                      <EmptyState
                        icon="clock"
                        title="No ops logged yet"
                        description="When an exclave calls the gateway (secrets.list, secrets.get, secrets.inject), the request shows up here."
                      />
                    ) : null}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {hasMore && shown.length < MAX_ROWS ? (
          <div className="panel__padded">
            <button
              className="button button--quiet button--small"
              type="button"
              onClick={loadMore}
              disabled={paging}
            >
              <Icon name="chevron-down" size={14} />
              {paging ? "Loading…" : "Load older"}
            </button>
          </div>
        ) : null}
      </section>
    </div>
  );
}

function paramsCell(entry: OpLogEntry) {
  const text = entry.params;
  if (!text) return <span className="mono-muted">—</span>;
  const summary = text.length > 90 ? `${text.slice(0, 90)}…` : text;
  return (
    <details className="params-cell">
      <summary className="mono-muted" title={text}>
        {summary}
      </summary>
      {entry.paramsTruncated ? (
        <p className="params-cell__note">The gateway cut this payload to 4 KiB.</p>
      ) : null}
      {/* Stored text, not re-parsed: a clipped payload may not be valid JSON. */}
      <pre>{text}</pre>
    </details>
  );
}
