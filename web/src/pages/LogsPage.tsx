import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, listExclaves, listLogs } from "../api";
import { EmptyState, InlineError, PageHeader, TableLoading } from "../components/Ui";
import { formatDate, formatRelative } from "../format";
import { Icon } from "../icons";
import type { ExclaveRecord, OpLogEntry, OpLogStatus } from "../shared/types";

const POLL_MS = 5_000;
const LIMIT = 200;

/**
 * Recent-ops tab: the last `LIMIT` ops an exclave made against the gateway —
 * which exclave, which method, with what params, and the outcome.
 *
 * It is a rolling window of 1000 server-side rows, not an archive: under load the
 * oldest entries are minutes old. Secret values are never stored; `params` are shown
 * as the exclave sent them (up to 4 KiB, `secrets.inject` therefore shows
 * `command`/`args`), and `not delivered` means the gateway could not write the
 * response to the socket — the protocol has no ack either way.
 */
export function LogsPage() {
  const [logs, setLogs] = useState<OpLogEntry[] | null>(null);
  const [exclaves, setExclaves] = useState<ExclaveRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exclaveFilter, setExclaveFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState<"" | OpLogStatus>("");
  // The newest request wins: a slow earlier poll must not overwrite a newer one.
  const requestId = useRef(0);

  const load = useCallback(async () => {
    const id = ++requestId.current;
    try {
      const entries = await listLogs({
        exclaveId: exclaveFilter || undefined,
        status: statusFilter || undefined,
        limit: LIMIT,
      });
      if (id !== requestId.current) return;
      setLogs(entries);
      setError(null);
    } catch (loadError) {
      if (id !== requestId.current) return;
      setError(loadError instanceof ApiError ? loadError.message : "The ops log is unavailable.");
    } finally {
      if (id === requestId.current) setLoading(false);
    }
  }, [exclaveFilter, statusFilter]);

  useEffect(() => {
    setLoading(true);
    void load();
  }, [load]);

  // Poll while the tab is visible; a hidden tab shows stale rows and no spinner.
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.visibilityState !== "visible") return;
      void load();
    }, POLL_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  // Exclaves only populate the filter dropdown, so their failure must not hide the log.
  useEffect(() => {
    let cancelled = false;
    listExclaves()
      .then((list) => {
        if (!cancelled) setExclaves(list);
      })
      .catch(() => {
        if (!cancelled) setExclaves([]);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const shown = logs ?? [];

  return (
    <>
      <PageHeader
        eyebrow="Activity"
        title="Logs"
        description="Recent ops requests from exclaves — method, params and outcome. A rolling window of the last 1000 requests, not an archive. Secret values are never stored; params are shown exactly as the exclave sent them, up to 4 KiB."
        actions={
          <button
            className="button button--quiet button--small"
            type="button"
            onClick={() => {
              setLoading(true);
              void load();
            }}
            disabled={loading}
          >
            <Icon name="refresh" size={14} />
            Refresh
          </button>
        }
      />

      <section className="panel">
        <div className="panel__head">
          <div className="logs-filters">
            <div className="select-wrap">
              <select
                className="select"
                aria-label="Filter by exclave"
                value={exclaveFilter}
                onChange={(event) => setExclaveFilter(event.target.value)}
              >
                <option value="">All exclaves</option>
                {exclaves.map((exclave) => (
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
                onChange={(event) => setStatusFilter(event.target.value as "" | OpLogStatus)}
              >
                <option value="">All statuses</option>
                <option value="ok">ok</option>
                <option value="err">err</option>
              </select>
              <Icon name="chevron-down" size={14} />
            </div>
          </div>
          <div className="panel__title">
            Recent ops
            <span className="count-pill">
              {logs ? `${shown.length}${shown.length >= LIMIT ? "+" : ""}` : "—"}
            </span>
          </div>
        </div>

        {error ? (
          <div className="panel__padded">
            <InlineError
              message={shown.length > 0 ? `${error} Showing the last successful read.` : error}
              onRetry={() => {
                setLoading(true);
                void load();
              }}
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
                      <span
                        className={`status-pill status-pill--${entry.status}${
                          entry.delivered ? "" : " status-pill--undelivered"
                        }`}
                      >
                        <span className="status-dot" />
                        {entry.status}
                        {entry.errorCode ? ` · ${entry.errorCode}` : ""}
                        {entry.delivered ? "" : " · not delivered"}
                      </span>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5}>
                    <EmptyState
                      icon="clock"
                      title="No ops logged yet"
                      description="When an exclave calls the gateway (secrets.list, secrets.get, secrets.inject), the request shows up here."
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </>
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
