import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, listExclaves, listLogs } from "../api";
import { EmptyState, InlineError, PageHeader, TableLoading } from "../components/Ui";
import { formatDate, formatRelative } from "../format";
import { Icon } from "../icons";
import type { ExclaveRecord, OpLogEntry, OpLogStatus } from "../shared/types";

const POLL_MS = 5_000;
const LIMIT = 200;

/**
 * Ops log tab: every ops request an exclave sends over the TCP channel —
 * which exclave, which method, with what params, and the outcome. The
 * server logs the request side only, so secret values never appear here.
 * The list polls while the tab is open.
 */
export function LogsPage() {
  const [logs, setLogs] = useState<OpLogEntry[] | null>(null);
  const [exclaves, setExclaves] = useState<ExclaveRecord[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exclaveFilter, setExclaveFilter] = useState("");
  const [methodFilter, setMethodFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState<"" | OpLogStatus>("");

  const load = useCallback(async () => {
    try {
      const [entries, exclaveList] = await Promise.all([
        listLogs({
          exclaveId: exclaveFilter || undefined,
          method: methodFilter || undefined,
          status: statusFilter || undefined,
          limit: LIMIT,
        }),
        listExclaves(),
      ]);
      setLogs(entries);
      setExclaves(exclaveList);
      setError(null);
    } catch (loadError) {
      setError(loadError instanceof ApiError ? loadError.message : "The ops log is unavailable.");
    } finally {
      setLoading(false);
    }
  }, [exclaveFilter, methodFilter, statusFilter]);

  useEffect(() => {
    setLoading(true);
    void load();
  }, [load]);

  useEffect(() => {
    const timer = window.setInterval(() => void load(), POLL_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  const methods = useMemo(() => {
    const seen = new Set<string>();
    for (const entry of logs ?? []) {
      if (entry.method) seen.add(entry.method);
    }
    if (methodFilter) seen.add(methodFilter);
    return [...seen].sort();
  }, [logs, methodFilter]);

  return (
    <>
      <PageHeader
        eyebrow="Activity"
        title="Logs"
        description="Every ops request an exclave sends to the gateway — method, params and outcome. Secret values are never logged."
        actions={
          <button
            className="button button--quiet button--small"
            type="button"
            onClick={() => void load()}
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
                aria-label="Filter by method"
                value={methodFilter}
                onChange={(event) => setMethodFilter(event.target.value)}
              >
                <option value="">All methods</option>
                {methods.map((method) => (
                  <option key={method} value={method}>
                    {method}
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
            Ops log
            <span className="count-pill">{logs?.length ?? "—"}</span>
          </div>
        </div>

        {error ? (
          <div className="panel__padded">
            <InlineError message={error} onRetry={() => void load()} />
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table logs-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Exclave</th>
                  <th>Method</th>
                  <th>Params</th>
                  <th>Result</th>
                  <th className="col-ms">Ms</th>
                </tr>
              </thead>
              <tbody>
                {loading && !logs ? (
                  <TableLoading columns={6} rows={5} />
                ) : logs && logs.length > 0 ? (
                  logs.map((entry) => (
                    <tr key={entry.id}>
                      <td>
                        <span className="date-cell" title={new Date(entry.ts).toISOString()}>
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
                      </td>
                      <td className="col-params">{paramsCell(entry.params)}</td>
                      <td>
                        <span className={`status-pill status-pill--${entry.status}`}>
                          <span className="status-dot" />
                          {entry.status}
                          {entry.errorCode ? ` · ${entry.errorCode}` : ""}
                        </span>
                      </td>
                      <td className="col-ms">
                        <span className="mono-muted">{entry.durationMs}</span>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={6}>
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
        )}
      </section>
    </>
  );
}

function paramsCell(params: Record<string, unknown> | null) {
  if (!params) return <span className="mono-muted">—</span>;
  const text = JSON.stringify(params);
  const summary = text.length > 90 ? `${text.slice(0, 90)}…` : text;
  return (
    <details className="params-cell">
      <summary className="mono-muted" title={text}>
        {summary}
      </summary>
      <pre>{JSON.stringify(params, null, 2)}</pre>
    </details>
  );
}
