import { useCallback, useEffect, useRef, useState } from "react";
import { EmptyState, InlineError, PageHeader, TableLoading } from "../components/Ui";
import { formatDate, formatRelative } from "../format";
import { Icon } from "../icons";
import { type AdminEventsHandle, openAdminEvents } from "../shared/admin-events";
import {
  type AdminEvent,
  type ExclaveRecord,
  isExclaveRecord,
  isOpLogEntry,
  type OpLogEntry,
  type OpLogStatus,
} from "../shared/types";

/** Page size for `logs.subscribe`/`logs.more`; mirrors the server's default. */
const PAGE_LIMIT = 200;
/** Hard ceiling on kept rows: the tail is infinite, the browser is not. */
const MAX_ROWS = 2_000;

type Phase = "connecting" | "live" | "degraded";

/**
 * Recent-ops tab: ops an exclave made against the gateway — which exclave,
 * which method, with what params, and the outcome. Fed entirely by the admin
 * hub: `logs.subscribe` answers the first page, `logs.more` pages backwards
 * from `oldestId`, and every op the gateway records streams in as
 * `logs.entry` while the tail is open.
 *
 * History is kept for 30 days (up to 1 GB) per exclave. Secret values are never stored;
 * `params` are shown as the exclave sent them (up to 4 KiB, `secrets.inject`
 * therefore shows `command`/`args`).
 */
export function LogsPage() {
  const [logs, setLogs] = useState<OpLogEntry[] | null>(null);
  const [exclaves, setExclaves] = useState<ExclaveRecord[]>([]);
  const [phase, setPhase] = useState<Phase>("connecting");
  const [waiting, setWaiting] = useState(true);
  const [paging, setPaging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [oldestId, setOldestId] = useState<number | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [exclaveFilter, setExclaveFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState<"" | OpLogStatus>("");
  const eventsRef = useRef<AdminEventsHandle | null>(null);
  // The live guard for streamed rows: the server filters too, but an entry
  // from before a filter change can still be in flight when the new filter
  // is already on screen.
  const filterRef = useRef<{ exclaveId: string; status: string }>({ exclaveId: "", status: "" });
  // A filter change repaints from scratch; a reconnect keeps the old rows
  // until the fresh page lands.
  const filterKeyRef = useRef<string | null>(null);

  const mergeEntries = useCallback((current: OpLogEntry[], incoming: OpLogEntry[]) => {
    const known = new Set(current.map((entry) => entry.id));
    const fresh = incoming.filter((entry) => !known.has(entry.id));
    if (fresh.length === 0) return current;
    // Server rows are immutable (insert-only), so existing rows are never
    // overwritten by a duplicate id — the freshest read is the same row.
    return [...current, ...fresh].sort((a, b) => b.id - a.id).slice(0, MAX_ROWS);
  }, []);

  // The hub socket: snapshot feeds the filter dropdown, log pages and live
  // entries feed the table. Full-shape guards reject malformed payloads.
  useEffect(() => {
    const handle = openAdminEvents({
      onEvent(event: AdminEvent) {
        if (event.type === "snapshot") {
          if (!Array.isArray(event.exclaves)) {
            console.warn("admin events: snapshot without exclaves array", event);
            return;
          }
          setExclaves(event.exclaves.filter((row): row is ExclaveRecord => isExclaveRecord(row)));
          return;
        }
        if (event.type === "logs.page") {
          if (!Array.isArray(event.entries)) {
            console.warn("admin events: logs.page without entries array", event);
            return;
          }
          const rows = event.entries.filter(isOpLogEntry);
          if (event.entries.length > 0 && rows.length === 0) {
            // A protocol anomaly is not "no ops logged".
            setWaiting(false);
            setPaging(false);
            setError("The log page came back malformed.");
            return;
          }
          setWaiting(false);
          setPaging(false);
          setError(null);
          setLogs((current) => mergeEntries(current ?? [], rows));
          setOldestId(typeof event.oldestId === "number" ? event.oldestId : null);
          setHasMore(event.hasMore === true);
          return;
        }
        if (event.type === "logs.entry") {
          if (!isOpLogEntry(event.entry)) return;
          const filter = filterRef.current;
          if (filter.exclaveId && event.entry.exclaveId !== filter.exclaveId) return;
          if (filter.status && event.entry.status !== filter.status) return;
          setLogs((current) => mergeEntries(current ?? [], [event.entry]));
          return;
        }
        if (
          event.type === "admin.error" &&
          (event.for === "logs.subscribe" || event.for === "logs.more")
        ) {
          setWaiting(false);
          setPaging(false);
          setError(event.message);
        }
      },
      onStatus(live) {
        if (live) {
          setPhase("live");
          return;
        }
        // Dead socket: the tail pauses and the honest label goes up; the
        // rows on screen stay — they are the last known truth.
        setPhase((current) => (current === "connecting" ? "connecting" : "degraded"));
        setWaiting(false);
        setPaging(false);
      },
    });
    eventsRef.current = handle;
    return () => {
      eventsRef.current = null;
      handle.close();
    };
  }, [mergeEntries]);

  // (Re)ask for the tail whenever the filter changes or the feed returns.
  // A filter change resets the table: rows of another filter must not linger
  // under a label that no longer describes them. The first subscribe after
  // connecting must not wipe a page that raced ahead of this effect (open +
  // page can land in the same tick), and a reconnect keeps the old rows as
  // the last known truth until the fresh page arrives.
  useEffect(() => {
    if (phase !== "live") return;
    const key = `${exclaveFilter}|${statusFilter}`;
    if (filterKeyRef.current !== key) {
      if (filterKeyRef.current !== null) {
        setLogs(null);
        setOldestId(null);
        setHasMore(false);
      }
      filterKeyRef.current = key;
    }
    filterRef.current = { exclaveId: exclaveFilter, status: statusFilter };
    setWaiting(true);
    setError(null);
    eventsRef.current?.send({
      type: "logs.subscribe",
      exclaveId: exclaveFilter || null,
      status: statusFilter || null,
      limit: PAGE_LIMIT,
    });
  }, [phase, exclaveFilter, statusFilter]);

  const refresh = useCallback(() => {
    if (phase !== "live") return;
    setWaiting(true);
    eventsRef.current?.send({
      type: "logs.subscribe",
      exclaveId: exclaveFilter || null,
      status: statusFilter || null,
      limit: PAGE_LIMIT,
    });
  }, [phase, exclaveFilter, statusFilter]);

  const loadMore = useCallback(() => {
    if (phase !== "live" || oldestId === null || !hasMore) return;
    setPaging(true);
    eventsRef.current?.send({ type: "logs.more", before: oldestId, limit: PAGE_LIMIT });
  }, [phase, oldestId, hasMore]);

  const shown = logs ?? [];

  return (
    <>
      <PageHeader
        eyebrow="Activity"
        title="Logs"
        description="Recent ops requests from exclaves — method, params and outcome. History is kept for 30 days (up to 1 GB) per exclave. Secret values are never stored; params are shown as sent, up to 4 KiB."
        actions={
          <button
            className="button button--quiet button--small"
            type="button"
            onClick={refresh}
            disabled={phase !== "live" || waiting}
            title={phase === "live" ? undefined : "Waiting for the hub connection."}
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
              {logs ? `${shown.length}${hasMore ? "+" : ""}` : "—"}
            </span>
            {phase === "connecting" ? (
              <span
                className="status-pill status-pill--offline"
                title="Waiting for the first snapshot from the hub."
              >
                <span className="status-dot" />
                Connecting…
              </span>
            ) : phase === "degraded" ? (
              <span
                className="status-pill status-pill--offline"
                title="The live feed dropped; new ops queue up on the server and the list pauses until it returns."
              >
                <span className="status-dot" />
                Reconnecting…
              </span>
            ) : null}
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
              {waiting && !logs ? (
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
                        {entry.errorCode ? ` · ${entry.errorCode}` : ""}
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

        {hasMore ? (
          <div className="panel__padded">
            <button
              className="button button--quiet button--small"
              type="button"
              onClick={loadMore}
              disabled={paging || phase !== "live"}
              title={phase === "live" ? undefined : "Waiting for the hub connection."}
            >
              <Icon name="chevron-down" size={14} />
              {paging ? "Loading…" : "Load older"}
            </button>
          </div>
        ) : null}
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
