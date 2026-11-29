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

interface LogFilter {
  exclaveId: string;
  status: string;
}

function matchesFilter(filter: LogFilter, entry: OpLogEntry): boolean {
  if (filter.exclaveId && entry.exclaveId !== filter.exclaveId) return false;
  if (filter.status && entry.status !== filter.status) return false;
  return true;
}

/** Does this page's echoed filter describe what we currently display? */
function matchesEcho(
  echo: { exclaveId?: string | null; status?: string | null },
  filter: LogFilter,
): boolean {
  if ((echo.exclaveId ?? null) !== (filter.exclaveId || null)) return false;
  if ((echo.status ?? null) !== (filter.status || null)) return false;
  return true;
}

/**
 * Recent-ops tab: ops an exclave made against the gateway — which exclave,
 * which method, with what params, and the outcome. Fed entirely by the admin
 * hub: `logs.subscribe` answers the first page, `logs.more` pages backwards
 * from `oldestId`, and every op the gateway records streams in as
 * `logs.entry` while the tail is open. No REST, no polling.
 *
 * Honesty rules: `live` is claimed only by a snapshot (open alone is not a
 * baseline); a row of another filter never stands under the current label
 * (pages and streamed entries are both guarded); a refusal is an error, not
 * a silently empty log.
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
  // The live guard for incoming frames: the server filters too, but a page
  // or entry from before a filter change can still be in flight when the new
  // filter is already on screen. `logs.page` echoes its filter and its
  // `before` cursor, and the client also checks rows against what it last
  // asked for — both must agree before anything paints.
  const filterRef = useRef<LogFilter>({ exclaveId: "", status: "" });

  const mergeEntries = useCallback((current: OpLogEntry[], incoming: OpLogEntry[]) => {
    const known = new Set(current.map((entry) => entry.id));
    const fresh = incoming.filter((entry) => !known.has(entry.id));
    if (fresh.length === 0) return current;
    // Server rows are immutable (insert-only), so a duplicate id is the same
    // row, never a newer version — keeping the first arrival is correct.
    return [...current, ...fresh].sort((a, b) => b.id - a.id).slice(0, MAX_ROWS);
  }, []);

  const askForTail = useCallback(() => {
    setWaiting(true);
    eventsRef.current?.send({
      type: "logs.subscribe",
      exclaveId: exclaveFilter || null,
      status: statusFilter || null,
      limit: PAGE_LIMIT,
    });
  }, [exclaveFilter, statusFilter]);

  // The hub socket: snapshot feeds the filter dropdown and marks the
  // baseline; log pages and live entries feed the table. Full-shape guards
  // reject malformed payloads, and rows of another filter never leak into
  // this view.
  useEffect(() => {
    const handle = openAdminEvents({
      onEvent(event: AdminEvent) {
        if (event.type === "snapshot") {
          if (!Array.isArray(event.exclaves)) {
            console.warn("admin events: snapshot without exclaves array", event);
            return;
          }
          const rows = event.exclaves.filter((row): row is ExclaveRecord => isExclaveRecord(row));
          if (rows.length !== event.exclaves.length) {
            console.warn("admin events: snapshot contained malformed exclave rows", event);
          }
          // An all-malformed dropdown keeps the previous list rather than
          // claiming an empty fleet — but a genuinely empty fleet (last
          // exclave deleted) is a real answer and must clear the dropdown.
          if (rows.length > 0 || event.exclaves.length === 0) setExclaves(rows);
          setPhase("live");
          return;
        }
        if (event.type === "logs.page") {
          if (!Array.isArray(event.entries)) {
            // Garbage, but it is an answer to the request we made: wake the
            // waiter (same rule as ExclavesPage's snapshot guard).
            console.warn("admin events: logs.page without entries array", event);
            setWaiting(false);
            setPaging(false);
            setError("The log page came back malformed.");
            return;
          }
          // Identity first: the frame carries the filter it was drafted
          // under. A page for another filter would put foreign rows under
          // this label and, worse, a foreign cursor on this pagination.
          if (event.filter && !matchesEcho(event.filter, filterRef.current)) {
            return;
          }
          const valid = event.entries.filter(isOpLogEntry);
          if (event.entries.length > 0 && valid.length === 0) {
            // A protocol anomaly is not "no ops logged".
            setWaiting(false);
            setPaging(false);
            setError("The log page came back malformed.");
            return;
          }
          const filter = filterRef.current;
          const rows = valid.filter((entry) => matchesFilter(filter, entry));
          setWaiting(false);
          setPaging(false);
          if (valid.length > 0 && rows.length === 0) {
            // A page answering some earlier, different filter: its rows do
            // not belong here and its cursor does not describe this table.
            return;
          }
          setError(null);
          // `before === null` marks the baseline of a fresh subscription:
          // it replaces the table. Merging a baseline over retained rows
          // would leave a silent middle gap (entries produced during a
          // disconnect) that pagination cannot fill. An older page (`before`
          // a number) merges by id. Frames without the echo predate it:
          // merge conservatively.
          if (event.before === null) {
            setLogs(rows.slice(0, MAX_ROWS));
          } else {
            setLogs((current) => mergeEntries(current ?? [], rows));
          }
          setOldestId(typeof event.oldestId === "number" ? event.oldestId : null);
          setHasMore(event.hasMore === true);
          return;
        }
        if (event.type === "logs.entry") {
          if (!isOpLogEntry(event.entry)) return;
          if (!matchesFilter(filterRef.current, event.entry)) return;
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
        if (live) return;
        // Dead socket: the tail pauses and the honest label goes up; the
        // rows on screen stay — they are the last known truth. `live` is
        // only ever claimed by a snapshot (see above), so an open-but
        // un-baselined socket stays `connecting`.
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
  // The filter itself is recorded even while offline, so the subscribe sent
  // when the socket comes back carries the operator's current intent.
  useEffect(() => {
    filterRef.current = { exclaveId: exclaveFilter, status: statusFilter };
    if (phase !== "live") return;
    askForTail();
  }, [phase, exclaveFilter, statusFilter, askForTail]);

  // A filter change is the operator changing what the table claims to show:
  // rows of another filter must not linger under the new label, in any
  // phase. While offline the request simply waits for the feed to return.
  // `filterRef` is updated synchronously here, not only in the effect: a
  // page for the old filter can land in the window between this handler and
  // the passive-effect flush, and the echo guard must already see the new
  // intent or that page repopulates the table we just cleared.
  const changeExclaveFilter = useCallback(
    (value: string) => {
      filterRef.current = { exclaveId: value, status: filterRef.current.status };
      setExclaveFilter(value);
      setLogs(null);
      setOldestId(null);
      setHasMore(false);
      setError(null);
      setWaiting(phase === "live");
    },
    [phase],
  );

  const changeStatusFilter = useCallback(
    (value: "" | OpLogStatus) => {
      filterRef.current = { exclaveId: filterRef.current.exclaveId, status: value };
      setStatusFilter(value);
      setLogs(null);
      setOldestId(null);
      setHasMore(false);
      setError(null);
      setWaiting(phase === "live");
    },
    [phase],
  );

  const refresh = useCallback(() => {
    if (phase !== "live") return;
    askForTail();
  }, [phase, askForTail]);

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
                onChange={(event) => changeExclaveFilter(event.target.value)}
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
                onChange={(event) => changeStatusFilter(event.target.value as "" | OpLogStatus)}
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
