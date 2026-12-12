import { type KeyboardEvent, useCallback, useEffect, useRef, useState } from "react";
import { apiErrorMessage, listLogs } from "../api";
import { Button } from "../components/Button";
import { DateCell, IdentityCell, TokenBadge } from "../components/cells";
import { type Column, DataTable } from "../components/DataTable";
import { Panel, PanelError, PanelHead, PanelPadded } from "../components/Panel";
import { SelectWrap } from "../components/SelectWrap";
import { SudoRequestsPanel } from "../components/SudoRequestsPanel";
import { EmptyState, PageHeader, PhasePill } from "../components/Ui";
import { Icon } from "../icons";
import { useAdminLive } from "../shared/admin-live";
import { isOpLogEntry, OPS_METHOD_NAMES, type OpLogEntry, type OpLogStatus } from "../shared/types";

/** Which visual family an op belongs to: secret reads, sudo elevation, or neither. */
export type LogCategory = "secrets" | "sudo" | "other";

/**
 * The family a method belongs to, used for the row stripe and the kind badge.
 * Prefix-based on purpose: a future `secrets.*`/`sudo.*` op is categorized
 * without anyone touching this function.
 */
export function logCategory(method: string | null | undefined): LogCategory {
  if (method?.startsWith("secrets.")) return "secrets";
  if (method?.startsWith("sudo.")) return "sudo";
  return "other";
}

/** Page size for `GET /api/logs`; the REST ceiling is 1000. */
const PAGE_LIMIT = 200;
/** Hard ceiling on kept rows: the history is deep, the browser is not. */
const MAX_ROWS = 2_000;

/** Which history the page shows: the raw gateway ops stream or sudo lifecycle. */
type LogTab = "ops" | "sudo";

/** Every filter empty: the honest "show me everything" state. */
const EMPTY_FILTER: Readonly<LogFilter> = { exclaveId: "", method: "", status: "" };

interface LogFilter {
  exclaveId: string;
  method: string;
  status: "" | OpLogStatus;
}

function matchesFilter(filter: LogFilter, entry: OpLogEntry): boolean {
  if (filter.exclaveId && entry.exclaveId !== filter.exclaveId) return false;
  if (filter.method && entry.method !== filter.method) return false;
  if (filter.status && entry.status !== filter.status) return false;
  return true;
}

/**
 * Ops and sudo history in one place, behind an `Ops | Sudo` tab switcher:
 * ops an exclave made against the gateway — which exclave, which method,
 * with what params, and the outcome — and the sudo elevation lifecycle
 * (`sudo_requests`) that goes with them.
 *
 * The Ops tab stays mounted while Sudo is active (hidden, not unmounted):
 * its loaded rows and its `logs.watch` tail survive the switch. The Sudo
 * panel mounts lazily — only while its tab is active — so nothing fetches
 * for it until an operator asks for it.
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

  // Default: Ops — the page's original job, and the tab that loads first.
  const [tab, setTab] = useState<LogTab>("ops");

  const [logs, setLogs] = useState<OpLogEntry[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [paging, setPaging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [hasMore, setHasMore] = useState(false);
  // What the table claims to show. The state is the source of truth; the ref
  // is the content guard the handlers update synchronously (a row of the old
  // filter can land before the effect flush) and the sync effect re-asserts
  // from the state for everything else.
  const [filter, setFilter] = useState<LogFilter>(EMPTY_FILTER);
  const filterRef = useRef<LogFilter>(EMPTY_FILTER);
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
          method: filter.method || undefined,
          status: filter.status || undefined,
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
        // Paging is decided by what the server sent, not by what survived the
        // shape check: one malformed row must not hide the pages behind it.
        const more = rows.length > PAGE_LIMIT;

        if (mode === "baseline") {
          // The page's own newest id, not `page[0]`: the filter below keeps
          // tail rows *newer* than the page, and that must not depend on the
          // order the server happened to send (ids are monotonic, not sorted).
          const newest = page.reduce((max, entry) => Math.max(max, entry.id), 0);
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
        setError(apiErrorMessage(readError, "The log history is unavailable."));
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
      exclaveId: filter.exclaveId || null,
      method: filter.method || null,
      status: filter.status || null,
    });
  }, [phase, filter, live.send]);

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
    filterRef.current = filter;

    const key = `${filter.exclaveId}|${filter.method}|${filter.status}`;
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
  }, [filter, phase, fetchFirst]);

  const loadMore = useCallback(() => {
    const current = logs;
    const oldest = current && current.length > 0 ? current[current.length - 1]?.id : undefined;
    if (paging || !hasMore || oldest === undefined || (current?.length ?? 0) >= MAX_ROWS) return;

    const sequence = gen.current;
    const filter = filterRef.current;
    setPaging(true);

    void listLogs({
      exclaveId: filter.exclaveId || undefined,
      method: filter.method || undefined,
      status: filter.status || undefined,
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
        setHasMore(rows.length > PAGE_LIMIT);
      })
      .catch((readError: unknown) => {
        if (sequence !== gen.current) return;
        setError(apiErrorMessage(readError, "Older entries are unavailable."));
      })
      .finally(() => {
        if (sequence === gen.current) setPaging(false);
      });
  }, [logs, hasMore, paging, mergeEntries]);

  /**
   * One filter change, however many fields it touches. The synchronous intent
   * goes into the ref first: an entry of the old filter can arrive in the
   * window between this handler and the passive-effect flush, and the content
   * guard must already see the new intent. The table is then cleared — old
   * rows must not stand under the new label while the read is in flight.
   */
  const changeFilter = useCallback((patch: Partial<LogFilter>) => {
    filterRef.current = { ...filterRef.current, ...patch };
    setFilter(filterRef.current);
    setLogs(null);
    setHasMore(false);
    setError(null);
  }, []);

  // --- Ops | Sudo tabs ------------------------------------------------------

  // The header's Refresh belongs to the active tab. The Sudo panel hands
  // its own refresh here on mount and takes it back (null) on unmount; the
  // Ops side keeps its own `refresh`.
  const sudoRefresh = useRef<(() => void) | null>(null);
  const handleSudoRefresh = useCallback((refresh: (() => void) | null) => {
    sudoRefresh.current = refresh;
  }, []);

  /**
   * The detail dialog's cross-link: back to the Ops tab, filtered to the
   * exclave the request came from. `method` stays empty so `sudo.request`,
   * `sudo.status` and `sudo.report` all appear together, chronologically.
   */
  const handleViewExclaveOps = useCallback(
    (exclaveId: string) => {
      setTab("ops");
      changeFilter({ exclaveId, method: "", status: "" });
    },
    [changeFilter],
  );

  const opsTabRef = useRef<HTMLButtonElement | null>(null);
  const sudoTabRef = useRef<HTMLButtonElement | null>(null);

  /** Arrow keys move the selection — and the focus — between the two tabs. */
  const handleTabKeyDown = useCallback(
    (event: KeyboardEvent<HTMLDivElement>) => {
      if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
      event.preventDefault();
      const next: LogTab = tab === "ops" ? "sudo" : "ops";
      setTab(next);
      (next === "ops" ? opsTabRef : sudoTabRef).current?.focus();
    },
    [tab],
  );

  const shown = logs ?? [];

  const columns: Column<OpLogEntry>[] = [
    {
      key: "time",
      header: "Time",
      render: (entry) => <DateCell at={entry.ts} />,
    },
    {
      key: "exclave",
      header: "Exclave",
      render: (entry) => (
        <IdentityCell
          icon="terminal"
          name={entry.exclaveName ?? "deleted exclave"}
          id={entry.exclaveId}
        />
      ),
    },
    {
      key: "method",
      header: "Method",
      render: (entry) => (
        <>
          <LogKindBadge method={entry.method} />
          <span className="mono-muted">{entry.method ?? "—"}</span>
          {entry.opId !== null ? (
            <span className="mono-muted mono-muted--dim">#{entry.opId}</span>
          ) : null}
        </>
      ),
    },
    {
      key: "key",
      header: "Key / command",
      headerTitle: "Secret key for secrets ops; the command for sudo.request",
      className: "col-key",
      render: (entry) => <SecretKeyCell entry={entry} />,
    },
    {
      key: "params",
      header: "Params",
      className: "col-params",
      render: (entry) => paramsCell(entry),
    },
    {
      key: "result",
      header: "Result",
      render: (entry) => (
        <span className={`status-pill status-pill--${entry.status}`}>
          <span className="status-dot" />
          {entry.status}
          {entry.errorCode ? ` · ${entry.errorCode}` : null}
        </span>
      ),
    },
  ];

  return (
    <div className="page">
      <PageHeader
        eyebrow="Activity"
        title="Logs"
        description="Recent ops requests and sudo elevation history from exclaves. Ops history is kept for 30 days (up to 1 GB) per exclave; secret values and command output are never stored."
        actions={
          <Button
            variant="quiet"
            size="small"
            icon="refresh"
            onClick={tab === "sudo" ? () => sudoRefresh.current?.() : refresh}
            disabled={tab === "ops" && loading}
          >
            Refresh
          </Button>
        }
      />

      {/* Roving tabindex: only the active tab is in the tab order (arrow keys
          move focus between tabs), and only it names a panel — an inactive
          tab's aria-controls would dangle, the Sudo panel not even mounted. */}
      <div className="logs-tabs" role="tablist" aria-label="Log views" onKeyDown={handleTabKeyDown}>
        <button
          type="button"
          role="tab"
          id="logs-tab-ops"
          ref={opsTabRef}
          aria-selected={tab === "ops"}
          aria-controls={tab === "ops" ? "logs-panel-ops" : undefined}
          tabIndex={tab === "ops" ? 0 : -1}
          className="logs-tab"
          onClick={() => setTab("ops")}
        >
          Ops
        </button>
        <button
          type="button"
          role="tab"
          id="logs-tab-sudo"
          ref={sudoTabRef}
          aria-selected={tab === "sudo"}
          aria-controls={tab === "sudo" ? "logs-panel-sudo" : undefined}
          tabIndex={tab === "sudo" ? 0 : -1}
          className="logs-tab"
          onClick={() => setTab("sudo")}
        >
          Sudo
        </button>
      </div>

      {/* Ops stays mounted while Sudo is active — hidden, not unmounted: its
          loaded rows and its watch subscription survive the tab switch. */}
      <div
        role="tabpanel"
        id="logs-panel-ops"
        aria-labelledby="logs-tab-ops"
        hidden={tab !== "ops"}
      >
        <Panel>
          <PanelHead
            title="Recent ops"
            count={logs ? `${shown.length}${hasMore ? "+" : ""}` : "—"}
            status={
              <PhasePill
                phase={phase}
                connectingTitle="Waiting for the first snapshot from the hub. Rows load over REST meanwhile."
                offlineTitle="The live tail is down; the table keeps the last read and pages still load over REST."
              />
            }
            toolbar
          >
            <div className="logs-filters">
              <SelectWrap
                iconSize={14}
                aria-label="Filter by exclave"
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
                aria-label="Filter by method"
                value={filter.method}
                onChange={(event) => changeFilter({ method: event.target.value })}
              >
                <option value="">All methods</option>
                {OPS_METHOD_NAMES.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </SelectWrap>
              <SelectWrap
                iconSize={14}
                aria-label="Filter by status"
                value={filter.status}
                onChange={(event) =>
                  changeFilter({ status: event.target.value as "" | OpLogStatus })
                }
              >
                <option value="">All statuses</option>
                <option value="ok">ok</option>
                <option value="err">err</option>
              </SelectWrap>
            </div>
          </PanelHead>

          {error ? <PanelError message={error} onRetry={refresh} stale={shown.length > 0} /> : null}

          <DataTable
            tableClassName="logs-table"
            columns={columns}
            rows={shown}
            rowKey={(entry) => String(entry.id)}
            rowClassName={(entry) => {
              const category = logCategory(entry.method);
              return category === "secrets"
                ? "log-row--secrets"
                : category === "sudo"
                  ? "log-row--sudo"
                  : undefined;
            }}
            loading={loading && !logs}
            loadingRows={5}
            empty={
              /* With an error the panel above already says what is wrong;
                 claiming "no ops logged" underneath a failure would be two
                 stories at once. */
              !error ? (
                <EmptyState
                  icon="clock"
                  title="No ops logged yet"
                  description="When an exclave calls the gateway (secrets.* or sudo.*), the request shows up here."
                />
              ) : null
            }
          />

          {hasMore && shown.length < MAX_ROWS ? (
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
        </Panel>
      </div>

      {/* Sudo mounts lazily: nothing fetches for it until the tab is active,
          and unmounting it takes its refresh hand-off (and its dialog) with it. */}
      {tab === "sudo" ? (
        <div role="tabpanel" id="logs-panel-sudo" aria-labelledby="logs-tab-sudo">
          <SudoRequestsPanel
            onViewExclaveOps={handleViewExclaveOps}
            onRefreshChange={handleSudoRefresh}
          />
        </div>
      ) : null}
    </div>
  );
}

/**
 * The compact kind badge that tells the two op families apart at a glance.
 * Non-interactive, and the text sits right next to the method name it
 * describes, so it carries no label or tooltip of its own.
 */
function LogKindBadge({ method }: { method: string | null }) {
  const category = logCategory(method);
  if (category === "secrets") {
    return (
      <span className="log-kind log-kind--secrets">
        <Icon name="key" size={11} />
        Secret
      </span>
    );
  }
  if (category === "sudo") {
    return (
      <span className="log-kind log-kind--sudo">
        <Icon name="shield" size={11} />
        Sudo
      </span>
    );
  }
  return null;
}

/**
 * What the op asked for, as its own badge: the secret key for `secrets.*`
 * ops, the command for `sudo.request`. `secrets.get` and `secrets.inject`
 * send `{ key, ... }` in params; `secrets.list` carries no key at all;
 * `sudo.status`/`sudo.report` carry no command.
 */
function SecretKeyCell({ entry }: { entry: OpLogEntry }) {
  if (entry.method === "sudo.request") {
    const command = commandOf(entry);
    if (command === null) return <span className="mono-muted">—</span>;
    return (
      <TokenBadge icon="shield" title={`sudo.request command "${command}"`}>
        {command}
      </TokenBadge>
    );
  }
  const secretKey = secretKeyOf(entry);
  if (secretKey === null) return <span className="mono-muted">—</span>;
  return (
    <TokenBadge icon="key" title={`Secret key "${secretKey}"`}>
      {secretKey}
    </TokenBadge>
  );
}

/**
 * The `key` field of an op's params, or `null` when the params carry none.
 * `params` is stored text and a clipped payload may not parse, so a failed
 * parse falls back to a regex for a *complete* `"key": "…"` pair — the clip
 * only ever cuts the tail, and a key cut mid-string is not a key worth
 * claiming.
 */
function secretKeyOf(entry: OpLogEntry): string | null {
  const text = entry.params;
  if (!text) return null;
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed !== null && typeof parsed === "object") {
      const key = (parsed as Record<string, unknown>).key;
      return typeof key === "string" && key !== "" ? key : null;
    }
    return null;
  } catch {
    const match = /"key"\s*:\s*"([^"\\]*)"/.exec(text);
    return match?.[1] ? match[1] : null;
  }
}

/**
 * The `command` field of an op's params, or `null` when the params carry
 * none. Same parsing discipline as `secretKeyOf`: JSON first, and a clipped
 * payload falls back to a regex for a *complete* `"command": "…"` pair — a
 * command cut mid-string is not a command worth claiming.
 */
function commandOf(entry: OpLogEntry): string | null {
  const text = entry.params;
  if (!text) return null;
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed !== null && typeof parsed === "object") {
      const command = (parsed as Record<string, unknown>).command;
      return typeof command === "string" && command !== "" ? command : null;
    }
    return null;
  } catch {
    const match = /"command"\s*:\s*"([^"\\]*)"/.exec(text);
    return match?.[1] ? match[1] : null;
  }
}

function paramsCell(entry: OpLogEntry) {
  const text = entry.params;
  if (!text) return <span className="mono-muted">—</span>;

  // Pretty-printed when the stored text parses; the summary stays one
  // compact line. A clipped payload is stored verbatim and may not be valid
  // JSON, so the parse failure keeps both forms as-is.
  let summary = text;
  let body = text;
  try {
    const parsed: unknown = JSON.parse(text);
    summary = JSON.stringify(parsed) ?? text;
    body = JSON.stringify(parsed, null, 2) ?? text;
  } catch {
    // Stored text, not re-parsed: a clipped payload may not be valid JSON.
  }

  const clipped = summary.length > 90 ? `${summary.slice(0, 90)}…` : summary;
  return (
    <details className="params-cell">
      <summary className="mono-muted" title={text}>
        {clipped}
      </summary>
      {entry.paramsTruncated ? (
        <p className="params-cell__note">The gateway cut this payload to 4 KiB.</p>
      ) : null}
      <pre>{body}</pre>
    </details>
  );
}
