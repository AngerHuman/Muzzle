import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiErrorMessage, listLogs, listSudoRequests } from "../api";
import { useAdminLive } from "../shared/admin-live";
import { PAUSE_BUFFER_CAP, ROW_FRESH_MS, SUDO_MERGE_DEBOUNCE_MS } from "../shared/limits";
import {
  isAdminOperationProjection,
  isOpLogEntry,
  isSudoRequestListItem,
  isSudoRequestsResponse,
  type OpLogEntry,
  type SudoRequestListItem,
} from "../shared/types";
import {
  applyHorizonPolicy,
  claimsSudoRow,
  deriveServerScope,
  exclaveNamesMap,
  MAX_UNIFIED_ROWS,
  normalizeFilter,
  normalizeOpLog,
  normalizeSudoRequest,
  nudgesSudoRow,
  opUid,
  serverScopeKey,
  sortUnifiedLogs,
  UNIFIED_PAGE_LIMIT,
  type UnifiedFilterState,
  type UnifiedLogItem,
  type UnifiedServerScope,
} from "../shared/unified-logs";

export interface UnifiedLogs {
  /** The filter state the hook owns; controls read it, changes go through changeFilter. */
  filter: UnifiedFilterState;
  /** The derived server routing (what REST and the watch are asked for). */
  scope: UnifiedServerScope;
  /**
   * Applies a filter patch. Server-scope changes clear the loaded rows and
   * re-read *synchronously* — old rows never render under the new label and
   * stale live events are dropped by the already-updated scope ref.
   */
  changeFilter: (patch: Partial<UnifiedFilterState>) => void;
  /** The merged, folded, horizon-filtered feed — `null` until the first read lands. */
  items: UnifiedLogItem[] | null;
  /** Sudo rows hidden by the horizon policy while the ops source has more pages. */
  horizonHidden: number;
  /** A first-page read (baseline or refresh) is in flight for the current scope. */
  loading: boolean;
  /** An older page is in flight. */
  paging: boolean;
  opsError: string | null;
  sudoError: string | null;
  /** Either in-scope source has older pages behind its cursor. */
  hasMore: boolean;
  /**
   * The derived view reached the row cap: Load older can never show another
   * row (the sort keeps the newest), so the page replaces the button with the
   * cap note. Single-sourced with the guard inside `loadMore`.
   */
  atCap: boolean;
  /** The fleet's id → name map (one owner: this hook). */
  exclaveNames: ReadonlyMap<string, string>;
  paused: boolean;
  /** Unique live events held back while the tail is paused. */
  bufferedCount: number;
  /** Uids that arrived through the live tail recently (arrival flash). */
  freshUids: ReadonlySet<string>;
  setPaused: (paused: boolean) => void;
  refresh: () => void;
  loadMore: () => void;
}

/** Ops rows merge by id: ids are immutable and monotonic. */
function mergeOps(current: OpLogEntry[], incoming: OpLogEntry[]): OpLogEntry[] {
  const known = new Set(current.map((entry) => entry.id));
  const fresh = incoming.filter((entry) => !known.has(entry.id));
  if (fresh.length === 0) return current;
  return [...current, ...fresh].sort((a, b) => b.id - a.id).slice(0, MAX_UNIFIED_ROWS);
}

/** Newest first: `createdAt DESC, id DESC` — the order the sudo API pages in. */
function byNewestSudo(a: SudoRequestListItem, b: SudoRequestListItem): number {
  const byTime = Date.parse(b.createdAt) - Date.parse(a.createdAt);
  return byTime !== 0 ? byTime : b.id.localeCompare(a.id);
}

/**
 * Sudo rows merge by id with the incoming record winning: a `pending` row
 * that resolved while its page was on screen comes back approved-and-reported,
 * and a refresh updates the row in place.
 */
function mergeSudo(
  current: SudoRequestListItem[],
  incoming: SudoRequestListItem[],
): SudoRequestListItem[] {
  const byId = new Map(current.map((row) => [row.id, row]));
  for (const row of incoming) byId.set(row.id, row);
  return [...byId.values()].sort(byNewestSudo).slice(0, MAX_UNIFIED_ROWS);
}

/** One validated ops page: the kept rows, the next cursor and the hasMore flag. */
interface OpsPage {
  entries: OpLogEntry[];
  before: number | null;
  hasMore: boolean;
}

/** One validated sudo page: the kept rows and the opaque next cursor. */
interface SudoPage {
  rows: SudoRequestListItem[];
  nextBefore: string | null;
  hasMore: boolean;
}

type PageResult<T> = { ok: true; page: T } | { ok: false; error: string };

/**
 * One ops page read — query construction, fetch and validation in one place,
 * shared by the first-page reads and Load older. Never throws: a malformed
 * body and a transport failure both come back as `{ ok: false }` with the
 * message the caller shows (`unavailableMessage` differs between a first
 * read and an older page; the malformed message is one string for both).
 */
async function fetchOpsPage(
  scope: UnifiedServerScope,
  before: number | null,
  unavailableMessage: string,
): Promise<PageResult<OpsPage>> {
  try {
    const rows = await listLogs({
      exclaveId: scope.exclaveId || undefined,
      method: scope.method || undefined,
      status: scope.opsStatus ?? undefined,
      before: before ?? undefined,
      limit: UNIFIED_PAGE_LIMIT + 1,
    });
    if (!Array.isArray(rows)) {
      return { ok: false, error: "The log history came back malformed." };
    }
    const valid = rows.filter(isOpLogEntry);
    if (rows.length > 0 && valid.length === 0) {
      // A protocol anomaly is not "no ops logged".
      return { ok: false, error: "The log history came back malformed." };
    }
    const entries = valid.slice(0, UNIFIED_PAGE_LIMIT);
    return {
      ok: true,
      page: {
        entries,
        before: entries.length > 0 ? (entries[entries.length - 1]?.id ?? null) : null,
        // Paging is decided by what the server sent, not by what survived the
        // shape check: one malformed row must not hide the pages behind it.
        hasMore: rows.length > UNIFIED_PAGE_LIMIT,
      },
    };
  } catch (readError) {
    return { ok: false, error: apiErrorMessage(readError, unavailableMessage) };
  }
}

/** One sudo page read; same contract as `fetchOpsPage`. */
async function fetchSudoPage(
  scope: UnifiedServerScope,
  before: string | null,
  unavailableMessage: string,
): Promise<PageResult<SudoPage>> {
  try {
    const reply = await listSudoRequests({
      exclaveId: scope.exclaveId || undefined,
      status: scope.sudoStatus ?? undefined,
      before: before ?? undefined,
      limit: UNIFIED_PAGE_LIMIT,
    });
    if (!isSudoRequestsResponse(reply)) {
      return { ok: false, error: "The sudo request history came back malformed." };
    }
    const valid = reply.requests.filter(isSudoRequestListItem);
    if (reply.requests.length > 0 && valid.length === 0) {
      return { ok: false, error: "The sudo request history came back malformed." };
    }
    return {
      ok: true,
      page: {
        rows: valid.slice(0, UNIFIED_PAGE_LIMIT),
        nextBefore: reply.nextBefore,
        hasMore: reply.nextBefore !== null,
      },
    };
  } catch (readError) {
    return { ok: false, error: apiErrorMessage(readError, unavailableMessage) };
  }
}

/** The live-tail content guard: a row outside the current scope never enters. */
function matchesScope(scope: UnifiedServerScope, entry: OpLogEntry): boolean {
  if (!scope.opsInScope) return false;
  if (scope.exclaveId && entry.exclaveId !== scope.exclaveId) return false;
  if (scope.method && entry.method !== scope.method) return false;
  if (scope.opsStatus && entry.status !== scope.opsStatus) return false;
  return true;
}

/** The oldest timestamp among loaded ops, or null when none are loaded. */
function oldestOpsTsMs(ops: OpLogEntry[] | null): number | null {
  if (!ops || ops.length === 0) return null;
  let oldest = Number.POSITIVE_INFINITY;
  for (const entry of ops) {
    const ts = Date.parse(entry.ts);
    if (!Number.isNaN(ts) && ts < oldest) oldest = ts;
  }
  return oldest === Number.POSITIVE_INFINITY ? null : oldest;
}

/**
 * The dual-source feed behind the unified Logs page. The hook owns the filter
 * state so a server-scope change can clear the rows synchronously.
 *
 * Request ownership (one generation per table, not per source):
 * - `gen` identifies the current table. Baseline, refresh and server-scope
 *   filter changes increment it; silent sudo merges and Load older only
 *   *capture* it. An answer paints only while its captured generation is
 *   still current, so a nudge can never invalidate a baseline or an older
 *   page, and a stale answer can never repaint a newer table.
 * - `loading` is owned by baseline/refresh (settled in an owner-checked
 *   finally); `paging` is owned by Load older (same pattern). Silent merges
 *   touch neither, so a nudge during a read can never strand a spinner.
 * - Cursors (`opsBefore`, `sudoBefore`) and `hasMore` are explicit state:
 *   baseline resets them, Load older advances them, and merge-mode reads
 *   (refresh, silent merges) never touch them — a refresh after loading
 *   older keeps paging from the true horizon.
 *
 * Live tail: `logs.watch` carries the derived scope (exclave, method,
 * status) and is keyed on the server-scope string, so a search or category
 * change never re-sends it; `logs.entry` rows are gated client-side against
 * the same scope. `operation.created`/`operation.updated` events for
 * `sudo.exec` operations (0.10.0 PR 2 — they replace the retired
 * `sudo.resolved` nudge) and live `sudo.request`/`sudo.report` ops schedule
 * a debounced silent first-page merge of the sudo source. Nudges that arrive
 * during a first-page read are counted and flushed when it settles. The hub
 * emits an operation event on every lifecycle transition (create, decide,
 * claim, cancel, expiry, revoke — the sync `always` mint too), so denials,
 * revocations and expiries of a pending row reach the console live.
 *
 * Lifecycle folding happens in the derived view: an op is suppressed only
 * while a sudo read has landed and a loaded row positively claims it
 * (`claimsSudoRow`). While the ops source still has older pages, sudo rows
 * older than the ops horizon are hidden and counted (`applyHorizonPolicy`).
 */
export function useUnifiedLogs(initialFilter: UnifiedFilterState): UnifiedLogs {
  const live = useAdminLive();
  const phase = live.phase;

  const [filter, setFilter] = useState<UnifiedFilterState>(initialFilter);
  const [opsEntries, setOpsEntries] = useState<OpLogEntry[] | null>(null);
  const [sudoRows, setSudoRows] = useState<SudoRequestListItem[] | null>(null);
  // Explicit pagination cursors: only baseline resets them, only Load older
  // advances them; merge-mode reads never touch them.
  const [opsBefore, setOpsBefore] = useState<number | null>(null);
  const [sudoBefore, setSudoBefore] = useState<string | null>(null);
  const [opsHasMore, setOpsHasMore] = useState(false);
  const [sudoHasMore, setSudoHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [paging, setPaging] = useState(false);
  const [opsError, setOpsError] = useState<string | null>(null);
  const [sudoError, setSudoError] = useState<string | null>(null);
  const [paused, setPausedState] = useState(false);
  const [bufferedCount, setBufferedCount] = useState(0);
  const [freshUids, setFreshUids] = useState<ReadonlySet<string>>(new Set());

  // Synchronous mirrors: event handlers and socket callbacks read these, so
  // a filter change takes effect before any response or frame can land.
  const filterRef = useRef<UnifiedFilterState>(initialFilter);
  const scopeRef = useRef<UnifiedServerScope>(deriveServerScope(initialFilter));
  // The table generation. Baseline/refresh/scope changes increment it;
  // silent merges and Load older only capture it.
  const gen = useRef(0);
  // Set whenever the feed is not live; the next live transition rebuilds
  // both sources from fresh pages instead of merging across the outage.
  const missedWhileDown = useRef(false);
  // First-page read ownership: nudges during a read are counted and flushed
  // when it settles, never scheduled concurrently.
  const firstPageInFlight = useRef(false);
  const pendingNudges = useRef(0);
  const sudoMergeTimer = useRef<number | null>(null);
  // The pause buffer, deduplicated by identity and capped: unique ops by id,
  // unique nudges by request id, overflow counted but not stored.
  const pausedRef = useRef(false);
  const bufferRef = useRef<{ ops: Map<number, OpLogEntry>; nudges: Set<string>; overflow: number }>(
    {
      ops: new Map(),
      nudges: new Set(),
      overflow: 0,
    },
  );
  const pagingRef = useRef(false);
  const freshTimers = useRef(new Map<string, number>());
  // The derived view's row count, mirrored for the loadMore cap guard (the
  // same number the page renders as `atCap`).
  const viewCountRef = useRef(0);

  const scope = useMemo(() => deriveServerScope(filter), [filter]);

  const markFresh = useCallback((uid: string) => {
    setFreshUids((current) => {
      const next = new Set(current);
      next.add(uid);
      return next;
    });
    const existing = freshTimers.current.get(uid);
    if (existing !== undefined) window.clearTimeout(existing);
    freshTimers.current.set(
      uid,
      window.setTimeout(() => {
        freshTimers.current.delete(uid);
        setFreshUids((current) => {
          const next = new Set(current);
          next.delete(uid);
          return next;
        });
      }, ROW_FRESH_MS),
    );
  }, []);

  useEffect(() => {
    const timers = freshTimers.current;
    return () => {
      for (const timer of timers.values()) window.clearTimeout(timer);
      timers.clear();
    };
  }, []);

  const cancelSudoMerge = useCallback(() => {
    if (sudoMergeTimer.current !== null) {
      window.clearTimeout(sudoMergeTimer.current);
      sudoMergeTimer.current = null;
    }
    pendingNudges.current = 0;
  }, []);

  useEffect(() => cancelSudoMerge, [cancelSudoMerge]);

  // --- first-page reads ------------------------------------------------------

  /**
   * One ops first-page read. `baseline` replaces the kept rows (keeping live
   * tail rows newer than the page) and resets the cursor; `merge` folds the
   * page in by id and leaves the cursor untouched. Paints only while the
   * captured generation is current.
   */
  const readOps = useCallback(async (mode: "baseline" | "merge", token: number) => {
    const active = scopeRef.current;
    if (!active.opsInScope) return;
    const result = await fetchOpsPage(active, null, "The log history is unavailable.");
    if (token !== gen.current) return;
    if (!result.ok) {
      setOpsError(result.error);
      return;
    }
    const { entries, before, hasMore } = result.page;
    setOpsEntries((current) => {
      if (mode === "baseline") {
        const newest = entries.reduce((max, entry) => Math.max(max, entry.id), 0);
        const tail = (current ?? []).filter((entry) => entry.id > newest);
        return mergeOps(tail, entries);
      }
      return mergeOps(current ?? [], entries);
    });
    if (mode === "baseline") {
      setOpsBefore(before);
      setOpsHasMore(hasMore);
    }
    setOpsError(null);
  }, []);

  /** One sudo first-page read; same ownership rules as `readOps`. */
  const readSudo = useCallback(async (mode: "baseline" | "merge", token: number) => {
    const active = scopeRef.current;
    if (!active.sudoInScope) return;
    const result = await fetchSudoPage(active, null, "The sudo request history is unavailable.");
    if (token !== gen.current) return;
    if (!result.ok) {
      setSudoError(result.error);
      return;
    }
    const { rows, nextBefore, hasMore } = result.page;
    setSudoRows((current) => (mode === "baseline" ? rows : mergeSudo(current ?? [], rows)));
    if (mode === "baseline") {
      setSudoBefore(nextBefore);
      setSudoHasMore(hasMore);
    }
    setSudoError(null);
  }, []);

  // Refs so refresh() can pick baseline vs merge per source without stale
  // closures; updated on every render.
  const opsEntriesRef = useRef<OpLogEntry[] | null>(null);
  const sudoRowsRef = useRef<SudoRequestListItem[] | null>(null);
  opsEntriesRef.current = opsEntries;
  sudoRowsRef.current = sudoRows;

  /**
   * The debounced silent sudo re-read behind `sudo.exec` operation events and
   * live `sudo.request`/`sudo.report` ops. It merges rows only — never cursors,
   * never loading/paging — and captures (never increments) the generation,
   * so it can neither invalidate nor strand an in-flight baseline or Load
   * older. During a first-page read the nudge is counted and flushed when
   * the read settles.
   */
  const scheduleSudoMerge = useCallback(() => {
    if (!scopeRef.current.sudoInScope) return;
    if (firstPageInFlight.current) {
      pendingNudges.current += 1;
      return;
    }
    if (sudoMergeTimer.current !== null) window.clearTimeout(sudoMergeTimer.current);
    sudoMergeTimer.current = window.setTimeout(() => {
      sudoMergeTimer.current = null;
      if (!scopeRef.current.sudoInScope) return;
      const token = gen.current;
      void readSudo("merge", token);
    }, SUDO_MERGE_DEBOUNCE_MS);
  }, [readSudo]);

  /**
   * The shared first-page ownership setup: a new table generation, any
   * pending sudo merge cancelled, the read marked in flight and `loading`
   * raised. Returns the generation token the reads must capture.
   */
  const beginFirstPageRead = useCallback((): number => {
    const token = ++gen.current;
    cancelSudoMerge();
    firstPageInFlight.current = true;
    setLoading(true);
    return token;
  }, [cancelSudoMerge]);

  /**
   * The shared first-page settlement, owner-checked: only the current
   * generation's read clears `loading` (and retires an in-flight Load older),
   * then flushes the nudges that arrived during the read — once.
   */
  const settleFirstPageRead = useCallback(
    (token: number) => {
      if (token !== gen.current) return;
      firstPageInFlight.current = false;
      setLoading(false);
      setPaging(false);
      pagingRef.current = false;
      if (pendingNudges.current > 0) {
        pendingNudges.current = 0;
        scheduleSudoMerge();
      }
    },
    [scheduleSudoMerge],
  );

  /**
   * Both in-scope sources, fresh first pages: mount, server-scope change,
   * healed outage. Owns `loading` (and retires an in-flight Load older);
   * settles only while its generation is still current.
   */
  const baseline = useCallback(() => {
    const token = beginFirstPageRead();
    const active = scopeRef.current;
    // A source outside the scope reads as an honestly empty stream, not as
    // an unloaded one — contradictory filters must not spin forever.
    if (!active.opsInScope) {
      setOpsEntries([]);
      setOpsBefore(null);
      setOpsHasMore(false);
    }
    if (!active.sudoInScope) {
      setSudoRows([]);
      setSudoBefore(null);
      setSudoHasMore(false);
    }
    void Promise.allSettled([readOps("baseline", token), readSudo("baseline", token)]).finally(() =>
      settleFirstPageRead(token),
    );
  }, [beginFirstPageRead, readOps, readSudo, settleFirstPageRead]);

  /**
   * The header's Refresh: a first-page merge for loaded sources (cursors and
   * older pages kept), a baseline for a source that never loaded. Owns
   * `loading` like baseline.
   */
  const refresh = useCallback(() => {
    const token = beginFirstPageRead();
    const opsMode = opsEntriesRef.current === null ? "baseline" : "merge";
    const sudoMode = sudoRowsRef.current === null ? "baseline" : "merge";
    void Promise.allSettled([readOps(opsMode, token), readSudo(sudoMode, token)]).finally(() =>
      settleFirstPageRead(token),
    );
  }, [beginFirstPageRead, readOps, readSudo, settleFirstPageRead]);

  // --- filter changes (synchronous) --------------------------------------------

  const clearBuffer = useCallback(() => {
    bufferRef.current = { ops: new Map(), nudges: new Set(), overflow: 0 };
    setBufferedCount(0);
  }, []);

  const changeFilter = useCallback(
    (patch: Partial<UnifiedFilterState>) => {
      // normalizeFilter clears a method under the Sudo category in one place.
      const next = normalizeFilter({ ...filterRef.current, ...patch });
      const prevKey = serverScopeKey(scopeRef.current);
      const nextScope = deriveServerScope(next);
      const keyChanged = serverScopeKey(nextScope) !== prevKey;

      // The refs update first: a frame or answer landing before the render
      // must already see the new intent.
      filterRef.current = next;
      scopeRef.current = nextScope;
      setFilter(next);

      if (!keyChanged) return; // client-side only: filter the loaded rows in place

      // Server-scope change: clear synchronously so old rows never render
      // under the new label, cancel pending merges, and re-read. baseline()
      // increments the generation — no separate bump is needed here.
      cancelSudoMerge();
      clearBuffer();
      setOpsEntries(null);
      setSudoRows(null);
      setOpsBefore(null);
      setSudoBefore(null);
      setOpsHasMore(false);
      setSudoHasMore(false);
      setOpsError(null);
      setSudoError(null);
      baseline();
    },
    [baseline, cancelSudoMerge, clearBuffer],
  );

  // --- live tail ---------------------------------------------------------------

  const applyLiveEntry = useCallback(
    (entry: OpLogEntry) => {
      setOpsEntries((current) => mergeOps(current ?? [], [entry]));
      markFresh(opUid(entry.id));
      // Only ops that can create or finish a sudo row schedule the silent
      // re-read.
      if (nudgesSudoRow(entry.method)) {
        scheduleSudoMerge();
      }
    },
    [markFresh, scheduleSudoMerge],
  );

  const flushBuffer = useCallback(() => {
    const buffered = bufferRef.current;
    bufferRef.current = { ops: new Map(), nudges: new Set(), overflow: 0 };
    setBufferedCount(0);
    const ops = [...buffered.ops.values()];
    if (ops.length > 0) {
      setOpsEntries((current) => mergeOps(current ?? [], ops));
      for (const entry of ops) markFresh(opUid(entry.id));
    }
    if (buffered.nudges.size > 0 || ops.some((entry) => nudgesSudoRow(entry.method))) {
      scheduleSudoMerge();
    }
    // Rows beyond the cap were counted but not stored: re-read to recover
    // them instead of silently dropping them.
    if (buffered.overflow > 0) refresh();
  }, [markFresh, scheduleSudoMerge, refresh]);

  const setPaused = useCallback(
    (next: boolean) => {
      pausedRef.current = next;
      setPausedState(next);
      if (!next) flushBuffer();
    },
    [flushBuffer],
  );

  const bufferLiveEntry = useCallback((entry: OpLogEntry) => {
    const buffer = bufferRef.current;
    if (buffer.ops.has(entry.id)) return; // duplicate frame: no double count
    if (buffer.ops.size >= PAUSE_BUFFER_CAP) {
      buffer.overflow += 1;
    } else {
      buffer.ops.set(entry.id, entry);
    }
    setBufferedCount(buffer.ops.size + buffer.nudges.size + buffer.overflow);
  }, []);

  const bufferNudge = useCallback((id: string) => {
    const buffer = bufferRef.current;
    if (buffer.nudges.has(id)) return;
    buffer.nudges.add(id);
    setBufferedCount(buffer.ops.size + buffer.nudges.size + buffer.overflow);
  }, []);

  // The socket only carries the tail: ask it to keep this scope, and stop
  // asking when the page goes away or the ops source leaves the scope. The
  // effect depends on the scope's primitives, so a search or category change
  // (client-side only, same primitive values) never re-sends logs.watch.
  const { exclaveId, method, opsStatus, opsInScope } = scope;
  useEffect(() => {
    if (phase !== "live") return;
    if (!opsInScope) {
      live.send({ type: "logs.unwatch" });
      return;
    }
    live.send({
      type: "logs.watch",
      exclaveId: exclaveId || null,
      method: method || null,
      status: opsStatus,
    });
  }, [phase, exclaveId, method, opsStatus, opsInScope, live.send]);

  useEffect(() => {
    return () => {
      live.send({ type: "logs.unwatch" });
    };
  }, [live.send]);

  // Tail rows, sudo nudges, and the one refusal that concerns this page.
  useEffect(() => {
    return live.subscribe((event) => {
      if (event.type === "logs.entry") {
        if (!isOpLogEntry(event.entry)) return;
        if (!matchesScope(scopeRef.current, event.entry)) return;
        if (pausedRef.current) {
          bufferLiveEntry(event.entry);
          return;
        }
        applyLiveEntry(event.entry);
        return;
      }
      if (event.type === "operation.created" || event.type === "operation.updated") {
        // 0.10.0 PR 2: operation events replace the retired `sudo.resolved`
        // nudge; only sudo.exec operations concern the sudo requests feed.
        if (!isAdminOperationProjection(event.operation)) return;
        if (event.operation.kind !== "sudo.exec") return;
        if (!scopeRef.current.sudoInScope) return;
        if (pausedRef.current) {
          bufferNudge(event.operation.operationId);
          return;
        }
        scheduleSudoMerge();
        return;
      }
      if (event.type === "admin.error" && event.for === "logs.watch") {
        setOpsError(event.message);
      }
    });
  }, [live.subscribe, applyLiveEntry, scheduleSudoMerge, bufferLiveEntry, bufferNudge]);

  // Any moment off the feed is a moment rows can be missed.
  useEffect(() => {
    if (phase !== "live") missedWhileDown.current = true;
  }, [phase]);

  // Mount read and the transition back to live (healing the outage). Filter
  // changes do not live here — changeFilter clears and re-reads synchronously.
  const mounted = useRef(false);
  useEffect(() => {
    if (!mounted.current) {
      mounted.current = true;
      baseline();
      return;
    }
    if (phase === "live" && missedWhileDown.current) {
      missedWhileDown.current = false;
      baseline();
    }
  }, [phase, baseline]);

  // --- the derived unified view --------------------------------------------------

  const exclaveNames = useMemo(() => exclaveNamesMap(live.exclaves), [live.exclaves]);

  const { items, horizonHidden, mergedCount } = useMemo(() => {
    if (opsEntries === null && sudoRows === null) {
      return { items: null, horizonHidden: 0, mergedCount: 0 };
    }
    // Folding is active whenever a sudo read has landed — including a stale
    // one kept under a failed refresh, whose rows still claim their ops. Only
    // a sudo source that never loaded leaves the ops rows visible, so a
    // partial failure never hides data.
    const sudoLoaded = sudoRows !== null && sudoRows.length > 0;
    const unified: UnifiedLogItem[] = [];
    for (const entry of opsEntries ?? []) {
      if (sudoLoaded && claimsSudoRow(entry, sudoRows ?? [])) continue;
      unified.push(normalizeOpLog(entry));
    }
    for (const row of sudoRows ?? []) {
      unified.push(normalizeSudoRequest(row, exclaveNames.get(row.exclaveId) ?? null));
    }
    // One canonical ordering: newest first, capped. Both sources are already
    // deduplicated upstream, so this is a pure sort + slice.
    const merged = sortUnifiedLogs(unified);
    // Horizon policy: while the ops source still has older pages, sudo rows
    // older than the oldest loaded op are hidden and counted.
    const horizon = opsHasMore ? oldestOpsTsMs(opsEntries) : null;
    const policy = applyHorizonPolicy(merged, horizon);
    return { items: policy.items, horizonHidden: policy.hiddenSudo, mergedCount: merged.length };
  }, [opsEntries, sudoRows, opsHasMore, exclaveNames]);

  // The cap guard and the page's `atCap` read this one number: once the
  // sorted view is full, an older page can never show another row (the sort
  // keeps the newest), so fetching more would be waste.
  viewCountRef.current = mergedCount;
  const atCap = mergedCount >= MAX_UNIFIED_ROWS;

  // --- older pages ---------------------------------------------------------------

  const loadMore = useCallback(() => {
    if (pagingRef.current) return;
    const active = scopeRef.current;
    const fetchOps = active.opsInScope && opsHasMore && opsBefore !== null;
    const fetchSudo = active.sudoInScope && sudoHasMore && sudoBefore !== null;
    if (!fetchOps && !fetchSudo) return;
    if (viewCountRef.current >= MAX_UNIFIED_ROWS) return;

    // Capture (never increment) the generation: a baseline or refresh that
    // starts meanwhile supersedes this page; a silent merge does not.
    const token = gen.current;
    pagingRef.current = true;
    setPaging(true);

    const opsPage = fetchOps
      ? fetchOpsPage(active, opsBefore, "Older entries are unavailable.")
      : Promise.resolve(null);
    const sudoPage = fetchSudo
      ? fetchSudoPage(active, sudoBefore, "Older sudo requests are unavailable.")
      : Promise.resolve(null);

    // The page helpers never reject (failures come back as `{ ok: false }`),
    // so one source's failure cannot block the other's page.
    void Promise.all([opsPage, sudoPage])
      .then(([opsResult, sudoResult]) => {
        if (token !== gen.current) return;
        if (opsResult !== null) {
          if (opsResult.ok) {
            setOpsEntries((current) => mergeOps(current ?? [], opsResult.page.entries));
            setOpsBefore(opsResult.page.before);
            setOpsHasMore(opsResult.page.hasMore);
            setOpsError(null);
          } else {
            setOpsError(opsResult.error);
          }
        }
        if (sudoResult !== null) {
          if (sudoResult.ok) {
            setSudoRows((current) => mergeSudo(current ?? [], sudoResult.page.rows));
            setSudoBefore(sudoResult.page.nextBefore);
            setSudoHasMore(sudoResult.page.hasMore);
            setSudoError(null);
          } else {
            setSudoError(sudoResult.error);
          }
        }
      })
      .finally(() => {
        // Owner-checked settlement: only the current generation's Load older
        // clears paging; a superseding baseline/refresh clears it in its own
        // finally.
        if (token === gen.current) {
          pagingRef.current = false;
          setPaging(false);
        }
      });
  }, [opsHasMore, sudoHasMore, opsBefore, sudoBefore]);

  return {
    filter,
    scope,
    changeFilter,
    items,
    horizonHidden,
    loading,
    paging,
    opsError,
    sudoError,
    hasMore: (scope.opsInScope && opsHasMore) || (scope.sudoInScope && sudoHasMore),
    atCap,
    exclaveNames,
    paused,
    bufferedCount,
    freshUids,
    setPaused,
    refresh,
    loadMore,
  };
}
