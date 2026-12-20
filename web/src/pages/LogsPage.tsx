import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Button } from "../components/Button";
import { LogFeed } from "../components/LogFeed";
import { LogInspectorDrawer } from "../components/LogInspectorDrawer";
import { LogsFilterBar } from "../components/LogsFilterBar";
import { Panel, PanelError, PanelHead } from "../components/Panel";
import { EmptyState, PageHeader, PhasePill } from "../components/Ui";
import { useUnifiedLogs } from "../hooks/useUnifiedLogs";
import { useAdminLive } from "../shared/admin-live";
import {
  AUTO_PAUSE_SCROLL_PX,
  HISTORY_RETENTION_DAYS,
  HISTORY_RETENTION_GIB,
} from "../shared/limits";
import { parseLogsUrl, serializeLogsUrl } from "../shared/logs-url";
import {
  applyUnifiedViewFilter,
  displayExclaveName,
  EMPTY_FILTER_STATE,
  hasActiveFilters,
  isSudoOnlyOutcome,
  isTriageOutcome,
  MAX_UNIFIED_ROWS,
  opFamily,
  tallyCategories,
  type UnifiedFilterState,
  type UnifiedLogItem,
} from "../shared/unified-logs";

/**
 * The docked-inspector breakpoint, single-sourced for the page and its
 * tests. The stylesheet cannot import this constant — the matching media
 * queries in web/src/styles/logs.css carry a comment pointing here.
 */
export const DOCKED_INSPECTOR_QUERY = "(min-width: 1440px)";

/**
 * A media query as state. `matchMedia` may be absent (test harnesses); the
 * safe default is the overlay layout, which never hides content.
 */
function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState(() =>
    typeof window.matchMedia === "function" ? window.matchMedia(query).matches : false,
  );
  useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const mql = window.matchMedia(query);
    const onChange = () => setMatches(mql.matches);
    onChange();
    mql.addEventListener("change", onChange);
    return () => mql.removeEventListener("change", onChange);
  }, [query]);
  return matches;
}

/**
 * The unified Logs page — "the host flight recorder": one chronological,
 * filterable, live-updating ledger over both history sources (gateway ops and
 * the sudo request lifecycle), replacing the old Ops | Sudo tabs.
 *
 * The hook owns the filter state and the server-scope routing (outcome and
 * Errors & Denied route to the existing status parameters where
 * representable); family pills and search filter the loaded rows in place.
 * Sudo lifecycle RPCs fold into one rich row per request; the row mutates in
 * place as the request resolves.
 *
 * Honesty rules: `live` is claimed only by the hub's snapshot; a refusal is
 * an error, not a silently empty log; a partial failure keeps the rows that
 * did load under a banner naming the failed stream; after a reconnect both
 * sources rebuild from fresh first pages. Pausing the tail buffers incoming
 * events (deduplicated, capped) instead of dropping them, scrolling deep
 * pauses automatically, and the buffer count is always stated.
 *
 * History retention and the stored-params bound are the server contract
 * (see web/src/shared/limits.ts for the authoritative constants). Secret
 * values are never stored; `params` are shown as the exclave sent them.
 */
export function LogsPage() {
  const live = useAdminLive();
  const phase = live.phase;
  const exclaves = live.exclaves;

  // The deep-link state, read once on mount (validated in logs-url.ts).
  const [initial] = useState(() => parseLogsUrl(window.location.search));
  const feed = useUnifiedLogs(initial.filter);
  const { filter, changeFilter, scope } = feed;
  const { refresh, setPaused, paused, bufferedCount } = feed;

  const [selectedUid, setSelectedUid] = useState<string | null>(null);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  // A deep-linked inspection waits for both first-page reads to settle (or
  // for the row to appear); it stays in the URL until resolved or abandoned.
  const [pendingInspect, setPendingInspect] = useState<string | null>(initial.inspect);
  const pendingFocusUid = useRef<string | null>(null);
  const triggerRef = useRef<HTMLElement | null>(null);
  const searchRef = useRef<HTMLInputElement | null>(null);
  const feedRef = useRef<HTMLDivElement | null>(null);
  /**
   * Programmatic scrolls (resume-to-top, j/k scrollIntoView) must never
   * re-trigger auto-pause: the scroll events they emit would otherwise read
   * as the user scrolling deep and pause the tail again mid-resume. The
   * suppression window outlives the smoothest scroll animation.
   */
  const autoPauseSuppressUntil = useRef(0);
  const suppressAutoPause = useCallback(() => {
    autoPauseSuppressUntil.current = Date.now() + 500;
  }, []);

  const [announcement, setAnnouncement] = useState("");
  // Docked only on wide desktops: below the breakpoint the drawer would
  // crush the feed next to the sidebar, so it overlays instead.
  const docked = useMediaQuery(DOCKED_INSPECTOR_QUERY);

  const items = feed.items;
  const shown = useMemo(() => applyUnifiedViewFilter(items ?? [], filter), [items, filter]);
  // Pill counts honor every non-family filter, so the All badge always equals
  // the visible stream count and never contradicts it under search/triage.
  const counts = useMemo(
    () => tallyCategories(applyUnifiedViewFilter(items ?? [], { ...filter, family: "all" })),
    [items, filter],
  );
  const triageCount = useMemo(
    () =>
      applyUnifiedViewFilter(items ?? [], { ...filter, family: "all", errorsOnly: true }).length,
    [items, filter],
  );
  // One owner for the fleet name map: the feed hook.
  const namesMap = feed.exclaveNames;
  const selectedItem = useMemo(
    () => shown.find((item) => item.uid === selectedUid) ?? null,
    [shown, selectedUid],
  );

  // An unknown exclave (deep link, deleted record) gets a removable chip and
  // a fallback option rather than a silently empty select.
  const unknownExclaveId =
    filter.exclaveId !== "" && exclaves !== null && !namesMap.has(filter.exclaveId)
      ? filter.exclaveId
      : null;

  // The scope line under the filters states what is client-side only, what
  // the cap means, and — when a filter combination can never match — why,
  // with a one-click fix instead of a silent empty table.
  const conflict = useMemo(() => {
    if (filter.errorsOnly && filter.outcome !== "" && !isTriageOutcome(filter.outcome)) {
      return {
        message: `Errors & Denied keeps err, denied and revoked rows only — the ${filter.outcome} outcome cannot add matches.`,
        fixLabel: "Clear outcome",
        fix: { outcome: "" } as Partial<UnifiedFilterState>,
      };
    }
    if (
      filter.outcome !== "" &&
      isSudoOnlyOutcome(filter.outcome) &&
      filter.family !== "all" &&
      filter.family !== "sudo"
    ) {
      return {
        message: `No ${filter.family} event can be ${filter.outcome} — that outcome exists only on sudo rows.`,
        fixLabel: "Show all categories",
        fix: { family: "all" } as Partial<UnifiedFilterState>,
      };
    }
    if (
      filter.method !== "" &&
      filter.family !== "all" &&
      opFamily(filter.method) !== filter.family
    ) {
      return {
        message: `${filter.method} is a ${opFamily(filter.method)} method — the ${filter.family} category cannot match it.`,
        fixLabel: "Clear method",
        fix: { method: "" } as Partial<UnifiedFilterState>,
      };
    }
    return null;
  }, [filter]);

  const scopeLine = useMemo(() => {
    const notes: string[] = [];
    if (filter.q !== "") {
      notes.push(`${shown.length} of ${items?.length ?? 0} loaded rows match the search`);
    }
    if (scope.sudoClientRefined) {
      notes.push("sudo rows filtered from loaded pages");
    }
    if (feed.atCap && feed.hasMore) {
      notes.push(
        `showing the newest ${MAX_UNIFIED_ROWS.toLocaleString("en-US")} rows — exclave, outcome and method filters reach older history; category and search only narrow loaded rows`,
      );
    }
    return notes.length > 0 ? notes.join(" · ") : null;
  }, [filter.q, shown.length, items, scope.sudoClientRefined, feed.atCap, feed.hasMore]);

  // A selected row that the filters (or a refetch) removed closes the
  // inspector rather than leaving it rendering a stale event.
  useEffect(() => {
    if (inspectorOpen && selectedUid !== null && selectedItem === null) {
      setInspectorOpen(false);
      setSelectedUid(null);
    }
  }, [inspectorOpen, selectedUid, selectedItem]);

  // Deep link: open the inspector once the linked row has loaded, or abandon
  // it once both first-page reads have settled without it. Until then the
  // inspect param stays in the URL.
  useEffect(() => {
    if (pendingInspect === null) return;
    if (items?.some((item) => item.uid === pendingInspect)) {
      setSelectedUid(pendingInspect);
      setInspectorOpen(true);
      setPendingInspect(null);
      return;
    }
    if (items !== null && !feed.loading) setPendingInspect(null);
  }, [pendingInspect, items, feed.loading]);

  // URL state: replaceState, never a reload, so the view can be copied into
  // an incident ticket and reopened exactly. One serializer owns the
  // parameter names (logs-url.ts).
  useEffect(() => {
    const inspect = inspectorOpen && selectedUid !== null ? selectedUid : pendingInspect;
    const search = serializeLogsUrl({ filter, inspect });
    const next = search === "" ? window.location.pathname : `${window.location.pathname}?${search}`;
    window.history.replaceState(null, "", next);
  }, [filter, inspectorOpen, selectedUid, pendingInspect]);

  const selectItem = useCallback((item: UnifiedLogItem, trigger: HTMLElement | null) => {
    triggerRef.current = trigger;
    setSelectedUid(item.uid);
    setInspectorOpen(true);
  }, []);

  /** The inspect button of a row, found by uid (ids are exclave-supplied
   *  text, so no selector interpolation — compare the dataset instead). */
  const inspectButtonOf = useCallback((uid: string): HTMLElement | null => {
    const rows = feedRef.current?.querySelectorAll<HTMLElement>("tr[data-uid]");
    if (!rows) return null;
    for (const row of rows) {
      if (row.dataset.uid === uid) {
        return row.querySelector<HTMLElement>(".log-row__inspect");
      }
    }
    return null;
  }, []);

  const closeInspector = useCallback(() => {
    // The focus return is deferred to an effect: while the overlay is still
    // mounted its background is inert, so focusing now would land nowhere.
    pendingFocusUid.current = selectedUid;
    setInspectorOpen(false);
  }, [selectedUid]);

  // Focus returns to the real current row's button once the drawer has
  // unmounted and the background is interactive again — even after j/k moved
  // the selection or the row body (not the button) was clicked.
  useEffect(() => {
    if (inspectorOpen) return;
    const uid = pendingFocusUid.current;
    if (uid === null) return;
    pendingFocusUid.current = null;
    const target = inspectButtonOf(uid) ?? triggerRef.current;
    triggerRef.current = null;
    if (target && document.contains(target)) target.focus();
  }, [inspectorOpen, inspectButtonOf]);

  const openSelected = useCallback(() => {
    // Resolve a stale selection against the visible rows: fall back to the
    // first visible row rather than opening nothing.
    const uid =
      selectedUid !== null && shown.some((item) => item.uid === selectedUid)
        ? selectedUid
        : shown[0]?.uid;
    if (uid === undefined) return;
    triggerRef.current = inspectButtonOf(uid);
    setSelectedUid(uid);
    setInspectorOpen(true);
  }, [selectedUid, shown, inspectButtonOf]);

  const moveSelection = useCallback(
    (direction: 1 | -1) => {
      if (shown.length === 0) return;
      const index = selectedUid === null ? -1 : shown.findIndex((item) => item.uid === selectedUid);
      const next =
        index === -1
          ? direction === 1
            ? 0
            : shown.length - 1
          : Math.min(shown.length - 1, Math.max(0, index + direction));
      const item = shown[next];
      if (!item) return;
      setSelectedUid(item.uid);
      // Keep the focus-return target coherent with the visible selection.
      if (inspectorOpen) triggerRef.current = inspectButtonOf(item.uid);
      // Bring the selected row into view without yanking the scroll position.
      // The programmatic scroll is suppressed from auto-pause (j/k is keyboard
      // navigation, not the reader scrolling away from the tail).
      const row = inspectButtonOf(item.uid)?.closest("tr");
      if (row && typeof row.scrollIntoView === "function") {
        suppressAutoPause();
        try {
          row.scrollIntoView({ block: "nearest" });
        } catch {
          // A harness without scrollIntoView loses nothing.
        }
      }
    },
    [shown, selectedUid, inspectorOpen, inspectButtonOf, suppressAutoPause],
  );

  const resumeTail = useCallback(() => {
    suppressAutoPause();
    setPaused(false);
    setAnnouncement("Live tail resumed.");
    const element = feedRef.current;
    if (element && typeof element.scrollTo === "function") {
      try {
        // Instant, never smooth: no animation frames means no intermediate
        // scroll events, and prefers-reduced-motion is honored by construction.
        element.scrollTo({ top: 0, behavior: "auto" });
      } catch {
        // Scrolling is a convenience; a harness without it loses nothing.
      }
    }
  }, [setPaused, suppressAutoPause]);

  const togglePause = useCallback(() => {
    if (paused) {
      // The header Resume behaves exactly like the banner Resume: flush the
      // buffer, return to the newest rows, and suppress auto-pause during the
      // programmatic scroll so it cannot re-trigger immediately.
      resumeTail();
      return;
    }
    setPaused(true);
    setAnnouncement(
      `Live tail paused. ${bufferedCount} event${bufferedCount === 1 ? "" : "s"} buffered.`,
    );
  }, [paused, bufferedCount, setPaused, resumeTail]);

  // Scrolling deep into the feed pauses the tail automatically so rows stop
  // jumping out from under the reader; resuming is always explicit.
  const handleFeedScroll = useCallback(() => {
    const element = feedRef.current;
    if (!element || paused) return;
    if (Date.now() < autoPauseSuppressUntil.current) return;
    if (element.scrollTop > AUTO_PAUSE_SCROLL_PX) {
      setPaused(true);
      setAnnouncement("Live tail paused automatically while you scroll.");
    }
  }, [paused, setPaused]);

  // Keyboard: `/` search, `j`/`k` (or arrows) move the selection, Enter/Space
  // open the inspector, Esc clears a focused search first and else closes the
  // inspector, `p` pauses the tail, `r` refreshes. Typing in a field, the
  // category radiogroup, and an open overlay inspector always win over the
  // row shortcuts.
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target instanceof HTMLElement ? event.target : null;
      const typing =
        target !== null &&
        target.closest("input, textarea, select, [contenteditable='true']") !== null;

      if (event.key === "Escape") {
        // A focused search with text clears first; otherwise the inspector
        // closes. Inside the overlay the focus trap keeps the search
        // unreachable, so Esc always closes there.
        if (typing && target === searchRef.current && filter.q !== "") {
          changeFilter({ q: "" });
          return;
        }
        if (inspectorOpen) {
          event.preventDefault();
          closeInspector();
        }
        return;
      }
      if (typing) return;
      // The category radiogroup owns its arrow keys (roving selection).
      if (target !== null && target.closest("[role='radiogroup']") !== null) return;
      // An open overlay inspector is modal: only Esc (above) reaches the page.
      if (inspectorOpen && !docked) return;
      // A focused control keeps its native Enter/Space activation.
      const onControl = target !== null && target.closest("button, a") !== null;

      switch (event.key) {
        case "/":
          event.preventDefault();
          searchRef.current?.focus();
          break;
        case "j":
        case "ArrowDown":
          event.preventDefault();
          moveSelection(1);
          break;
        case "k":
        case "ArrowUp":
          event.preventDefault();
          moveSelection(-1);
          break;
        case "Enter":
        case " ":
          if (!onControl) {
            event.preventDefault();
            openSelected();
          }
          break;
        case "p":
          togglePause();
          break;
        case "r":
          refresh();
          break;
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    inspectorOpen,
    docked,
    closeInspector,
    filter.q,
    changeFilter,
    moveSelection,
    openSelected,
    togglePause,
    refresh,
  ]);

  const clearFilters = useCallback(() => {
    changeFilter({ ...EMPTY_FILTER_STATE });
  }, [changeFilter]);

  const filterToExclave = useCallback(
    (id: string) => {
      changeFilter({ exclaveId: id });
    },
    [changeFilter],
  );

  const hasAnyError = feed.opsError !== null || feed.sudoError !== null;
  const loaded = items !== null;
  // Error without data: the banners tell the story; no empty table shell and
  // no empty state underneath them.
  const errorWithoutData = hasAnyError && !loaded;
  const filtersActive = hasActiveFilters(filter);

  let empty: ReactNode = null;
  if (!hasAnyError && loaded && shown.length === 0) {
    empty = filtersActive ? (
      <EmptyState
        icon="search"
        title="No matching activity"
        description={
          feed.hasMore && !feed.atCap
            ? "No loaded event matches the current filters. Older pages may hold a match."
            : "No loaded event matches the current filters. Server-routed filters (exclave, outcome, method) reach older history; category and search only narrow the loaded rows."
        }
        action={
          <>
            {feed.hasMore && !feed.atCap ? (
              <Button variant="quiet" size="small" icon="chevron-down" onClick={feed.loadMore}>
                Load older
              </Button>
            ) : null}
            <Button variant="quiet" size="small" onClick={clearFilters}>
              Clear filters
            </Button>
          </>
        }
      />
    ) : (
      <EmptyState
        icon="clock"
        title="No activity recorded yet"
        description="When an exclave calls the gateway (secrets.*, sudo.*, update.*), the event shows up here."
      />
    );
  }

  const inspector = (
    <LogInspectorDrawer
      item={selectedItem}
      open={inspectorOpen}
      docked={docked}
      exclaveName={selectedItem ? displayExclaveName(selectedItem, namesMap) : ""}
      onClose={closeInspector}
      onFilterExclave={filterToExclave}
    />
  );

  const loadedCount = items?.length ?? 0;
  // Single-sourced with the loadMore guard inside the hook.
  const atCap = feed.atCap;

  return (
    <div className="page">
      <PageHeader
        eyebrow="Activity"
        title="Logs"
        description={
          <>
            <span className="logs-desc--full">
              Unified chronological ledger of secret access, sudo elevations, and gateway ops.
              History is kept for {HISTORY_RETENTION_DAYS} days (up to {HISTORY_RETENTION_GIB} GB)
              per exclave; secret values and command output are never stored.
            </span>
            <span className="logs-desc--short">
              Secret access, sudo elevations, and gateway ops — one chronological ledger.
            </span>
          </>
        }
        actions={
          <div className="logs-head__actions">
            {paused ? (
              <span
                className="status-pill status-pill--warn logs-live-pill"
                title="The live tail is paused; incoming events wait in the buffer (p resumes)"
              >
                <span className="status-dot" />
                Paused{bufferedCount > 0 ? ` · ${bufferedCount} buffered` : ""}
              </span>
            ) : phase === "live" ? (
              <span
                className="status-pill status-pill--active status-pill--pulse logs-live-pill"
                title="The live tail is connected; new events appear as they happen (p pauses)"
              >
                <span className="status-dot" />
                Live
              </span>
            ) : (
              <PhasePill
                phase={phase}
                connectingTitle="Waiting for the first snapshot from the hub. Rows load over REST meanwhile."
                offlineTitle="The live tail is down; the table keeps the last read and pages still load over REST."
              />
            )}
            <Button
              variant="quiet"
              size="small"
              icon={paused ? "play" : "pause"}
              onClick={togglePause}
              title={
                paused
                  ? "Flush the buffered events and resume the live tail (p)"
                  : "Hold incoming events in a buffer instead of letting rows jump (p)"
              }
            >
              {paused ? "Resume tail" : "Pause tail"}
            </Button>
            <Button
              variant="quiet"
              size="small"
              icon="refresh"
              onClick={refresh}
              disabled={feed.loading && !loaded}
              title="Re-read both history sources (r)"
            >
              Refresh
            </Button>
          </div>
        }
      />

      {/* Pause/resume only: stream errors already announce via role="alert". */}
      <p className="visually-hidden" role="status" aria-live="polite" aria-atomic="true">
        {announcement}
      </p>

      <LogsFilterBar
        filter={filter}
        exclaves={exclaves}
        unknownExclaveId={unknownExclaveId}
        counts={counts}
        triageCount={triageCount}
        onChange={changeFilter}
        onClear={clearFilters}
        searchRef={searchRef}
      />

      {conflict !== null ? (
        <p className="logs-scope-line logs-scope-line--conflict" role="status">
          {conflict.message}{" "}
          <Button variant="quiet" size="small" onClick={() => changeFilter(conflict.fix)}>
            {conflict.fixLabel}
          </Button>
        </p>
      ) : null}
      {scopeLine !== null ? <p className="logs-scope-line">{scopeLine}</p> : null}

      <div className="logs-split">
        <div className="logs-split__feed">
          <Panel>
            <PanelHead
              title="Stream"
              count={loaded ? `${shown.length}${feed.hasMore ? "+" : ""}` : "—"}
              toolbar
            />

            {feed.opsError ? (
              <PanelError
                message={`Ops stream: ${feed.opsError}`}
                onRetry={refresh}
                stale={loaded && loadedCount > 0}
              />
            ) : null}
            {feed.sudoError ? (
              <PanelError
                message={`Sudo stream: ${feed.sudoError}`}
                onRetry={refresh}
                stale={loaded && loadedCount > 0}
              />
            ) : null}

            {errorWithoutData ? null : (
              <LogFeed
                items={shown}
                loading={feed.loading && shown.length === 0 && !hasAnyError}
                empty={empty}
                selectedUid={selectedUid}
                freshUids={feed.freshUids}
                paused={paused}
                bufferedCount={bufferedCount}
                namesMap={namesMap}
                feedRef={feedRef}
                onSelect={selectItem}
                onResume={resumeTail}
                onScroll={handleFeedScroll}
                onFilterExclave={filterToExclave}
              />
            )}

            <div className="logs-foot">
              {feed.hasMore && !atCap ? (
                <Button
                  variant="quiet"
                  size="small"
                  icon="chevron-down"
                  loading={feed.paging}
                  onClick={feed.loadMore}
                >
                  {feed.paging ? "Loading…" : "Load older"}
                </Button>
              ) : feed.hasMore && atCap ? (
                <span className="logs-foot__note">
                  Showing the latest {MAX_UNIFIED_ROWS.toLocaleString("en-US")} events. Narrow
                  filters to inspect older history.
                </span>
              ) : loaded && loadedCount > 0 && !hasAnyError ? (
                <span className="logs-foot__note">
                  End of {HISTORY_RETENTION_DAYS}-day history.
                </span>
              ) : null}
              {feed.horizonHidden > 0 ? (
                <span className="logs-foot__note">
                  {feed.horizonHidden} older sudo event{feed.horizonHidden === 1 ? "" : "s"} hidden
                  behind the ops horizon — Load older to reveal.
                </span>
              ) : null}
              {loaded && loadedCount > 0 ? (
                <span className="logs-foot__count">
                  Showing {shown.length} of {loadedCount}
                  {feed.hasMore ? "+" : ""} loaded · cap {MAX_UNIFIED_ROWS.toLocaleString("en-US")}
                </span>
              ) : null}
            </div>
          </Panel>
        </div>
        {docked ? inspector : null}
      </div>
      {docked ? null : inspector}
    </div>
  );
}
