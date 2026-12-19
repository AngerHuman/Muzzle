import type { ReactNode, RefObject, UIEvent } from "react";
import {
  clipPreview,
  formatByteCount,
  formatDuration,
  formatGrantExpiry,
  formatLogTime,
} from "../format";
import { Icon } from "../icons";
import { LOG_SKELETON_ROWS, PARAMS_PREVIEW_CHARS, REASON_PREVIEW_CHARS } from "../shared/limits";
import {
  displayExclaveName,
  isTriageOutcome,
  sudoRowSemantics,
  type UnifiedLogItem,
} from "../shared/unified-logs";
import { IdentityCell } from "./cells";
import { KindBadge, OutcomePill } from "./LogBadges";
import { TableLoading } from "./Ui";

export interface LogFeedProps {
  /** The rows after the view filter, newest first. */
  items: UnifiedLogItem[];
  /** The first read is still in flight and nothing is on screen yet. */
  loading: boolean;
  empty: ReactNode;
  selectedUid: string | null;
  freshUids: ReadonlySet<string>;
  paused: boolean;
  bufferedCount: number;
  namesMap: ReadonlyMap<string, string>;
  /** The vertical scroller: sticky header, auto-pause and resume-scroll target. */
  feedRef: RefObject<HTMLDivElement | null>;
  onSelect: (item: UnifiedLogItem, trigger: HTMLElement | null) => void;
  onResume: () => void;
  onScroll: (event: UIEvent<HTMLDivElement>) => void;
  onFilterExclave: (exclaveId: string) => void;
}

/**
 * The compact metadata strip under the subject. Ops state method, op id and
 * duration plus a clipped params preview; sudo rows state the outcome the
 * report carries — exit code, duration, output bytes — or, while a grant is
 * unspent, a countdown to its expiry. Nothing is fabricated: a pending or
 * denied request has neither a report nor a grant, and a report without an
 * exit code says so instead of implying one. The report line itself comes
 * from `sudoRowSemantics`, so it cannot drift from the outcome pill.
 */
function telemetryOf(item: UnifiedLogItem): ReactNode {
  if (item.kind === "op") {
    const entry = item.op;
    if (!entry) return null;
    // The method already reads as the subject or subtitle — repeating it here
    // would say the same thing twice on one row.
    const parts: string[] = [];
    if (entry.opId !== null) parts.push(`#${entry.opId}`);
    parts.push(formatDuration(entry.durationMs));
    let text = parts.join(" · ");
    if (entry.params) {
      // Clipped at a word boundary by clipPreview, ellipsized by CSS — never a
      // raw JSON cut mid-token, never a doubled manual ellipsis.
      text += ` · ${clipPreview(entry.params, PARAMS_PREVIEW_CHARS)}`;
    }
    return (
      <span className="log-telemetry" title={entry.params ?? undefined}>
        {text}
      </span>
    );
  }
  const row = item.sudo;
  if (!row) return null;
  const semantics = sudoRowSemantics(row);
  if (semantics.reported) {
    const bytes =
      row.stdoutBytes === null && row.stderrBytes === null
        ? null
        : `out ${formatByteCount(row.stdoutBytes)} / err ${formatByteCount(row.stderrBytes)}`;
    return (
      <span
        className="log-telemetry"
        title={bytes ? "stdout / stderr byte counts (command output is never stored)" : undefined}
      >
        {semantics.reportSummary} · {formatDuration(row.durationMs)}
        {bytes ? ` · ${bytes}` : ""}
        {row.truncated ? <span className="sudo-truncated-tag">truncated</span> : null}
      </span>
    );
  }
  if (row.status === "approved" && row.grantExpiresAt !== null) {
    return (
      <span className="log-telemetry" title={`Grant expires: ${row.grantExpiresAt}`}>
        Grant exp. {formatGrantExpiry(row.grantExpiresAt)}
      </span>
    );
  }
  if (!semantics.decided) {
    return <span className="log-telemetry">awaiting decision</span>;
  }
  if (row.status === "denied" && row.reason) {
    return (
      <span className="log-telemetry" title={row.reason}>
        denied · {clipPreview(row.reason, REASON_PREVIEW_CHARS)}
      </span>
    );
  }
  // The outcome pill already states the status — a repeated status line here
  // would read as a contradiction ("denied · denied").
  return null;
}

/**
 * The unified feed table. Four high-signal columns — Time, Exclave, Activity
 * (two lines: kind badge + subject + preview, then the telemetry strip), and
 * Outcome — plus a narrow actions column holding the real Inspect button
 * keyboard and screen-reader users activate (a row is not a button).
 *
 * Semantics stay native `<table>`; the 3px left rail carries the family
 * color, overridden red on errors and denials. The pause banner sits outside
 * the scroll container so it is always reachable; the container itself is
 * the vertical scroller, which is what makes the sticky header, the
 * auto-pause scroll listener and the resume scroll-to-top real.
 */
export function LogFeed({
  items,
  loading,
  empty,
  selectedUid,
  freshUids,
  paused,
  bufferedCount,
  namesMap,
  feedRef,
  onSelect,
  onResume,
  onScroll,
  onFilterExclave,
}: LogFeedProps) {
  const columns = 5;

  return (
    <div className="logs-feed-wrap">
      {paused && bufferedCount > 0 ? (
        <div className="logs-paused-banner">
          <button type="button" className="logs-paused-banner__button" onClick={onResume}>
            ↑ {bufferedCount} new event{bufferedCount === 1 ? "" : "s"} · Resume
          </button>
        </div>
      ) : null}
      <div className="table-wrap logs-feed" ref={feedRef} onScroll={onScroll} aria-busy={loading}>
        <table className="data-table logs-table">
          <caption className="visually-hidden">
            Unified activity log — secret access, sudo elevations, and gateway ops, newest first
          </caption>
          <thead>
            <tr>
              <th className="log-col--time" scope="col">
                Time
              </th>
              <th className="log-col--exclave" scope="col">
                Exclave
              </th>
              <th scope="col">Activity</th>
              <th className="log-col--outcome" scope="col">
                Outcome
              </th>
              <th className="log-col--actions" scope="col">
                <span className="visually-hidden">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <TableLoading columns={columns} rows={LOG_SKELETON_ROWS} />
            ) : items.length > 0 ? (
              items.map((item) => {
                const isError = isTriageOutcome(item.outcome);
                const className = [
                  "log-row",
                  `log-row--${item.family}`,
                  isError ? "log-row--err" : null,
                  selectedUid === item.uid ? "log-row--selected" : null,
                  freshUids.has(item.uid) ? "log-row--arrive" : null,
                ]
                  .filter(Boolean)
                  .join(" ");
                const name = displayExclaveName(item, namesMap);
                return (
                  <tr
                    key={item.uid}
                    data-uid={item.uid}
                    className={className}
                    aria-current={selectedUid === item.uid ? "true" : undefined}
                    onClick={(event) => {
                      // Controls inside the row keep their own behavior.
                      if ((event.target as HTMLElement).closest("button, a, input, select")) return;
                      onSelect(item, null);
                    }}
                  >
                    <td className="log-cell--time">
                      <span className="log-time" title={item.ts}>
                        {formatLogTime(item.ts)}
                      </span>
                    </td>
                    <td className="log-cell--exclave">
                      <div className="log-exclave">
                        <IdentityCell icon="terminal" name={name} id={item.exclaveId} />
                        <button
                          type="button"
                          className="log-exclave__filter"
                          title={`Filter the feed to ${name}`}
                          aria-label={`Filter logs to ${name}`}
                          onClick={(event) => {
                            event.stopPropagation();
                            onFilterExclave(item.exclaveId);
                          }}
                        >
                          <Icon name="filter" size={12} />
                        </button>
                      </div>
                    </td>
                    <td className="log-cell--activity">
                      <span className="log-activity__line">
                        <KindBadge family={item.family} />
                        <span className="log-activity__subject" title={item.subject}>
                          {item.subject}
                        </span>
                        {item.subtitle ? (
                          <span className="log-activity__subtitle" title={item.subtitle}>
                            {item.subtitle}
                          </span>
                        ) : null}
                      </span>
                      {telemetryOf(item)}
                    </td>
                    <td className="log-cell--outcome">
                      <OutcomePill item={item} />
                    </td>
                    <td className="log-cell--actions">
                      <button
                        type="button"
                        className="log-row__inspect"
                        aria-label={`Inspect ${item.subject}`}
                        onClick={(event) => {
                          event.stopPropagation();
                          onSelect(item, event.currentTarget);
                        }}
                      >
                        <Icon name="eye" size={14} />
                      </button>
                    </td>
                  </tr>
                );
              })
            ) : (
              <tr className="logs-empty-row">
                <td colSpan={columns}>{empty}</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
