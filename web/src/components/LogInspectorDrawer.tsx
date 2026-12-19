import { type ReactNode, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { apiErrorMessage, listSudoRequests } from "../api";
import {
  formatAgeShort,
  formatByteCount,
  formatClockMs,
  formatDate,
  formatDuration,
  formatGrantExpiry,
  formatMiddleEllipsis,
  isoOf,
} from "../format";
import { Icon } from "../icons";
import { COPY_FEEDBACK_MS, PARAMS_STORED_KIB } from "../shared/limits";
import {
  isSudoRequestRecord,
  isSudoRequestsResponse,
  type SudoRequestListItem,
} from "../shared/types";
import { sudoRowSemantics, type UnifiedLogItem } from "../shared/unified-logs";
import { Button, IconButton } from "./Button";
import { KindBadge, OutcomePill } from "./LogBadges";
import { lockScroll, MetaItem, trapFocus, unlockScroll } from "./Ui";

export interface LogInspectorDrawerProps {
  item: UnifiedLogItem | null;
  open: boolean;
  /** Wide desktop: docked beside the feed; otherwise an overlay sheet. */
  docked: boolean;
  /** Resolved by the caller: the page owns the fleet list. */
  exclaveName: string;
  onClose: () => void;
  onFilterExclave: (exclaveId: string) => void;
}

/**
 * One-click copy with honest feedback: the label swaps to "Copied" only when
 * the clipboard actually accepted the write, synchronous clipboard errors are
 * caught, and the change is announced politely to screen readers. Callers key
 * the button by `value`, so a new value (new selection, new hash) remounts it
 * with fresh feedback — no reset logic lives here.
 */
function CopyButton({ value, label }: { value: string; label: string }) {
  const [status, setStatus] = useState<"idle" | "copied" | "failed">("idle");
  const timer = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timer.current !== null) window.clearTimeout(timer.current);
    };
  }, []);

  const flash = (next: "copied" | "failed") => {
    setStatus(next);
    if (timer.current !== null) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setStatus("idle"), COPY_FEEDBACK_MS);
  };

  const copy = () => {
    let write: Promise<void>;
    try {
      const clipboard = navigator.clipboard;
      if (!clipboard) {
        flash("failed");
        return;
      }
      write = clipboard.writeText(value);
    } catch {
      // Synchronous refusal (permissions policy, insecure context).
      flash("failed");
      return;
    }
    write
      .then(() => flash("copied"))
      .catch(() => {
        // Rejected write: say so rather than claim a copy that failed.
        flash("failed");
      });
  };

  const copied = status === "copied";
  return (
    <button
      type="button"
      className={copied ? "copy-button copy-button--copied" : "copy-button"}
      onClick={copy}
      aria-label={copied ? `Copied ${label}` : `Copy ${label}`}
    >
      <span aria-live="polite" aria-atomic="true">
        {status === "copied" ? (
          <>
            <Icon name="check" size={11} /> Copied
          </>
        ) : status === "failed" ? (
          "Copy failed"
        ) : (
          "Copy"
        )}
      </span>
    </button>
  );
}

/**
 * A timestamp as absolute clock time with milliseconds plus a relative age;
 * the full ISO instant (and date) rides the tooltip. The age never falls back
 * to a date, so an old event never prints the same day twice.
 */
function Timestamp({ at }: { at: string }) {
  return (
    <span title={isoOf(at) ?? at}>
      {formatClockMs(at)} · {formatAgeShort(at)}
    </span>
  );
}

/** A hash or id with its one-click copy button; long values shorten in the
 *  middle so they stay on one line (the full value rides the tooltip). */
function CopyableValue({ value, label }: { value: string; label: string }) {
  return (
    <span className="inspector-copyable">
      <span className="mono-muted" title={value}>
        {formatMiddleEllipsis(value)}
      </span>
      <CopyButton key={value} value={value} label={label} />
    </span>
  );
}

/**
 * The Decision step's subline, truthful per status: an unspent approved grant
 * counts down to its expiry; a reported approved run consumed its grant (real
 * rows keep grantExpiresAt after the report, so the expiry alone would
 * mislead); denied never issued a grant, revoked and expired had one. Pending
 * and grant-less approved rows claim nothing.
 */
function decisionSubline(row: SudoRequestListItem): ReactNode {
  const semantics = sudoRowSemantics(row);
  switch (row.status) {
    case "approved":
      if (row.grantExpiresAt === null) return null;
      return semantics.reported ? (
        "grant consumed"
      ) : (
        <span title={`Grant expires: ${row.grantExpiresAt}`}>
          grant exp. {formatGrantExpiry(row.grantExpiresAt)}
        </span>
      );
    case "denied":
      return "no grant issued";
    case "revoked":
      return "grant revoked";
    case "expired":
      return "grant expired";
    case "pending":
      return null;
  }
}

/**
 * The sudo lifecycle as a visual stepper: Requested → Decision → Reported.
 * Tones are semantic — approved green, denied/revoked red, pending amber,
 * expired muted — and a terminal request that never reports reads neutral,
 * not as an amber wait. Every tone and label derives from `sudoRowSemantics`,
 * so the stepper cannot drift from the outcome pill. Each step states only
 * what the row actually carries.
 */
function LifecycleStepper({ row }: { row: SudoRequestListItem }) {
  const semantics = sudoRowSemantics(row);
  const decisionTone = !semantics.decided
    ? "wait"
    : row.status === "approved"
      ? "done"
      : row.status === "denied" || row.status === "revoked"
        ? "err"
        : "muted";
  const reportTone = semantics.reported ? "done" : semantics.terminal ? "muted" : "wait";
  return (
    <ol className="lifecycle">
      <li className="lifecycle__step lifecycle__step--done">
        <span className="lifecycle__dot" />
        <span className="lifecycle__label">Requested</span>
        <span className="lifecycle__time">
          <Timestamp at={row.createdAt} />
        </span>
      </li>
      <li className={`lifecycle__step lifecycle__step--${decisionTone}`}>
        <span className="lifecycle__dot" />
        <span className="lifecycle__label">
          {semantics.decided ? `Decision: ${row.status}` : "Decision pending"}
        </span>
        <span className="lifecycle__time">{decisionSubline(row)}</span>
      </li>
      <li className={`lifecycle__step lifecycle__step--${reportTone}`}>
        <span className="lifecycle__dot" />
        <span className="lifecycle__label">{semantics.reported ? "Reported" : "Not reported"}</span>
        <span className="lifecycle__time">
          {semantics.reported && row.reportedAt !== null ? (
            <>
              <Timestamp at={row.reportedAt} /> · {formatDuration(row.durationMs)}
            </>
          ) : semantics.terminal ? (
            "no report expected"
          ) : (
            "awaiting report"
          )}
        </span>
      </li>
    </ol>
  );
}

/**
 * The sudo inspector: the live list row renders everything immediately; only
 * the full argv is fetched on demand (F63 — list rows carry just a bounded
 * preview), keyed to the stable request id so a same-id retry keeps the loaded
 * args while the refresh is in flight and a new selection can never show the
 * previous request's argv (the page also keys the drawer by uid). The fetch
 * keys on the stable id, so unrelated live feed updates never refetch. No
 * fetch happens when the row carries no args.
 */
function SudoInspector({ item, exclaveName }: { item: UnifiedLogItem; exclaveName: string }) {
  const row = item.sudo;
  const rowId = row?.id ?? null;
  const argsCount = row?.argsCount ?? 0;
  // The fetched argv, keyed to the request id it belongs to: a same-id retry
  // keeps it visible while the refresh is in flight; any other id reads as
  // not-fetched, so a previous request's argv can never leak through.
  const [fetchedArgs, setFetchedArgs] = useState<{ id: string; args: string[] } | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  // Re-runs the current effect's fetch (the Retry button); null when there
  // is nothing to fetch. It shares the effect's cancellation flag, so a late
  // retry response can never land under a newer selection.
  const retryRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    if (rowId === null) return;
    // A new selection retires the previous row's error/loading state; the
    // fetched args are keyed by id, so they cannot leak across rows either.
    setLoadError(null);
    setLoading(false);
    // No argv to fetch when the row carries none; the list row already
    // carries every other field the inspector shows.
    if (argsCount === 0) {
      retryRef.current = null;
      return;
    }
    let cancelled = false;
    const fetchArgs = () => {
      setLoadError(null);
      setLoading(true);
      listSudoRequests({ requestId: rowId, limit: 1 })
        .then((reply) => {
          if (cancelled) return;
          if (!isSudoRequestsResponse(reply)) {
            setLoadError("The sudo request detail came back malformed.");
            return;
          }
          const [full] = reply.requests;
          if (full === undefined || !isSudoRequestRecord(full)) {
            setLoadError("The sudo request detail came back malformed.");
            return;
          }
          setFetchedArgs({ id: full.id, args: full.args });
        })
        .catch((detailError: unknown) => {
          if (!cancelled) {
            setLoadError(apiErrorMessage(detailError, "The sudo request detail is unavailable."));
          }
        })
        .finally(() => {
          if (!cancelled) setLoading(false);
        });
    };
    retryRef.current = fetchArgs;
    fetchArgs();
    return () => {
      cancelled = true;
      retryRef.current = null;
    };
  }, [rowId, argsCount]);

  if (!row) return null;
  const args = fetchedArgs?.id === rowId ? fetchedArgs.args : null;
  const argsUnavailable = row.argsCount > 0 && args === null;

  return (
    <>
      <div className="inspector__head">
        <KindBadge family={item.family} />
        <span className="inspector__subject">{row.command}</span>
        <OutcomePill item={item} />
      </div>
      {sudoRowSemantics(row).reportSummary !== null ? (
        <p className="inspector__subline">
          {sudoRowSemantics(row).reportSummary} · {formatDuration(row.durationMs)}
          {row.stdoutBytes !== null || row.stderrBytes !== null
            ? ` · out ${formatByteCount(row.stdoutBytes)} / err ${formatByteCount(row.stderrBytes)}`
            : ""}
        </p>
      ) : null}

      <section className="inspector__section" aria-label="Lifecycle">
        <h3 className="inspector__heading">Lifecycle</h3>
        <LifecycleStepper row={row} />
      </section>

      <section className="inspector__section" aria-label="Outcome">
        <h3 className="inspector__heading">Outcome</h3>
        <div className="detail-meta">
          <MetaItem label="Exit code">
            {row.exitCode !== null ? String(row.exitCode) : "—"}
          </MetaItem>
          <MetaItem label="Signal">{row.signal ?? "—"}</MetaItem>
          <MetaItem label="Duration">{formatDuration(row.durationMs)}</MetaItem>
          <MetaItem label="Stdout / Stderr">
            {row.stdoutBytes === null && row.stderrBytes === null
              ? "—"
              : `${formatByteCount(row.stdoutBytes)} / ${formatByteCount(row.stderrBytes)}`}
          </MetaItem>
          <MetaItem label="Truncated">
            {row.reportedAt !== null ? (row.truncated ? "Yes" : "No") : "—"}
          </MetaItem>
          <MetaItem label="Output SHA-256">
            {row.outputSha256 !== null ? (
              <CopyableValue value={row.outputSha256} label="output SHA-256" />
            ) : (
              "—"
            )}
          </MetaItem>
          <MetaItem label="Created">
            <Timestamp at={row.createdAt} />
          </MetaItem>
          <MetaItem label="Reported">
            {row.reportedAt !== null ? <Timestamp at={row.reportedAt} /> : "—"}
          </MetaItem>
        </div>
        <p className="inspector__footnote">
          Command stdout/stderr is never stored by the gateway; only byte counts and SHA-256 digests
          are recorded.
        </p>
      </section>

      <section className="inspector__section" aria-label="Execution">
        <h3 className="inspector__heading">Execution</h3>
        <div className="detail-meta">
          <MetaItem label="Command">{row.command}</MetaItem>
          <MetaItem label="Exec path">
            <span className="mono-muted">{row.execPath}</span>
          </MetaItem>
          <MetaItem label="Arguments">
            {args !== null ? (
              args.length === 0 ? (
                "None"
              ) : (
                // Individual tokens as chips, never HTML: an arg is
                // exclave-supplied text, and chips keep args containing
                // spaces visibly separate.
                <span className="inspector__args">
                  {args.map((arg, index) => (
                    // biome-ignore lint/suspicious/noArrayIndexKey: args are positional tokens; the same flag may repeat
                    <code className="arg-chip" key={index}>
                      {arg}
                    </code>
                  ))}
                </span>
              )
            ) : row.argsCount === 0 ? (
              "None"
            ) : (
              <span className="mono-muted">
                {row.argsPreview}
                {loading ? " … (loading full argv…)" : " …"}
              </span>
            )}
          </MetaItem>
          <MetaItem label="Working directory">
            <span className="mono-muted">{row.cwd}</span>
          </MetaItem>
          <div className="detail-meta__item" role="note">
            <span className="detail-meta__label">Reason</span>
            <span className="detail-meta__value">
              {row.reason}
              <span className="mono-muted"> (exclave-supplied)</span>
            </span>
          </div>
        </div>
        {loadError ? (
          <div className="inspector__error">
            <p className="inspector__notice">{loadError}</p>
            {argsUnavailable ? (
              <Button
                variant="quiet"
                size="small"
                icon="refresh"
                onClick={() => retryRef.current?.()}
              >
                Retry
              </Button>
            ) : null}
          </div>
        ) : null}
      </section>

      <section className="inspector__section" aria-label="Identity and integrity">
        <h3 className="inspector__heading">Identity &amp; integrity</h3>
        <div className="detail-meta">
          <MetaItem label="Request ID">
            <CopyableValue value={row.id} label="request ID" />
          </MetaItem>
          <MetaItem label="Exclave">
            {exclaveName}
            <span className="mono-muted"> ({row.exclaveId})</span>
          </MetaItem>
          <MetaItem label="Session ID">
            {row.sessionId ? <CopyableValue value={row.sessionId} label="session ID" /> : "—"}
          </MetaItem>
          <MetaItem label="Host ID">
            <span className="mono-muted">{row.hostId}</span>
          </MetaItem>
          <MetaItem label="Caller UID">{String(row.callerUid)}</MetaItem>
          <MetaItem label="Profile">{row.profile ?? "—"}</MetaItem>
          <MetaItem label="Timeout">{`${row.timeoutMs} ms`}</MetaItem>
          <MetaItem label="Binary SHA-256">
            <CopyableValue value={row.binarySha256} label="binary SHA-256" />
          </MetaItem>
          <MetaItem label="Grant JTI">
            {row.jti ? <CopyableValue value={row.jti} label="grant JTI" /> : "—"}
          </MetaItem>
          <MetaItem label="Grant expires">
            {row.grantExpiresAt !== null ? (
              // A countdown, never an age: formatRelative reads a future
              // instant as "just now", which would claim a live grant lapsed.
              <span title={isoOf(row.grantExpiresAt) ?? row.grantExpiresAt}>
                {formatDate(row.grantExpiresAt)} ({formatGrantExpiry(row.grantExpiresAt)})
              </span>
            ) : (
              "—"
            )}
          </MetaItem>
        </div>
      </section>
    </>
  );
}

/**
 * The op inspector: what the exclave asked the gateway, with the stored
 * params as syntax-formatted JSON. `params` is stored text and a clipped
 * payload may not parse, so a parse failure keeps the raw text — and the
 * truncation callout says when the gateway cut it.
 */
function OpInspector({ item, exclaveName }: { item: UnifiedLogItem; exclaveName: string }) {
  const entry = item.op;
  if (!entry) return null;

  let paramsBody = entry.params ?? "";
  let paramsPretty = false;
  if (entry.params) {
    try {
      paramsBody = JSON.stringify(JSON.parse(entry.params), null, 2) ?? entry.params;
      paramsPretty = true;
    } catch {
      // Stored text, not re-parsed: a clipped payload may not be valid JSON.
    }
  }

  return (
    <>
      <div className="inspector__head">
        <KindBadge family={item.family} />
        <span className="inspector__subject">{item.subject}</span>
        <OutcomePill item={item} />
      </div>

      <section className="inspector__section" aria-label="Request">
        <h3 className="inspector__heading">Request</h3>
        <div className="detail-meta">
          <MetaItem label="Method">
            <span className="mono-muted">{entry.method ?? "—"}</span>
          </MetaItem>
          <MetaItem label="Op ID">{entry.opId !== null ? `#${entry.opId}` : "—"}</MetaItem>
          <MetaItem label="Log row">#{entry.id}</MetaItem>
          <MetaItem label="Time">
            <Timestamp at={entry.ts} />
          </MetaItem>
          <MetaItem label="Duration">{formatDuration(entry.durationMs)}</MetaItem>
          <MetaItem label="Status">{entry.status}</MetaItem>
          <MetaItem label="Error code">{entry.errorCode ?? "—"}</MetaItem>
          <MetaItem label="Exclave">
            {exclaveName}
            <span className="mono-muted"> ({entry.exclaveId})</span>
          </MetaItem>
          <MetaItem label="Session ID">
            {entry.sessionId ? <CopyableValue value={entry.sessionId} label="session ID" /> : "—"}
          </MetaItem>
          <MetaItem label="Source ID">{entry.sourceId ?? "—"}</MetaItem>
        </div>
      </section>

      <section className="inspector__section" aria-label="Params">
        <h3 className="inspector__heading">Params</h3>
        {entry.params ? (
          <>
            <div className="inspector__params-head">
              <span className="mono-muted">{paramsPretty ? "JSON" : "raw stored text"}</span>
              <CopyButton key={entry.params} value={entry.params} label="params" />
            </div>
            <pre className="inspector__params">{paramsBody}</pre>
            {entry.paramsTruncated ? (
              <p className="inspector__notice">
                The gateway cut this payload to {PARAMS_STORED_KIB} KiB; only its head is stored.
              </p>
            ) : null}
          </>
        ) : (
          <p className="mono-muted">No params were stored for this op.</p>
        )}
      </section>
    </>
  );
}

/**
 * The slide-over inspector for one feed row. On wide desktops (≥1440px) it
 * docks beside the stream (`<aside>`, complementary by semantics); below
 * that it is a real modal overlay — focus trap, inert background, body
 * scroll lock — because it covers the feed. The page owns Escape and the
 * focus return; the drawer keys its body by the item uid so a new selection
 * never inherits the previous request's state.
 */
export function LogInspectorDrawer({
  item,
  open,
  docked,
  exclaveName,
  onClose,
  onFilterExclave,
}: LogInspectorDrawerProps) {
  const asideRef = useRef<HTMLElement | null>(null);
  const closeRef = useRef<HTMLButtonElement | null>(null);
  const overlay = open && !docked;

  // Overlay mode is a real modal: focus moves inside, Tab is trapped (the
  // shared trap from Ui.tsx), the background is inert and the body scroll
  // locks. The page returns focus to the triggering row on close. Every body
  // child except the overlay portal is hidden from assistive tech — in the
  // app that is #root; in a harness it is whatever was rendered before.
  useEffect(() => {
    if (!overlay) return;
    // Save the previous states so the cleanup restores them exactly instead
    // of clobbering attributes another surface may have set.
    const hidden: Array<{
      element: HTMLElement;
      ariaHidden: string | null;
      inert: boolean;
    }> = [];
    for (const child of Array.from(document.body.children)) {
      if (child instanceof HTMLElement && !child.contains(asideRef.current)) {
        const element = child as HTMLElement & { inert?: boolean };
        hidden.push({
          element,
          ariaHidden: element.getAttribute("aria-hidden"),
          inert: element.inert ?? false,
        });
        element.setAttribute("aria-hidden", "true");
        element.inert = true;
      }
    }
    lockScroll();
    const timer = window.setTimeout(() => closeRef.current?.focus(), 0);

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Tab") return;
      trapFocus(event, asideRef.current);
    };
    window.addEventListener("keydown", onKeyDown);

    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("keydown", onKeyDown);
      for (const { element, ariaHidden, inert } of hidden) {
        if (ariaHidden === null) element.removeAttribute("aria-hidden");
        else element.setAttribute("aria-hidden", ariaHidden);
        (element as HTMLElement & { inert?: boolean }).inert = inert;
      }
      unlockScroll();
    };
  }, [overlay]);

  if (!open || !item) return null;

  const body = (
    <>
      {item.kind === "sudo" ? (
        <SudoInspector item={item} exclaveName={exclaveName} />
      ) : (
        <OpInspector item={item} exclaveName={exclaveName} />
      )}
      <div className="inspector__actions">
        <Button
          variant="ghost"
          size="small"
          icon="filter"
          onClick={() => onFilterExclave(item.exclaveId)}
        >
          Filter to this exclave
        </Button>
      </div>
    </>
  );

  const head = (
    <div className="inspector__top">
      <span className="inspector__eyebrow">Inspector</span>
      <IconButton ref={closeRef} icon="x" label="Close inspector" onClick={onClose} />
    </div>
  );

  if (docked) {
    // <aside> carries the complementary role implicitly.
    return (
      <aside className="log-inspector log-inspector--docked" aria-label="Event inspector">
        {head}
        <div className="inspector__body">{body}</div>
      </aside>
    );
  }

  return createPortal(
    <div className="inspector-overlay">
      <button
        type="button"
        className="inspector-overlay__backdrop"
        aria-label="Dismiss inspector"
        tabIndex={-1}
        onClick={onClose}
      />
      <aside
        ref={asideRef}
        className="log-inspector log-inspector--overlay"
        role="dialog"
        aria-modal="true"
        aria-label="Event inspector"
      >
        {head}
        <div className="inspector__body">{body}</div>
      </aside>
    </div>,
    document.body,
  );
}
