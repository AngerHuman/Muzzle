import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiErrorMessage, listBrowserSessions } from "../api";
import { BrowserLiveModal } from "../components/BrowserLiveModal";
import { Button } from "../components/Button";
import { type Column, DataTable } from "../components/DataTable";
import { Panel, PanelHead } from "../components/Panel";
import type { Notify } from "../components/Toast";
import { EmptyState, InlineError, PageHeader } from "../components/Ui";
import { useAdminLive } from "../shared/admin-live";
import {
  type BrowserSessionProjection,
  type BrowserTakeoverProjection,
  isBrowserTakeoverUpdatedPayload,
  TAKEOVER_STATUS_LABELS,
} from "../shared/types";

/** The session id as shown in the table: the minted prefix plus a short head. */
function shortSessionId(sessionId: string): string {
  return sessionId.length > 16 ? `${sessionId.slice(0, 16)}…` : sessionId;
}

/** The takeover pill tone per status (the shared status-pill vocabulary). */
function takeoverTone(status: BrowserTakeoverProjection["status"]): string {
  if (status === "active") return "active";
  if (status === "requested") return "warn";
  return "offline";
}

/** The takeover cell: the state pill plus the metadata the operator needs. */
/** An ISO timestamp rendered like the page's other timestamp columns. */
function formatTimestamp(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

function TakeoverCell({ takeover }: { takeover: BrowserTakeoverProjection }) {
  const details: string[] = [];
  if (takeover.status === "requested") {
    details.push("Waiting for an operator claim");
    if (takeover.reason !== null) details.push(`Reason: ${takeover.reason}`);
    if (takeover.expiresAt !== null)
      details.push(`Claim by ${formatTimestamp(takeover.expiresAt)}`);
  } else if (takeover.status === "active") {
    if (takeover.claimedBy !== null) details.push(`Controlled by ${takeover.claimedBy}`);
    if (takeover.expiresAt !== null)
      details.push(`Lease until ${formatTimestamp(takeover.expiresAt)}`);
  }
  if (takeover.viewerCount !== undefined && takeover.viewerCount > 0) {
    details.push(`${takeover.viewerCount} watching`);
  }
  return (
    <span className="browser-session__takeover">
      <span className={`status-pill status-pill--${takeoverTone(takeover.status)}`}>
        <span className="status-dot" />
        {TAKEOVER_STATUS_LABELS[takeover.status]}
      </span>
      {details.length > 0 ? (
        <span className="browser-session__takeover-detail">{details.join(" · ")}</span>
      ) : null}
    </span>
  );
}

/**
 * The browser sessions page (HITP Phase 1 PR 5): every live browser session
 * with its safe admin projection — hostname only, never a full URL — and the
 * takeover state, with the action that opens the operator live view
 * (BrowserLiveModal). The list is read over REST and kept current by the admin
 * socket's `browser.takeover.updated` events (payload-validated by the
 * consumer; unknown events are ignored).
 *
 * Honesty rules, same as the other list pages: a failed first read replaces
 * the table with the error; a failed refresh keeps the last read under a
 * stale banner; a malformed reply is its own kind of wrong (MalformedReply),
 * never an empty list. Reads merge under a monotonic sequence so a slow
 * earlier read never paints over a newer one.
 */
export function BrowserPage({ notify }: { notify: Notify }) {
  const live = useAdminLive();
  /** The rows; null until any read arrived (drives the skeleton). */
  const [sessions, setSessions] = useState<BrowserSessionProjection[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  /** The session whose live view is open, when any. */
  const [liveSessionId, setLiveSessionId] = useState<string | null>(null);
  /** Monotonic read sequence: only the newest read may paint. */
  const loadSeq = useRef(0);
  /** True once the first read settled; a later snapshot means reconnect. */
  const loadedOnce = useRef(false);

  const load = useCallback(async (): Promise<void> => {
    const seq = ++loadSeq.current;
    setLoading(true);
    try {
      const rows = await listBrowserSessions();
      if (seq !== loadSeq.current) return;
      setSessions(rows);
      setError(null);
      loadedOnce.current = true;
    } catch (cause) {
      if (seq !== loadSeq.current) return;
      setError(apiErrorMessage(cause, "The browser sessions could not be loaded."));
    } finally {
      if (seq === loadSeq.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    return () => {
      // Retire any in-flight read: a late answer must not paint after unmount.
      loadSeq.current += 1;
    };
  }, [load]);

  // Live updates: a takeover transition patches its row in place (the
  // viewerCount stays whatever the last read carried — it is re-read on the
  // next refresh); a snapshot after the first read means the socket
  // reconnected, so reconcile with a fresh read.
  useEffect(() => {
    return live.subscribe((event) => {
      if (event.type === "snapshot") {
        if (loadedOnce.current) void load();
        return;
      }
      if (event.type !== "browser.takeover.updated") return;
      const payload = event.takeover;
      if (!isBrowserTakeoverUpdatedPayload(payload)) return;
      setSessions((current) =>
        current === null
          ? current
          : current.map((row) =>
              row.sessionId === payload.sessionId
                ? {
                    ...row,
                    takeover: {
                      ...row.takeover,
                      status: payload.status,
                      operationId: payload.operationId,
                      reason: payload.reason,
                      claimedBy: payload.claimedBy,
                      expiresAt: payload.expiresAt,
                    },
                  }
                : row,
            ),
      );
    });
  }, [live.subscribe, load]);

  const columns = useMemo<Column<BrowserSessionProjection>[]>(
    () => [
      {
        key: "session",
        header: "Session",
        render: (session) => (
          <span title={session.sessionId}>{shortSessionId(session.sessionId)}</span>
        ),
      },
      {
        key: "exclave",
        header: "Exclave",
        render: (session) => session.exclaveId,
      },
      {
        key: "host",
        header: "Host",
        render: (session) => session.urlHost ?? "—",
      },
      {
        key: "status",
        header: "Status",
        render: (session) => (
          <span
            className={`status-pill status-pill--${session.status === "active" ? "ok" : "offline"}`}
          >
            <span className="status-dot" />
            {session.status}
          </span>
        ),
      },
      {
        key: "created",
        header: "Created",
        render: (session) => formatTimestamp(session.createdAt),
      },
      {
        key: "grant",
        header: "Grant expires",
        render: (session) => formatTimestamp(session.grantExpiresAt),
      },
      {
        key: "takeover",
        header: "Takeover",
        render: (session) => <TakeoverCell takeover={session.takeover} />,
      },
      {
        key: "live",
        header: "Live view",
        render: (session) => (
          <Button
            variant="quiet"
            size="small"
            icon="eye"
            aria-label={`Open live view of session ${session.sessionId}`}
            onClick={() => setLiveSessionId(session.sessionId)}
          >
            Open
          </Button>
        ),
      },
    ],
    [],
  );

  const liveSession = useMemo(
    () => (sessions ?? []).find((session) => session.sessionId === liveSessionId) ?? null,
    [sessions, liveSessionId],
  );

  const showSkeleton = sessions === null;
  const empty = (
    <EmptyState
      icon="globe"
      title="No active browser sessions"
      description="When an exclave opens a browser session (browser.open), it appears here with its live operator view."
    />
  );

  return (
    <div className="page">
      <PageHeader
        eyebrow="Human in the loop"
        title="Browser"
        description="Live browser sessions and their operator takeover state — watch a session, or take exclusive control when an agent requests it."
        actions={
          <Button
            variant="quiet"
            size="small"
            icon="refresh"
            onClick={() => void load()}
            disabled={loading}
            title="Re-read the browser sessions"
          >
            Refresh
          </Button>
        }
      />

      <Panel>
        <PanelHead
          title="Browser sessions"
          count={sessions === null ? "—" : String(sessions.length)}
          toolbar
        />

        {error !== null && sessions === null ? (
          <InlineError message={error} onRetry={() => void load()} />
        ) : (
          <>
            {error !== null ? (
              <InlineError message={error} onRetry={() => void load()} stale />
            ) : null}
            <DataTable
              columns={columns}
              rows={sessions ?? []}
              rowKey={(session) => session.sessionId}
              loading={showSkeleton}
              empty={error === null ? empty : null}
            />
          </>
        )}
      </Panel>

      {liveSession !== null ? (
        <BrowserLiveModal
          key={liveSession.sessionId}
          session={liveSession}
          onClose={() => {
            setLiveSessionId(null);
            // The takeover state may have moved while the modal was open;
            // re-read so the row cannot show a stale lease.
            void load();
          }}
          notify={notify}
        />
      ) : null}
    </div>
  );
}
