import { useCallback, useEffect, useState } from "react";
import { formatBytes, formatDate, formatRelative, tokenSuffix } from "../format";
import { Icon } from "../icons";
import {
  type AdminEvent,
  deriveExclavePresence,
  type ExclaveRecord,
  type ExclaveSession,
  getTargetLabel,
  isExclaveRecord,
  isExclaveSession,
} from "../shared/types";
import { DialogShell } from "./Ui";

interface Props {
  /** The live record; the page refreshes it from admin events while open. */
  exclave: ExclaveRecord | null;
  /** True while the page view is backed by a current hub snapshot. */
  live: boolean;
  /** Sends a request frame over the page's hub socket; false when down. */
  request: (payload: unknown) => boolean;
  /** Receives hub events relevant to session history. */
  subscribe: (listener: (event: AdminEvent) => void) => () => void;
  onClose: () => void;
  onDownload: (exclave: ExclaveRecord) => void;
  downloading: boolean;
  onDelete: (exclave: ExclaveRecord) => void;
}

const PRESENCE_LABELS: Record<string, string> = {
  connected: "Connected",
  offline: "Offline",
  revoked: "Revoked",
};

/** Same page size as the REST endpoint and the hub answer. */
const SESSION_CAP = 100;

function upsertSession(
  current: ExclaveSession[] | null,
  session: ExclaveSession,
): ExclaveSession[] {
  const rest = (current ?? []).filter((item) => item.id !== session.id);
  return [session, ...rest]
    .sort((a, b) => Date.parse(b.connectedAt) - Date.parse(a.connectedAt))
    .slice(0, SESSION_CAP);
}

function MetaItem({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="detail-meta__item">
      <span className="detail-meta__label">{label}</span>
      <span className="detail-meta__value">{children}</span>
    </div>
  );
}

export function ExclaveDetailDialog({
  exclave,
  live,
  request,
  subscribe,
  onClose,
  onDownload,
  downloading,
  onDelete,
}: Props) {
  const exclaveId = exclave?.id ?? null;
  const [sessions, setSessions] = useState<ExclaveSession[] | null>(null);
  const [sessionsError, setSessionsError] = useState<string | null>(null);

  // Fresh read per exclave: the history of a previous dialog must not flash
  // inside this one while the reply is in flight. The reset is keyed by
  // exclaveId on purpose even though the body does not read it.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset-on-key-change is the whole point
  useEffect(() => {
    setSessions(null);
    setSessionsError(null);
  }, [exclaveId]);

  // `live` in the dependency list is the reconnect hook: after the feed
  // returns, the dialog re-asks instead of showing pre-outage history.
  useEffect(() => {
    if (!exclaveId || !live) return;
    // A frame that never left is not a pending request: say so instead of
    // showing "Loading…" forever (the feed returning re-runs this effect).
    if (!request({ type: "sessions.get", exclaveId })) {
      setSessionsError("The live feed was not ready; sessions reload when it returns.");
      return;
    }
    setSessionsError(null);
  }, [exclaveId, live, request]);

  const handleEvent = useCallback(
    (event: AdminEvent): void => {
      if (!exclaveId) return;

      if (event.type === "sessions.snapshot") {
        // Replies are matched by id, not by arrival order: a response for
        // the previously opened exclave cannot leak into this dialog.
        if (event.exclaveId !== exclaveId) return;
        if (!Array.isArray(event.sessions)) {
          // Garbage, but it is this dialog's answer: surface it instead of
          // letting the `.filter` below throw into the socket handler and
          // strand "Loading sessions…".
          console.warn("admin events: sessions.snapshot without sessions array", event);
          setSessionsError("The session history came back malformed.");
          return;
        }
        const rows = event.sessions.filter(isExclaveSession);
        if (event.sessions.length > 0 && rows.length === 0) {
          // A protocol anomaly is not "no sessions recorded".
          setSessionsError("The session history came back malformed.");
          return;
        }
        setSessions(rows.slice(0, SESSION_CAP));
        setSessionsError(null);
        return;
      }

      if (event.type === "exclave.connected" || event.type === "exclave.disconnected") {
        if (!isExclaveRecord(event.exclave) || event.exclave.id !== exclaveId) return;
        if (!isExclaveSession(event.session)) return;
        setSessions((current) => upsertSession(current, event.session));
        setSessionsError(null);
        return;
      }

      if (event.type === "admin.error") {
        if (event.for !== "sessions.get") return;
        // An echoed id must match this exclave; an error without one (e.g.
        // the rate window refusing before any lookup) cannot be attributed
        // to a different dialog — dropping it would strand "Loading…".
        if (event.exclaveId && event.exclaveId !== exclaveId) return;
        setSessionsError(event.message);
      }
    },
    [exclaveId],
  );

  useEffect(() => subscribe(handleEvent), [subscribe, handleEvent]);

  if (!exclave) return null;

  const presence = deriveExclavePresence(exclave);
  const conflicts = exclave.conflictCount ?? 0;

  return (
    <DialogShell
      open
      eyebrow="Exclave"
      title={exclave.name}
      titleId="exclave-detail-title"
      onClose={onClose}
      compact
      actions={
        <div className="dialog__actions dialog__actions--split">
          <span className="detail-dialog__id mono-muted">{exclave.id}</span>
          <span className="dialog__actions">
            <button
              className="button button--ghost"
              type="button"
              onClick={() => onDownload(exclave)}
              disabled={downloading || exclave.status === "revoked"}
            >
              {downloading ? (
                <span className="spinner spinner--tiny" />
              ) : (
                <Icon name="download" size={15} />
              )}
              Download
            </button>
            <button
              className="button button--danger"
              type="button"
              onClick={() => onDelete(exclave)}
            >
              <Icon name="trash" size={15} />
              Delete
            </button>
          </span>
        </div>
      }
    >
      <div className="detail-presence">
        <span className={`status-pill status-pill--${presence}`}>
          <span className={`status-dot${presence === "connected" ? " status-dot--pulse" : ""}`} />
          {PRESENCE_LABELS[presence]}
        </span>
        <span className="detail-presence__seen">
          {exclave.lastSeenAt
            ? `Last seen ${formatRelative(exclave.lastSeenAt)}`
            : "Never connected"}
        </span>
      </div>

      <div className="detail-meta">
        <MetaItem label="Target">
          {getTargetLabel(exclave.target)}
          <span className="mono-muted"> ({exclave.target})</span>
        </MetaItem>
        <MetaItem label="Server">
          <span className="mono-muted">{exclave.baseUrl.replace(/^https?:\/\//, "")}</span>
        </MetaItem>
        <MetaItem label="Token">
          <span className="token-badge">
            <Icon name="lock" size={12} />
            {tokenSuffix(exclave.token)}
          </span>
        </MetaItem>
        <MetaItem label="Created">
          <span title={new Date(exclave.createdAt).toISOString()}>
            {formatDate(exclave.createdAt)} · {formatRelative(exclave.createdAt)}
          </span>
        </MetaItem>
        <MetaItem label="Downloads">
          {exclave.downloads} · {formatBytes(exclave.sizeBytes)}
        </MetaItem>
        <MetaItem label="Active sessions">{exclave.activeSessions ?? 0}</MetaItem>
      </div>

      {conflicts > 0 ? (
        <div className="detail-conflict" role="status">
          <Icon name="alert" size={15} />
          <span>
            {conflicts} connection {conflicts === 1 ? "conflict" : "conflicts"} rejected
            {exclave.lastConflictAt ? ` · last ${formatRelative(exclave.lastConflictAt)}` : ""}
          </span>
        </div>
      ) : null}

      <div className="detail-sessions">
        <div className="detail-sessions__head">Session history</div>
        {sessionsError ? (
          <div className="detail-sessions__empty">{sessionsError}</div>
        ) : !sessions ? (
          <div className="detail-sessions__empty">
            {live ? "Loading sessions…" : "Live session history unavailable — reconnecting…"}
          </div>
        ) : sessions.length === 0 ? (
          <div className="detail-sessions__empty">No sessions recorded yet.</div>
        ) : (
          <table className="data-table detail-sessions__table">
            <thead>
              <tr>
                <th>Connected</th>
                <th>Last heartbeat</th>
                <th>Remote</th>
                <th>Ended</th>
              </tr>
            </thead>
            <tbody>
              {sessions.slice(0, 10).map((session) => (
                <tr key={session.id}>
                  <td>
                    <span title={session.connectedAt}>{formatRelative(session.connectedAt)}</span>
                  </td>
                  <td>
                    <span title={session.lastHeartbeatAt}>
                      {formatRelative(session.lastHeartbeatAt)}
                    </span>
                  </td>
                  <td>
                    <span className="mono-muted">{session.remoteAddr ?? "—"}</span>
                  </td>
                  <td>
                    {session.disconnectedAt ? (
                      <span title={session.disconnectedAt}>{session.closeReason ?? "closed"}</span>
                    ) : live ? (
                      <span className="status-pill status-pill--active">
                        <span className="status-dot status-dot--pulse" />
                        live
                      </span>
                    ) : (
                      // The hub feed dropped: open rows are shown as of the
                      // last read, and a green "live" would contradict the
                      // presence pill above.
                      <span
                        className="status-pill status-pill--offline"
                        title="The live feed dropped; this row reflects the last read before it."
                      >
                        stale
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </DialogShell>
  );
}
