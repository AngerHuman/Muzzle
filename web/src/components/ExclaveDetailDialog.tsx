import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, listExclaveSessions } from "../api";
import { formatBytes, formatDate, formatRelative, tokenSuffix } from "../format";
import { Icon } from "../icons";
import {
  deriveExclavePresence,
  type ExclaveRecord,
  type ExclaveSession,
  getTargetLabel,
} from "../shared/types";
import { DialogShell } from "./Ui";

interface Props {
  /** The live record; the page refreshes it from admin events while open. */
  exclave: ExclaveRecord | null;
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
  onClose,
  onDownload,
  downloading,
  onDelete,
}: Props) {
  const exclaveId = exclave?.id ?? null;
  const [sessions, setSessions] = useState<ExclaveSession[] | null>(null);
  const [sessionsError, setSessionsError] = useState<string | null>(null);
  // Guards against a slow response for a previously opened exclave landing
  // after the dialog has switched to another one (or closed).
  const sessionsSeq = useRef(0);

  const loadSessions = useCallback(async (id: string) => {
    const seq = ++sessionsSeq.current;
    setSessions(null);
    setSessionsError(null);
    try {
      const rows = await listExclaveSessions(id);
      if (seq !== sessionsSeq.current) return;
      setSessions(rows);
    } catch (error) {
      if (seq !== sessionsSeq.current) return;
      setSessionsError(
        error instanceof ApiError ? error.message : "The session history is unavailable.",
      );
    }
  }, []);

  useEffect(() => {
    if (exclaveId) void loadSessions(exclaveId);
  }, [exclaveId, loadSessions]);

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
          <div className="detail-sessions__empty">Loading sessions…</div>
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
                    ) : exclave.connected ? (
                      <span className="status-pill status-pill--active">
                        <span className="status-dot status-dot--pulse" />
                        live
                      </span>
                    ) : (
                      // The history is a REST snapshot (see loadSessions); when
                      // the live exclave is already offline, a green "live"
                      // would contradict the presence pill above.
                      <span
                        className="status-pill status-pill--offline"
                        title="Session history is loaded when the dialog opens; reconnect events refresh it only after reopening."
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
