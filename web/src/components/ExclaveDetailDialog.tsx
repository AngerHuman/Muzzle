import { useCallback, useEffect, useRef, useState } from "react";
import { apiErrorMessage, listExclaveSessions } from "../api";
import { formatBytes, formatDate, formatRelative, isoOf, tokenSuffix } from "../format";
import { Icon } from "../icons";
import { useAdminLive } from "../shared/admin-live";
import {
  type AdminEvent,
  deriveExclavePresence,
  deriveUpdateView,
  type ExclaveRecord,
  type ExclaveSession,
  getTargetLabel,
  isExclaveRecord,
  isExclaveSession,
} from "../shared/types";
import { Button } from "./Button";
import { SudoGateSection } from "./SudoGateSection";
import { DialogShell } from "./Ui";
import { UpdateBadge } from "./UpdateBadge";

interface Props {
  /** The live record; the page keeps it current from the shared hub state. */
  exclave: ExclaveRecord | null;
  /** True while the page view is backed by a current hub snapshot. */
  live: boolean;
  onClose: () => void;
  onDownload: (exclave: ExclaveRecord) => void;
  downloading: boolean;
  onDelete: (exclave: ExclaveRecord) => void;
  /** Surface for the self-update actions; the page owns the toast. */
  onUpdate: (exclave: ExclaveRecord) => Promise<void>;
  onRollback: (exclave: ExclaveRecord) => Promise<void>;
  /** True while that exclave's rebuild is running. */
  updating: boolean;
}

const PRESENCE_LABELS: Record<string, string> = {
  connected: "Connected",
  offline: "Offline",
  revoked: "Revoked",
};

/** Same page size as the REST endpoint and the hub snapshot. */
const SESSION_CAP = 100;
/** Rows the detail dialog has space for; the rest are counted, not hidden. */
const SESSION_ROWS = 10;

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

/**
 * One exclave at a glance: presence, metadata and session history. History is
 * a REST read (`GET /api/exclaves/:id/sessions`) — it works even while the
 * hub socket is down — and live connect/disconnect frames are merged in by
 * id, so the dialog never needs a correlation id to know what it is applying.
 */
export function ExclaveDetailDialog({
  exclave,
  live,
  onClose,
  onDownload,
  downloading,
  onDelete,
  onUpdate,
  onRollback,
  updating,
}: Props) {
  const { subscribe } = useAdminLive();
  const exclaveId = exclave?.id ?? null;
  const [sessions, setSessions] = useState<ExclaveSession[] | null>(null);
  const [sessionsError, setSessionsError] = useState<string | null>(null);
  // Self-update actions: a rollback reinstalls an older version, so it asks
  // once more before it runs (the REST call always sends `allowDowngrade`).
  const [rollbackArmed, setRollbackArmed] = useState(false);
  const [actionPending, setActionPending] = useState<"update" | "rollback" | null>(null);
  // Whether the most recent read happened while the tail was live. A read
  // taken while the socket was down is refreshed as soon as the tail returns.
  const lastReadLive = useRef<boolean | null>(null);
  const readFor = useRef<string | null>(null);
  const readSeq = useRef(0);
  // Live session events that arrived while a REST read was in flight: folded
  // on top of the REST answer so a slower response never clobbers them.
  const inFlightUpserts = useRef(new Map<string, ExclaveSession>());

  // Fresh read per exclave: the history of a previous dialog must not flash
  // inside this one while the reply is in flight.
  useEffect(() => {
    setSessions(null);
    setSessionsError(null);
    setRollbackArmed(false);
    inFlightUpserts.current.clear();
    // Closing the dialog must clear the "already read for this exclave" mark,
    // or reopening the same exclave would wait for a read it never starts.
    if (!exclaveId) readFor.current = null;
  }, [exclaveId]);

  // The read runs on open, once more when the tail first proves itself (the
  // read may have raced the subscription), and on every return of the feed:
  // rows missed while the socket was down are healed by the server's own
  // list, not by guessing from events.
  useEffect(() => {
    if (!exclaveId) return;
    const opened = readFor.current !== exclaveId;
    if (opened) readFor.current = exclaveId;
    if (!opened && !(live && lastReadLive.current === false)) return;
    lastReadLive.current = live;
    const sequence = ++readSeq.current;
    inFlightUpserts.current.clear();

    listExclaveSessions(exclaveId)
      .then((rows) => {
        if (sequence !== readSeq.current) return;
        if (!Array.isArray(rows)) {
          setSessionsError("The session history came back malformed.");
          return;
        }
        const valid = rows.filter((row): row is ExclaveSession => isExclaveSession(row));
        if (rows.length > 0 && valid.length === 0) {
          // A protocol anomaly is not "no sessions recorded".
          setSessionsError("The session history came back malformed.");
          return;
        }
        let merged = valid.slice(0, SESSION_CAP);
        for (const liveSession of inFlightUpserts.current.values()) {
          merged = upsertSession(merged, liveSession);
        }
        inFlightUpserts.current.clear();
        setSessions(merged);
        setSessionsError(null);
      })
      .catch((error: unknown) => {
        if (sequence !== readSeq.current) return;
        setSessionsError(apiErrorMessage(error, "The session history is unavailable."));
      });
  }, [exclaveId, live]);

  // The tail died: the next successful read is the one that heals the gap.
  useEffect(() => {
    if (!live) lastReadLive.current = false;
  }, [live]);

  const handleEvent = useCallback(
    (event: AdminEvent): void => {
      if (!exclaveId) return;
      if (event.type !== "exclave.connected" && event.type !== "exclave.disconnected") return;
      if (!isExclaveRecord(event.exclave) || event.exclave.id !== exclaveId) return;
      if (!isExclaveSession(event.session)) return;
      inFlightUpserts.current.set(event.session.id, event.session);
      setSessions((current) => upsertSession(current, event.session));
      setSessionsError(null);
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
      actions={
        <div className="dialog__actions dialog__actions--split">
          <span className="detail-dialog__id mono-muted">{exclave.id}</span>
          <span className="dialog__actions">
            <Button
              variant="ghost"
              icon="download"
              loading={downloading}
              disabled={exclave.status === "revoked"}
              onClick={() => onDownload(exclave)}
            >
              Download
            </Button>
            <Button variant="danger" icon="trash" onClick={() => onDelete(exclave)}>
              Delete
            </Button>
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
        <MetaItem label="Version">
          {exclave.binaryVersion ?? "unknown"}
          {exclave.binaryVersionOutdated ? (
            <span
              className="version-badge"
              title="Built by an older Hub than the one running now. The exclave keeps working; rebuild its artifact to update it."
            >
              outdated
            </span>
          ) : null}
        </MetaItem>
        <MetaItem label="Token">
          <span className="token-badge">
            <Icon name="lock" size={12} />
            {tokenSuffix(exclave.token)}
          </span>
        </MetaItem>
        <MetaItem label="Created">
          <span title={isoOf(exclave.createdAt) ?? exclave.createdAt}>
            {formatDate(exclave.createdAt)} · {formatRelative(exclave.createdAt)}
          </span>
        </MetaItem>
        <MetaItem label="Downloads">
          {exclave.downloads} · {formatBytes(exclave.sizeBytes)}
        </MetaItem>
        <MetaItem label="Active sessions">{exclave.activeSessions ?? 0}</MetaItem>
      </div>

      {(() => {
        const view = deriveUpdateView(exclave);
        const canRollback = Boolean(exclave.rollbackVersion) && exclave.status !== "revoked";
        return (
          <div className="detail-release">
            <div className="detail-release__head">
              <span className="detail-sessions__head">Release</span>
              <UpdateBadge exclave={exclave} />
            </div>
            <p className="update-actions__state">
              {view?.kind === "staged"
                ? `v${view.version} is verified and installs in place at the next idle moment.`
                : view?.kind === "available"
                  ? `The Hub has v${view.version} for this exclave; it fetches it within a few minutes.`
                  : exclave.availableVersion
                    ? `Running v${exclave.binaryVersion ?? "unknown"}, the Hub offers v${exclave.availableVersion}.`
                    : "This Hub has no release metadata for the exclave yet; rebuild it to enable updates."}
            </p>
            {view?.kind === "failed" && view.error ? (
              <p className="update-error" role="status">
                {view.error}
              </p>
            ) : null}
            <div className="update-actions">
              <Button
                variant="ghost"
                icon="refresh"
                loading={updating || actionPending === "update"}
                disabled={exclave.status === "revoked" || actionPending !== null}
                onClick={async () => {
                  setActionPending("update");
                  try {
                    await onUpdate(exclave);
                  } finally {
                    setActionPending(null);
                  }
                }}
              >
                Update
              </Button>
              {rollbackArmed ? (
                <>
                  <Button
                    variant="danger"
                    icon="clock"
                    loading={actionPending === "rollback"}
                    onClick={async () => {
                      setActionPending("rollback");
                      try {
                        await onRollback(exclave);
                        setRollbackArmed(false);
                      } finally {
                        setActionPending(null);
                      }
                    }}
                  >
                    Confirm rollback to v{exclave.rollbackVersion}
                  </Button>
                  <Button variant="ghost" onClick={() => setRollbackArmed(false)}>
                    Cancel
                  </Button>
                </>
              ) : (
                <Button
                  variant="ghost"
                  icon="clock"
                  disabled={!canRollback || actionPending !== null}
                  onClick={() => setRollbackArmed(true)}
                  title={
                    canRollback
                      ? `Reinstall v${exclave.rollbackVersion} on this exclave`
                      : "No previous release is kept for this exclave"
                  }
                >
                  Rollback
                </Button>
              )}
            </div>
          </div>
        );
      })()}

      {conflicts > 0 ? (
        <div className="detail-conflict" role="status">
          <Icon name="alert" size={15} />
          <span>
            {conflicts} connection {conflicts === 1 ? "conflict" : "conflicts"} rejected
            {exclave.lastConflictAt ? ` · last ${formatRelative(exclave.lastConflictAt)}` : ""}
          </span>
        </div>
      ) : null}

      <SudoGateSection exclave={exclave} />

      <div className="detail-sessions">
        <div className="detail-sessions__head">Session history</div>
        {sessionsError ? (
          <div className="detail-sessions__empty">{sessionsError}</div>
        ) : !sessions ? (
          <div className="detail-sessions__empty">Loading sessions…</div>
        ) : sessions.length === 0 ? (
          <div className="detail-sessions__empty">No sessions recorded yet.</div>
        ) : (
          <div className="table-wrap detail-sessions__wrap">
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
                {sessions.slice(0, SESSION_ROWS).map((session) => (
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
                        <span className="detail-sessions__reason" title={session.disconnectedAt}>
                          {session.closeReason ?? "closed"}
                        </span>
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
          </div>
        )}
        {sessions && sessions.length > SESSION_ROWS ? (
          <p className="detail-sessions__empty">
            Showing the {SESSION_ROWS} most recent of {sessions.length} sessions.
          </p>
        ) : null}
      </div>
    </DialogShell>
  );
}
