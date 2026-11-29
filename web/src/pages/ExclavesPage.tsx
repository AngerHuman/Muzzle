import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  buildExclave,
  deleteExclave,
  downloadExclaveArtifact,
  listExclaves,
} from "../api";
import { BuildExclaveDialog } from "../components/BuildExclaveDialog";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ExclaveDetailDialog } from "../components/ExclaveDetailDialog";
import type { Notify } from "../components/Toast";
import { EmptyState, InlineError, PageHeader, StatCard, TableLoading } from "../components/Ui";
import { formatBytes, formatDate, formatRelative, tokenSuffix } from "../format";
import { Icon } from "../icons";
import { type AdminEventsHandle, openAdminEvents } from "../shared/admin-events";
import {
  type AdminEvent,
  deriveExclavePresence,
  type ExclaveRecord,
  getTargetLabel,
  isExclaveRecord,
} from "../shared/types";

/** Who owns the exclave table at each point of the socket's lifecycle. */
type Phase = "connecting" | "live" | "degraded";

/**
 * Upsert a full record into the table. The download tally is a server-side
 * counter echoed by local actions; never let an event read assembled before
 * a download roll it backwards.
 */
function mergeExclave(current: ExclaveRecord[] | null, record: ExclaveRecord): ExclaveRecord[] {
  if (!current) return [record];
  if (!current.some((item) => item.id === record.id)) return [record, ...current];
  return current.map((item) =>
    item.id === record.id
      ? {
          ...item,
          ...record,
          downloads: Math.max(item.downloads ?? 0, record.downloads ?? 0),
        }
      : item,
  );
}

export function ExclavesPage({ notify }: { notify: Notify }) {
  const [exclaves, setExclaves] = useState<ExclaveRecord[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [buildOpen, setBuildOpen] = useState(false);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = useState<ExclaveRecord | null>(null);
  const [detailId, setDetailId] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  // Phase machine (admin-live): `connecting` until the hub's first snapshot
  // lands on this mount, `live` while a snapshot-backed view is current,
  // `degraded` once the socket died after having been live. Writers never
  // overlap: while connecting, one REST cold-start paints (applied at
  // resolve time only if still not live); while live, only hub events write;
  // while degraded, only an explicit operator Refresh paints (over the
  // socket as `resync` when it reopened, REST while it is down). Events lost
  // inside a reconnect window are healed by the next snapshot; the durable
  // record of what happened lives in sessions/ops_log.
  const [phase, setPhase] = useState<Phase>("connecting");
  const phaseRef = useRef<Phase>("connecting");
  const eventsRef = useRef<AdminEventsHandle | null>(null);
  const [resyncing, setResyncing] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);

    try {
      const rows = await listExclaves();
      // Apply-time guard: a response assembled before some hub event must not
      // roll that event back once the hub owns the table.
      if (phaseRef.current !== "live") setExclaves(rows);
    } catch (loadError) {
      // While the hub owns the list, a failed REST refresh must not hide the
      // live table behind an error panel.
      if (phaseRef.current !== "live") {
        setError(
          loadError instanceof ApiError ? loadError.message : "The exclave list is unavailable.",
        );
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const refresh = useCallback(() => {
    // The operator asking for the server's current composition: over the
    // live socket the hub answers with a fresh snapshot; REST is the honest
    // fallback while the socket is down.
    if (eventsRef.current?.send({ type: "resync" })) {
      setResyncing(true);
      return;
    }
    void load();
  }, [load]);

  // The detail dialog reads its sessions over the same hub socket: it asks
  // through `request` and merges live updates delivered to its listener.
  const sessionListeners = useRef(new Set<(event: AdminEvent) => void>());

  const subscribeSessions = useCallback((listener: (event: AdminEvent) => void) => {
    sessionListeners.current.add(listener);
    return () => {
      sessionListeners.current.delete(listener);
    };
  }, []);

  const requestEvent = useCallback((payload: unknown): boolean => {
    return eventsRef.current?.send(payload) ?? false;
  }, []);

  const notifySessionListeners = useCallback((event: AdminEvent): void => {
    for (const listener of sessionListeners.current) listener(event);
  }, []);

  // Live presence: the admin hub pushes composition (created/deleted) and
  // presence (connected/disconnected/revoked/conflict), and answers resync
  // with a fresh snapshot. Full-shape guards reject malformed payloads —
  // partial records would poison good state via spread.
  useEffect(() => {
    const handle = openAdminEvents({
      onEvent(event) {
        if (event.type === "admin.error") {
          // A refused `resync` (e.g. rate_limited) must stop the Refresh
          // spinner: the table stays on its last honest paint, and the
          // operator can ask again once the window rolls over.
          if (event.for === "resync") setResyncing(false);
          // Answers ride past the phase gate: the consumer validates them
          // (id match, error `for`) on its side.
          notifySessionListeners(event);
          return;
        }
        if (event.type === "sessions.snapshot") {
          notifySessionListeners(event);
          return;
        }
        if (event.type === "snapshot") {
          if (!Array.isArray(event.exclaves)) {
            // Garbage, but it is an answer: the Refresh spinner must not
            // strand waiting for a frame that already arrived.
            console.warn("admin events: snapshot without exclaves array", event);
            setResyncing(false);
            return;
          }
          const rows = event.exclaves.filter((row): row is ExclaveRecord => isExclaveRecord(row));
          if (rows.length !== event.exclaves.length) {
            console.warn("admin events: snapshot contained malformed exclave rows", event);
          }
          if (rows.length === 0 && event.exclaves.length > 0) {
            // Every row was garbage: that is a protocol anomaly, not an empty
            // fleet. Keep whatever the previous paint showed instead of
            // claiming an empty world — but the answer did arrive, so stop
            // the Refresh spinner rather than strand it.
            setResyncing(false);
            return;
          }
          phaseRef.current = "live";
          setPhase("live");
          setExclaves(rows);
          // A live hub view outranks a failed REST cold start: stop hiding the
          // table behind the error panel.
          setError(null);
          setResyncing(false);
          return;
        }
        // Only the hub that owns the baseline makes its events authoritative:
        // before the first snapshot (or while degraded) the table belongs to
        // the last honest paint, not to stray frames.
        if (phaseRef.current !== "live") return;

        if (event.type === "exclave.created") {
          if (isExclaveRecord(event.exclave)) {
            setExclaves((current) => mergeExclave(current, event.exclave));
          }
          return;
        }
        if (event.type === "exclave.deleted") {
          setExclaves((current) =>
            current ? current.filter((item) => item.id !== event.exclaveId) : current,
          );
          setDetailId((current) => (current === event.exclaveId ? null : current));
          return;
        }
        if (
          event.type === "exclave.connected" ||
          event.type === "exclave.disconnected" ||
          event.type === "exclave.revoked" ||
          event.type === "session.conflict"
        ) {
          if (isExclaveRecord(event.exclave)) {
            setExclaves((current) => mergeExclave(current, event.exclave));
          }
          if (event.type === "exclave.connected" || event.type === "exclave.disconnected") {
            // The dialog merges the session row out of the same event.
            notifySessionListeners(event);
          }
        }
      },
      onStatus(live) {
        if (live) return;
        // Dead socket: a live view degrades (the table keeps the last hub
        // state and says so); a never-live one keeps connecting honestly.
        if (phaseRef.current === "live") {
          phaseRef.current = "degraded";
          setPhase("degraded");
        }
        setResyncing(false);
      },
    });
    eventsRef.current = handle;
    return () => {
      eventsRef.current = null;
      handle.close();
    };
  }, [notifySessionListeners]);

  async function downloadRow(exclave: ExclaveRecord) {
    if (downloadingId) return;
    setDownloadingId(exclave.id);

    try {
      const fileName = await downloadExclaveArtifact(exclave.id);
      setExclaves((current) =>
        current
          ? current.map((item) =>
              item.id === exclave.id ? { ...item, downloads: item.downloads + 1 } : item,
            )
          : current,
      );
      notify("Artifact downloaded", fileName, "success");
    } catch (downloadError) {
      notify(
        "Download failed",
        downloadError instanceof ApiError ? downloadError.message : "Try again in a moment.",
        "error",
      );
    } finally {
      setDownloadingId(null);
    }
  }

  const online =
    exclaves?.filter((exclave) => deriveExclavePresence(exclave) === "connected").length ?? 0;
  const revoked = exclaves?.filter((exclave) => exclave.status === "revoked").length ?? 0;
  const selected = useMemo(
    () => exclaves?.find((exclave) => exclave.id === detailId) ?? null,
    [exclaves, detailId],
  );

  async function confirmDelete() {
    if (!pendingDelete) return;

    setDeleting(true);
    setDeleteError(null);

    try {
      await deleteExclave(pendingDelete.id);
      setExclaves((current) =>
        current ? current.filter((exclave) => exclave.id !== pendingDelete.id) : current,
      );
      if (detailId === pendingDelete.id) setDetailId(null);
      notify("Exclave deleted", pendingDelete.name, "success");
      setPendingDelete(null);
    } catch (failure) {
      setDeleteError(
        failure instanceof ApiError ? failure.message : "The exclave could not be deleted.",
      );
    } finally {
      setDeleting(false);
    }
  }
  const now = new Date();
  const buildsThisMonth =
    exclaves?.filter((exclave) => {
      const created = new Date(exclave.createdAt);
      return (
        created.getUTCFullYear() === now.getUTCFullYear() &&
        created.getUTCMonth() === now.getUTCMonth()
      );
    }).length ?? 0;

  return (
    <div className="page">
      <PageHeader
        eyebrow="Access control"
        title="Exclaves"
        description="Self-contained MCP exclaves with an embedded token. Build one for each agent, then download the artifact."
        actions={
          <button
            className="button button--primary"
            type="button"
            onClick={() => setBuildOpen(true)}
          >
            <Icon name="plus" size={16} />
            Build exclave
          </button>
        }
      />

      <div className="stats-grid stats-grid--three">
        <StatCard
          icon="shield"
          label="Online now"
          value={exclaves ? online : "—"}
          detail={exclaves ? `of ${exclaves.length} issued` : "loading"}
          tone="accent"
        />
        <StatCard
          icon="terminal"
          label="Builds this month"
          value={exclaves ? buildsThisMonth : "—"}
          detail="compiled with baked-in tokens"
        />
        <StatCard
          icon="lock"
          label="Revoked"
          value={exclaves ? revoked : "—"}
          detail="access permanently removed"
          tone={revoked > 0 ? "danger" : "neutral"}
        />
      </div>

      <section className="panel">
        <div className="panel__head">
          <div className="panel__title">
            Issued exclaves
            <span className="count-pill">{exclaves?.length ?? "—"}</span>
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
                title="The live feed dropped; the table shows the last known hub state until it reconnects."
              >
                <span className="status-dot" />
                Reconnecting…
              </span>
            ) : null}
          </div>
          <button
            className="button button--quiet button--small"
            type="button"
            onClick={refresh}
            disabled={loading || resyncing}
          >
            <Icon name="refresh" size={14} />
            Refresh
          </button>
        </div>

        {error ? (
          <div className="panel__padded">
            <InlineError message={error} onRetry={refresh} />
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table exclaves-table">
              <thead>
                <tr>
                  <th>Exclave</th>
                  <th className="col-target">Target</th>
                  <th className="col-server">Server</th>
                  <th className="col-token">Token</th>
                  <th className="col-created">Created</th>
                  <th>Status</th>
                  <th className="th-actions">
                    <span className="visually-hidden">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {loading && !exclaves ? (
                  <TableLoading columns={7} rows={4} />
                ) : exclaves && exclaves.length > 0 ? (
                  exclaves.map((exclave) => {
                    const presence = deriveExclavePresence(exclave);
                    return (
                      <tr
                        key={exclave.id}
                        className={`exclave-row${exclave.status === "revoked" ? " is-revoked" : ""}`}
                        onClick={() => setDetailId(exclave.id)}
                        tabIndex={0}
                        onKeyDown={(event) => {
                          if (event.key !== "Enter" && event.key !== " ") return;
                          if (
                            (event.target as HTMLElement).closest(
                              "button, a, input, select, textarea",
                            )
                          ) {
                            return;
                          }
                          event.preventDefault();
                          setDetailId(exclave.id);
                        }}
                      >
                        <td>
                          <div className="exclave-cell">
                            <span className="exclave-cell__icon">
                              <Icon name="terminal" size={17} />
                            </span>
                            <span className="exclave-cell__copy">
                              <span className="exclave-cell__name">{exclave.name}</span>
                              <span className="exclave-cell__id">{exclave.id}</span>
                            </span>
                          </div>
                        </td>
                        <td className="col-target">
                          <span className="target-cell">
                            <span>{getTargetLabel(exclave.target)}</span>
                            <span className="target-cell__code">{exclave.target}</span>
                          </span>
                        </td>
                        <td className="col-server">
                          <span className="mono-muted">
                            {exclave.baseUrl.replace(/^https?:\/\//, "")}
                          </span>
                        </td>
                        <td className="col-token">
                          <span className="token-badge">
                            <Icon name="lock" size={12} />
                            {tokenSuffix(exclave.token)}
                          </span>
                        </td>
                        <td className="col-created">
                          <span
                            className="date-cell"
                            title={new Date(exclave.createdAt).toISOString()}
                          >
                            {formatDate(exclave.createdAt)}
                            <span>{formatRelative(exclave.createdAt)}</span>
                          </span>
                        </td>
                        <td>
                          <span className={`status-pill status-pill--${presence}`}>
                            <span
                              className={`status-dot${presence === "connected" ? " status-dot--pulse" : ""}`}
                            />
                            {presence === "connected"
                              ? "Connected"
                              : presence === "offline"
                                ? "Offline"
                                : "Revoked"}
                          </span>
                          <span className="status-sub">
                            {exclave.lastSeenAt
                              ? `Last seen ${formatRelative(exclave.lastSeenAt)}`
                              : "Never connected"}
                          </span>
                          {(exclave.conflictCount ?? 0) > 0 ? (
                            <span
                              className="conflict-badge"
                              title="A second connection tried to take this exclave's slot and was rejected"
                            >
                              <Icon name="alert" size={11} />
                              {exclave.conflictCount}
                            </span>
                          ) : null}
                        </td>
                        <td className="td-actions">
                          <span className="row-actions">
                            {exclave.downloads > 0 ? (
                              <span
                                className="download-tally"
                                title={`${exclave.downloads} downloads`}
                              >
                                <Icon name="download" size={12} />
                                {exclave.downloads}
                              </span>
                            ) : null}
                            <button
                              className="icon-button icon-button--bordered"
                              type="button"
                              onClick={(event) => {
                                event.stopPropagation();
                                void downloadRow(exclave);
                              }}
                              disabled={
                                exclave.status === "revoked" || downloadingId === exclave.id
                              }
                              title={
                                exclave.status === "revoked"
                                  ? "Revoked exclaves cannot be downloaded"
                                  : `Download artifact · ${formatBytes(exclave.sizeBytes)}`
                              }
                              aria-label={`Download ${exclave.name} artifact`}
                            >
                              {downloadingId === exclave.id ? (
                                <span className="spinner spinner--tiny" />
                              ) : (
                                <Icon name="download" size={16} />
                              )}
                            </button>
                            <button
                              className="icon-button icon-button--bordered icon-button--danger"
                              type="button"
                              onClick={(event) => {
                                event.stopPropagation();
                                setDeleteError(null);
                                setPendingDelete(exclave);
                              }}
                              title={`Delete ${exclave.name}`}
                              aria-label={`Delete ${exclave.name}`}
                            >
                              <Icon name="trash" size={15} />
                            </button>
                          </span>
                        </td>
                      </tr>
                    );
                  })
                ) : (
                  <tr>
                    <td colSpan={7}>
                      <EmptyState
                        icon="exclaves"
                        title="No exclaves yet"
                        description="Build your first exclave to connect an agent to the gateway."
                        action={
                          <button
                            className="button button--primary button--small"
                            type="button"
                            onClick={() => setBuildOpen(true)}
                          >
                            <Icon name="plus" size={15} />
                            Build exclave
                          </button>
                        }
                      />
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ExclaveDetailDialog
        exclave={selected}
        live={phase === "live"}
        request={requestEvent}
        subscribe={subscribeSessions}
        onClose={() => setDetailId(null)}
        onDownload={(exclave) => void downloadRow(exclave)}
        downloading={downloadingId !== null}
        onDelete={(exclave) => {
          setDeleteError(null);
          setPendingDelete(exclave);
        }}
      />

      <ConfirmDialog
        open={pendingDelete !== null}
        title="Delete exclave?"
        description={`“${pendingDelete?.name ?? ""}” will be removed completely: its record, the stored artifact and any live session. Its binary stops working, and the name can be reused for a new build. Revoke instead if you only want to cut off access.`}
        confirmLabel="Delete exclave"
        pending={deleting}
        error={deleteError}
        onConfirm={() => void confirmDelete()}
        onClose={() => {
          if (deleting) return;
          setPendingDelete(null);
        }}
      />

      <BuildExclaveDialog
        open={buildOpen}
        onClose={() => setBuildOpen(false)}
        onBuild={buildExclave}
        onBuilt={(response) => {
          // A hub `exclave.created` can land before this HTTP response (and
          // vice versa). If the hub already painted this row, its version is
          // at least as fresh as the response — the response confirms
          // creation, it does not roll the row back to broadcast time.
          setExclaves((current) => {
            if (current?.some((item) => item.id === response.exclave.id)) return current;
            return [response.exclave, ...(current ?? [])];
          });
        }}
        onDownload={async (exclave) => {
          await downloadExclaveArtifact(exclave.id);
          setExclaves((current) =>
            current
              ? current.map((item) =>
                  item.id === exclave.id ? { ...item, downloads: item.downloads + 1 } : item,
                )
              : current,
          );
        }}
      />
    </div>
  );
}
