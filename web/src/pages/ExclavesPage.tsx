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
  deriveExclavePresence,
  type ExclaveRecord,
  getTargetLabel,
  isExclaveRecord,
} from "../shared/types";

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
  // Single writer for live state: once the hub has delivered its subscribe
  // snapshot, presence may only be written by hub events. A REST response
  // that was assembled before some event but lands after it would otherwise
  // roll that event back (last-write-wins between two baselines). While no
  // snapshot has landed — cold start, or the socket died and hasn't
  // resubscribed — REST owns the paint, including manual Refresh. Events
  // lost inside a reconnect window are healed by the next subscribe
  // snapshot; the durable record of what happened lives in sessions/ops_log.
  const wsBaseline = useRef(false);
  const eventsRef = useRef<AdminEventsHandle | null>(null);

  const load = useCallback(async (opts: { manual?: boolean } = {}) => {
    setLoading(true);
    setError(null);

    try {
      const rows = await listExclaves();
      // Auto-loads yield to the hub baseline; an explicit Refresh is the
      // operator asking for the server's current composition — deleted or
      // built rows from other sessions become visible through it.
      if (opts.manual || !wsBaseline.current) setExclaves(rows);
    } catch (loadError) {
      // While the hub owns the list, a failed REST refresh must not hide the
      // live table behind an error panel.
      if (opts.manual || !wsBaseline.current) {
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

  // Live presence: the admin hub pushes every connect, disconnect, conflict
  // and revoke with a fresh record. Once a snapshot has landed the hub is
  // the single writer (see `wsBaseline`); when the socket dies the list
  // goes quiet on the last hub state until resubscribe or a manual Refresh.
  useEffect(() => {
    const handle = openAdminEvents({
      onEvent(event) {
        if (event.type === "snapshot") {
          if (!Array.isArray(event.exclaves)) {
            console.warn("admin events: snapshot without exclaves array", event);
            return;
          }
          const rows = event.exclaves.filter((row): row is ExclaveRecord => isExclaveRecord(row));
          if (rows.length !== event.exclaves.length) {
            console.warn("admin events: snapshot contained malformed exclave rows", event);
          }
          if (rows.length === 0 && event.exclaves.length > 0) {
            // Every row was garbage: that is a protocol anomaly, not an empty
            // fleet. Keep whatever the REST baseline painted instead of
            // claiming an empty world.
            return;
          }
          wsBaseline.current = true;
          setExclaves(rows);
          // A live hub view outranks a failed REST cold start: stop hiding the
          // table behind the error panel.
          setError(null);
          return;
        }
        if (
          event.type === "exclave.connected" ||
          event.type === "exclave.disconnected" ||
          event.type === "exclave.revoked" ||
          event.type === "session.conflict"
        ) {
          const record = event.exclave;
          // A partial record would poison good state via spread (undefined
          // overwriting live fields), so require the full rendered shape.
          if (isExclaveRecord(record)) {
            setExclaves((current) =>
              current
                ? current.map((item) =>
                    item.id === record.id
                      ? {
                          ...item,
                          ...record,
                          // The tally is a server-side counter echoed by local
                          // actions; never let an event read before a download
                          // roll it backwards.
                          downloads: Math.max(item.downloads ?? 0, record.downloads ?? 0),
                        }
                      : item,
                  )
                : current,
            );
          }
        }
      },
      onStatus(live) {
        // Dead socket: REST regains the right to paint (cold-start list and
        // the Refresh button) until a fresh snapshot arrives.
        if (!live) wsBaseline.current = false;
      },
    });
    eventsRef.current = handle;
    return () => {
      eventsRef.current = null;
      handle.close();
    };
  }, []);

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
          </div>
          <button
            className="button button--quiet button--small"
            type="button"
            onClick={() => void load({ manual: true })}
            disabled={loading}
          >
            <Icon name="refresh" size={14} />
            Refresh
          </button>
        </div>

        {error ? (
          <div className="panel__padded">
            <InlineError message={error} onRetry={() => void load({ manual: true })} />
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
          setExclaves((current) => {
            if (!current) return [response.exclave];
            // A subscribe snapshot assembled after the POST can land before
            // the POST response itself; upsert instead of a blind prepend so
            // the same exclave never renders twice.
            if (current.some((item) => item.id === response.exclave.id)) {
              return current.map((item) =>
                item.id === response.exclave.id ? { ...item, ...response.exclave } : item,
              );
            }
            return [response.exclave, ...current];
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
