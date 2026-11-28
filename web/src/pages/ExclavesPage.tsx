import { useCallback, useEffect, useState } from "react";
import {
  ApiError,
  buildExclave,
  deleteExclave,
  downloadExclaveArtifact,
  listExclaves,
} from "../api";
import { BuildExclaveDialog } from "../components/BuildExclaveDialog";
import { ConfirmDialog } from "../components/ConfirmDialog";
import type { Notify } from "../components/Toast";
import { EmptyState, InlineError, PageHeader, StatCard, TableLoading } from "../components/Ui";
import { formatBytes, formatDate, formatRelative, tokenSuffix } from "../format";
import { Icon } from "../icons";
import { type ExclaveRecord, getTargetLabel } from "../shared/types";

export function ExclavesPage({ notify }: { notify: Notify }) {
  const [exclaves, setExclaves] = useState<ExclaveRecord[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [buildOpen, setBuildOpen] = useState(false);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = useState<ExclaveRecord | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);

    try {
      setExclaves(await listExclaves());
    } catch (loadError) {
      setError(
        loadError instanceof ApiError ? loadError.message : "The exclave list is unavailable.",
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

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

  const active = exclaves?.filter((exclave) => exclave.status === "active").length ?? 0;
  const revoked = exclaves?.filter((exclave) => exclave.status === "revoked").length ?? 0;

  async function confirmDelete() {
    if (!pendingDelete) return;

    setDeleting(true);
    setDeleteError(null);

    try {
      await deleteExclave(pendingDelete.id);
      setExclaves((current) =>
        current ? current.filter((exclave) => exclave.id !== pendingDelete.id) : current,
      );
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
          label="Active exclaves"
          value={exclaves ? active : "—"}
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
            onClick={() => void load()}
            disabled={loading}
          >
            <Icon name="refresh" size={14} />
            Refresh
          </button>
        </div>

        {error ? (
          <div className="panel__padded">
            <InlineError message={error} onRetry={() => void load()} />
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
                  exclaves.map((exclave) => (
                    <tr
                      key={exclave.id}
                      className={exclave.status === "revoked" ? "is-revoked" : ""}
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
                        <span className={`status-pill status-pill--${exclave.status}`}>
                          <span className="status-dot" />
                          {exclave.status === "active" ? "Active" : "Revoked"}
                        </span>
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
                            onClick={() => void downloadRow(exclave)}
                            disabled={exclave.status === "revoked" || downloadingId === exclave.id}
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
                            onClick={() => {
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
                  ))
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
          setExclaves((current) => (current ? [response.exclave, ...current] : [response.exclave]));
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
