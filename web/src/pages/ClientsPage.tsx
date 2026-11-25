import { useCallback, useEffect, useState } from "react";
import { ApiError, buildClient, deleteClient, downloadClientArtifact, listClients } from "../api";
import { BuildClientDialog } from "../components/BuildClientDialog";
import { ConfirmDialog } from "../components/ConfirmDialog";
import type { Notify } from "../components/Toast";
import { EmptyState, InlineError, PageHeader, StatCard, TableLoading } from "../components/Ui";
import { formatBytes, formatDate, formatRelative, tokenSuffix } from "../format";
import { Icon } from "../icons";
import { type ClientRecord, getTargetLabel } from "../shared/types";

export function ClientsPage({ notify }: { notify: Notify }) {
  const [clients, setClients] = useState<ClientRecord[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [buildOpen, setBuildOpen] = useState(false);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = useState<ClientRecord | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);

    try {
      setClients(await listClients());
    } catch (loadError) {
      setError(
        loadError instanceof ApiError ? loadError.message : "The client list is unavailable.",
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function downloadRow(client: ClientRecord) {
    if (downloadingId) return;
    setDownloadingId(client.id);

    try {
      const fileName = await downloadClientArtifact(client.id);
      setClients((current) =>
        current
          ? current.map((item) =>
              item.id === client.id ? { ...item, downloads: item.downloads + 1 } : item,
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

  const active = clients?.filter((client) => client.status === "active").length ?? 0;
  const revoked = clients?.filter((client) => client.status === "revoked").length ?? 0;

  async function confirmDelete() {
    if (!pendingDelete) return;

    setDeleting(true);
    setDeleteError(null);

    try {
      await deleteClient(pendingDelete.id);
      setClients((current) =>
        current ? current.filter((client) => client.id !== pendingDelete.id) : current,
      );
      notify("Client deleted", pendingDelete.name, "success");
      setPendingDelete(null);
    } catch (failure) {
      setDeleteError(
        failure instanceof ApiError ? failure.message : "The client could not be deleted.",
      );
    } finally {
      setDeleting(false);
    }
  }
  const now = new Date();
  const buildsThisMonth =
    clients?.filter((client) => {
      const created = new Date(client.createdAt);
      return (
        created.getUTCFullYear() === now.getUTCFullYear() &&
        created.getUTCMonth() === now.getUTCMonth()
      );
    }).length ?? 0;

  return (
    <div className="page">
      <PageHeader
        eyebrow="Access control"
        title="Clients"
        description="Self-contained MCP clients with an embedded token. Build one for each agent, then download the artifact."
        actions={
          <button
            className="button button--primary"
            type="button"
            onClick={() => setBuildOpen(true)}
          >
            <Icon name="plus" size={16} />
            Build client
          </button>
        }
      />

      <div className="stats-grid stats-grid--three">
        <StatCard
          icon="shield"
          label="Active clients"
          value={clients ? active : "—"}
          detail={clients ? `of ${clients.length} issued` : "loading"}
          tone="accent"
        />
        <StatCard
          icon="terminal"
          label="Builds this month"
          value={clients ? buildsThisMonth : "—"}
          detail="compiled with baked-in tokens"
        />
        <StatCard
          icon="lock"
          label="Revoked"
          value={clients ? revoked : "—"}
          detail="access permanently removed"
          tone={revoked > 0 ? "danger" : "neutral"}
        />
      </div>

      <section className="panel">
        <div className="panel__head">
          <div className="panel__title">
            Issued clients
            <span className="count-pill">{clients?.length ?? "—"}</span>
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
            <table className="data-table clients-table">
              <thead>
                <tr>
                  <th>Client</th>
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
                {loading && !clients ? (
                  <TableLoading columns={7} rows={4} />
                ) : clients && clients.length > 0 ? (
                  clients.map((client) => (
                    <tr key={client.id} className={client.status === "revoked" ? "is-revoked" : ""}>
                      <td>
                        <div className="client-cell">
                          <span className="client-cell__icon">
                            <Icon name="terminal" size={17} />
                          </span>
                          <span className="client-cell__copy">
                            <span className="client-cell__name">{client.name}</span>
                            <span className="client-cell__id">{client.id}</span>
                          </span>
                        </div>
                      </td>
                      <td className="col-target">
                        <span className="target-cell">
                          <span>{getTargetLabel(client.target)}</span>
                          <span className="target-cell__code">{client.target}</span>
                        </span>
                      </td>
                      <td className="col-server">
                        <span className="mono-muted">
                          {client.baseUrl.replace(/^https?:\/\//, "")}
                        </span>
                      </td>
                      <td className="col-token">
                        <span className="token-badge">
                          <Icon name="lock" size={12} />
                          {tokenSuffix(client.token)}
                        </span>
                      </td>
                      <td className="col-created">
                        <span
                          className="date-cell"
                          title={new Date(client.createdAt).toISOString()}
                        >
                          {formatDate(client.createdAt)}
                          <span>{formatRelative(client.createdAt)}</span>
                        </span>
                      </td>
                      <td>
                        <span className={`status-pill status-pill--${client.status}`}>
                          <span className="status-dot" />
                          {client.status === "active" ? "Active" : "Revoked"}
                        </span>
                      </td>
                      <td className="td-actions">
                        <span className="row-actions">
                          {client.downloads > 0 ? (
                            <span
                              className="download-tally"
                              title={`${client.downloads} downloads`}
                            >
                              <Icon name="download" size={12} />
                              {client.downloads}
                            </span>
                          ) : null}
                          <button
                            className="icon-button icon-button--bordered"
                            type="button"
                            onClick={() => void downloadRow(client)}
                            disabled={client.status === "revoked" || downloadingId === client.id}
                            title={
                              client.status === "revoked"
                                ? "Revoked clients cannot be downloaded"
                                : `Download artifact · ${formatBytes(client.sizeBytes)}`
                            }
                            aria-label={`Download ${client.name} artifact`}
                          >
                            {downloadingId === client.id ? (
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
                              setPendingDelete(client);
                            }}
                            title={`Delete ${client.name}`}
                            aria-label={`Delete ${client.name}`}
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
                        icon="clients"
                        title="No clients yet"
                        description="Build your first client to connect an agent to the gateway."
                        action={
                          <button
                            className="button button--primary button--small"
                            type="button"
                            onClick={() => setBuildOpen(true)}
                          >
                            <Icon name="plus" size={15} />
                            Build client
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
        title="Delete client?"
        description={`“${pendingDelete?.name ?? ""}” will be removed completely: its record, the stored artifact and any live session. Its binary stops working, and the name can be reused for a new build. Revoke instead if you only want to cut off access.`}
        confirmLabel="Delete client"
        pending={deleting}
        error={deleteError}
        onConfirm={() => void confirmDelete()}
        onClose={() => {
          if (deleting) return;
          setPendingDelete(null);
        }}
      />

      <BuildClientDialog
        open={buildOpen}
        onClose={() => setBuildOpen(false)}
        onBuild={buildClient}
        onBuilt={(response) => {
          setClients((current) => (current ? [response.client, ...current] : [response.client]));
        }}
        onDownload={async (client) => {
          await downloadClientArtifact(client.id);
          setClients((current) =>
            current
              ? current.map((item) =>
                  item.id === client.id ? { ...item, downloads: item.downloads + 1 } : item,
                )
              : current,
          );
        }}
      />
    </div>
  );
}
