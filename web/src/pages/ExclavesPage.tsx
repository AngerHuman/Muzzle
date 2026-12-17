import { useCallback, useEffect, useMemo, useState } from "react";
import {
  apiErrorMessage,
  buildExclave,
  deleteExclave,
  downloadExclaveArtifact,
  listExclaves,
  rollbackExclave,
  updateAllExclaves,
  updateExclave,
} from "../api";
import { BuildExclaveDialog } from "../components/BuildExclaveDialog";
import { Button, IconButton } from "../components/Button";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { DateCell, IdentityCell, RowActions, TokenBadge } from "../components/cells";
import { type Column, DataTable } from "../components/DataTable";

import { ExclaveDetailDialog } from "../components/ExclaveDetailDialog";
import { Panel, PanelError, PanelHead } from "../components/Panel";
import type { Notify } from "../components/Toast";
import { EmptyState, PageHeader, PhasePill, StatCard } from "../components/Ui";
import { UpdateBadge } from "../components/UpdateBadge";
import { formatBytes, formatRelative, tokenSuffix } from "../format";
import { useConfirmDelete } from "../hooks/useConfirmDelete";
import { Icon } from "../icons";
import { useAdminLive } from "../shared/admin-live";
import { deriveExclavePresence, type ExclaveRecord, getTargetLabel } from "../shared/types";

/**
 * Exclave fleet. The admin hub owns the table once its first snapshot lands;
 * this page owns only the REST cold start (the WS may be blocked) and the
 * mutations it performs itself (build, download, delete). The socket is the
 * app-wide one from `AdminLiveProvider` — navigating away and back does not
 * reconnect or re-snapshot.
 */
export function ExclavesPage({ notify, mockApi }: { notify: Notify; mockApi: boolean }) {
  const live = useAdminLive();
  const exclaves = live.exclaves;
  const phase = live.phase;

  const [loading, setLoading] = useState(() => !live.isLive());
  const [error, setError] = useState<string | null>(null);
  const [buildOpen, setBuildOpen] = useState(false);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [detailId, setDetailId] = useState<string | null>(null);
  const [resyncing, setResyncing] = useState(false);
  // Self-update: one id at a time for a per-exclave rebuild, plus the fleet
  // action. Both rebuild artifacts server-side (a build per exclave), so the
  // button stays busy until the request answers.
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [fleetUpdating, setFleetUpdating] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);

    try {
      const rows = await listExclaves();
      // Apply-time guard lives in the provider: a response assembled before
      // the first snapshot never rolls that snapshot back.
      live.seed(rows);
    } catch (loadError) {
      // While the hub owns the list, a failed REST refresh must not hide the
      // live table behind an error panel.
      if (!live.isLive()) {
        setError(apiErrorMessage(loadError, "The exclave list is unavailable."));
      }
    } finally {
      setLoading(false);
    }
  }, [live.seed, live.isLive]);

  useEffect(() => {
    if (!live.isLive()) void load();
  }, [live.isLive, load]);

  // Refresh and the hub's own frames are the two things that can end the
  // spinner. A snapshot is an answer too, even when it arrives unprompted.
  useEffect(() => {
    return live.subscribe((event) => {
      if (event.type === "snapshot") {
        setResyncing(false);
        // A live hub outranks a failed REST cold start: stop hiding the
        // table behind the error panel.
        setError(null);
        return;
      }
      if (event.type === "admin.error" && event.for === "resync") setResyncing(false);
    });
  }, [live.subscribe]);

  // If the socket drops mid-resync, unlock Refresh so the operator can fall
  // back to REST immediately.
  useEffect(() => {
    if (phase !== "live") setResyncing(false);
  }, [phase]);

  const refresh = useCallback(() => {
    // Over a live socket the hub answers with a fresh snapshot; REST is the
    // honest fallback while the socket is down.
    if (live.resync()) {
      setResyncing(true);
      return;
    }
    void load();
  }, [live.resync, load]);

  async function downloadRow(exclave: ExclaveRecord) {
    if (downloadingId) return;
    setDownloadingId(exclave.id);

    try {
      const fileName = await downloadExclaveArtifact(exclave.id);
      live.bumpDownloads(exclave.id);
      notify("Artifact downloaded", fileName, "success");
    } catch (downloadError) {
      notify("Download failed", apiErrorMessage(downloadError, "Try again in a moment."), "error");
    } finally {
      setDownloadingId(null);
    }
  }

  /**
   * Rebuilds one exclave's artifact and offers it as its next release. The
   * exclave pulls it on its own schedule, so the answer only moves the record —
   * the version badge follows when the exclave reports back.
   */
  async function updateRow(exclave: ExclaveRecord) {
    if (updatingId !== null || fleetUpdating) return;
    setUpdatingId(exclave.id);
    try {
      live.upsert(await updateExclave(exclave.id));
      notify("Update built", `${exclave.name} fetches it within a few minutes.`, "success");
    } catch (updateError) {
      notify("Update failed", apiErrorMessage(updateError, "Try again in a moment."), "error");
    } finally {
      setUpdatingId(null);
    }
  }

  /** Puts one exclave back on its previous release (the dialog confirms first). */
  async function rollbackRow(exclave: ExclaveRecord) {
    if (updatingId !== null || fleetUpdating) return;
    setUpdatingId(exclave.id);
    try {
      live.upsert(await rollbackExclave(exclave.id));
      notify("Rollback staged", `${exclave.name} will reinstall the previous release.`, "success");
    } catch (rollbackError) {
      notify("Rollback failed", apiErrorMessage(rollbackError, "Try again in a moment."), "error");
    } finally {
      setUpdatingId(null);
    }
  }

  async function updateFleet() {
    if (fleetUpdating || updatingId !== null) return;
    setFleetUpdating(true);
    try {
      const report = await updateAllExclaves();
      const failed = report.failed.length;
      notify(
        failed === 0 ? "Fleet updated" : "Fleet updated with errors",
        failed === 0
          ? `${report.updated.length} exclave${report.updated.length === 1 ? "" : "s"} will fetch the new release.`
          : `${report.updated.length} built, ${failed} failed: ${report.failed
              .map((entry) => entry.name)
              .join(", ")}`,
        failed === 0 ? "success" : "error",
      );
    } catch (updateError) {
      notify(
        "Fleet update failed",
        apiErrorMessage(updateError, "Try again in a moment."),
        "error",
      );
    } finally {
      setFleetUpdating(false);
    }
  }

  const online =
    exclaves?.filter((exclave) => deriveExclavePresence(exclave) === "connected").length ?? 0;
  const revoked = exclaves?.filter((exclave) => exclave.status === "revoked").length ?? 0;
  const selected = useMemo(
    () => exclaves?.find((exclave) => exclave.id === detailId) ?? null,
    [exclaves, detailId],
  );

  const deletion = useConfirmDelete({
    remove: useCallback(
      async (exclave: ExclaveRecord) => {
        await deleteExclave(exclave.id);
        live.remove(exclave.id);
        if (detailId === exclave.id) setDetailId(null);
        notify("Exclave deleted", exclave.name, "success");
      },
      [live.remove, detailId, notify],
    ),
    fallback: "The exclave could not be deleted.",
  });

  const now = new Date();
  const buildsThisMonth =
    exclaves?.filter((exclave) => {
      const created = new Date(exclave.createdAt);
      return (
        created.getUTCFullYear() === now.getUTCFullYear() &&
        created.getUTCMonth() === now.getUTCMonth()
      );
    }).length ?? 0;

  const columns: Column<ExclaveRecord>[] = [
    {
      key: "exclave",
      header: "Exclave",
      // The row reacts to a click, but a row is not a control: the keyboard
      // and screen reader path is this button.
      render: (exclave) => (
        <button type="button" className="row-activate" onClick={() => setDetailId(exclave.id)}>
          <IdentityCell icon="terminal" name={exclave.name} id={exclave.id} />
        </button>
      ),
    },
    {
      key: "target",
      header: "Target",
      headerClassName: "col-target",
      className: "col-target",
      render: (exclave) => (
        <span className="target-cell">
          <span>{getTargetLabel(exclave.target)}</span>
          <span className="target-cell__code">{exclave.target}</span>
        </span>
      ),
    },
    {
      key: "server",
      header: "Server",
      headerClassName: "col-server",
      className: "col-server",
      render: (exclave) => (
        <span className="mono-muted">{exclave.baseUrl.replace(/^https?:\/\//, "")}</span>
      ),
    },
    {
      key: "token",
      header: "Token",
      headerClassName: "col-token",
      className: "col-token",
      render: (exclave) => <TokenBadge icon="lock">{tokenSuffix(exclave.token)}</TokenBadge>,
    },
    {
      key: "created",
      header: "Created",
      headerClassName: "col-created",
      className: "col-created",
      render: (exclave) => <DateCell at={exclave.createdAt} />,
    },
    {
      key: "status",
      header: "Status",
      render: (exclave) => {
        const presence = deriveExclavePresence(exclave);

        return (
          <>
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
            <span className="status-sub">
              {exclave.binaryVersion ? `v${exclave.binaryVersion}` : "version unknown"}
              {exclave.binaryVersionOutdated ? (
                <span
                  className="version-badge"
                  title="This binary was built by an older Hub. It keeps working; rebuild the artifact to update it."
                >
                  outdated
                </span>
              ) : null}
            </span>
            <UpdateBadge exclave={exclave} />
            {(exclave.conflictCount ?? 0) > 0 ? (
              <span
                className="conflict-badge"
                title="A second connection tried to take this exclave's slot and was rejected"
              >
                <Icon name="alert" size={11} />
                {exclave.conflictCount}
              </span>
            ) : null}
          </>
        );
      },
    },
    {
      key: "actions",
      header: <span className="visually-hidden">Actions</span>,
      headerClassName: "th-actions",
      className: "td-actions",
      render: (exclave) => (
        <RowActions>
          {exclave.downloads > 0 ? (
            <span className="download-tally" title={`${exclave.downloads} downloads`}>
              <Icon name="download" size={12} />
              {exclave.downloads}
            </span>
          ) : null}
          <IconButton
            className="icon-button--bordered"
            icon="refresh"
            label={`Update ${exclave.name}`}
            loading={updatingId === exclave.id}
            onClick={() => void updateRow(exclave)}
            disabled={exclave.status === "revoked" || updatingId !== null || fleetUpdating}
            title={
              exclave.status === "revoked"
                ? "Revoked exclaves cannot be updated"
                : "Build a new release for this exclave"
            }
          />
          <IconButton
            className="icon-button--bordered"
            icon="download"
            label={`Download ${exclave.name} artifact`}
            loading={downloadingId === exclave.id}
            onClick={() => void downloadRow(exclave)}
            disabled={exclave.status === "revoked"}
            title={
              exclave.status === "revoked"
                ? "Revoked exclaves cannot be downloaded"
                : `Download artifact · ${formatBytes(exclave.sizeBytes)}`
            }
          />
          <IconButton
            className="icon-button--bordered icon-button--danger"
            icon="trash"
            size={15}
            label={`Delete ${exclave.name}`}
            title={`Delete ${exclave.name}`}
            onClick={() => deletion.request(exclave)}
          />
        </RowActions>
      ),
    },
  ];

  return (
    <div className="page">
      <PageHeader
        eyebrow="Access control"
        title="Exclaves"
        description="Self-contained MCP exclaves with an embedded token. Build one for each agent, then download the artifact."
        actions={
          <span className="update-actions">
            <Button
              variant="quiet"
              icon="refresh"
              loading={fleetUpdating}
              onClick={() => void updateFleet()}
              disabled={fleetUpdating || updatingId !== null || (exclaves?.length ?? 0) === 0}
            >
              Update fleet
            </Button>
            <Button icon="plus" onClick={() => setBuildOpen(true)}>
              Build exclave
            </Button>
          </span>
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

      <Panel>
        <PanelHead
          title="Issued exclaves"
          count={exclaves?.length ?? "—"}
          status={
            <PhasePill
              phase={phase}
              connectingTitle="Waiting for the first snapshot from the hub."
              offlineTitle="The live feed is down; the table shows the last known hub state until it reconnects."
            />
          }
        >
          <Button
            variant="quiet"
            size="small"
            icon="refresh"
            onClick={refresh}
            disabled={loading || resyncing}
          >
            Refresh
          </Button>
        </PanelHead>

        {error ? (
          <PanelError message={error} onRetry={refresh} />
        ) : (
          <DataTable
            tableClassName="exclaves-table"
            columns={columns}
            rows={exclaves ?? []}
            rowKey={(exclave) => exclave.id}
            loading={loading && !exclaves}
            rowClassName={(exclave) =>
              exclave.status === "revoked" ? "exclave-row is-revoked" : "exclave-row"
            }
            onRowActivate={(exclave) => setDetailId(exclave.id)}
            empty={
              <EmptyState
                icon="exclaves"
                title="No exclaves yet"
                description="Build your first exclave to connect an agent to the gateway."
                action={
                  <Button size="small" icon="plus" onClick={() => setBuildOpen(true)}>
                    Build exclave
                  </Button>
                }
              />
            }
          />
        )}
      </Panel>

      <ExclaveDetailDialog
        exclave={selected}
        live={phase === "live"}
        onClose={() => setDetailId(null)}
        onDownload={(exclave) => void downloadRow(exclave)}
        downloading={downloadingId !== null}
        onDelete={deletion.request}
        onUpdate={updateRow}
        onRollback={rollbackRow}
        updating={updatingId !== null}
      />

      <ConfirmDialog
        open={deletion.target !== null}
        title="Delete exclave?"
        description={`“${deletion.target?.name ?? ""}” will be removed completely: its record, the stored artifact and any live session. Its binary stops working, and the name can be reused for a new build. Revoke instead if you only want to cut off access.`}
        confirmLabel="Delete exclave"
        pending={deletion.pending}
        error={deletion.error}
        onConfirm={() => void deletion.confirm()}
        onClose={deletion.dismiss}
      />

      <BuildExclaveDialog
        open={buildOpen}
        mockApi={mockApi}
        onClose={() => setBuildOpen(false)}
        onBuild={buildExclave}
        onBuilt={(response) => {
          // A hub `exclave.created` can land before this HTTP response (and
          // vice versa). The merge keeps the first arrival and never rolls a
          // download tally backwards.
          live.upsert(response.exclave);
        }}
        onDownload={async (exclave) => {
          await downloadExclaveArtifact(exclave.id);
          live.bumpDownloads(exclave.id);
        }}
      />
    </div>
  );
}
