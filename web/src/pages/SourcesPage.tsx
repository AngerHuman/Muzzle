import { useCallback, useState } from "react";
import {
  apiErrorMessage,
  apiErrorStatus,
  listSourceKinds,
  listSources,
  MalformedReply,
  syncSource,
} from "../api";
import { AddSourceDialog } from "../components/AddSourceDialog";
import { Button, IconButton } from "../components/Button";
import {
  ClipText,
  DateCell,
  FlagCell,
  IdentityCell,
  RowActions,
  TokenBadge,
} from "../components/cells";
import { type Column, DataTable } from "../components/DataTable";
import { EditSourceDialog } from "../components/EditSourceDialog";
import { Panel, PanelError, PanelFoot, PanelHead } from "../components/Panel";
import { EmptyState, PageHeader } from "../components/Ui";
import { useAsync } from "../hooks/useAsync";
import {
  isSourceKindDescriptor,
  isSourceSummary,
  SECRET_MODE_OPTIONS,
  type SecretModes,
  type SourceSummary,
  sourceDefaultModes,
} from "../shared/types";

/**
 * External secret sources.
 *
 * Lists configured sources from `GET /api/sources` (`decryptable`, `lastError`,
 * `status`). Creating one uses the server-described config schema
 * (`GET /api/sources/kinds`); secret config values never cross the wire back to
 * the browser. Every sync imports and reconciles the items the source reports —
 * there is no manual bind; the console only edits what the API exposes (name,
 * default access modes).
 */
export function SourcesPage() {
  const [addOpen, setAddOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<SourceSummary | null>(null);
  const [syncingId, setSyncingId] = useState<string | null>(null);

  const {
    data: sources,
    error,
    loading,
    reload: reloadSources,
  } = useAsync(
    useCallback(async () => {
      const rows = await listSources();
      const valid = rows.filter(isSourceSummary);
      if (rows.length > 0 && valid.length === 0) {
        // A malformed list is not an empty one: say so instead of claiming
        // "no sources configured".
        throw new MalformedReply("The source list came back malformed.");
      }
      return valid;
    }, []),
    { fallback: "The source list is unavailable.", mapError: sourceListError },
  );

  /**
   * The create form is built from these descriptors, so a reply that cannot be
   * used is an error with its own text, not an empty form.
   */
  const {
    data: kinds,
    error: kindsError,
    loading: kindsLoading,
    reload: reloadKinds,
  } = useAsync(
    useCallback(async () => {
      const rows = await listSourceKinds();
      const valid = rows.filter(isSourceKindDescriptor);
      if (rows.length === 0) {
        throw new MalformedReply(
          "The gateway publishes no source kinds, so adding sources is unavailable here.",
        );
      }
      if (valid.length === 0) {
        // Mirror the list handler: an all-invalid reply is malformed, not empty.
        throw new MalformedReply("The server's source kinds came back malformed.");
      }
      return valid;
    }, []),
    {
      fallback: "The source kinds could not be loaded.",
      mapError: sourceKindsError,
      // Nothing to describe until the create form is on screen, so the read
      // waits for it instead of running on every visit for nothing.
      enabled: addOpen,
    },
  );

  const shown = sources ?? [];
  const enabled = shown.filter((source) => source.enabled).length;

  /** Manual reconcile: import/reconcile everything the source reports now. */
  const syncOne = async (source: SourceSummary) => {
    if (syncingId !== null) return;
    setSyncingId(source.id);
    try {
      await syncSource(source.id);
      await reloadSources();
    } catch {
      // A failed sync already shows up in the row's health columns after the
      // reload; there is nothing else to surface here.
      await reloadSources();
    } finally {
      setSyncingId(null);
    }
  };

  const defaultModesBadges = (modes: SecretModes): string[] =>
    SECRET_MODE_OPTIONS.filter((option) => modes[option.key]).map((option) => option.key);

  const columns: Column<SourceSummary>[] = [
    {
      key: "source",
      header: "Source",
      render: (source) => <IdentityCell icon="server" name={source.name} id={source.id} />,
    },
    {
      key: "kind",
      header: "Kind",
      render: (source) => <span className="mono-muted">{source.kind}</span>,
    },
    {
      key: "enabled",
      header: "Enabled",
      headerClassName: "th-mode",
      headerTitle: "Ops may use this source",
      className: "td-mode",
      render: (source) => <FlagCell label="Enabled" on={source.enabled} />,
    },
    {
      key: "decryptable",
      header: "Decryptable",
      headerClassName: "th-mode",
      headerTitle: "The source could be read at the last sync or probe",
      className: "td-mode",
      render: (source) => <FlagCell label="Decryptable" on={source.decryptable} />,
    },
    {
      key: "status",
      header: "Status",
      render: (source) => <span className="mono-muted">{source.status}</span>,
    },
    {
      key: "synced",
      header: "Last sync",
      render: (source) =>
        source.freshness.syncedAt ? (
          <DateCell at={source.freshness.syncedAt} plain />
        ) : (
          <span className="mono-muted">never</span>
        ),
    },
    {
      key: "lastError",
      header: "Last error",
      render: (source) =>
        source.lastError ? (
          <ClipText text={source.lastError} max={80} />
        ) : (
          <span className="mono-muted">—</span>
        ),
    },
    {
      key: "credential",
      header: "Credential",
      render: (source) =>
        source.credentialRef ? (
          <TokenBadge icon="key" title="Environment variable name">
            {source.credentialRef}
          </TokenBadge>
        ) : (
          <span className="mono-muted">—</span>
        ),
    },
    {
      key: "defaultModes",
      header: "Default modes",
      headerTitle: "Access modes newly imported items receive",
      render: (source) => {
        const active = defaultModesBadges(sourceDefaultModes(source));
        if (active.length === 0) return <span className="mono-muted">none</span>;
        return (
          <span className="scope-list" title="Applied to newly imported items only">
            {active.map((mode) => (
              <span className="scope-chip" key={mode}>
                {mode}
              </span>
            ))}
          </span>
        );
      },
    },
    {
      key: "actions",
      header: <span className="visually-hidden">Actions</span>,
      headerClassName: "th-actions",
      className: "td-actions",
      render: (source) => (
        <RowActions>
          <IconButton
            className="icon-button--bordered"
            icon="refresh"
            size={15}
            label={`Sync ${source.name}`}
            title={`Sync ${source.name}`}
            disabled={!source.enabled || syncingId === source.id}
            onClick={() => void syncOne(source)}
          />
          {/* Edit stays available on a disabled or locked row: the name and the
              default modes are what the operator needs to fix, and neither
              requires the source to answer. */}
          <IconButton
            className="icon-button--bordered"
            icon="edit"
            size={15}
            label={`Edit ${source.name}`}
            title={`Edit ${source.name}`}
            onClick={() => setEditTarget(source)}
          />
        </RowActions>
      ),
    },
  ];

  return (
    <div className="page">
      <PageHeader
        eyebrow="External stores"
        title="Sources"
        description="Where bound secrets actually live. The gateway keeps the policy, the source keeps the value."
        actions={
          <>
            <Button size="small" icon="plus" onClick={() => setAddOpen(true)}>
              Add source
            </Button>
            <Button
              variant="quiet"
              size="small"
              icon="refresh"
              onClick={reloadSources}
              disabled={loading}
            >
              Refresh
            </Button>
          </>
        }
      />

      <Panel>
        <PanelHead title="Configured sources" count={sources ? shown.length : "—"} />

        {error ? (
          <PanelError message={error} onRetry={reloadSources} stale={shown.length > 0} />
        ) : null}

        <DataTable
          tableClassName="sources-table"
          columns={columns}
          rows={shown}
          rowKey={(source) => source.id}
          loading={loading && !sources}
          empty={
            /* With an error the panel above already says what is wrong. */
            !error ? (
              <EmptyState
                icon="server"
                title="No sources configured"
                description="Connect an external store and every item it reports is imported automatically, or configure sources through the API."
                action={
                  <Button size="small" icon="plus" onClick={() => setAddOpen(true)}>
                    Add source
                  </Button>
                }
              />
            ) : null
          }
        />

        <PanelFoot
          left={`${enabled} of ${shown.length} enabled`}
          icon="lock"
          note="Values stay in the source; the console shows presence and health only."
        />
      </Panel>

      <AddSourceDialog
        open={addOpen}
        kinds={kinds ?? []}
        kindsError={kindsError}
        kindsLoading={kindsLoading}
        onClose={() => setAddOpen(false)}
        onCreated={reloadSources}
        onRetryKinds={reloadKinds}
      />

      <EditSourceDialog
        open={editTarget !== null}
        source={editTarget}
        onClose={() => setEditTarget(null)}
        onSaved={reloadSources}
      />
    </div>
  );
}

/**
 * The sources routes are always registered now, so a 404 means the gateway is
 * older than this console. Say that instead of showing "Not found."
 */
function sourceListError(cause: unknown): string {
  if (cause instanceof MalformedReply) return cause.message;
  if (apiErrorStatus(cause) === 404) {
    return "The gateway does not expose the sources API (404). This console expects a newer gateway build.";
  }
  return apiErrorMessage(cause, "The source list is unavailable.");
}

/** Same 404 story for the descriptors that build the create form. */
function sourceKindsError(cause: unknown): string {
  if (cause instanceof MalformedReply) return cause.message;
  if (apiErrorStatus(cause) === 404) {
    return "Adding sources is unavailable: GET /api/sources/kinds returned 404, so the gateway predates the source-kinds endpoint. Upgrade the gateway.";
  }
  return apiErrorMessage(cause, "The source kinds could not be loaded.");
}
