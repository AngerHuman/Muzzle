import { useCallback, useEffect, useState } from "react";
import { ApiError, apiErrorMessage, listSourceKinds, listSources } from "../api";
import { AddSourceDialog } from "../components/AddSourceDialog";
import { SourceItemsDialog } from "../components/SourceItemsDialog";
import { EmptyState, InlineError, PageHeader, TableLoading } from "../components/Ui";
import { formatRelative } from "../format";
import { Icon } from "../icons";
import {
  isSourceKindDescriptor,
  isSourceSummary,
  type SourceKindDescriptor,
  type SourceSummary,
} from "../shared/types";

/**
 * External secret sources.
 *
 * Lists configured sources from `GET /api/sources` (`decryptable`, `lastError`,
 * `status`). Creating one uses the server-described config schema
 * (`GET /api/sources/kinds`); secret config values never cross the wire back to
 * the browser. A failure of the kinds endpoint is a known "feature unavailable"
 * state (the sources feature is gated server-side), so it is surfaced inside
 * the create dialog instead of degrading into an empty, unsubmittable form.
 */
export function SourcesPage() {
  const [sources, setSources] = useState<SourceSummary[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [kinds, setKinds] = useState<SourceKindDescriptor[]>([]);
  const [kindsError, setKindsError] = useState<string | null>(null);
  const [kindsLoading, setKindsLoading] = useState(true);
  const [addOpen, setAddOpen] = useState(false);
  const [bindTarget, setBindTarget] = useState<SourceSummary | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);

    try {
      const rows = await listSources();
      const valid = rows.filter(isSourceSummary);
      if (rows.length > 0 && valid.length === 0) {
        // A malformed list is not an empty one: say so instead of claiming
        // "no sources configured".
        setError("The source list came back malformed.");
        return;
      }
      setSources(valid);
    } catch (loadError) {
      // With MUZZLE_SOURCES off the whole route tree is unregistered, so the
      // list 404s too. Explain the capability instead of showing "Not found."
      setError(
        loadError instanceof ApiError && loadError.status === 404
          ? "The gateway does not expose the sources API (404). Enable the sources feature (MUZZLE_SOURCES) or use a newer server build."
          : apiErrorMessage(loadError, "The source list is unavailable."),
      );
    } finally {
      setLoading(false);
    }
  }, []);

  const loadKinds = useCallback(async () => {
    setKindsLoading(true);
    try {
      const rows = await listSourceKinds();
      const valid = rows.filter(isSourceKindDescriptor);
      setKinds(valid);
      if (rows.length === 0) {
        setKindsError(
          "The gateway publishes no source kinds, so adding sources is unavailable here.",
        );
      } else if (valid.length === 0) {
        // Mirror the list handler: an all-invalid reply is malformed, not empty.
        setKindsError("The server's source kinds came back malformed.");
      } else {
        // Keep the usable descriptors; a partially broken reply must not hide
        // the kinds that are still valid.
        setKindsError(null);
      }
    } catch (kindsFailure) {
      setKinds([]);
      setKindsError(
        kindsFailure instanceof ApiError && kindsFailure.status === 404
          ? "Adding sources is unavailable: GET /api/sources/kinds returned 404. The gateway's sources feature is disabled or the server predates the source-kinds endpoint; enable MUZZLE_SOURCES or upgrade the gateway."
          : apiErrorMessage(kindsFailure, "The source kinds could not be loaded."),
      );
    } finally {
      setKindsLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    void loadKinds();
  }, [load, loadKinds]);

  const shown = sources ?? [];
  const enabled = shown.filter((source) => source.enabled).length;

  return (
    <div className="page">
      <PageHeader
        eyebrow="External stores"
        title="Sources"
        description="Where bound secrets actually live. The gateway keeps the policy, the source keeps the value."
        actions={
          <>
            <button
              className="button button--primary button--small"
              type="button"
              onClick={() => setAddOpen(true)}
            >
              <Icon name="plus" size={14} />
              Add source
            </button>
            <button
              className="button button--quiet button--small"
              type="button"
              onClick={() => void load()}
              disabled={loading}
            >
              <Icon name="refresh" size={14} />
              Refresh
            </button>
          </>
        }
      />

      <section className="panel">
        <div className="panel__head">
          <div className="panel__title">
            Configured sources
            <span className="count-pill">{sources ? shown.length : "—"}</span>
          </div>
        </div>

        {error ? (
          <div className="panel__padded">
            <InlineError
              message={shown.length > 0 ? `${error} Showing the last successful read.` : error}
              onRetry={() => void load()}
            />
          </div>
        ) : null}

        <div className="table-wrap">
          <table className="data-table sources-table">
            <thead>
              <tr>
                <th>Source</th>
                <th>Kind</th>
                <th className="th-mode" title="Ops may use this source">
                  Enabled
                </th>
                <th className="th-mode" title="The source could be read at the last sync or probe">
                  Decryptable
                </th>
                <th>Status</th>
                <th>Last sync</th>
                <th>Last error</th>
                <th>Credential</th>
                <th className="th-mode">Items</th>
              </tr>
            </thead>
            <tbody>
              {loading && !sources ? (
                <TableLoading columns={9} rows={4} />
              ) : shown.length > 0 ? (
                shown.map((source) => (
                  <tr key={source.id}>
                    <td>
                      <div className="exclave-cell">
                        <span className="exclave-cell__icon">
                          <Icon name="server" size={17} />
                        </span>
                        <span className="exclave-cell__copy">
                          <span className="exclave-cell__name">{source.name}</span>
                          <span className="exclave-cell__id">{source.id}</span>
                        </span>
                      </div>
                    </td>
                    <td>
                      <span className="mono-muted">{source.kind}</span>
                    </td>
                    <FlagState label="Enabled" on={source.enabled} />
                    <FlagState label="Decryptable" on={source.decryptable} />
                    <td>
                      <span className="mono-muted">{source.status}</span>
                    </td>
                    <td>
                      {source.freshness.syncedAt ? (
                        <span
                          className="date-cell date-cell--plain"
                          title={source.freshness.syncedAt}
                        >
                          {formatRelative(source.freshness.syncedAt)}
                        </span>
                      ) : (
                        <span className="mono-muted">never</span>
                      )}
                    </td>
                    <td>{errorCell(source)}</td>
                    <td>
                      {source.credentialRef ? (
                        <span className="token-badge" title="Environment variable name">
                          <Icon name="key" size={11} />
                          {source.credentialRef}
                        </span>
                      ) : (
                        <span className="mono-muted">—</span>
                      )}
                    </td>
                    <td>
                      <button
                        className="button button--quiet button--small"
                        type="button"
                        onClick={() => setBindTarget(source)}
                        disabled={!source.enabled || !source.decryptable}
                        title="List this source's items and bind one"
                      >
                        <Icon name="key" size={12} />
                        Bind
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={9}>
                    {/* With an error the panel above already says what is wrong. */}
                    {!error ? (
                      <EmptyState
                        icon="server"
                        title="No sources configured"
                        description="Connect an external store to bind its items as policy rows, or configure sources through the API."
                        action={
                          <button
                            className="button button--primary button--small"
                            type="button"
                            onClick={() => setAddOpen(true)}
                          >
                            <Icon name="plus" size={14} />
                            Add source
                          </button>
                        }
                      />
                    ) : null}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="panel__foot">
          <span>
            {enabled} of {shown.length} enabled
          </span>
          <span className="panel__foot-note">
            <Icon name="lock" size={12} />
            Values stay in the source; the console shows presence and health only.
          </span>
        </div>
      </section>

      <AddSourceDialog
        open={addOpen}
        kinds={kinds}
        kindsError={kindsError}
        kindsLoading={kindsLoading}
        onClose={() => setAddOpen(false)}
        onCreated={() => void load()}
        onRetryKinds={() => void loadKinds()}
      />

      <SourceItemsDialog
        open={bindTarget !== null}
        source={bindTarget}
        onClose={() => setBindTarget(null)}
        onBound={() => {
          setBindTarget(null);
          void load();
        }}
      />
    </div>
  );
}

/** Enabled/decryptable as the same tick the secrets table uses for modes. */
function FlagState({ label, on }: { label: string; on: boolean }) {
  return (
    <td className="td-mode">
      <span className={`mode-state ${on ? "mode-state--on" : "mode-state--off"}`}>
        <span className="visually-hidden">{label}: </span>
        {on ? <Icon name="check" size={13} /> : <span aria-hidden="true">—</span>}
        <span>{on ? "On" : "Off"}</span>
      </span>
    </td>
  );
}

/** Last error verbatim (it is already sanitized upstream), clipped to the cell. */
function errorCell(source: SourceSummary) {
  if (!source.lastError) return <span className="mono-muted">—</span>;

  const text = source.lastError;
  const summary = text.length > 80 ? `${text.slice(0, 80)}…` : text;
  return (
    <span className="mono-muted" title={text}>
      {summary}
    </span>
  );
}
