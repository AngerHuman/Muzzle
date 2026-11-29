import { useCallback, useEffect, useState } from "react";
import { ApiError, listSources } from "../api";
import { EmptyState, InlineError, PageHeader, TableLoading } from "../components/Ui";
import { formatRelative } from "../format";
import { Icon } from "../icons";
import { isSourceSummary, type SourceSummary } from "../shared/types";

/**
 * External secret sources, read-only.
 *
 * M-A has no create/edit surface: a source is configured through the API
 * (`POST /api/sources`), and this page reports what the gateway will actually
 * drive (docs/adapters.md §9). Everything here is a fact from
 * `GET /api/sources`: `decryptable` is the last known ability to read the
 * source, `lastError` is what the last failed sync or probe said, and the
 * credential column is an environment variable *name* — the value never
 * crosses the wire.
 */
export function SourcesPage() {
  const [sources, setSources] = useState<SourceSummary[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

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
      setError(
        loadError instanceof ApiError ? loadError.message : "The source list is unavailable.",
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const shown = sources ?? [];
  const enabled = shown.filter((source) => source.enabled).length;

  return (
    <div className="page">
      <PageHeader
        eyebrow="External stores"
        title="Sources"
        description="Where bound secrets actually live. The gateway keeps the policy, the source keeps the value. Configured through the API; this view is read-only."
        actions={
          <button
            className="button button--quiet button--small"
            type="button"
            onClick={() => void load()}
            disabled={loading}
          >
            <Icon name="refresh" size={14} />
            Refresh
          </button>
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
                <th>Last sync</th>
                <th>Last error</th>
                <th>Credential</th>
              </tr>
            </thead>
            <tbody>
              {loading && !sources ? (
                <TableLoading columns={7} rows={4} />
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
                          <span className="exclave-cell__id">
                            {source.config.cliPath ?? source.id}
                          </span>
                        </span>
                      </div>
                    </td>
                    <td>
                      <span className="mono-muted">{source.kind}</span>
                    </td>
                    <FlagState label="Enabled" on={source.enabled} />
                    <FlagState label="Decryptable" on={source.decryptable} />
                    <td>
                      {source.lastSyncAt ? (
                        <span className="date-cell date-cell--plain" title={source.lastSyncAt}>
                          {formatRelative(source.lastSyncAt)}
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
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7}>
                    {/* With an error the panel above already says what is wrong. */}
                    {!error ? (
                      <EmptyState
                        icon="server"
                        title="No sources configured"
                        description="A source is added through the API (POST /api/sources) with the name of the environment variable holding its credential. This console only reads them back."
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
