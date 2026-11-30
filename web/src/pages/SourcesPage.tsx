import { type FormEvent, useCallback, useEffect, useState } from "react";
import { ApiError, createSource, listSourceKinds, listSources, probeSource } from "../api";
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
  const [adding, setAdding] = useState(false);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [kinds, setKinds] = useState<SourceKindDescriptor[]>([]);
  const [kind, setKind] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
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
      setError(
        loadError instanceof ApiError ? loadError.message : "The source list is unavailable.",
      );
    } finally {
      setLoading(false);
    }
  }, []);

  const loadKinds = useCallback(async () => {
    try {
      const rows = await listSourceKinds();
      const valid = rows.filter(isSourceKindDescriptor);
      setKinds(valid);
      setKind((current) => (current === "" ? (valid[0]?.kind ?? "") : current));
    } catch {
      // Without descriptors the form cannot render; the page still lists sources.
      setKinds([]);
    }
  }, []);

  useEffect(() => {
    void load();
    void loadKinds();
  }, [load, loadKinds]);

  const activeKind = kinds.find((entry) => entry.kind === kind);

  const resetForm = () => {
    setName("");
    setBaseUrl("");
    setValues({});
  };

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    setSaving(true);
    setFormError(null);
    try {
      if (!activeKind) throw new ApiError("Choose a source kind first.", 400);
      const config: Record<string, unknown> = {};
      for (const field of activeKind.config.fields) {
        const raw = (values[field.name] ?? "").trim();
        if (raw === "") continue;
        config[field.name] = field.type === "int" ? Number(raw) : raw;
      }
      const created = await createSource({
        name: name.trim(),
        kind: activeKind.kind,
        baseUrl: activeKind.requiresBaseUrl ? baseUrl.trim() : null,
        config,
      });
      try {
        await probeSource(created.id);
      } catch {
        // Probe error is recorded on the source row and shown after reload.
      }
      resetForm();
      setAdding(false);
      await load();
    } catch (createError) {
      setFormError(createError instanceof ApiError ? createError.message : "Could not add source.");
    } finally {
      setSaving(false);
    }
  };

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
              onClick={() => {
                setFormError(null);
                setAdding((prev) => !prev);
              }}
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

      {adding ? (
        <section className="panel">
          <div className="panel__head">
            <div className="panel__title">Connect a source</div>
          </div>
          <form className="panel__padded" onSubmit={(e) => void handleCreate(e)}>
            {formError ? <InlineError message={formError} /> : null}
            <div className="form-grid">
              <label className="field">
                <span className="field__label">Name</span>
                <input
                  className="input"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="home-vault"
                  required
                />
              </label>
              <label className="field">
                <span className="field__label">Kind</span>
                <select
                  className="input"
                  value={kind}
                  onChange={(e) => {
                    setKind(e.target.value);
                    setValues({});
                  }}
                  required
                >
                  {kinds.map((entry) => (
                    <option key={entry.kind} value={entry.kind}>
                      {entry.kind}
                    </option>
                  ))}
                </select>
              </label>
              {activeKind?.requiresBaseUrl ? (
                <label className="field">
                  <span className="field__label">Server URL</span>
                  <input
                    className="input"
                    type="url"
                    value={baseUrl}
                    onChange={(e) => setBaseUrl(e.target.value)}
                    placeholder="https://vault.example.com"
                    required
                  />
                </label>
              ) : null}
              {(activeKind?.config.fields ?? []).map((field) => {
                const fieldId = `source-config-${field.name}`;
                return (
                  <label className="field" key={field.name} htmlFor={fieldId}>
                    <span className="field__label">{field.label}</span>
                    {field.type === "enum" ? (
                      <select
                        id={fieldId}
                        className="input"
                        value={values[field.name] ?? ""}
                        onChange={(e) =>
                          setValues((prev) => ({ ...prev, [field.name]: e.target.value }))
                        }
                        required={field.required}
                      >
                        <option value="">—</option>
                        {(field.values ?? []).map((option) => (
                          <option key={option} value={option}>
                            {option}
                          </option>
                        ))}
                      </select>
                    ) : (
                      <input
                        id={fieldId}
                        className="input"
                        type={
                          field.type === "secret"
                            ? "password"
                            : field.type === "int"
                              ? "number"
                              : field.type === "email"
                                ? "email"
                                : "text"
                        }
                        value={values[field.name] ?? ""}
                        onChange={(e) =>
                          setValues((prev) => ({ ...prev, [field.name]: e.target.value }))
                        }
                        placeholder={field.hint ?? field.name}
                        title={field.hint}
                        required={field.required}
                        min={field.min}
                        max={field.max}
                        maxLength={field.maxLength}
                        autoComplete="off"
                      />
                    )}
                  </label>
                );
              })}
            </div>
            {/* The server publishes the relations; the form states them instead
                of letting the operator discover them as a 422. */}
            {activeKind &&
            (activeKind.config.atLeastOneOf.length > 0 || activeKind.config.together.length > 0) ? (
              <p className="mono-muted" style={{ marginTop: 8 }}>
                {activeKind.config.atLeastOneOf.length > 0
                  ? `Provide one of: ${activeKind.config.atLeastOneOf.join(", ")}. `
                  : ""}
                {activeKind.config.together
                  .map((group) => `Provide all of ${group.join(", ")} or none of them.`)
                  .join(" ")}
              </p>
            ) : null}
            <div className="panel__actions" style={{ marginTop: 12, display: "flex", gap: 8 }}>
              <button
                className="button button--primary button--small"
                type="submit"
                disabled={saving}
              >
                {saving ? "Connecting…" : "Connect"}
              </button>
              <button
                className="button button--quiet button--small"
                type="button"
                onClick={() => setAdding(false)}
                disabled={saving}
              >
                Cancel
              </button>
            </div>
          </form>
        </section>
      ) : null}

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
