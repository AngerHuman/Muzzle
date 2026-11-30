import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, createSecret, deleteSecret, listSecrets, updateSecret } from "../api";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { SecretDialog } from "../components/SecretDialog";
import type { Notify } from "../components/Toast";
import { EmptyState, InlineError, PageHeader, StatCard, TableLoading } from "../components/Ui";
import { formatRelative } from "../format";
import { Icon } from "../icons";
import {
  isBoundFieldMarker,
  isBoundSecret,
  SECRET_TYPE_LABELS,
  type SecretDraft,
  type SecretFreshness,
  type SecretModes,
  type SecretRecord,
} from "../shared/types";

type ModeKey = keyof SecretModes;
type ModeFilter = "all" | ModeKey;

const modes: { key: ModeKey; label: string; description: string }[] = [
  { key: "plain", label: "Plain", description: "Value is returned to the agent" },
  { key: "inject", label: "Inject", description: "Passed to a subprocess environment" },
  { key: "rest", label: "REST", description: "Request executed by the gateway" },
];

/** `null` means the dialog is closed. */
type DialogState = { secret: SecretRecord | null } | null;

export function SecretsPage({ notify }: { notify: Notify }) {
  const [secrets, setSecrets] = useState<SecretRecord[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<ModeFilter>("all");
  const [dialog, setDialog] = useState<DialogState>(null);
  const [pendingDelete, setPendingDelete] = useState<SecretRecord | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);

    try {
      setSecrets(await listSecrets());
    } catch (loadError) {
      setError(
        loadError instanceof ApiError ? loadError.message : "The secret list is unavailable.",
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const counts = useMemo(() => {
    const source = secrets ?? [];
    return {
      total: source.length,
      plain: source.filter((secret) => secret.modes.plain).length,
      inject: source.filter((secret) => secret.modes.inject).length,
      rest: source.filter((secret) => secret.modes.rest).length,
    };
  }, [secrets]);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const source = secrets ?? [];

    return source.filter((secret) => {
      if (mode !== "all" && !secret.modes[mode]) return false;
      if (!needle) return true;

      const haystack = [
        secret.key,
        secret.type,
        secret.note,
        // Presence markers are not content: a search for "EMPTY" must not
        // match every bound secret.
        ...Object.values(secret.maskedFields).flatMap((value) =>
          typeof value === "string" && !isBoundFieldMarker(value) ? [value] : [],
        ),
        secret.source ?? "",
        secret.externalRef ?? "",
        ...secret.allowedDomains,
        ...secret.allowedBins,
      ]
        .join(" ")
        .toLowerCase();

      return haystack.includes(needle);
    });
  }, [secrets, query, mode]);

  const filtering = query.trim().length > 0 || mode !== "all";

  async function saveSecret(draft: SecretDraft) {
    const editing = dialog?.secret ?? null;

    if (editing) {
      // Empty fields are simply not sent: the server keeps the stored values.
      // A bound secret holds no value to change, so the body is policies only.
      const updated = await updateSecret(editing.id, draft, { bound: isBoundSecret(editing) });

      setSecrets((current) =>
        current
          ? current.map((secret) => (secret.id === updated.id ? updated : secret))
          : [updated],
      );
      notify("Secret updated", updated.key, "success");
    } else {
      const created = await createSecret(draft);

      // The server lists secrets by ascending creation time; keep the table in step.
      setSecrets((current) => (current ? [...current, created] : [created]));
      notify("Secret added", created.key, "success");
    }

    setDialog(null);
  }

  async function confirmDelete() {
    if (!pendingDelete) return;

    setDeleting(true);
    setDeleteError(null);

    try {
      await deleteSecret(pendingDelete.id);
      setSecrets((current) =>
        current ? current.filter((secret) => secret.id !== pendingDelete.id) : current,
      );
      notify("Secret deleted", pendingDelete.key, "success");
      setPendingDelete(null);
    } catch (failure) {
      setDeleteError(
        failure instanceof ApiError ? failure.message : "The secret could not be deleted.",
      );
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Vault inventory"
        title="Secrets"
        description="Every credential the gateway can broker, with the access modes it is allowed to use."
        actions={
          <button
            className="button button--primary"
            type="button"
            onClick={() => setDialog({ secret: null })}
          >
            <Icon name="plus" size={16} />
            Add secret
          </button>
        }
      />

      <div className="stats-grid stats-grid--four">
        <StatCard
          icon="key"
          label="Total secrets"
          value={secrets ? counts.total : "—"}
          detail="in the vault"
        />
        <StatCard
          icon="eye"
          label="Plain"
          value={secrets ? counts.plain : "—"}
          detail="returned to agents"
          tone={counts.plain > 0 ? "danger" : "accent"}
        />
        <StatCard
          icon="terminal"
          label="Inject"
          value={secrets ? counts.inject : "—"}
          detail="subprocess environment"
        />
        <StatCard
          icon="globe"
          label="REST"
          value={secrets ? counts.rest : "—"}
          detail="proxied by the gateway"
          tone="accent"
        />
      </div>

      <div className="mode-legend">
        {modes.map((item) => (
          <span className="mode-legend__item" key={item.key}>
            <code>{item.key}</code>
            <span>{item.description}</span>
          </span>
        ))}
      </div>

      <section className="panel">
        <div className="panel__head panel__head--toolbar">
          <div className="panel__title">
            Vault inventory
            <span className="count-pill">{secrets?.length ?? "—"}</span>
          </div>

          <div className="toolbar">
            <div className="search">
              <Icon name="search" size={16} />
              <input
                className="search__input"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search keys, domains, binaries…"
                aria-label="Search secrets"
                spellCheck={false}
              />
              {query ? (
                <button
                  className="search__clear"
                  type="button"
                  onClick={() => setQuery("")}
                  aria-label="Clear search"
                >
                  <Icon name="x" size={14} />
                </button>
              ) : null}
            </div>

            <fieldset className="filter-chips">
              <legend className="visually-hidden">Filter by access mode</legend>
              <button
                className={`filter-chip ${mode === "all" ? "is-active" : ""}`}
                type="button"
                onClick={() => setMode("all")}
                aria-pressed={mode === "all"}
              >
                All
                <span>{counts.total}</span>
              </button>
              {modes.map((item) => (
                <button
                  className={`filter-chip ${mode === item.key ? "is-active" : ""}`}
                  type="button"
                  key={item.key}
                  onClick={() => setMode(item.key)}
                  aria-pressed={mode === item.key}
                  title={item.description}
                >
                  {item.label}
                  <span>{counts[item.key]}</span>
                </button>
              ))}
            </fieldset>
          </div>
        </div>

        {error ? (
          <div className="panel__padded">
            <InlineError message={error} onRetry={() => void load()} />
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table secrets-table">
              <thead>
                <tr>
                  <th>Secret</th>
                  <th className="th-mode" title="Secret value can be returned to the agent">
                    Plain
                  </th>
                  <th className="th-mode" title="Secret is injected into a subprocess environment">
                    Inject
                  </th>
                  <th className="th-mode" title="HTTP request is executed by the gateway">
                    REST
                  </th>
                  <th className="col-scope">Scope</th>
                  <th className="col-updated">Updated</th>
                  <th className="th-actions">
                    <span className="visually-hidden">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {loading && !secrets ? (
                  <TableLoading columns={7} rows={6} />
                ) : filtered.length > 0 ? (
                  filtered.map((secret) => (
                    <tr key={secret.id}>
                      <td>
                        <SecretIdentity secret={secret} />
                      </td>
                      <ModeState label="Plain" enabled={secret.modes.plain} />
                      <ModeState label="Inject" enabled={secret.modes.inject} />
                      <ModeState label="REST" enabled={secret.modes.rest} />
                      <td className="col-scope">
                        <Scope secret={secret} />
                      </td>
                      <td className="col-updated">
                        <span
                          className="date-cell date-cell--plain"
                          title={new Date(secret.updatedAt).toISOString()}
                        >
                          {formatRelative(secret.updatedAt)}
                        </span>
                      </td>
                      <td className="td-actions">
                        <span className="row-actions">
                          <button
                            className="icon-button icon-button--bordered"
                            type="button"
                            onClick={() => setDialog({ secret })}
                            title={`Edit ${secret.key}`}
                            aria-label={`Edit ${secret.key}`}
                          >
                            <Icon name="edit" size={15} />
                          </button>
                          <button
                            className="icon-button icon-button--bordered icon-button--danger"
                            type="button"
                            onClick={() => {
                              setDeleteError(null);
                              setPendingDelete(secret);
                            }}
                            title={`Delete ${secret.key}`}
                            aria-label={`Delete ${secret.key}`}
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
                        icon={filtering ? "search" : "key"}
                        title={filtering ? "No secrets match" : "No secrets in the vault"}
                        description={
                          filtering
                            ? "Try another key, domain or access mode."
                            : "Add the first credential the gateway is allowed to broker."
                        }
                        action={
                          filtering ? (
                            <button
                              className="button button--ghost button--small"
                              type="button"
                              onClick={() => {
                                setQuery("");
                                setMode("all");
                              }}
                            >
                              Clear filters
                            </button>
                          ) : (
                            <button
                              className="button button--primary button--small"
                              type="button"
                              onClick={() => setDialog({ secret: null })}
                            >
                              <Icon name="plus" size={15} />
                              Add secret
                            </button>
                          )
                        }
                      />
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}

        <div className="panel__foot">
          <span>
            Showing {filtered.length} of {secrets?.length ?? 0}
          </span>
          <span className="panel__foot-note">
            <Icon name="lock" size={12} />
            Values are masked. Plain access is off unless explicitly enabled.
          </span>
        </div>
      </section>

      <SecretDialog
        open={dialog !== null}
        secret={dialog?.secret ?? null}
        onClose={() => setDialog(null)}
        onSubmit={saveSecret}
      />

      <ConfirmDialog
        open={pendingDelete !== null}
        title="Delete secret?"
        description={`“${pendingDelete?.key ?? ""}” will be removed from the vault. Agents holding it lose access immediately.`}
        confirmLabel="Delete secret"
        pending={deleting}
        error={deleteError}
        onConfirm={() => void confirmDelete()}
        onClose={() => {
          if (deleting) return;
          setPendingDelete(null);
        }}
      />
    </div>
  );
}

/** Non-sensitive payload fields (username, URIs, brand…) shown next to the masked value. */
function visibleSummary(secret: SecretRecord): string {
  return Object.entries(secret.maskedFields)
    .filter(([name, value]) => {
      if (name === "type") return false;
      if (Array.isArray(value)) return value.length > 0;
      if (typeof value === "string" && isBoundFieldMarker(value)) return false;
      return typeof value === "string" && value !== "" && !value.includes("•");
    })
    .map(([name, value]) =>
      Array.isArray(value) ? `${name}: ${value.length}` : `${name}: ${value}`,
    )
    .join(", ");
}

/**
 * Row subtitle: one masked field (the password/number/value mask) followed by
 * the verbatim fields — no "primary" concept, the shape falls out of the
 * payload itself.
 */
function rowSubtitle(secret: SecretRecord): string {
  if (secret.corrupt) return "unreadable payload";
  const maskedEntry = Object.entries(secret.maskedFields).find(
    ([name, value]) => name !== "type" && typeof value === "string" && value.includes("•"),
  );
  const parts = [
    typeof maskedEntry?.[1] === "string" ? maskedEntry[1] : "",
    visibleSummary(secret),
    secret.note,
  ];
  return parts.filter((part) => part !== "").join(" · ");
}

/**
 * Identity cell: the key and its type, and — for a bound secret — the source
 * that owns the value with the age of the copy the gateway serves, plus any
 * upstream state that changes what the row means. A bound row never renders a
 * payload: the browser receives presence, not values.
 */
function SecretIdentity({ secret }: { secret: SecretRecord }) {
  const bound = isBoundSecret(secret);

  return (
    <div className="secret-cell">
      <span className="secret-cell__icon">
        <Icon name="key" size={16} />
      </span>
      <span className="secret-cell__copy">
        <span className="secret-cell__key">
          {secret.key}
          <span className="type-badge">{SECRET_TYPE_LABELS[secret.type]}</span>
        </span>
        {bound ? (
          <BoundOrigin secret={secret} />
        ) : (
          <span className="secret-cell__value">{rowSubtitle(secret)}</span>
        )}
        {bound ? <BoundFlags secret={secret} /> : null}
      </span>
    </div>
  );
}

/** `managed by <source> · <freshness>`; the title carries the upstream ref. */
function BoundOrigin({ secret }: { secret: SecretRecord }) {
  const owner = secret.source ? `managed by ${secret.source}` : "managed by an external source";
  const syncedAt = secret.freshness?.mode === "cache" ? secret.freshness.syncedAt : null;
  const detail = [
    secret.externalRef ? `ref ${secret.externalRef}` : null,
    syncedAt ? `synced ${new Date(syncedAt).toISOString()}` : null,
  ]
    .filter((part) => part !== null)
    .join(" · ");

  return (
    <span className="mono-muted" title={detail === "" ? undefined : detail}>
      {`${owner} · ${freshnessText(secret.freshness)}`}
    </span>
  );
}

/**
 * How old the served copy is. `op` mode reads the value from the source on
 * every op, so there is no age to report; a missing field is an older server,
 * which is not the same thing as a fresh sync.
 */
function freshnessText(freshness: SecretFreshness | undefined): string {
  if (!freshness || freshness.mode === "local") return "freshness unknown";
  if (freshness.mode === "op") return "read from the source per op";
  return freshness.syncedAt ? `synced ${formatRelative(freshness.syncedAt)}` : "never synced";
}

/** Upstream state the operator has to act on, shown as pills on the row. */
function BoundFlags({ secret }: { secret: SecretRecord }) {
  const flags: { label: string; title: string; tone: "err" | "offline" }[] = [];

  if (secret.externalDeletedAt) {
    flags.push({
      label: "Deleted upstream",
      title: `The source moved this item to its trash on ${secret.externalDeletedAt}. Ops against it fail until it is restored or unbound.`,
      tone: "err",
    });
  }

  if (secret.sourceEnabled === false) {
    flags.push({
      label: "Source disabled",
      title: "The owning source is disabled, so the value cannot be served.",
      tone: "offline",
    });
  }

  if (flags.length === 0) return null;

  return (
    <span className="scope-list">
      {flags.map((flag) => (
        <span
          className={`status-pill status-pill--${flag.tone}`}
          key={flag.label}
          title={flag.title}
        >
          <span className="status-dot" />
          {flag.label}
        </span>
      ))}
    </span>
  );
}

function ModeState({ label, enabled }: { label: string; enabled: boolean }) {
  return (
    <td className="td-mode">
      <span className={`mode-state ${enabled ? "mode-state--on" : "mode-state--off"}`}>
        <span className="visually-hidden">{label}: </span>
        {enabled ? <Icon name="check" size={13} /> : <span aria-hidden="true">—</span>}
        <span>{enabled ? "On" : "Off"}</span>
      </span>
    </td>
  );
}

function Scope({ secret }: { secret: SecretRecord }) {
  if (secret.allowedDomains.length === 0 && secret.allowedBins.length === 0) {
    return <span className="scope-empty">—</span>;
  }

  return (
    <span className="scope-list">
      {secret.allowedDomains.map((domain) => (
        <span className="scope-chip" key={`domain-${domain}`}>
          <Icon name="globe" size={11} />
          {domain}
        </span>
      ))}
      {secret.allowedBins.map((bin) => (
        <span className="scope-chip scope-chip--bin" key={`bin-${bin}`}>
          <Icon name="terminal" size={11} />
          {bin}
        </span>
      ))}
    </span>
  );
}
