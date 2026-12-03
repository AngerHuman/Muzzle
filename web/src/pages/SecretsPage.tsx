import { useCallback, useMemo, useState } from "react";
import {
  apiErrorMessage,
  createSecret,
  deleteSecret,
  listSecrets,
  MalformedReply,
  updateSecret,
} from "../api";
import { Button, IconButton } from "../components/Button";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { DateCell, FlagCell, RowActions } from "../components/cells";
import { type Column, DataTable } from "../components/DataTable";
import { Panel, PanelError, PanelFoot, PanelHead } from "../components/Panel";
import { SecretDialog } from "../components/SecretDialog";
import type { Notify } from "../components/Toast";
import { EmptyState, PageHeader, StatCard } from "../components/Ui";
import { formatRelative, isoOf } from "../format";
import { useAsync } from "../hooks/useAsync";
import { useConfirmDelete } from "../hooks/useConfirmDelete";
import { Icon } from "../icons";
import {
  isBoundFieldMarker,
  isBoundSecret,
  isSecretRecord,
  SECRET_MODE_OPTIONS,
  SECRET_TYPE_LABELS,
  type SecretDraft,
  type SecretFreshness,
  type SecretModes,
  type SecretRecord,
} from "../shared/types";

type ModeKey = keyof SecretModes;
type ModeFilter = "all" | ModeKey;

/** `null` means the dialog is closed. */
type DialogState = { secret: SecretRecord | null } | null;

export function SecretsPage({ notify }: { notify: Notify }) {
  const {
    data: secrets,
    error,
    loading,
    reload,
    setData: setSecrets,
  } = useAsync(
    useCallback(async () => {
      const rows = await listSecrets();
      const valid = rows.filter(isSecretRecord);
      if (rows.length > 0 && valid.length === 0) {
        // A malformed list is not an empty vault: say so instead of inviting
        // the operator to add a secret they may already have.
        throw new MalformedReply("The secret list came back malformed.");
      }
      return valid;
    }, []),
    { fallback: "The secret list is unavailable.", mapError: secretListError },
  );
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<ModeFilter>("all");
  const [dialog, setDialog] = useState<DialogState>(null);

  const deletion = useConfirmDelete({
    remove: useCallback(
      async (secret: SecretRecord) => {
        await deleteSecret(secret.id);
        setSecrets((current) =>
          current ? current.filter((row) => row.id !== secret.id) : current,
        );
        notify("Secret deleted", secret.key, "success");
      },
      [notify, setSecrets],
    ),
    fallback: "The secret could not be deleted.",
  });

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
        ...(secret.pending ? ["pending"] : []),
        ...(secret.missing ? ["missing"] : []),
      ]
        .join(" ")
        .toLowerCase();

      return haystack.includes(needle);
    });
  }, [secrets, query, mode]);

  const filtering = query.trim().length > 0 || mode !== "all";

  const columns: Column<SecretRecord>[] = [
    {
      key: "secret",
      header: "Secret",
      render: (secret) => <SecretIdentity secret={secret} />,
    },
    {
      key: "plain",
      header: "Plain",
      headerClassName: "th-mode",
      headerTitle: "Secret value can be returned to the agent",
      className: "td-mode",
      render: (secret) => <FlagCell label="Plain" on={secret.modes.plain} />,
    },
    {
      key: "inject",
      header: "Inject",
      headerClassName: "th-mode",
      headerTitle: "Secret is injected into a subprocess environment",
      className: "td-mode",
      render: (secret) => <FlagCell label="Inject" on={secret.modes.inject} />,
    },
    {
      key: "rest",
      header: "REST",
      headerClassName: "th-mode",
      headerTitle: "HTTP request is executed by the gateway",
      className: "td-mode",
      render: (secret) => <FlagCell label="REST" on={secret.modes.rest} />,
    },
    {
      key: "scope",
      header: "Scope",
      headerClassName: "col-scope",
      className: "col-scope",
      render: (secret) => <Scope secret={secret} />,
    },
    {
      key: "updated",
      header: "Updated",
      headerClassName: "col-updated",
      className: "col-updated",
      render: (secret) => <DateCell at={secret.updatedAt} plain />,
    },
    {
      key: "actions",
      header: <span className="visually-hidden">Actions</span>,
      headerClassName: "th-actions",
      className: "td-actions",
      render: (secret) => (
        <RowActions>
          <IconButton
            className="icon-button--bordered"
            icon="edit"
            size={15}
            label={`Edit ${secret.key}`}
            title={`Edit ${secret.key}`}
            onClick={() => setDialog({ secret })}
          />
          <IconButton
            className="icon-button--bordered icon-button--danger"
            icon="trash"
            size={15}
            label={`Delete ${secret.key}`}
            title={`Delete ${secret.key}`}
            onClick={() => deletion.request(secret)}
          />
        </RowActions>
      ),
    },
  ];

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

  return (
    <div className="page">
      <PageHeader
        eyebrow="Vault inventory"
        title="Secrets"
        description="Every credential the gateway can broker, with the access modes it is allowed to use."
        actions={
          <Button icon="plus" onClick={() => setDialog({ secret: null })}>
            Add secret
          </Button>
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
        {SECRET_MODE_OPTIONS.map((item) => (
          <span className="mode-legend__item" key={item.key}>
            <code>{item.key}</code>
            <span>{item.description}</span>
          </span>
        ))}
      </div>

      <Panel>
        <PanelHead title="Vault inventory" count={secrets?.length ?? "—"} toolbar>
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
              {SECRET_MODE_OPTIONS.map((item) => (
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
        </PanelHead>

        {error ? (
          <PanelError message={error} onRetry={reload} />
        ) : (
          <DataTable
            tableClassName="secrets-table"
            columns={columns}
            rows={filtered}
            rowKey={(secret) => secret.id}
            loading={loading && !secrets}
            loadingRows={6}
            empty={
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
                    <Button
                      variant="ghost"
                      size="small"
                      onClick={() => {
                        setQuery("");
                        setMode("all");
                      }}
                    >
                      Clear filters
                    </Button>
                  ) : (
                    <Button size="small" icon="plus" onClick={() => setDialog({ secret: null })}>
                      Add secret
                    </Button>
                  )
                }
              />
            }
          />
        )}

        <PanelFoot
          left={`Showing ${filtered.length} of ${secrets?.length ?? 0}`}
          icon="lock"
          note="Values are masked. Plain access is off unless explicitly enabled."
        />
      </Panel>

      <SecretDialog
        open={dialog !== null}
        secret={dialog?.secret ?? null}
        onClose={() => setDialog(null)}
        onSubmit={saveSecret}
      />

      <ConfirmDialog
        open={deletion.target !== null}
        title="Delete secret?"
        description={deleteDescription(deletion.target)}
        confirmLabel="Delete secret"
        pending={deletion.pending}
        error={deletion.error}
        onConfirm={() => void deletion.confirm()}
        onClose={deletion.dismiss}
      />
    </div>
  );
}

/** A protocol anomaly is a message of its own, not the generic fallback. */
function secretListError(cause: unknown): string {
  if (cause instanceof MalformedReply) return cause.message;
  return apiErrorMessage(cause, "The secret list is unavailable.");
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
  const syncedAt = secret.freshness?.mode === "cache" ? isoOf(secret.freshness.syncedAt) : null;
  const detail = [
    secret.externalRef ? `ref ${secret.externalRef}` : null,
    syncedAt ? `synced ${syncedAt}` : null,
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
  const flags: { label: string; title: string; tone: "err" | "warn" | "offline" }[] = [];

  if (secret.externalDeletedAt) {
    flags.push({
      label: "Deleted upstream",
      title: `The source moved this item to its trash on ${secret.externalDeletedAt}. Ops against it fail until it is restored or unbound.`,
      tone: "err",
    });
  }

  if (secret.missing && !secret.externalDeletedAt) {
    flags.push({
      label: "Missing upstream",
      title: `The source stopped reporting this item${secret.missingSince ? ` on ${secret.missingSince}` : ""}. The saved policy is preserved; ops fail until the item returns.`,
      tone: "err",
    });
  }

  if (secret.pending && !secret.missing && !secret.externalDeletedAt) {
    flags.push({
      label: "Pending",
      title: pendingReasonText(secret),
      tone: "warn",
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

/** One human sentence per pending reason; the pill's tooltip carries it. */
function pendingReasonText(secret: SecretRecord): string {
  switch (secret.pendingReason) {
    case "not_decryptable":
      return "The source (or this item) cannot be decrypted right now. The next successful sync clears this automatically.";
    case "unknown_type":
      return `The provider reports a type Muzzle cannot map${secret.providerItemType ? ` (${secret.providerItemType})` : ""}, so the item imports as custom and stays unrevealable until a type mapping exists.`;
    case "empty_fields":
      return "The item has no readable fields upstream. The next sync that sees at least one field clears this automatically.";
    default:
      return "The item's metadata is insufficient to serve it. The next successful sync clears this automatically.";
  }
}

/** Deleting an imported row means different things depending on upstream state. */
function deleteDescription(secret: SecretRecord | null): string {
  const key = secret?.key ?? "";
  if (secret && isBoundSecret(secret) && !secret.missing && !secret.externalDeletedAt) {
    return `“${key}” will be removed from the vault, but the item still exists upstream: the next sync re-imports it with the source's default access modes, resetting any policy you set on it.`;
  }
  if (secret && isBoundSecret(secret)) {
    return `“${key}” will be removed together with its saved policy row. The item no longer exists upstream, so nothing re-imports it.`;
  }
  return `“${key}” will be removed from the vault. Agents holding it lose access immediately.`;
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
