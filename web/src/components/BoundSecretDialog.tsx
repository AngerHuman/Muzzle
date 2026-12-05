import { useEffect, useRef, useState } from "react";
import { apiErrorMessage } from "../api";
import { isoOf } from "../format";
import { Icon } from "../icons";
import {
  BOUND_FIELD_ABSENT,
  SECRET_FIELDS,
  SECRET_TYPE_LABELS,
  type SecretDraft,
  type SecretModes,
  type SecretRecord,
} from "../shared/types";
import { KEY_RE, SecretPolicyFields, scopeText, validatePolicyFields } from "./SecretPolicyFields";
import { BoundFlags, BoundUpstreamCallouts, freshnessText } from "./secretProvenance";
import { DialogShell } from "./Ui";

interface BoundUriEntry {
  uri: string;
  match: string;
}

/**
 * Bound secrets carry synced URIs at the top level (`secret.uris`) because
 * `maskedFields` is empty; fall back to `maskedFields.uris` defensively.
 */
function syncedUrisOf(secret: SecretRecord): BoundUriEntry[] {
  const raw = secret.uris ?? secret.maskedFields.uris;
  if (!Array.isArray(raw)) return [];
  const entries: BoundUriEntry[] = [];
  for (const item of raw) {
    if (typeof item === "object" && item !== null && "uri" in item) {
      const uri = String(item.uri);
      if (uri !== "") {
        entries.push({
          uri,
          match: "match" in item && typeof item.match === "string" ? item.match : "default",
        });
      }
    }
  }
  return entries;
}

interface Props {
  open: boolean;
  secret: SecretRecord;
  onClose: () => void;
  onSubmit: (draft: SecretDraft) => Promise<void>;
}

/**
 * Policy editor for a secret bound to an external source.
 * Provenance and synced payload metadata are shown as read-only previews;
 * only the vault key alias and gateway policy are editable.
 */
export function BoundSecretDialog({ open, secret, onClose, onSubmit }: Props) {
  const [key, setKey] = useState("");
  const [modes, setModes] = useState<SecretModes>({ plain: false, inject: true, rest: true });
  const [domains, setDomains] = useState("");
  const [bins, setBins] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const keyRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;

    setKey(secret.key);
    setModes(secret.modes);
    setDomains(scopeText(secret.allowedDomains));
    setBins(scopeText(secret.allowedBins));
    setNote(secret.note);
    setError(null);
    setSaving(false);
  }, [open, secret]);

  if (!open) return null;

  const sourceName = secret.source ?? "External source";
  const sourceRefLabel = secret.source ?? "the external source";
  const syncedAtIso = secret.freshness?.mode === "cache" ? isoOf(secret.freshness.syncedAt) : null;
  const typeBadge =
    secret.type === "custom" && secret.providerItemType
      ? `${SECRET_TYPE_LABELS[secret.type]} · ${secret.providerItemType}`
      : SECRET_TYPE_LABELS[secret.type];
  const fieldDefs = SECRET_FIELDS[secret.type];
  const uris = secret.type === "login" ? syncedUrisOf(secret) : [];
  // The wire sends a bound secret's presence markers in `fields` (its
  // `maskedFields` stays empty); fixtures and older servers put them in
  // `maskedFields`, so read either.
  const presence: Record<string, unknown> = secret.fields ?? secret.maskedFields;

  function clearError() {
    if (error) setError(null);
  }

  function toggleMode(mode: keyof SecretModes) {
    setModes((current) => ({ ...current, [mode]: !current[mode] }));
    clearError();
  }

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving) return;

    const cleanKey = key.trim();
    if (!KEY_RE.test(cleanKey)) {
      setError(
        "Key must be 1–128 characters and use only letters, numbers, dots, dashes or underscores.",
      );
      keyRef.current?.focus();
      return;
    }

    const policy = validatePolicyFields({ domains, bins, note });
    if ("error" in policy) {
      setError(policy.error);
      return;
    }

    setError(null);
    setSaving(true);

    try {
      await onSubmit({
        key: cleanKey,
        type: secret.type,
        fields: {},
        initialFields: {},
        uris: "",
        uriMatches: {},
        modes,
        allowedDomains: policy.allowedDomains,
        allowedBins: policy.allowedBins,
        note: policy.note,
      });
    } catch (saveError) {
      setError(
        apiErrorMessage(
          saveError,
          "The secret policy could not be saved. Check the server and try again.",
        ),
      );
    } finally {
      setSaving(false);
    }
  }

  return (
    <DialogShell
      open={open}
      className="dialog--external"
      initialFocusRef={keyRef}
      eyebrow="External secret"
      title="Edit bound secret"
      titleId="bound-secret-dialog-title"
      onClose={onClose}
      blocked={saving}
      error={error}
      onSubmit={handleSubmit}
      saving={saving}
      submitLabel="Save policy"
      submitIcon="check"
    >
      <section className="bound-origin" aria-label="External source provenance">
        <div className="bound-origin__head">
          <span className="bound-origin__source">
            <Icon name="server" size={15} />
            <strong>{sourceName}</strong>
          </span>
          <span className="type-badge">{typeBadge}</span>
        </div>

        <dl className="bound-origin__meta">
          {secret.externalRef ? (
            <div>
              <dt>External ref</dt>
              <dd className="bound-origin__ref">{secret.externalRef}</dd>
            </div>
          ) : null}
          <div>
            <dt>Freshness</dt>
            <dd title={syncedAtIso ? `synced ${syncedAtIso}` : undefined}>
              {freshnessText(secret.freshness)}
            </dd>
          </div>
        </dl>

        <BoundFlags secret={secret} className="bound-origin__flags" />
      </section>

      <BoundUpstreamCallouts secret={secret} />

      <section className="bound-preview" aria-label="Synced payload preview">
        <div className="bound-preview__head">
          <span className="field__label">Synced from {sourceRefLabel}</span>
          <span className="field__hint">Read-only. Edit the value and URIs in the source.</span>
        </div>

        {fieldDefs.length > 0 ? (
          <ul className="bound-preview__list">
            {fieldDefs.map((field) => {
              const marker = presence[field.name];
              const empty = marker === BOUND_FIELD_ABSENT;
              return (
                <li className="bound-preview__row" key={field.name}>
                  <span className="bound-preview__label">{field.label}</span>
                  <span
                    className={`bound-preview__state ${empty ? "bound-preview__state--empty" : ""}`}
                  >
                    {empty ? (
                      "Empty"
                    ) : (
                      <>
                        <Icon name="lock" size={11} />
                        Stored in source
                      </>
                    )}
                  </span>
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="bound-preview__empty">Fields are managed by {sourceRefLabel}.</p>
        )}

        {secret.type === "login" ? (
          <div className="bound-preview__uris-block">
            <span className="bound-preview__sublabel">URIs</span>
            {uris.length > 0 ? (
              <ul className="bound-preview__uris">
                {uris.map((entry) => (
                  <li className="bound-preview__uri" key={`${entry.uri}:${entry.match}`}>
                    <span>{entry.uri}</span>
                    {entry.match !== "default" ? (
                      <span className="bound-preview__match">{entry.match}</span>
                    ) : null}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="bound-preview__empty">No URIs synced from {sourceRefLabel}.</p>
            )}
          </div>
        ) : null}
      </section>

      <div className="field">
        <label className="field__label" htmlFor="secret-key">
          Vault key
        </label>
        <input
          ref={keyRef}
          id="secret-key"
          className="input input--mono"
          value={key}
          onChange={(event) => {
            setKey(event.target.value);
            clearError();
          }}
          placeholder="openai_api_key"
          autoComplete="off"
          spellCheck={false}
          maxLength={128}
        />
        <span className="field__hint">
          The key agents use. Renaming affects the vault alias only — the source item is untouched.
        </span>
      </div>

      <div className="dialog-section-label">Gateway policy</div>

      <SecretPolicyFields
        modes={modes}
        onToggleMode={toggleMode}
        domains={domains}
        onDomainsChange={(value) => {
          setDomains(value);
          clearError();
        }}
        bins={bins}
        onBinsChange={(value) => {
          setBins(value);
          clearError();
        }}
        note={note}
        onNoteChange={(value) => {
          setNote(value);
          clearError();
        }}
      />
    </DialogShell>
  );
}
