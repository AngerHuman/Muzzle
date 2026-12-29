import { useRef, useState } from "react";
import { apiErrorMessage } from "../api";
import { Icon } from "../icons";
import {
  boundPresenceOf,
  SECRET_FIELDS,
  SECRET_TYPE_LABELS,
  type SecretDraft,
  type SecretModes,
  type SecretRecord,
  urisOf,
} from "../shared/types";
import {
  SecretPolicyFields,
  scopeText,
  validatePolicyFields,
  validateSecretKey,
} from "./SecretPolicyFields";
import { BoundUpstreamCallouts, freshnessText, syncedAtIsoOf } from "./secretProvenance";
import { DialogShell } from "./Ui";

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
 *
 * Every field initializes from the `secret` prop in its useState initializer:
 * the parent mounts this dialog fresh for each opening, so the FIRST render
 * already shows the stored policy. A post-mount sync effect would paint one
 * frame of default state first — a visible flicker and a race for any
 * automation reading the toggle (PR 4 CI fix).
 */
export function BoundSecretDialog({ open, secret, onClose, onSubmit }: Props) {
  const [key, setKey] = useState(() => secret.key);
  const [modes, setModes] = useState<SecretModes>(() => secret.modes);
  // Absent on servers that predate the column: reads as false.
  const [requireApproval, setRequireApproval] = useState(() => secret.requireApproval ?? false);
  const [domains, setDomains] = useState(() => scopeText(secret.allowedDomains));
  const [bins, setBins] = useState(() => scopeText(secret.allowedBins));
  const [note, setNote] = useState(() => secret.note);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const keyRef = useRef<HTMLInputElement>(null);

  if (!open) return null;

  const sourceName = secret.source ?? "External source";
  const sourceRefLabel = secret.source ?? "the external source";
  const syncedAtIso = syncedAtIsoOf(secret.freshness);
  const typeBadge =
    secret.type === "custom" && secret.providerItemType
      ? `${SECRET_TYPE_LABELS[secret.type]} · ${secret.providerItemType}`
      : SECRET_TYPE_LABELS[secret.type];
  const fieldDefs = SECRET_FIELDS[secret.type];
  const uris = secret.type === "login" ? urisOf(secret) : [];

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

    const validatedKey = validateSecretKey(key);
    if ("error" in validatedKey) {
      setError(validatedKey.error);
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
        key: validatedKey.key,
        type: secret.type,
        fields: {},
        initialFields: {},
        uris: "",
        uriMatches: {},
        modes,
        requireApproval,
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
              const presence = boundPresenceOf(secret, field.name);
              return (
                <li className="bound-preview__row" key={field.name}>
                  <span className="bound-preview__label">{field.label}</span>
                  <span
                    className={`bound-preview__state ${presence !== "present" ? "bound-preview__state--empty" : ""}`}
                  >
                    {presence === "present" ? (
                      <>
                        <Icon name="lock" size={11} />
                        Stored in source
                      </>
                    ) : presence === "absent" ? (
                      "Empty"
                    ) : (
                      "Unknown"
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
                {uris.map((entry, index) => (
                  // biome-ignore lint/suspicious/noArrayIndexKey: provider may return duplicate URI+match pairs
                  <li className="bound-preview__uri" key={`${entry.uri}:${entry.match}:${index}`}>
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
        requireApproval={requireApproval}
        onRequireApprovalChange={(value) => {
          setRequireApproval(value);
          clearError();
        }}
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
