import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { ApiError } from "../api";
import { Icon } from "../icons";
import type { SecretDraft, SecretModes, SecretRecord } from "../shared/types";

const MODE_OPTIONS: { key: keyof SecretModes; label: string; description: string }[] = [
  { key: "plain", label: "Plain", description: "Raw value is handed to the agent" },
  { key: "inject", label: "Inject", description: "Value goes into a subprocess env" },
  { key: "rest", label: "REST", description: "The gateway runs the request" },
];

const KEY_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const SCOPE_SEPARATOR = /[,\n]/;
const MAX_SCOPE_ITEMS = 32;

/** Comma- or newline-separated list, trimmed and de-duplicated in place. */
function parseScope(raw: string): string[] {
  const items = raw
    .split(SCOPE_SEPARATOR)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);

  return [...new Set(items)];
}

function scopeText(items: string[]): string {
  return items.join(", ");
}

interface Props {
  open: boolean;
  /** `null` creates a new secret; a record edits it. */
  secret: SecretRecord | null;
  onClose: () => void;
  onSubmit: (draft: SecretDraft) => Promise<void>;
}

export function SecretDialog({ open, secret, onClose, onSubmit }: Props) {
  const editing = secret !== null;
  const [key, setKey] = useState("");
  const [value, setValue] = useState("");
  const [modes, setModes] = useState<SecretModes>({ plain: false, inject: true, rest: true });
  const [domains, setDomains] = useState("");
  const [bins, setBins] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const keyRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;

    setKey(secret?.key ?? "");
    setValue("");
    setModes(secret?.modes ?? { plain: false, inject: true, rest: true });
    setDomains(scopeText(secret?.allowedDomains ?? []));
    setBins(scopeText(secret?.allowedBins ?? []));
    setError(null);
    setSaving(false);

    const timer = window.setTimeout(() => keyRef.current?.focus(), 80);
    return () => window.clearTimeout(timer);
  }, [open, secret]);

  useEffect(() => {
    if (!open) return;

    const originalOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !saving) onClose();
    };

    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.body.style.overflow = originalOverflow;
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open, saving, onClose]);

  if (!open) return null;

  function toggleMode(mode: keyof SecretModes) {
    setModes((current) => ({ ...current, [mode]: !current[mode] }));
    if (error) setError(null);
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

    const cleanValue = value.trim();
    if (!editing && cleanValue === "") {
      setError("A secret needs a value.");
      return;
    }

    const parsedDomains = parseScope(domains);
    const parsedBins = parseScope(bins);
    if (parsedDomains.length > MAX_SCOPE_ITEMS || parsedBins.length > MAX_SCOPE_ITEMS) {
      setError(`Each scope list holds at most ${MAX_SCOPE_ITEMS} entries.`);
      return;
    }

    setError(null);
    setSaving(true);

    try {
      await onSubmit({
        key: cleanKey,
        value: cleanValue,
        modes,
        allowedDomains: parsedDomains,
        allowedBins: parsedBins,
      });
    } catch (saveError) {
      setError(
        saveError instanceof ApiError
          ? saveError.message
          : "The secret could not be saved. Check the server and try again.",
      );
    } finally {
      setSaving(false);
    }
  }

  return createPortal(
    <div className="dialog-backdrop">
      <button
        className="dialog-backdrop__dismiss"
        type="button"
        onClick={onClose}
        disabled={saving}
        tabIndex={-1}
        aria-label="Close dialog"
      />
      <div className="dialog" role="dialog" aria-modal="true" aria-labelledby="secret-dialog-title">
        <div className="dialog__head">
          <div>
            <span className="dialog__eyebrow">Vault inventory</span>
            <h2 id="secret-dialog-title">{editing ? "Edit secret" : "Add a secret"}</h2>
          </div>
          <button
            className="icon-button"
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            disabled={saving}
          >
            <Icon name="x" size={17} />
          </button>
        </div>

        <form className="dialog__body" onSubmit={handleSubmit} noValidate>
          <p className="dialog__intro">
            The value is stored server-side and only leaves the gateway through the modes enabled
            below.
          </p>

          <div className="field">
            <label className="field__label" htmlFor="secret-key">
              Key
            </label>
            <input
              ref={keyRef}
              id="secret-key"
              className="input input--mono"
              value={key}
              onChange={(event) => {
                setKey(event.target.value);
                if (error) setError(null);
              }}
              placeholder="openai_api_key"
              autoComplete="off"
              spellCheck={false}
              maxLength={128}
            />
            <span className="field__hint">Letters, numbers, dots, dashes and underscores.</span>
          </div>

          <div className="field">
            <label className="field__label" htmlFor="secret-value">
              Value
            </label>
            <input
              id="secret-value"
              className="input input--mono"
              type="password"
              value={value}
              onChange={(event) => {
                setValue(event.target.value);
                if (error) setError(null);
              }}
              placeholder={editing ? `${secret?.maskedValue ?? ""} (unchanged)` : "sk-…"}
              autoComplete="off"
              spellCheck={false}
            />
            <span className="field__hint">
              {editing
                ? "Leave blank to keep the stored value. It is never shown again."
                : "Up to 64 KiB. The gateway masks it after saving."}
            </span>
          </div>

          <fieldset className="field field--modes">
            <legend className="field__label">Access modes</legend>
            <div className="mode-picker">
              {MODE_OPTIONS.map((option) => (
                <button
                  className={`mode-picker__option ${modes[option.key] ? "is-on" : ""}`}
                  type="button"
                  key={option.key}
                  onClick={() => toggleMode(option.key)}
                  aria-pressed={modes[option.key]}
                >
                  <span className="mode-picker__mark">
                    {modes[option.key] ? <Icon name="check" size={12} /> : null}
                  </span>
                  <span className="mode-picker__copy">
                    <strong>{option.label}</strong>
                    <span>{option.description}</span>
                  </span>
                </button>
              ))}
            </div>
          </fieldset>

          {modes.plain ? (
            <div className="callout">
              <Icon name="alert" size={17} />
              <p>
                <strong>Plain access is dangerous.</strong> Any agent holding this key can read the
                raw value. Prefer <code>inject</code> or <code>rest</code>.
              </p>
            </div>
          ) : null}

          <div className="field-row field-row--stacked">
            <div className="field">
              <label className="field__label" htmlFor="secret-domains">
                Allowed domains
              </label>
              <input
                id="secret-domains"
                className="input input--mono"
                value={domains}
                onChange={(event) => {
                  setDomains(event.target.value);
                  if (error) setError(null);
                }}
                placeholder="api.openai.com, grafana.example.com"
                autoComplete="off"
                spellCheck={false}
              />
              <span className="field__hint">Comma-separated, used by REST mode.</span>
            </div>

            <div className="field">
              <label className="field__label" htmlFor="secret-bins">
                Allowed binaries
              </label>
              <input
                id="secret-bins"
                className="input input--mono"
                value={bins}
                onChange={(event) => {
                  setBins(event.target.value);
                  if (error) setError(null);
                }}
                placeholder="git, psql"
                autoComplete="off"
                spellCheck={false}
              />
              <span className="field__hint">
                Empty means allow-all. Values containing a path are rejected.
              </span>
            </div>
          </div>

          {error ? (
            <div className="form-error" role="alert">
              <Icon name="alert" size={16} />
              <span>{error}</span>
            </div>
          ) : null}

          <div className="dialog__actions">
            <button
              className="button button--ghost"
              type="button"
              onClick={onClose}
              disabled={saving}
            >
              Cancel
            </button>
            <button className="button button--primary" type="submit" disabled={saving}>
              {saving ? <span className="spinner" /> : <Icon name="check" size={16} />}
              {editing ? "Save changes" : "Add secret"}
            </button>
          </div>
        </form>
      </div>
    </div>,
    document.body,
  );
}
