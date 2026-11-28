import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { ApiError } from "../api";
import { Icon } from "../icons";
import {
  MAX_FIELD_BYTES,
  MAX_NOTE_BYTES,
  MAX_SCOPE_ITEM_LENGTH,
  MAX_URI_BYTES,
  MAX_URIS,
  requiredFieldsFor,
  SECRET_FIELDS,
  SECRET_TYPE_LABELS,
  SECRET_TYPES,
  type SecretDraft,
  type SecretModes,
  type SecretRecord,
  type SecretType,
} from "../shared/types";

const MODE_OPTIONS: { key: keyof SecretModes; label: string; description: string }[] = [
  { key: "plain", label: "Plain", description: "Raw value is handed to the agent" },
  { key: "inject", label: "Inject", description: "Value goes into a subprocess env" },
  { key: "rest", label: "REST", description: "The gateway runs the request" },
];

const KEY_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const SCOPE_SEPARATOR = /[,\n]/;
const MAX_SCOPE_ITEMS = 32;
const textEncoder = new TextEncoder();

function byteLength(value: string): number {
  return textEncoder.encode(value).length;
}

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

/** Visible (unmasked) string fields of a stored record, keyed by field name. */
function visibleFieldsOf(secret: SecretRecord | null): Record<string, string> {
  if (!secret) return {};
  const visible: Record<string, string> = {};
  for (const [name, value] of Object.entries(secret.maskedFields)) {
    if (name === "type" || name === "uris") continue;
    if (typeof value === "string" && value !== "" && !value.includes("•")) {
      visible[name] = value;
    }
  }
  return visible;
}

function urisTextOf(secret: SecretRecord | null): string {
  if (!secret) return "";
  const uris = secret.maskedFields.uris;
  if (!Array.isArray(uris)) return "";
  return uris
    .map((entry) =>
      typeof entry === "object" && entry !== null && "uri" in entry ? String(entry.uri) : "",
    )
    .filter((uri) => uri !== "")
    .join("\n");
}

/** Stored match strategy per URI, so an unchanged URI keeps its strategy. */
function uriMatchesOf(secret: SecretRecord | null): Record<string, string> {
  if (!secret) return {};
  const uris = secret.maskedFields.uris;
  if (!Array.isArray(uris)) return {};
  const matches: Record<string, string> = {};
  for (const entry of uris) {
    if (typeof entry === "object" && entry !== null && "uri" in entry && "match" in entry) {
      matches[String(entry.uri)] = String(entry.match);
    }
  }
  return matches;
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
  const [type, setType] = useState<SecretType>("text");
  const [fields, setFields] = useState<Record<string, string>>({});
  const [initialFields, setInitialFields] = useState<Record<string, string>>({});
  const [uris, setUris] = useState("");
  const [uriMatches, setUriMatches] = useState<Record<string, string>>({});
  const [modes, setModes] = useState<SecretModes>({ plain: false, inject: true, rest: true });
  const [domains, setDomains] = useState("");
  const [bins, setBins] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const keyRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;

    const storedType = secret?.type ?? "text";
    setKey(secret?.key ?? "");
    setType(storedType);
    // On edit only the visible fields can be prefilled; sensitive fields stay
    // blank and an empty input means "keep the stored value".
    const prefilled = editing ? visibleFieldsOf(secret ?? null) : {};
    setFields(prefilled);
    // Snapshot of the prefilled fields: erasing one of them later is an
    // explicit delete (the draft sends null for it).
    setInitialFields(prefilled);
    setUris(editing ? urisTextOf(secret ?? null) : "");
    setUriMatches(editing ? uriMatchesOf(secret ?? null) : {});
    setModes(secret?.modes ?? { plain: false, inject: true, rest: true });
    setDomains(scopeText(secret?.allowedDomains ?? []));
    setBins(scopeText(secret?.allowedBins ?? []));
    setNote(secret?.note ?? "");
    setError(null);
    setSaving(false);

    const timer = window.setTimeout(() => keyRef.current?.focus(), 80);
    return () => window.clearTimeout(timer);
  }, [open, secret, editing]);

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

  const fieldDefs = SECRET_FIELDS[type];

  function setField(name: string, value: string) {
    setFields((current) => ({ ...current, [name]: value }));
    if (error) setError(null);
  }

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

    // Create-time parity with the server: every required field of the type
    // must be filled (requiredFieldsFor, not a "primary" field).
    const missing = requiredFieldsFor(type).find((name) => (fields[name]?.trim() ?? "") === "");
    if (!editing && missing !== undefined) {
      setError(`A ${SECRET_TYPE_LABELS[type].toLowerCase()} secret needs a ${missing}.`);
      return;
    }

    for (const [name, value] of Object.entries(fields)) {
      if (byteLength(value) > MAX_FIELD_BYTES) {
        setError(`Field "${name}" must be at most ${Math.floor(MAX_FIELD_BYTES / 1024)} KiB.`);
        return;
      }
    }

    if (type === "login") {
      const uriLines = uris
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line.length > 0);
      if (uriLines.length > MAX_URIS) {
        setError(`A login holds at most ${MAX_URIS} URIs.`);
        return;
      }
      const tooLong = uriLines.find((line) => byteLength(line) > MAX_URI_BYTES);
      if (tooLong !== undefined) {
        setError(`Each URI must be at most ${MAX_URI_BYTES} bytes.`);
        return;
      }
    }

    const parsedDomains = parseScope(domains);
    const parsedBins = parseScope(bins);
    if (parsedDomains.length > MAX_SCOPE_ITEMS || parsedBins.length > MAX_SCOPE_ITEMS) {
      setError(`Each scope list holds at most ${MAX_SCOPE_ITEMS} entries.`);
      return;
    }
    const tooLongScope = [...parsedDomains, ...parsedBins].find(
      (item) => item.length > MAX_SCOPE_ITEM_LENGTH,
    );
    if (tooLongScope !== undefined) {
      setError(`Scope items must be at most ${MAX_SCOPE_ITEM_LENGTH} characters.`);
      return;
    }

    if (byteLength(note) > MAX_NOTE_BYTES) {
      setError(`Note must be at most ${Math.floor(MAX_NOTE_BYTES / 1024)} KiB.`);
      return;
    }

    setError(null);
    setSaving(true);

    try {
      await onSubmit({
        key: cleanKey,
        type,
        fields,
        initialFields,
        uris,
        uriMatches,
        modes,
        allowedDomains: parsedDomains,
        allowedBins: parsedBins,
        note: note.trim(),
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
            <label className="field__label" htmlFor="secret-type">
              Type
            </label>
            <div className="select-wrap">
              <select
                id="secret-type"
                className="select"
                value={type}
                disabled={editing}
                onChange={(event) => {
                  setType(event.target.value as SecretType);
                  setFields({});
                  setInitialFields({});
                  setUris("");
                  setUriMatches({});
                  if (error) setError(null);
                }}
              >
                {SECRET_TYPES.map((option) => (
                  <option key={option} value={option}>
                    {SECRET_TYPE_LABELS[option]}
                  </option>
                ))}
              </select>
              <Icon name="chevron-down" size={16} />
            </div>
            <span className="field__hint">
              {editing
                ? "The type of an existing secret cannot be changed."
                : "Login keeps username, password, TOTP and URIs together in one entry."}
            </span>
          </div>

          <div className="field-row field-row--stacked">
            {fieldDefs.map((field) => (
              <div className="field" key={field.name}>
                <label className="field__label" htmlFor={`secret-field-${field.name}`}>
                  {field.label}
                  {field.required ? " *" : ""}
                </label>
                <input
                  id={`secret-field-${field.name}`}
                  className={`input ${field.mono ? "input--mono" : ""}`}
                  type={field.secret ? "password" : "text"}
                  value={fields[field.name] ?? ""}
                  onChange={(event) => setField(field.name, event.target.value)}
                  placeholder={
                    editing
                      ? field.secret
                        ? "unchanged"
                        : field.name in initialFields
                          ? "erase to delete"
                          : (field.placeholder ?? "")
                      : (field.placeholder ?? "")
                  }
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>
            ))}
          </div>

          <div className="field">
            <label className="field__label" htmlFor="secret-note">
              Note
            </label>
            <textarea
              id="secret-note"
              className="input input--area"
              value={note}
              onChange={(event) => {
                setNote(event.target.value);
                if (error) setError(null);
              }}
              placeholder="http://192.0.2.10:8096 — Media on the media host"
              autoComplete="off"
              spellCheck={false}
              rows={2}
            />
            <span className="field__hint">
              Not secret: stored in plaintext and shown to agents in list_secrets.
            </span>
          </div>

          {type === "login" ? (
            <div className="field">
              <label className="field__label" htmlFor="secret-uris">
                URIs
              </label>
              <textarea
                id="secret-uris"
                className="input input--mono input--area"
                value={uris}
                onChange={(event) => {
                  setUris(event.target.value);
                  if (error) setError(null);
                }}
                placeholder={"https://example.com/login\nhttps://app.example.com"}
                autoComplete="off"
                spellCheck={false}
                rows={3}
              />
              <span className="field__hint">One per line; used for autofill matching.</span>{" "}
            </div>
          ) : null}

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
