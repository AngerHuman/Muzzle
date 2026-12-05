import { useEffect, useRef, useState } from "react";
import { apiErrorMessage } from "../api";
import { Icon } from "../icons";
import {
  CREATABLE_SECRET_TYPES,
  isBoundFieldMarker,
  MAX_FIELD_BYTES,
  MAX_URI_BYTES,
  MAX_URIS,
  requiredFieldsFor,
  SECRET_FIELDS,
  SECRET_TYPE_LABELS,
  type SecretDraft,
  type SecretModes,
  type SecretRecord,
  type SecretType,
} from "../shared/types";
import {
  byteLength,
  KEY_RE,
  SecretPolicyFields,
  scopeText,
  validatePolicyFields,
} from "./SecretPolicyFields";
import { SelectWrap } from "./SelectWrap";
import { DialogShell } from "./Ui";

/** Visible (unmasked) string fields of a stored local record, keyed by field name. */
function visibleFieldsOf(secret: SecretRecord | null): Record<string, string> {
  if (!secret) return {};
  const visible: Record<string, string> = {};
  for (const [name, value] of Object.entries(secret.maskedFields)) {
    if (name === "type" || name === "uris") continue;
    if (typeof value === "string" && !isBoundFieldMarker(value) && !value.includes("•")) {
      visible[name] = value;
    }
  }
  return visible;
}

function urisTextOf(secret: SecretRecord | null): string {
  const uris = secret?.maskedFields.uris;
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
  const uris = secret?.maskedFields.uris;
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
  /** `null` creates a new local secret; a record edits it. */
  secret: SecretRecord | null;
  onClose: () => void;
  onSubmit: (draft: SecretDraft) => Promise<void>;
}

export function LocalSecretDialog({ open, secret, onClose, onSubmit }: Props) {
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
  }, [open, secret, editing]);

  if (!open) return null;

  const fieldDefs = SECRET_FIELDS[type];

  function clearError() {
    if (error) setError(null);
  }

  function setField(name: string, value: string) {
    setFields((current) => ({ ...current, [name]: value }));
    clearError();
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
        type,
        fields,
        initialFields,
        uris,
        uriMatches,
        modes,
        allowedDomains: policy.allowedDomains,
        allowedBins: policy.allowedBins,
        note: policy.note,
      });
    } catch (saveError) {
      setError(
        apiErrorMessage(
          saveError,
          "The secret could not be saved. Check the server and try again.",
        ),
      );
    } finally {
      setSaving(false);
    }
  }

  return (
    <DialogShell
      open={open}
      initialFocusRef={keyRef}
      eyebrow="Vault inventory"
      title={editing ? "Edit secret" : "Add a secret"}
      titleId="local-secret-dialog-title"
      onClose={onClose}
      blocked={saving}
      error={error}
      onSubmit={handleSubmit}
      saving={saving}
      submitLabel={editing ? "Save changes" : "Add secret"}
      submitIcon="check"
    >
      <p className="dialog__intro">
        The value is stored server-side and only leaves the gateway through the modes enabled below.
      </p>

      {secret?.corrupt ? (
        <div className="callout callout--danger">
          <Icon name="alert" size={17} />
          <p>
            <strong>The stored payload is unreadable.</strong> Entering new values below will
            replace it; saving without changes keeps the existing record as-is.
          </p>
        </div>
      ) : null}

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
            clearError();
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
        <SelectWrap
          id="secret-type"
          value={type}
          disabled={editing}
          onChange={(event) => {
            setType(event.target.value as SecretType);
            setFields({});
            setInitialFields({});
            setUris("");
            setUriMatches({});
            clearError();
          }}
        >
          {CREATABLE_SECRET_TYPES.map((option) => (
            <option key={option} value={option}>
              {SECRET_TYPE_LABELS[option]}
            </option>
          ))}
        </SelectWrap>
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
              clearError();
            }}
            placeholder={"https://example.com/login\nhttps://app.example.com"}
            autoComplete="off"
            spellCheck={false}
            rows={3}
          />
          <span className="field__hint">One per line; used for autofill matching.</span>
        </div>
      ) : null}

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
