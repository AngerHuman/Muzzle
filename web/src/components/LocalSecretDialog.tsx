import { useRef, useState } from "react";
import { apiErrorMessage } from "../api";
import { Icon } from "../icons";
import {
  CREATABLE_SECRET_TYPES,
  isVisibleFieldValue,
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
  urisOf,
} from "../shared/types";
import {
  byteLength,
  SecretPolicyFields,
  scopeText,
  validatePolicyFields,
  validateSecretKey,
} from "./SecretPolicyFields";
import { SelectWrap } from "./SelectWrap";
import { DialogShell } from "./Ui";

/** Visible (unmasked) string fields of a stored local record, keyed by field name. */
function visibleFieldsOf(secret: SecretRecord | null): Record<string, string> {
  if (!secret) return {};
  const visible: Record<string, string> = {};
  for (const [name, value] of Object.entries(secret.maskedFields)) {
    if (name === "type" || name === "uris") continue;
    if (isVisibleFieldValue(value)) visible[name] = value;
  }
  return visible;
}

function urisTextOf(secret: SecretRecord | null): string {
  if (!secret) return "";
  return urisOf(secret)
    .map((entry) => entry.uri)
    .join("\n");
}

/** Stored match strategy per URI, so an unchanged URI keeps its strategy. */
function uriMatchesOf(secret: SecretRecord | null): Record<string, string> {
  if (!secret) return {};
  return Object.fromEntries(urisOf(secret).map((entry) => [entry.uri, entry.match]));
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
  // Every field initializes from the `secret` prop in its useState
  // initializer. The parent mounts this dialog fresh for each opening, so the
  // FIRST render already shows the stored record — a post-mount sync effect
  // would paint one frame of default (or previous-secret) state first, a
  // visible flicker and a race for automation reading the form (PR 4 CI fix).
  const [key, setKey] = useState(() => secret?.key ?? "");
  const [type, setType] = useState<SecretType>(() => secret?.type ?? "text");
  // On edit only the visible fields can be prefilled; sensitive fields stay
  // blank and an empty input means "keep the stored value".
  const [fields, setFields] = useState<Record<string, string>>(() =>
    editing ? visibleFieldsOf(secret) : {},
  );
  // Snapshot of the prefilled fields: erasing one of them later is an
  // explicit delete (the draft sends null for it).
  const [initialFields, setInitialFields] = useState<Record<string, string>>(() =>
    editing ? visibleFieldsOf(secret) : {},
  );
  const [uris, setUris] = useState(() => (editing ? urisTextOf(secret) : ""));
  const [uriMatches, setUriMatches] = useState<Record<string, string>>(() =>
    editing ? uriMatchesOf(secret) : {},
  );
  const [modes, setModes] = useState<SecretModes>(
    () => secret?.modes ?? { plain: false, inject: true, browser: true },
  );
  // Absent on servers that predate the column: reads as false.
  const [requireApproval, setRequireApproval] = useState(() => secret?.requireApproval ?? false);
  const [domains, setDomains] = useState(() => scopeText(secret?.allowedDomains ?? []));
  const [bins, setBins] = useState(() => scopeText(secret?.allowedBins ?? []));
  const [note, setNote] = useState(() => secret?.note ?? "");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const keyRef = useRef<HTMLInputElement>(null);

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

    const validatedKey = validateSecretKey(key);
    if ("error" in validatedKey) {
      setError(validatedKey.error);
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
        key: validatedKey.key,
        type,
        fields,
        initialFields,
        uris,
        uriMatches,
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
