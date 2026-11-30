import { type FormEvent, useEffect, useRef, useState } from "react";
import { apiErrorMessage, createSource, probeSource } from "../api";
import { Icon } from "../icons";
import type { SourceKindDescriptor } from "../shared/types";
import { DialogShell } from "./Ui";

interface Props {
  open: boolean;
  /** Descriptors from GET /api/sources/kinds — the only source of field shapes. */
  kinds: SourceKindDescriptor[];
  /** Why the descriptors are unavailable; rendered inside the dialog. */
  kindsError: string | null;
  onClose: () => void;
  /** Reloads the source list after a successful create. */
  onCreated: () => void;
  /** Re-runs GET /api/sources/kinds after a failed load. */
  onRetryKinds: () => void;
}

const FOCUS_DELAY_MS = 80;

/** States the relations the server publishes, instead of silently ignoring them. */
function relationHint(kind: SourceKindDescriptor): string {
  const parts: string[] = [];
  if (kind.config.atLeastOneOf.length > 0) {
    parts.push(`Provide one of: ${kind.config.atLeastOneOf.join(", ")}.`);
  }
  for (const group of kind.config.together) {
    parts.push(`Provide all of ${group.join(", ")} or none of them.`);
  }
  return parts.join(" ");
}

/**
 * Create form for external sources, built on the shared DialogShell so it gets
 * the same portal, backdrop, Escape, scroll lock, error slot and footer as the
 * other create dialogs. Field shapes come from the server's descriptors; the
 * only web-side error is a validation message shown through `error`.
 */
export function AddSourceDialog({
  open,
  kinds,
  kindsError,
  onClose,
  onCreated,
  onRetryKinds,
}: Props) {
  const [name, setName] = useState("");
  const [kind, setKind] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const nameRef = useRef<HTMLInputElement>(null);
  const retryRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;

    setName("");
    setKind(kinds[0]?.kind ?? "");
    setBaseUrl("");
    setValues({});
    setError(null);
    setSaving(false);
    const timer = window.setTimeout(() => {
      if (kindsError) retryRef.current?.focus();
      else nameRef.current?.focus();
    }, FOCUS_DELAY_MS);
    return () => window.clearTimeout(timer);
  }, [open, kinds, kindsError]);

  const activeKind = kinds.find((entry) => entry.kind === kind);
  const filled = (field: string) => (values[field] ?? "").trim() !== "";

  const setField = (field: string, value: string) => {
    setValues((previous) => ({ ...previous, [field]: value }));
    if (error) setError(null);
  };

  const validate = (): string | null => {
    if (!name.trim()) return "A name is required.";
    if (!activeKind) return kindsError ?? "Choose a source kind first.";
    if (activeKind.requiresBaseUrl && !baseUrl.trim()) return "A server URL is required.";

    for (const field of activeKind.config.fields) {
      if (field.required && !filled(field.name)) return `${field.label} is required.`;
    }
    if (activeKind.config.atLeastOneOf.length > 0 && !activeKind.config.atLeastOneOf.some(filled)) {
      return `Provide one of: ${activeKind.config.atLeastOneOf.join(", ")}.`;
    }
    for (const group of activeKind.config.together) {
      const count = group.filter(filled).length;
      if (count > 0 && count < group.length) {
        return `Provide all of ${group.join(", ")} or none of them.`;
      }
    }
    return null;
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (saving || kindsError || !activeKind) return;

    const validationError = validate();
    if (validationError) {
      setError(validationError);
      return;
    }

    setSaving(true);
    setError(null);
    try {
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
        // Probe errors are recorded on the source row and shown after reload.
      }
      onCreated();
      onClose();
    } catch (createError) {
      setError(apiErrorMessage(createError, "Could not add source."));
    } finally {
      setSaving(false);
    }
  };

  const hint = activeKind ? relationHint(activeKind) : "";

  return (
    <DialogShell
      open={open}
      eyebrow="External stores"
      title="Connect a source"
      titleId="add-source-dialog-title"
      onClose={onClose}
      blocked={saving}
      error={kindsError ?? error}
      onSubmit={(event) => void handleSubmit(event)}
      submitLabel={saving ? "Connecting…" : "Connect"}
      submitIcon="plus"
      saving={saving}
      actions={
        kindsError ? (
          <div className="dialog__actions">
            <button
              className="button button--ghost"
              type="button"
              ref={retryRef}
              onClick={onRetryKinds}
            >
              <Icon name="refresh" size={15} />
              Retry
            </button>
            <button className="button button--primary" type="button" onClick={onClose}>
              Close
            </button>
          </div>
        ) : undefined
      }
    >
      {kindsError ? (
        <p className="dialog__intro">
          The form fields come from the server's source kinds. They could not be loaded, so a source
          cannot be created here. Configure sources through the API instead.
        </p>
      ) : (
        <>
          <p className="dialog__intro">
            The gateway keeps the policy; the source keeps the value. The fields below are described
            by the server, not hard-coded in this console.
          </p>

          <div className="field">
            <label className="field__label" htmlFor="source-name">
              Name
            </label>
            <input
              ref={nameRef}
              id="source-name"
              className="input"
              value={name}
              onChange={(event) => {
                setName(event.target.value);
                if (error) setError(null);
              }}
              placeholder="home-vault"
              autoComplete="off"
            />
          </div>

          <div className="field">
            <label className="field__label" htmlFor="source-kind">
              Kind
            </label>
            <div className="select-wrap">
              <select
                id="source-kind"
                className="select"
                value={kind}
                onChange={(event) => {
                  setKind(event.target.value);
                  setValues({});
                  if (error) setError(null);
                }}
              >
                {kinds.map((entry) => (
                  <option key={entry.kind} value={entry.kind}>
                    {entry.kind}
                  </option>
                ))}
              </select>
              <Icon name="chevron-down" size={16} />
            </div>
          </div>

          {activeKind?.requiresBaseUrl ? (
            <div className="field">
              <label className="field__label" htmlFor="source-base-url">
                Server URL
              </label>
              <input
                id="source-base-url"
                className="input"
                type="url"
                value={baseUrl}
                onChange={(event) => {
                  setBaseUrl(event.target.value);
                  if (error) setError(null);
                }}
                placeholder="https://vault.example.com"
                autoComplete="off"
              />
            </div>
          ) : null}

          {activeKind?.config.fields.map((field) => {
            const fieldId = `source-config-${field.name}`;
            return (
              <div className="field" key={field.name}>
                <label className="field__label" htmlFor={fieldId}>
                  {field.label}
                  {field.required ? " *" : ""}
                </label>
                {field.type === "enum" ? (
                  <div className="select-wrap">
                    <select
                      id={fieldId}
                      className="select"
                      value={values[field.name] ?? ""}
                      onChange={(event) => setField(field.name, event.target.value)}
                    >
                      <option value="">—</option>
                      {(field.values ?? []).map((option) => (
                        <option key={option} value={option}>
                          {option}
                        </option>
                      ))}
                    </select>
                    <Icon name="chevron-down" size={16} />
                  </div>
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
                    onChange={(event) => setField(field.name, event.target.value)}
                    placeholder={field.hint ?? field.name}
                    title={field.hint}
                    min={field.min}
                    max={field.max}
                    maxLength={field.maxLength}
                    autoComplete="off"
                  />
                )}
              </div>
            );
          })}

          {hint ? <span className="field__hint">{hint}</span> : null}
        </>
      )}
    </DialogShell>
  );
}
