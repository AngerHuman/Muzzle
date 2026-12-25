import { type FormEvent, useEffect, useRef, useState } from "react";
import { apiErrorMessage, createSource, syncSource } from "../api";
import {
  DEFAULT_SOURCE_MODES,
  type SecretModes,
  SOURCE_ENV_NAME_RE,
  type SourceKindDescriptor,
} from "../shared/types";
import { Button } from "./Button";
import { ModesFieldset, SOURCE_PLAIN_WARNING } from "./ModesFieldset";
import { SelectWrap } from "./SelectWrap";
import { DialogShell } from "./Ui";

interface Props {
  open: boolean;
  /** Descriptors from GET /api/sources/kinds — the only source of field shapes. */
  kinds: SourceKindDescriptor[];
  /** Why the descriptors are unavailable; rendered inside the dialog. */
  kindsError: string | null;
  /** True while the descriptors are being (re)loaded, including a retry. */
  kindsLoading: boolean;
  onClose: () => void;
  /** Reloads the source list after a successful create. */
  onCreated: () => void;
  /** Re-runs GET /api/sources/kinds after a failed load. */
  onRetryKinds: () => void;
}

/** Mirrors NAME_RE in server/src/features/sources/validation.ts. */
const NAME_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;

/**
 * Human-readable relation rules, in the same order validate() checks them.
 * Field names are resolved to the labels the form actually renders.
 */
function relationRules(kind: SourceKindDescriptor): string[] {
  const label = (name: string) =>
    kind.config.fields.find((field) => field.name === name)?.label ?? name;
  const rules: string[] = [];
  if (kind.config.atLeastOneOf.length > 0) {
    rules.push(`Provide one of: ${kind.config.atLeastOneOf.map(label).join(", ")}.`);
  }
  for (const group of kind.config.together) {
    rules.push(`Provide all of ${group.map(label).join(", ")} or none of them.`);
  }
  return rules;
}

/**
 * Create form for external sources, built on the shared DialogShell so it gets
 * the same portal, backdrop, Escape, scroll lock, error slot and footer as the
 * other create dialogs. Field shapes come from the server's descriptors.
 */
export function AddSourceDialog({
  open,
  kinds,
  kindsError,
  kindsLoading,
  onClose,
  onCreated,
  onRetryKinds,
}: Props) {
  const [name, setName] = useState("");
  const [kind, setKind] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
  const [modes, setModes] = useState<SecretModes>({ ...DEFAULT_SOURCE_MODES });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const nameRef = useRef<HTMLInputElement>(null);
  const retryRef = useRef<HTMLButtonElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);

  // Reset on BOTH transitions: clearing on close avoids a stale frame that
  // would briefly re-render the previous values (including secrets) on reopen.
  // Keyed on `open` only — a kinds reload must never wipe in-progress input.
  // biome-ignore lint/correctness/useExhaustiveDependencies: `open` is the trigger, not a value the body reads.
  useEffect(() => {
    setName("");
    setKind("");
    setBaseUrl("");
    setValues({});
    setModes({ ...DEFAULT_SOURCE_MODES });
    setError(null);
    setSaving(false);
  }, [open]);

  // Reconcile only the selected kind when descriptors (re)load, never the rest
  // of the form.
  useEffect(() => {
    if (!open) return;
    setKind((current) =>
      kinds.some((entry) => entry.kind === current) ? current : (kinds[0]?.kind ?? ""),
    );
  }, [open, kinds]);

  const activeKind = kinds.find((entry) => entry.kind === kind);
  const filled = (field: string) => (values[field] ?? "").trim() !== "";

  const setField = (field: string, value: string) => {
    setValues((previous) => ({ ...previous, [field]: value }));
    if (error) setError(null);
  };

  const toggleMode = (mode: keyof SecretModes) => {
    setModes((current) => ({ ...current, [mode]: !current[mode] }));
    if (error) setError(null);
  };

  /** Validation and payload construction in one place, so they cannot drift. */
  const validate = (): { error: string | null; config: Record<string, unknown> } => {
    const config: Record<string, unknown> = {};
    if (kindsError) return { error: kindsError, config };
    if (kindsLoading)
      return { error: "Source kinds are still loading. Try again in a moment.", config };
    if (!name.trim()) return { error: "A name is required.", config };
    if (!NAME_RE.test(name.trim())) {
      return {
        error: "Use 1–32 lowercase letters, digits or dashes, starting with a letter or digit.",
        config,
      };
    }
    if (!activeKind) return { error: "Choose a source kind first.", config };

    if (activeKind.requiresBaseUrl) {
      const url = baseUrl.trim();
      if (!url) return { error: "A server URL is required.", config };
      if (!/^https?:\/\//i.test(url)) {
        return { error: "Server URL must start with http:// or https://.", config };
      }
      try {
        const parsed = new URL(url);
        if (parsed.username || parsed.password || parsed.search || parsed.hash) {
          return {
            error:
              "Server URL must be an absolute http(s) URL without credentials, query or fragment.",
            config,
          };
        }
      } catch {
        return { error: "Server URL must be a valid absolute http(s) URL.", config };
      }
    }

    // Descriptor-driven, mirroring the server's readField per type so the
    // console rejects what the server would reject. The HTML controls
    // (maxLength, select options) are UX hints only — this loop is the submit
    // gate; the server remains the authoritative validator.
    for (const field of activeKind.config.fields) {
      const rawValue = values[field.name] ?? "";
      const raw = rawValue.trim();
      if (field.required && raw === "") return { error: `${field.label} is required.`, config };
      if (raw === "") continue;

      switch (field.type) {
        case "int": {
          const number = Number(raw);
          const outOfRange =
            (field.min !== undefined && number < field.min) ||
            (field.max !== undefined && number > field.max);
          if (!Number.isSafeInteger(number) || outOfRange) {
            const bounds =
              field.min !== undefined && field.max !== undefined
                ? ` between ${field.min} and ${field.max}`
                : "";
            return { error: `${field.label} must be a whole number${bounds}.`, config };
          }
          config[field.name] = number;
          break;
        }
        case "email": {
          // The server checks the value it receives — the console sends the
          // trimmed email — against `maxLength ?? 255`.
          const maxLength = field.maxLength ?? 255;
          if (!raw.includes("@")) {
            return { error: `${field.label} must be a valid email address.`, config };
          }
          if (raw.length > maxLength) {
            return { error: `${field.label} must be at most ${maxLength} characters.`, config };
          }
          config[field.name] = raw; // the server trims email
          break;
        }
        case "env": {
          // Verbatim, like the server: env values are stored untrimmed, so the
          // shared source-env rule is tested against the raw value.
          if (!SOURCE_ENV_NAME_RE.test(rawValue)) {
            return { error: `${field.label} must be an environment variable name.`, config };
          }
          config[field.name] = rawValue;
          break;
        }
        case "enum": {
          // Membership is checked against the descriptor, not the rendered
          // options, so a crafted/DOM-injected value is refused here too.
          const allowed = field.values;
          if (allowed !== undefined && !allowed.includes(rawValue)) {
            return { error: `${field.label} must be one of: ${allowed.join(", ")}.`, config };
          }
          config[field.name] = rawValue;
          break;
        }
        case "secret":
        case "string": {
          // Verbatim, like the server: never trim; maxLength is enforced on
          // the exact value that is sent.
          if (field.maxLength !== undefined && rawValue.length > field.maxLength) {
            return {
              error: `${field.label} must be at most ${field.maxLength} characters.`,
              config,
            };
          }
          config[field.name] = rawValue;
          break;
        }
      }
    }

    const rules = relationRules(activeKind);
    const offset = activeKind.config.atLeastOneOf.length > 0 ? 1 : 0;
    if (offset && !activeKind.config.atLeastOneOf.some(filled)) {
      return { error: rules[0] ?? "Provide one of the required fields.", config };
    }
    for (const [index, group] of activeKind.config.together.entries()) {
      const count = group.filter(filled).length;
      if (count > 0 && count < group.length) {
        return {
          error: rules[index + offset] ?? "Provide all fields in the group or none of them.",
          config,
        };
      }
    }
    return { error: null, config };
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (saving) return;

    const { error: validationError, config } = validate();
    if (validationError) {
      setError(validationError);
      return;
    }

    const chosen = activeKind;
    if (!chosen) return; // validate() already reported this

    setSaving(true);
    setError(null);
    try {
      const created = await createSource({
        name: name.trim(),
        kind: chosen.kind,
        baseUrl: chosen.requiresBaseUrl ? baseUrl.trim() : null,
        config,
        // Sent always, not only when customized: the initial import runs right
        // after the create, so the modes must be in place before it starts.
        defaultModes: modes,
      });
      // Close immediately: a slow best-effort sync must not hold the modal in
      // an uncancellable "Connecting…" state after the create succeeded.
      onCreated();
      onClose();
      // The initial import: every item the new source reports becomes a
      // policy row (with the modes chosen above) instead of waiting for the
      // periodic pass. The second `onCreated` after it shows the imported
      // state — also when the sync fails, so the health error the server
      // recorded on the row is not left hidden behind the first reload.
      void syncSource(created.id)
        .catch(() => {})
        .finally(() => onCreated());
    } catch (createError) {
      setError(apiErrorMessage(createError, "Could not add source."));
    } finally {
      setSaving(false);
    }
  };

  const hint = activeKind ? relationRules(activeKind).join(" ") : "";

  const actions = kindsError ? (
    <div className="dialog__actions">
      <Button
        variant="ghost"
        ref={retryRef}
        icon="refresh"
        loading={kindsLoading}
        onClick={onRetryKinds}
      >
        {kindsLoading ? "Retrying…" : "Retry"}
      </Button>
      <Button onClick={onClose}>Close</Button>
    </div>
  ) : kindsLoading ? (
    <div className="dialog__actions">
      <Button variant="ghost" ref={cancelRef} onClick={onClose}>
        Cancel
      </Button>
    </div>
  ) : undefined;

  return (
    <DialogShell
      open={open}
      initialFocusRef={kindsError ? retryRef : kindsLoading ? cancelRef : nameRef}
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
      actions={actions}
    >
      {kindsError ? (
        <p className="dialog__intro">
          The form fields come from the gateway's source kinds. They could not be loaded, so a
          source cannot be created here.
        </p>
      ) : kindsLoading ? (
        <p className="mono-muted">Reading source kinds…</p>
      ) : (
        <>
          <p className="dialog__intro">
            The gateway keeps the policy; the source keeps the value. Fields marked * are required
            and are described by the server, not hard-coded in this console.
          </p>

          <div className="field">
            <label className="field__label" htmlFor="source-name">
              Name <span aria-hidden="true">*</span>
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
              maxLength={32}
              aria-required="true"
              autoComplete="off"
            />
            <span className="field__hint">
              1–32 lowercase letters, digits or dashes; start with a letter or digit.
            </span>
          </div>

          <div className="field">
            <label className="field__label" htmlFor="source-kind">
              Kind
            </label>
            <SelectWrap
              id="source-kind"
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
            </SelectWrap>
          </div>

          {activeKind?.requiresBaseUrl ? (
            <div className="field">
              <label className="field__label" htmlFor="source-base-url">
                Server URL <span aria-hidden="true">*</span>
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
                aria-required="true"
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
                  {field.required ? <span aria-hidden="true"> *</span> : null}
                </label>
                {field.type === "enum" ? (
                  <SelectWrap
                    id={fieldId}
                    value={values[field.name] ?? ""}
                    onChange={(event) => setField(field.name, event.target.value)}
                    aria-required={field.required}
                  >
                    <option value="">—</option>
                    {(field.values ?? []).map((option) => (
                      <option key={option} value={option}>
                        {option}
                      </option>
                    ))}
                  </SelectWrap>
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
                    placeholder={field.name}
                    min={field.min}
                    max={field.max}
                    maxLength={field.maxLength}
                    aria-required={field.required}
                    autoComplete={field.type === "secret" ? "new-password" : "off"}
                  />
                )}
                {field.hint ? <span className="field__hint">{field.hint}</span> : null}
              </div>
            );
          })}

          {hint ? <span className="field__hint">{hint}</span> : null}

          <ModesFieldset
            modes={modes}
            onToggleMode={toggleMode}
            hint="Applied to the items imported from this source. Set before the first import runs."
            plainWarning={SOURCE_PLAIN_WARNING}
          />
        </>
      )}
    </DialogShell>
  );
}
