import { type FormEvent, useEffect, useRef, useState } from "react";
import { apiErrorMessage, updateSource } from "../api";
import { Icon } from "../icons";
import {
  SECRET_MODE_OPTIONS,
  type SecretModes,
  type SourceSummary,
  sourceDefaultModes,
} from "../shared/types";
import { DialogShell } from "./Ui";

interface Props {
  open: boolean;
  /** The row being edited; null while the dialog is closed. */
  source: SourceSummary | null;
  onClose: () => void;
  /** Reloads the source list after the server accepted the patch. */
  onSaved: () => void;
}

/** Mirrors NAME_RE in server/src/features/sources/validation.ts. */
const NAME_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;

/**
 * Edit dialog for an external source: the name and the default access modes.
 *
 * Both are pure policy. The name is the handle operators script against; the
 * default modes apply to items imported after the change — existing secrets
 * keep their operator-edited modes. Neither requires the source to answer,
 * which is why the dialog stays usable on a disabled or locked row.
 */
export function EditSourceDialog({ open, source, onClose, onSaved }: Props) {
  const [name, setName] = useState("");
  const [modes, setModes] = useState<SecretModes>({ plain: false, inject: true, rest: false });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const nameRef = useRef<HTMLInputElement>(null);

  // Reset whenever the target row changes: closing clears it to null, so a
  // reopen starts from that row's values rather than the last thing typed.
  useEffect(() => {
    setName(source?.name ?? "");
    setModes(sourceDefaultModes(source ?? null));
    setError(null);
    setSaving(false);
  }, [source]);

  const toggleMode = (mode: keyof SecretModes) => {
    setModes((current) => ({ ...current, [mode]: !current[mode] }));
    if (error) setError(null);
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (saving || !source) return;

    const nextName = name.trim();
    const nameChanged = nextName !== source.name;
    const modesChanged =
      modes.plain !== sourceDefaultModes(source).plain ||
      modes.inject !== sourceDefaultModes(source).inject ||
      modes.rest !== sourceDefaultModes(source).rest;

    // Nothing to send: close without a request rather than a no-op PATCH.
    if (!nameChanged && !modesChanged) {
      onClose();
      return;
    }
    if (nameChanged && !NAME_RE.test(nextName)) {
      setError("Use 1–32 lowercase letters, digits or dashes, starting with a letter or digit.");
      return;
    }

    setSaving(true);
    setError(null);
    try {
      await updateSource(source.id, {
        ...(nameChanged ? { name: nextName } : {}),
        ...(modesChanged ? { defaultModes: modes } : {}),
      });
      onSaved();
      onClose();
    } catch (updateError) {
      // A taken name is a 409 the operator can act on, so the server's wording
      // is what the dialog shows.
      setError(apiErrorMessage(updateError, "Could not update the source."));
    } finally {
      setSaving(false);
    }
  };

  return (
    <DialogShell
      open={open}
      initialFocusRef={nameRef}
      eyebrow="External stores"
      title="Edit source"
      titleId="edit-source-dialog-title"
      onClose={onClose}
      blocked={saving}
      error={error}
      onSubmit={(event) => void handleSubmit(event)}
      submitLabel={saving ? "Saving…" : "Save"}
      submitIcon="check"
      saving={saving}
    >
      <p className="dialog__intro">
        The name is the handle you script against. The default access modes apply to items imported
        after the change; existing secrets keep their current modes.
      </p>

      <div className="field">
        <label className="field__label" htmlFor="source-rename">
          Name
        </label>
        <input
          ref={nameRef}
          id="source-rename"
          className="input"
          value={name}
          onChange={(event) => {
            setName(event.target.value);
            if (error) setError(null);
          }}
          maxLength={32}
          aria-required="true"
          autoComplete="off"
        />
        <span className="field__hint">
          1–32 lowercase letters, digits or dashes; start with a letter or digit.
        </span>
      </div>

      <fieldset className="field field--modes">
        <legend className="field__label">Default access modes</legend>
        <div className="mode-picker">
          {SECRET_MODE_OPTIONS.map((option) => (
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
        <span className="field__hint">
          Applied to newly imported items only. Existing secrets keep their current modes.
        </span>
      </fieldset>

      {modes.plain ? (
        <div className="callout">
          <Icon name="alert" size={17} />
          <p>
            <strong>Plain access is dangerous.</strong> Items imported from this source will be
            readable in the clear by any agent holding their key. Prefer <code>inject</code>.
          </p>
        </div>
      ) : null}
    </DialogShell>
  );
}
