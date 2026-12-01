import { type FormEvent, useEffect, useRef, useState } from "react";
import { apiErrorMessage, updateSource } from "../api";
import type { SourceSummary } from "../shared/types";
import { DialogShell } from "./Ui";

interface Props {
  open: boolean;
  /** The row being renamed; null while the dialog is closed. */
  source: SourceSummary | null;
  onClose: () => void;
  /** Reloads the source list after the server accepted the rename. */
  onSaved: () => void;
}

/** Mirrors NAME_RE in server/src/features/sources/validation.ts. */
const NAME_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;

/**
 * Rename dialog for an external source.
 *
 * The name is the only field: it is the handle operators bind and script
 * against, and the one field a create dialog cannot fix afterwards. The source
 * id, its config and its bindings are not touched, which is why a rename is
 * safe on a row that is disabled or currently locked.
 */
export function EditSourceDialog({ open, source, onClose, onSaved }: Props) {
  const [name, setName] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const nameRef = useRef<HTMLInputElement>(null);

  // Reset whenever the target row changes: closing clears it to null, so a
  // reopen starts from that row's name rather than from the last thing typed.
  useEffect(() => {
    setName(source?.name ?? "");
    setError(null);
    setSaving(false);
  }, [source]);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (saving || !source) return;

    const next = name.trim();
    if (next === source.name) {
      onClose();
      return;
    }
    if (!NAME_RE.test(next)) {
      setError("Use 1–32 lowercase letters, digits or dashes, starting with a letter or digit.");
      return;
    }

    setSaving(true);
    setError(null);
    try {
      await updateSource(source.id, { name: next });
      onSaved();
      onClose();
    } catch (updateError) {
      // A taken name is a 409 the operator can act on, so the server's wording
      // is what the dialog shows.
      setError(apiErrorMessage(updateError, "Could not rename the source."));
    } finally {
      setSaving(false);
    }
  };

  return (
    <DialogShell
      open={open}
      initialFocusRef={nameRef}
      eyebrow="External stores"
      title="Rename source"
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
        The name is the handle you bind and script against. The source id, its config and its
        existing bindings stay as they are.
      </p>

      <div className="field">
        <label className="field__label" htmlFor="source-rename">
          Name <span aria-hidden="true">*</span>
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
    </DialogShell>
  );
}
