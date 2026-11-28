import { Icon } from "../icons";
import { DialogShell } from "./Ui";

interface Props {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  pending?: boolean;
  error?: string | null;
  onConfirm: () => void;
  onClose: () => void;
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel,
  pending = false,
  error = null,
  onConfirm,
  onClose,
}: Props) {
  return (
    <DialogShell
      open={open}
      eyebrow="Confirmation"
      title={title}
      titleId="confirm-dialog-title"
      onClose={onClose}
      blocked={pending}
      error={error}
      compact
      role="alertdialog"
      actions={
        <div className="dialog__actions">
          <button
            className="button button--ghost"
            type="button"
            onClick={onClose}
            disabled={pending}
          >
            Cancel
          </button>
          <button
            className="button button--danger"
            type="button"
            onClick={onConfirm}
            disabled={pending}
          >
            {pending ? <span className="spinner" /> : <Icon name="trash" size={16} />}
            {confirmLabel}
          </button>
        </div>
      }
    >
      <p className="dialog__intro">{description}</p>
    </DialogShell>
  );
}
