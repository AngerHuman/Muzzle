import { Button } from "./Button";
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
          <Button variant="ghost" onClick={onClose} disabled={pending}>
            Cancel
          </Button>
          <Button variant="danger" icon="trash" loading={pending} onClick={onConfirm}>
            {confirmLabel}
          </Button>
        </div>
      }
    >
      <p className="dialog__intro">{description}</p>
    </DialogShell>
  );
}
