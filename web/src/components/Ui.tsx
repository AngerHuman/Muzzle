import { type FormEvent, type ReactNode, useEffect } from "react";
import { createPortal } from "react-dom";
import { Icon, type IconName } from "../icons";

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow: string;
  title: string;
  description: string;
  actions?: ReactNode;
}) {
  return (
    <header className="page-head">
      <div className="page-head__copy">
        <span className="eyebrow">{eyebrow}</span>
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      {actions ? <div className="page-head__actions">{actions}</div> : null}
    </header>
  );
}

export function StatCard({
  icon,
  label,
  value,
  detail,
  tone = "neutral",
}: {
  icon: IconName;
  label: string;
  value: string | number;
  detail: string;
  tone?: "neutral" | "accent" | "danger";
}) {
  return (
    <div className={`stat-card stat-card--${tone}`}>
      <span className="stat-card__icon">
        <Icon name={icon} size={17} />
      </span>
      <div className="stat-card__body">
        <span className="stat-card__label">{label}</span>
        <span className="stat-card__value">{value}</span>
      </div>
      <span className="stat-card__detail">{detail}</span>
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon: IconName;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <span className="empty-state__icon">
        <Icon name={icon} size={22} />
      </span>
      <h3>{title}</h3>
      <p>{description}</p>
      {action ? <div className="empty-state__action">{action}</div> : null}
    </div>
  );
}

export function InlineError({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="inline-error" role="alert">
      <span className="inline-error__icon">
        <Icon name="alert" size={18} />
      </span>
      <div className="inline-error__copy">
        <strong>Couldn’t load this view</strong>
        <p>{message}</p>
      </div>
      {onRetry ? (
        <button className="button button--ghost button--small" type="button" onClick={onRetry}>
          <Icon name="refresh" size={15} />
          Retry
        </button>
      ) : null}
    </div>
  );
}

const SKELETON_ROWS = ["row-a", "row-b", "row-c", "row-d", "row-e", "row-f"] as const;
const SKELETON_COLUMNS = ["col-a", "col-b", "col-c", "col-d", "col-e", "col-f", "col-g"] as const;
const SKELETON_WIDTHS = ["72%", "58%", "64%", "52%"] as const;

export function TableLoading({ columns, rows = 4 }: { columns: number; rows?: number }) {
  return (
    <>
      {SKELETON_ROWS.slice(0, rows).map((row, rowIndex) => (
        <tr className="skeleton-row" key={row}>
          {SKELETON_COLUMNS.slice(0, columns).map((column, columnIndex) => (
            <td key={column}>
              <span
                className="skeleton-line"
                style={{
                  width:
                    SKELETON_WIDTHS[(rowIndex + columnIndex) % SKELETON_WIDTHS.length] ?? "60%",
                }}
              />
            </td>
          ))}
        </tr>
      ))}
    </>
  );
}

export interface DialogShellProps {
  open: boolean;
  eyebrow: string;
  title: ReactNode;
  titleId: string;
  onClose: () => void;
  /** Blocks Escape, the backdrop and the close button (e.g. while saving/building). */
  blocked?: boolean;
  error?: string | null;
  /** Body content; wrapped in a <form> when `onSubmit` is set. */
  children: ReactNode;
  onSubmit?: (event: FormEvent<HTMLFormElement>) => void;
  submitLabel?: ReactNode;
  /** Shows a spinner on the submit button and keeps it disabled. */
  saving?: boolean;
  submitIcon?: IconName;
  cancelLabel?: string;
  /** Custom footer; overrides the default Cancel/Submit pair. */
  actions?: ReactNode;
  compact?: boolean;
  role?: "dialog" | "alertdialog";
}

/**
 * Shared dialog scaffolding: portal, backdrop, head (eyebrow/title/close),
 * body, error callout and actions. Escape and body-scroll locking live here;
 * `blocked` disables all of them. CSS classes are unchanged.
 */
export function DialogShell({
  open,
  eyebrow,
  title,
  titleId,
  onClose,
  blocked = false,
  error = null,
  children,
  onSubmit,
  submitLabel,
  saving = false,
  submitIcon,
  cancelLabel = "Cancel",
  actions,
  compact = false,
  role = "dialog",
}: DialogShellProps) {
  useEffect(() => {
    if (!open) return;

    const originalOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !blocked) onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.body.style.overflow = originalOverflow;
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open, blocked, onClose]);

  if (!open) return null;

  const errorId = `${titleId}-error`;
  const errorNode = error ? (
    <div className="form-error" role="alert" id={errorId}>
      <Icon name="alert" size={16} />
      <span>{error}</span>
    </div>
  ) : null;

  const actionsNode =
    actions ??
    (onSubmit ? (
      <div className="dialog__actions">
        <button className="button button--ghost" type="button" onClick={onClose} disabled={blocked}>
          {cancelLabel}
        </button>
        <button className="button button--primary" type="submit" disabled={blocked || saving}>
          {saving ? (
            <span className="spinner" />
          ) : submitIcon ? (
            <Icon name={submitIcon} size={16} />
          ) : null}
          {submitLabel}
        </button>
      </div>
    ) : null);

  const body = onSubmit ? (
    <form className="dialog__body" onSubmit={onSubmit} noValidate>
      {children}
      {errorNode}
      {actionsNode}
    </form>
  ) : (
    <div className="dialog__body">
      {children}
      {errorNode}
      {actionsNode}
    </div>
  );

  return createPortal(
    <div className="dialog-backdrop">
      <button
        className="dialog-backdrop__dismiss"
        type="button"
        onClick={onClose}
        disabled={blocked}
        tabIndex={-1}
        aria-label="Close dialog"
      />
      {/* biome-ignore lint/a11y/useAriaPropsSupportedByRole: role is "dialog" | "alertdialog", both support aria-modal */}
      <div
        className={compact ? "dialog dialog--compact" : "dialog"}
        role={role}
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={error ? errorId : undefined}
      >
        <div className="dialog__head">
          <div>
            <span className="dialog__eyebrow">{eyebrow}</span>
            <h2 id={titleId}>{title}</h2>
          </div>
          <button
            className="icon-button"
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            disabled={blocked}
          >
            <Icon name="x" size={17} />
          </button>
        </div>
        {body}
      </div>
    </div>,
    document.body,
  );
}
