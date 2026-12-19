import { type FormEvent, type ReactNode, type RefObject, useEffect, useId, useRef } from "react";
import { createPortal } from "react-dom";
import { Icon, type IconName } from "../icons";
import type { AdminPhase } from "../shared/admin-live";
import { Button, IconButton } from "./Button";

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow: string;
  title: string;
  description: ReactNode;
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

/**
 * A failed read. Placement is the page's decision and it is not cosmetic:
 *
 * - **As a banner over the table** (`PanelPadded` above `DataTable`) when the
 *   page has a previous successful read that is still worth looking at — the
 *   logs keep paging over REST while the tail is down, the sources list stays
 *   usable with stale rows. The message says so ("Showing the last successful
 *   read.").
 * - **In place of the table** when a failure means there is nothing to show —
 *   the exclave and secret lists are the view itself, and stale rows would be
 *   mistaken for current ones.
 *
 * The rule: a banner needs data worth keeping under it; otherwise the error
 * replaces the table. Never both a banner and the empty state (see `DataTable`
 * callers passing `empty={!error ? … : null}`).
 */
export function InlineError({
  message,
  onRetry,
  stale = false,
}: {
  message: string;
  onRetry?: () => void;
  /** Rows are still on screen: the message must not read like an empty view. */
  stale?: boolean;
}) {
  return (
    <div className="inline-error" role="alert">
      <span className="inline-error__icon">
        <Icon name="alert" size={18} />
      </span>
      <div className="inline-error__copy">
        <strong>Couldn’t load this view</strong>
        <p>{stale ? `${message} Showing the last successful read.` : message}</p>
      </div>
      {onRetry ? (
        <Button variant="ghost" size="small" icon="refresh" onClick={onRetry}>
          Retry
        </Button>
      ) : null}
    </div>
  );
}

/**
 * Socket state for a panel header: nothing while the feed is live, one pill
 * otherwise. The label is fixed (it is the same fact on every page); the two
 * titles say what the page does about it, because that differs — the logs keep
 * paging over REST, the exclave table shows the last hub state.
 */
export function PhasePill({
  phase,
  connectingTitle,
  offlineTitle,
}: {
  phase: AdminPhase;
  connectingTitle: string;
  offlineTitle: string;
}) {
  if (phase === "live") return null;
  const connecting = phase === "connecting";

  return (
    <span
      className="status-pill status-pill--offline"
      title={connecting ? connectingTitle : offlineTitle}
    >
      <span className="status-dot" />
      {connecting ? "Connecting…" : "Reconnecting…"}
    </span>
  );
}

const SKELETON_WIDTHS = ["72%", "58%", "64%", "52%"] as const;

/**
 * Placeholder rows for a table that is still loading. Keys are indices and the
 * count is whatever the caller asked for — a fixed pool of six silently capped
 * `loadingRows`, so a taller table just got a shorter skeleton.
 */
export function TableLoading({ columns, rows = 4 }: { columns: number; rows?: number }) {
  return (
    <>
      {Array.from({ length: rows }, (_, rowIndex) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: a placeholder row has no identity of its own
        <tr className="skeleton-row" key={`skeleton-row-${rowIndex}`}>
          {Array.from({ length: columns }, (_, columnIndex) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: same for a placeholder cell
            <td key={`skeleton-col-${columnIndex}`}>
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

/**
 * Dialogs stack: a row detail opens a confirm on top of itself, and a build
 * dialog opens a download prompt. Without a stack every open dialog answers
 * the same Escape press, so one key closes two of them, and each one saves the
 * other's `overflow: hidden` as the value to restore — the page scrolls again
 * under the modal that is still open. The list is module state because the
 * dialogs have no common ancestor to hold it.
 */
interface DialogEntry {
  /** `useId` of the owning `DialogShell`. */
  id: string;
  /** The `.dialog` node, for handing the focus to whatever is underneath. */
  element: HTMLElement | null;
}

const dialogStack: DialogEntry[] = [];

function topDialog(): DialogEntry | undefined {
  return dialogStack[dialogStack.length - 1];
}

function pushDialog(entry: DialogEntry): void {
  dialogStack.push(entry);
}

/** Removes this dialog and reports the one that is now on top, if any. */
function popDialog(id: string): DialogEntry | undefined {
  const index = dialogStack.findIndex((entry) => entry.id === id);
  if (index !== -1) dialogStack.splice(index, 1);
  return topDialog();
}

/**
 * Body scroll lock, reference-counted so overlapping dialogs unlock once.
 * Exported for overlay surfaces outside DialogShell (the logs inspector).
 */
let scrollLocks = 0;
let overflowBeforeLock = "";

export function lockScroll(): void {
  if (scrollLocks === 0) {
    overflowBeforeLock = document.body.style.overflow;
    document.body.style.overflow = "hidden";
  }
  scrollLocks += 1;
}

export function unlockScroll(): void {
  if (scrollLocks === 0) return;
  scrollLocks -= 1;
  if (scrollLocks === 0) document.body.style.overflow = overflowBeforeLock;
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
  className?: string;
  role?: "dialog" | "alertdialog";
  /** Opened with this element focused instead of the first control in the body. */
  initialFocusRef?: RefObject<HTMLElement | null>;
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
  className,
  role = "dialog",
  initialFocusRef,
}: DialogShellProps) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const focusReturn = useRef<HTMLElement | null>(null);
  // Identity in the modal stack; a counter would collide with a remount.
  const instance = useId();
  // The caller's ref, read through one of ours. Callers pick it conditionally
  // (`kindsError ? retryRef : nameRef`), so its identity changes mid-form; a
  // new identity must not restart the effect below, or the cleanup would hand
  // the focus back under the modal and then take it again.
  const wantedFocus = useRef(initialFocusRef);
  useEffect(() => {
    wantedFocus.current = initialFocusRef;
  });
  // Initial focus and focus return, keyed on `open` alone: neither a `blocked`
  // flip nor a new focus target may pull the caret back mid-form.
  useEffect(() => {
    if (!open) return;

    focusReturn.current = document.activeElement as HTMLElement | null;
    const timer = window.setTimeout(() => {
      // Two dialogs opening in one commit both schedule this; only the one
      // that is on top may take the focus, or the lower one steals it back
      // from whichever timer fired first.
      if (topDialog()?.id !== instance) return;

      const body = dialogRef.current?.querySelector<HTMLElement>(".dialog__body") ?? null;
      const target =
        wantedFocus.current?.current ?? focusableIn(body)[0] ?? focusableIn(dialogRef.current)[0];
      target?.focus({ preventScroll: true });
    }, 0);

    return () => {
      window.clearTimeout(timer);
      const back = focusReturn.current;
      focusReturn.current = null;
      if (back && document.contains(back)) back.focus();
    };
  }, [open, instance]);

  // Stack membership and the scroll lock are separate from the keyboard: a
  // `blocked` flip must not move this dialog in or out of the stack.
  useEffect(() => {
    if (!open) return;

    pushDialog({ id: instance, element: dialogRef.current });
    lockScroll();

    return () => {
      const next = popDialog(instance);
      unlockScroll();
      // The focus effect above has already returned the caret to the trigger.
      // When that trigger is gone (a confirm opened over a detail dialog at the
      // same time), it lands on <body> and the modal still on screen loses it.
      // The dialog underneath is the honest place to put it.
      const active = document.activeElement;
      if (next && (!active || active === document.body)) focusableIn(next.element)[0]?.focus();
    };
  }, [open, instance]);

  useEffect(() => {
    if (!open) return;

    const onKeyDown = (event: KeyboardEvent) => {
      // Only the topmost dialog is listening. Escape over a confirm must not
      // also close the detail dialog underneath, and Tab must not hop between
      // two traps.
      if (topDialog()?.id !== instance) return;
      if (event.key === "Tab") {
        trapFocus(event, dialogRef.current);
        return;
      }
      if (event.key === "Escape" && !blocked) onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, blocked, onClose, instance]);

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
        <Button variant="ghost" onClick={onClose} disabled={blocked}>
          {cancelLabel}
        </Button>
        <Button type="submit" loading={saving} disabled={blocked} icon={submitIcon}>
          {submitLabel}
        </Button>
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
        aria-label="Dismiss dialog"
      />
      {/* biome-ignore lint/a11y/useAriaPropsSupportedByRole: role is "dialog" | "alertdialog", both support aria-modal */}
      <div
        ref={dialogRef}
        className={["dialog", compact ? "dialog--compact" : null, className]
          .filter(Boolean)
          .join(" ")}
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
          <IconButton icon="x" label="Close dialog" onClick={onClose} disabled={blocked} />
        </div>
        {body}
      </div>
    </div>,
    document.body,
  );
}

/**
 * Controls a dialog can move the focus through; the backdrop is excluded.
 * `[tabindex="-1"]` and `disabled` are filtered for every candidate, not just
 * for buttons: an element the author took out of the tab order, or a control
 * that cannot take a focus, must not be mistaken for the first control.
 * Exported for overlay surfaces outside DialogShell (the logs inspector).
 */
const FOCUSABLE = ["a[href]", "button", "input", "select", "textarea", "[tabindex]"]
  .map((selector) => `${selector}:not([disabled]):not([tabindex="-1"])`)
  .join(", ");

export function focusableIn(container: HTMLElement | null): HTMLElement[] {
  if (!container) return [];
  return [...container.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
    // A hidden input can never take the focus; counting it as the first
    // control would make the initial focus fail silently.
    (element) => (element as HTMLInputElement).type !== "hidden",
  );
}

/**
 * Tab stays inside the container: from the last control it wraps to the
 * first, Shift+Tab from the first wraps to the last, and a focus that escaped
 * the container is pulled back in. Exported for overlay surfaces outside
 * DialogShell (the logs inspector) so the traps cannot drift apart.
 */
export function trapFocus(event: KeyboardEvent, container: HTMLElement | null): void {
  const items = focusableIn(container);
  const first = items[0];
  const last = items[items.length - 1];
  if (!first || !last) {
    event.preventDefault();
    return;
  }

  const active = document.activeElement as HTMLElement | null;
  const inside = container?.contains(active) ?? false;

  if (event.shiftKey && (!inside || active === first)) {
    event.preventDefault();
    last.focus();
    return;
  }
  if (!event.shiftKey && (!inside || active === last)) {
    event.preventDefault();
    first.focus();
  }
}

/**
 * One label/value row of a detail meta grid — shared by the logs inspector
 * and the exclave detail dialog so the markup cannot drift.
 */
export function MetaItem({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="detail-meta__item">
      <span className="detail-meta__label">{label}</span>
      <span className="detail-meta__value">{children}</span>
    </div>
  );
}
