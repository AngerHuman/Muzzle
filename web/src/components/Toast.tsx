import { Icon } from "../icons";
import { IconButton } from "./Button";

export type ToastTone = "success" | "error" | "info";

export type Notify = (title: string, message?: string, tone?: ToastTone) => void;

/** An optional in-toast action (the approval toast links to /approvals). */
export interface ToastAction {
  label: string;
  onClick: () => void;
}

export interface ToastItem {
  id: number;
  title: string;
  message?: string;
  tone: ToastTone;
  action?: ToastAction;
}

export function ToastViewport({
  toasts,
  onDismiss,
}: {
  toasts: ToastItem[];
  onDismiss: (id: number) => void;
}) {
  // Politeness belongs to the toast, not to the container: `role="alert"` is
  // assertive and `role="status"` polite, so an outer `aria-live` would give
  // every error a second, queued announcement. A failure interrupts; the rest
  // wait for the reader to finish what it is saying.
  return (
    <div className="toast-viewport">
      {toasts.map((toast) => (
        <div
          className={`toast toast--${toast.tone}`}
          key={toast.id}
          role={toast.tone === "error" ? "alert" : "status"}
        >
          <span className="toast__icon">
            <Icon
              name={toast.tone === "error" ? "alert" : toast.tone === "success" ? "check" : "info"}
              size={16}
            />
          </span>
          <div className="toast__body">
            <div className="toast__title">{toast.title}</div>
            {toast.message ? <div className="toast__message">{toast.message}</div> : null}
            {toast.action ? (
              <button
                type="button"
                className="toast__action"
                onClick={() => {
                  toast.action?.onClick();
                  onDismiss(toast.id);
                }}
              >
                {toast.action.label}
              </button>
            ) : null}
          </div>
          <IconButton
            className="toast__close"
            icon="x"
            size={14}
            label="Dismiss notification"
            onClick={() => onDismiss(toast.id)}
          />
        </div>
      ))}
    </div>
  );
}
