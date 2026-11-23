import { Icon } from "../icons";

export type ToastTone = "success" | "error" | "info";

export type Notify = (title: string, message?: string, tone?: ToastTone) => void;

export interface ToastItem {
  id: number;
  title: string;
  message?: string;
  tone: ToastTone;
}

export function ToastViewport({
  toasts,
  onDismiss,
}: {
  toasts: ToastItem[];
  onDismiss: (id: number) => void;
}) {
  return (
    <div className="toast-viewport" aria-live="polite" aria-atomic="false">
      {toasts.map((toast) => (
        <div className={`toast toast--${toast.tone}`} key={toast.id} role="status">
          <span className="toast__icon">
            <Icon
              name={toast.tone === "error" ? "alert" : toast.tone === "success" ? "check" : "info"}
              size={16}
            />
          </span>
          <div className="toast__body">
            <div className="toast__title">{toast.title}</div>
            {toast.message ? <div className="toast__message">{toast.message}</div> : null}
          </div>
          <button
            className="icon-button toast__close"
            type="button"
            onClick={() => onDismiss(toast.id)}
            aria-label="Dismiss notification"
          >
            <Icon name="x" size={14} />
          </button>
        </div>
      ))}
    </div>
  );
}
