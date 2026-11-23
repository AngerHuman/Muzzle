import type { ReactNode } from "react";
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
