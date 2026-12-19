import type { ReactNode } from "react";
import { formatDate, formatRelative } from "../format";
import { Icon, type IconName } from "../icons";

/**
 * On/off flag cell content (access modes, source health). The column that owns
 * this cell supplies `className: "td-mode"`; the label is announced for screen
 * readers, which a bare checkmark is not.
 */
export function FlagCell({ label, on }: { label: string; on: boolean }) {
  return (
    <span className={`mode-state ${on ? "mode-state--on" : "mode-state--off"}`}>
      <span className="visually-hidden">{label}: </span>
      {on ? <Icon name="check" size={13} /> : <span aria-hidden="true">—</span>}
      <span>{on ? "On" : "Off"}</span>
    </span>
  );
}

/** Icon + name + id: the first column of every list table. */
export function IdentityCell({
  icon,
  name,
  id,
}: {
  icon: IconName;
  name: ReactNode;
  id: ReactNode;
}) {
  return (
    <div className="exclave-cell">
      <span className="exclave-cell__icon">
        <Icon name={icon} size={17} />
      </span>
      <span className="exclave-cell__copy">
        <span className="exclave-cell__name" title={typeof name === "string" ? name : undefined}>
          {name}
        </span>
        <span className="exclave-cell__id">{id}</span>
      </span>
    </div>
  );
}

/**
 * Absolute time with its relative age underneath, or just the age in a narrow
 * column. `at` is whatever the API sent; the tooltip carries it verbatim.
 */
export function DateCell({ at, plain = false }: { at: string; plain?: boolean }) {
  if (plain) {
    return (
      <span className="date-cell date-cell--plain" title={at}>
        {formatRelative(at)}
      </span>
    );
  }

  return (
    <span className="date-cell" title={at}>
      {formatDate(at)}
      <span>{formatRelative(at)}</span>
    </span>
  );
}

/** Monospace badge for a short token or an env var name. */
export function TokenBadge({
  icon,
  title,
  children,
}: {
  icon: IconName;
  title?: string;
  children: ReactNode;
}) {
  return (
    <span className="token-badge" title={title}>
      <Icon name={icon} size={12} />
      {children}
    </span>
  );
}

/** One-line text plus its full value in the tooltip. */
export function ClipText({ text, max }: { text: string; max: number }) {
  const clipped = text.length > max ? `${text.slice(0, max)}…` : text;

  return (
    <span className="mono-muted" title={text}>
      {clipped}
    </span>
  );
}

/** Trailing cell of a list row: icon buttons, aligned by the CSS. */
export function RowActions({ children }: { children: ReactNode }) {
  return <span className="row-actions">{children}</span>;
}
