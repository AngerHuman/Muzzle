import type { ReactNode } from "react";
import { Icon, type IconName } from "../icons";
import { InlineError } from "./Ui";

/** The `panel` box every list page puts its table in. */
export function Panel({ children }: { children: ReactNode }) {
  return <section className="panel">{children}</section>;
}

/**
 * Panel header: a title with an optional count pill and state pill, then
 * whatever controls the page wants (`toolbar` keeps them on the same row).
 */
export function PanelHead({
  title,
  count,
  status,
  toolbar = false,
  children,
}: {
  title: ReactNode;
  count?: ReactNode;
  /** Live state next to the count, e.g. the socket phase. */
  status?: ReactNode;
  toolbar?: boolean;
  children?: ReactNode;
}) {
  return (
    <div className={toolbar ? "panel__head panel__head--toolbar" : "panel__head"}>
      <div className="panel__title">
        {title}
        {count === undefined ? null : <span className="count-pill">{count}</span>}
        {status}
      </div>
      {children}
    </div>
  );
}

/**
 * A failed read as a banner over the rows already on screen — the placement
 * rule (banner vs. replacing the table) is written down on `InlineError`.
 */
export function PanelError({
  message,
  onRetry,
  stale = false,
}: {
  message: string;
  onRetry?: () => void;
  stale?: boolean;
}) {
  return (
    <PanelPadded>
      <InlineError message={message} onRetry={onRetry} stale={stale} />
    </PanelPadded>
  );
}

/** Padded block between the header and the table (errors, notices). */
export function PanelPadded({ children }: { children: ReactNode }) {
  return <div className="panel__padded">{children}</div>;
}

/** Footer strip: a left-hand count and a right-hand note with its icon. */
export function PanelFoot({
  left,
  note,
  icon,
}: {
  left: ReactNode;
  note: ReactNode;
  icon: IconName;
}) {
  return (
    <div className="panel__foot">
      <span>{left}</span>
      <span className="panel__foot-note">
        <Icon name={icon} size={12} />
        {note}
      </span>
    </div>
  );
}
