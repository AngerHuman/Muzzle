import { Icon, type IconName } from "../icons";
import {
  FAMILY_LABELS,
  type LogFamily,
  outcomePresentation,
  type UnifiedLogItem,
} from "../shared/unified-logs";

/** The icon that marks a family, shared by the feed row and the inspector. */
export function familyIcon(family: LogFamily): IconName {
  return family === "secrets" ? "key" : family === "sudo" ? "shield" : "server";
}

/**
 * The compact kind badge that tells the three families apart at a glance.
 * Non-interactive: the text sits next to the subject it describes.
 */
export function KindBadge({ family }: { family: LogFamily }) {
  return (
    <span className={`log-kind log-kind--${family}`}>
      <Icon name={familyIcon(family)} size={11} />
      {FAMILY_LABELS[family]}
    </span>
  );
}

/**
 * The unified outcome pill: tone, dot and label from one mapping, pulse
 * included — one implementation for the feed row and the inspector header.
 */
export function OutcomePill({ item }: { item: UnifiedLogItem }) {
  const presentation = outcomePresentation(item);
  return (
    <span
      className={`status-pill status-pill--${presentation.tone}${presentation.pulse ? " status-pill--pulse" : ""}`}
      title={presentation.label}
    >
      <span className="status-dot" />
      <span className="status-pill__label">{presentation.label}</span>
    </span>
  );
}
