/**
 * Human-facing labels and category tones for approval operation kinds.
 *
 * The wire kind stays the stable identifier (and is still shown in the detail
 * dialog); the console uses these labels and tones so an operator can tell
 * elevated commands from secret reads and browser fills at a glance. Color
 * never carries the meaning alone — the label is always rendered beside it.
 */
export type ApprovalKindTone = "warn" | "violet" | "blue";

export interface ApprovalKindInfo {
  label: string;
  tone: ApprovalKindTone | null;
  /** One-line explanation shown in the detail dialog; null for unknown kinds. */
  description: string | null;
}

const APPROVAL_KINDS: Record<string, ApprovalKindInfo> = {
  "sudo.exec": {
    label: "Sudo exec",
    tone: "warn",
    description: "Elevated command execution on the exclave.",
  },
  "secret.plain": {
    label: "Secret read",
    tone: "violet",
    description:
      "Two-phase plaintext reveal: the approved secret value is returned once to the client.",
  },
  "secret.inject": {
    label: "Secret inject",
    tone: "violet",
    description: "Injects the secret into a command's environment without revealing its value.",
  },
  "secret.browser": {
    label: "Browser fill",
    tone: "blue",
    description:
      "The Hub fills a browser login form on the allowed host and returns no secret value.",
  },
};

/** Label, tone and description for a kind; unknown kinds fall back to the wire name. */
export function approvalKindInfo(kind: string): ApprovalKindInfo {
  return APPROVAL_KINDS[kind] ?? { label: kind, tone: null, description: null };
}

/** The badge class for a kind: base `type-badge` plus its category tone. */
export function approvalKindBadgeClass(kind: string): string {
  const { tone } = approvalKindInfo(kind);
  return tone === null ? "type-badge" : `type-badge type-badge--${tone}`;
}
