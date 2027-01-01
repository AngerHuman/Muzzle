import { OPERATION_KINDS, type OperationKind } from "@muzzle/protocol/operations";

/**
 * Human-facing labels and category tones for approval operation kinds.
 *
 * The wire kind stays the stable identifier (and is still shown in the detail
 * dialog); the console uses these labels and tones so an operator can tell
 * elevated commands from secret reads and browser fills at a glance. Color
 * never carries the meaning alone — the label is always rendered beside it.
 */
export type ApprovalKindTone = "warn" | "violet" | "blue";

export interface ApprovalTitleSpec {
  /** Leading title text rendered before the monospace detail value. */
  prefix: string;
  /** The sanitized detail key rendered in `<code>` (command or secret key). */
  detailKey: string;
}

export interface ApprovalKindInfo {
  label: string;
  tone: ApprovalKindTone | null;
  /** One-line explanation shown in the detail dialog; null for unknown kinds. */
  description: string | null;
  /** Structured dialog title spec; null for unknown kinds. */
  title: ApprovalTitleSpec | null;
}

const APPROVAL_KINDS: Record<OperationKind, ApprovalKindInfo> = {
  "sudo.exec": {
    label: "Sudo exec",
    tone: "warn",
    description: "Elevated command execution on the exclave.",
    title: { prefix: "Sudo:", detailKey: "command" },
  },
  "secret.plain": {
    label: "Secret read",
    tone: "violet",
    description:
      "Two-phase plaintext reveal: the approved secret value is returned once to the client.",
    title: { prefix: "Plain read of secret", detailKey: "key" },
  },
  "secret.inject": {
    label: "Secret inject",
    tone: "violet",
    description: "Injects the secret into a command's environment without revealing its value.",
    title: { prefix: "Inject of secret", detailKey: "key" },
  },
  "secret.browser": {
    label: "Browser fill",
    tone: "blue",
    description:
      "The Hub fills a browser login form on the allowed host and returns no secret value.",
    title: { prefix: "Browser fill of secret", detailKey: "secretKey" },
  },
  "browser.takeover": {
    label: "Browser takeover",
    tone: "blue",
    description:
      "The agent requests exclusive operator control of a browser session; no secret value is returned.",
    title: { prefix: "Browser takeover of session", detailKey: "sessionId" },
  },
};

function isOperationKind(kind: string): kind is OperationKind {
  return (OPERATION_KINDS as readonly string[]).includes(kind);
}

/** Label, tone and description for a kind; unknown kinds fall back to the wire name. */
export function approvalKindInfo(kind: string): ApprovalKindInfo {
  return isOperationKind(kind)
    ? APPROVAL_KINDS[kind]
    : { label: kind, tone: null, description: null, title: null };
}

/** The badge class for a kind: base `type-badge` plus its category tone. */
export function approvalKindBadgeClass(kind: string): string {
  const { tone } = approvalKindInfo(kind);
  return tone === null ? "type-badge" : `type-badge type-badge--${tone}`;
}
