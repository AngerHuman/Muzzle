import type { FieldMarker, SecretModes, SecretType, UriMatch } from "./vocabulary";

/**
 * The `secrets.list` wire contract: what a listing exposes about a secret —
 * never a value, size, id or scope. Shared by Hub, client and tests so the
 * emitted shape cannot drift.
 */

/**
 * A login URI with its Bitwarden match strategy; in `secrets.list` the Hub
 * sends the agent-safe form (query, fragment, userinfo stripped).
 */
export interface LoginUri {
  uri: string;
  match: UriMatch;
}

/** One `secrets.list` entry; `type`/`fields` are absent on pre-typed servers. */
export interface SecretSummary {
  key: string;
  modes: SecretModes;
  /** The declared secret type; absent on pre-typed servers. */
  type?: SecretType;
  /** Set only when the stored `data` blob is unreadable or type-mismatched. */
  corrupt?: boolean;
  /** Presence marker per string field — never a size or value; absent pre-typed. */
  fields?: Record<string, FieldMarker>;
  /** Login URIs in agent-safe form (query/fragment/userinfo stripped). */
  uris?: LoginUri[];
  /** Non-secret annotation, sent verbatim only when non-empty; never a payload value. */
  note?: string;
}

/** The full `secrets.list` envelope: paging state travels with the page. */
export interface SecretSummaryList {
  secrets: SecretSummary[];
  /** Real row count in the vault, independent of the page. */
  total: number;
  /** More rows exist beyond this page (count or byte budget) — keep paging. */
  truncated: boolean;
}

// --- secrets.get / secrets.inject results (0.10.0 PR 2) -------------------------------------

/**
 * The `secrets.get` answer. The sync fast-path keeps its historical shape
 * (`status` absent or "ok"); when the secret row carries
 * `require_approval = 1` the Hub instead creates a `secret.plain` operation
 * and answers the waiting_human branch — the value is revealed only at
 * `operations.claim`.
 */
export type SecretsGetResult =
  | { status?: "ok"; value: string }
  | { status: "waiting_human"; operationId: string; expiresAt: string; summary: string };

/**
 * The `secrets.inject` answer: same two branches as `secrets.get`; the
 * waiting_human branch creates a `secret.inject` operation and the values
 * are revealed only at `operations.claim`.
 */
export type SecretsInjectResult =
  | { status?: "ok"; values: Record<string, string>; sensitiveFields: string[] }
  | { status: "waiting_human"; operationId: string; expiresAt: string; summary: string };

/** True for the approval-gated branch of a secrets result. */
export function isWaitingHumanResult(
  value: unknown,
): value is { status: "waiting_human"; operationId: string; expiresAt: string; summary: string } {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as Record<string, unknown>).status === "waiting_human" &&
    typeof (value as Record<string, unknown>).operationId === "string"
  );
}
