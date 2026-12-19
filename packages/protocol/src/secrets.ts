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
