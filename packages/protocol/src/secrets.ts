import type { FieldMarker, SecretModes, SecretType, UriMatch } from "./vocabulary";

/**
 * The `secrets.list` wire contract: what a listing exposes about a secret —
 * never a value, size, id or scope. Pure data shapes shared by the Hub (the
 * producer), the exclave client (the consumer) and the tests, so the emitted
 * shape cannot drift between them.
 */

/**
 * A login URI with its Bitwarden match strategy. In a `secrets.list` entry the
 * Hub sends the agent-safe form `scheme://host[:port]/path` (query, fragment
 * and userinfo stripped); the stored payload keeps the full URI.
 */
export interface LoginUri {
  uri: string;
  match: UriMatch;
}

/**
 * One `secrets.list` entry. `type` and `fields` are absent on pre-typed
 * servers; current servers always send them, so consumers must tolerate both.
 */
export interface SecretSummary {
  key: string;
  modes: SecretModes;
  /** The declared secret type; absent on pre-typed servers. */
  type?: SecretType;
  /** Set only when the stored `data` blob is unreadable or type-mismatched. */
  corrupt?: boolean;
  /**
   * Presence marker per string field of the type — never a size or a value.
   * Absent on pre-typed servers.
   */
  fields?: Record<string, FieldMarker>;
  /**
   * Login URIs in agent-safe form `scheme://host[:port]/path` — query,
   * fragment and userinfo are stripped; the full URI stays in the vault.
   */
  uris?: LoginUri[];
  /**
   * Non-secret annotation (e.g. the host an API key belongs to), sent verbatim
   * only when non-empty. Never a payload value — it is stored outside `data`.
   */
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
