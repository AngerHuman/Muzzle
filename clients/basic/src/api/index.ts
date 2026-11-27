import type { Config } from "../config";

export interface SecretModes {
  plain: boolean;
  inject: boolean;
  rest: boolean;
}

export interface SecretUri {
  uri: string;
  /** Bitwarden UriMatchType: default | host | startsWith | exact | regex | never. */
  match: string;
}

/**
 * What `secrets.list` exposes: never a value, size, id or scope — only the
 * key, modes, type, per-field presence markers, the non-secret `note`
 * annotation (e.g. the host an API key belongs to) and, for logins, the URIs.
 * `"<REDACTED>"` = the string field is non-empty, `"EMPTY"` = absent or
 * empty. The extra keys are optional because a pre-typed server does not
 * send them.
 */
export interface SecretSummary {
  key: string;
  modes: SecretModes;
  type?: string;
  fields?: Record<string, string>;
  uris?: SecretUri[];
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

/** Same wire rule as the server: `/^[A-Za-z0-9_.-]{1,64}$/`. */
export const FIELD_RE = /^[A-Za-z0-9_.-]{1,64}$/;

export function assertValidField(field: string): void {
  if (!FIELD_RE.test(field)) {
    throw new Error(
      "muzzle: field must be 1–64 chars of letters, numbers, dots, dashes or underscores",
    );
  }
}

export interface SecretListPaging {
  /** Page size, 1..512 (server default 512). */
  limit?: number;
  /** Rows to skip (sorted by key); 0 by default. */
  offset?: number;
}

export abstract class Api {
  abstract get(key: string, field?: string): Promise<string>;

  abstract list(paging?: SecretListPaging): Promise<SecretSummaryList>;

  abstract getForInject(
    key: string,
    envVar: string,
    command: string,
    args?: string[],
    field?: string,
  ): Promise<string>;

  constructor(protected readonly config: Config) {}
}
