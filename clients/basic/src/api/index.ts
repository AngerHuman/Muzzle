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
 * What `secrets.list` exposes: never a value, id or scope — only the key,
 * modes, type, per-field byte lengths and (for logins) the URIs. The extra
 * keys are optional because a pre-typed server does not send them.
 */
export interface SecretSummary {
  key: string;
  modes: SecretModes;
  type?: string;
  valueBytes?: number;
  fields?: Record<string, number>;
  uris?: SecretUri[];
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

export abstract class Api {
  abstract get(key: string, field?: string): Promise<string>;

  abstract list(): Promise<SecretSummary[]>;

  abstract getForInject(
    key: string,
    envVar: string,
    command: string,
    args?: string[],
    field?: string,
  ): Promise<string>;

  constructor(protected readonly config: Config) {}
}
