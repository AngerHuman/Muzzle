import type {
  SudoReportParams,
  SudoRequestParams,
  SudoRequestResult,
  SudoRevokeEventPayload,
  SudoStatusResult,
} from "@muzzle/protocol/sudo";
import {
  ENV_VAR_RE,
  FIELD_MAX_LENGTH,
  FIELD_RE,
  isAllowedInjectEnvMapKey,
  isDeniedInjectEnvVar,
  MAX_INJECT_ENV_FIELDS,
  type SecretModes,
  type SecretType,
} from "@muzzle/protocol/vocabulary";
import type { Config } from "../config";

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

export { FIELD_MAX_LENGTH, FIELD_RE };

export function assertValidField(field: string): void {
  if (!FIELD_RE.test(field)) {
    throw new Error(
      `muzzle: field must be 1–${FIELD_MAX_LENGTH} chars of letters, numbers, dots, dashes or underscores`,
    );
  }
}

/**
 * The `inject_secret` env-name gate, checked before the op is sent and before a
 * child is spawned: the same `@muzzle/protocol` policy the Hub enforces, so a
 * name the Hub would refuse never reaches the wire and a mocked `Api` cannot
 * smuggle one past the tool.
 */
export function assertValidInjectEnvVar(envVar: string): void {
  if (!ENV_VAR_RE.test(envVar)) {
    throw new Error(
      "muzzle: envVar must be 1–256 chars of letters, numbers or underscores, not starting with a digit",
    );
  }
  if (isDeniedInjectEnvVar(envVar)) {
    throw new Error(
      `muzzle: envVar "${envVar}" is reserved: the child's runtime, shell or TLS stack reads it`,
    );
  }
}

/**
 * The result of the multi-field `secrets.inject` (`env` map) form: one value per
 * requested field of one secret, the secret's type, and the Hub-computed list of
 * sensitive fields. Only the sensitive values are redacted from child output.
 */
export interface InjectEnvResult {
  values: Record<string, string>;
  type: SecretType;
  /** Hub-computed; when absent the caller must fail closed and treat all as sensitive. */
  sensitiveFields: string[];
}

/**
 * Client-side gate on the `env: Record<envVar, field>` map, checked before the
 * op is sent: a plain object of 1..MAX_INJECT_ENV_FIELDS entries, every env
 * name allowed by the shared policy (`isAllowedInjectEnvMapKey`: syntax +
 * denylist + never a prototype member) and every field a legal field name. The
 * same rules the Hub's `InjectParamsDto` enforces, so a name the Hub would
 * refuse never reaches the wire.
 */
export function assertValidInjectEnvMap(env: Record<string, string>): void {
  if (typeof env !== "object" || env === null || Array.isArray(env)) {
    throw new Error("muzzle: env must be an object mapping env var names to secret fields");
  }
  const entries = Object.entries(env);
  if (entries.length < 1) {
    throw new Error("muzzle: env must map at least one env var to a secret field");
  }
  if (entries.length > MAX_INJECT_ENV_FIELDS) {
    throw new Error(`muzzle: env can map at most ${MAX_INJECT_ENV_FIELDS} fields`);
  }
  for (const [envVar, field] of entries) {
    if (!isAllowedInjectEnvMapKey(envVar)) {
      throw new Error(
        `muzzle: env name "${envVar}" is not allowed: it must be a shell-safe identifier (1–256 chars, not starting with a digit), not a reserved name such as LD_*, PATH or NODE_OPTIONS, and not a prototype member`,
      );
    }
    if (typeof field !== "string" || !FIELD_RE.test(field) || field in Object.prototype) {
      throw new Error(
        `muzzle: env value for "${envVar}" must be a field name of 1–${FIELD_MAX_LENGTH} chars of letters, numbers, dots, dashes or underscores`,
      );
    }
  }
}

export interface SecretListPaging {
  /** Page size, 1..512 (server default 512). */
  limit?: number;
  /** Rows to skip (sorted by key); 0 by default. */
  offset?: number;
}

/**
 * A transport-level failure (session down, op timeout, send failure, session
 * lost). `SudoExecTool` recovers only these through `sudo.status`; verdict
 * errors (`sudo_disabled`, `grant_expired`) stay plain `Error`s. The class is
 * the contract — never match message text.
 */
export class ApiTransportError extends Error {
  constructor(
    message: string,
    readonly recoverable = true,
  ) {
    super(message);
    this.name = "ApiTransportError";
  }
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

  /**
   * The multi-field form of `secrets.inject`: one atomic op that reveals
   * several fields of ONE secret and returns them with the Hub-computed
   * `sensitiveFields`. Never combines with `envVar`/`field`.
   */
  abstract getForInjectMany(
    key: string,
    env: Record<string, string>,
    command: string,
    args?: string[],
  ): Promise<InjectEnvResult>;

  // --- sudo gate (Phase 3) ---------------------------------------------------

  /** The `sudo.request` op: `idempotencyKey` dedupes a retry of the same row. */
  abstract sudoRequest(
    params: SudoRequestParams,
    idempotencyKey: string,
  ): Promise<SudoRequestResult>;

  /** The `sudo.status` op: recovery read of one request (same grant, no re-mint). */
  abstract sudoStatus(requestId: string): Promise<SudoStatusResult>;

  /** The `sudo.report` op: the audit half of the request lifecycle. */
  abstract sudoReport(params: SudoReportParams): Promise<void>;

  /** Subscribes to the hub's `sudo.revoke` nudges; returns the unsubscribe. */
  abstract onSudoRevoke(listener: (event: SudoRevokeEventPayload) => void): () => void;

  /** The exclave's `Ready.sudoEnabled` flag; false before READY and after a drop. */
  abstract sudoEnabled(): boolean;

  /**
   * Resolves `true` once the session is `ready` again (the Phase 0 reconnect
   * hook), `false` on timeout, abort or a terminal/closed state. Safe to call
   * when the session is already ready — it then resolves `true` immediately.
   */
  abstract waitForReady(timeoutMs: number, signal?: AbortSignal): Promise<boolean>;

  constructor(protected readonly config: Config) {}
}
