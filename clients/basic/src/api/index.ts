import type {
  SudoReportParams,
  SudoRequestParams,
  SudoRequestResult,
  SudoRevokeEventPayload,
  SudoStatusResult,
} from "@muzzle/protocol/sudo";
import type { UpdateChunk, UpdateManifest } from "@muzzle/protocol/update";
import { FIELD_MAX_LENGTH, FIELD_RE, type SecretModes } from "@muzzle/protocol/vocabulary";
import { IsString, Matches, Validator } from "@muzzle/validator";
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

const FIELD_MESSAGE = `muzzle: field must be 1–${FIELD_MAX_LENGTH} chars of letters, numbers, dots, dashes or underscores`;

/** The secret field name shape (AGENTS.md: backed by a @muzzle/validator DTO). */
class FieldNameDto extends Validator {
  @Matches(FIELD_RE, FIELD_MESSAGE)
  @IsString(FIELD_MESSAGE)
  field: string;
}

export function assertValidField(field: string): void {
  const result = FieldNameDto.validate({ field });
  if (!result.ok) throw new Error(result.issues[0]?.message ?? FIELD_MESSAGE);
}

/**
 * The `secrets.inject` answer: one value per requested secret field of ONE
 * secret, plus the Hub-computed list of which of them are sensitive (only those
 * are redacted from the child's output).
 */
export interface InjectResult {
  values: Record<string, string>;
  sensitiveFields: string[];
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

/**
 * The Hub's ops rate limit (`rate_limited`): transient by definition — the
 * caller waits `retryAfterMs` and retries the same op. The updater relies on
 * this class (never on message text) to pace chunk fetches and to treat a
 * rate-limited `update.check` as "try again on the next poll", not a failure.
 */
export class ApiRateLimitedError extends Error {
  constructor(
    message: string,
    readonly retryAfterMs: number,
  ) {
    super(message);
    this.name = "ApiRateLimitedError";
  }
}

/**
 * The self-update half of the exclave→Hub API (`docs/design/self-update.md`).
 *
 * Deliberately not part of `Api`: the updater needs two ops calls, not the MCP
 * tool surface, and keeping them apart means a test double for the tools never
 * has to answer them. `TcpApi` implements both.
 */
export interface UpdateTransport {
  /** `update.check`: the manifest for THIS exclave, or `null` when none is offered. */
  checkUpdate(): Promise<UpdateManifest | null>;
  /** `update.fetch`: one chunk of this exclave's artifact, by byte offset. */
  fetchUpdateChunk(offset: number, length: number): Promise<UpdateChunk>;
}

export abstract class Api {
  abstract get(key: string, field?: string): Promise<string>;

  abstract list(paging?: SecretListPaging): Promise<SecretSummaryList>;

  /**
   * The one inject call: `env` maps each environment variable name to the
   * secret field it carries (e.g. `{ USER: "username", PASS: "password" }`;
   * `text`/`note` secrets use `{ TOKEN: "value" }`). One atomic Hub op reveals
   * every mapped field of one secret, or nothing at all.
   */
  abstract getForInject(
    key: string,
    env: Record<string, string>,
    command: string,
    args?: string[],
  ): Promise<InjectResult>;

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
