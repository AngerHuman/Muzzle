/**
 * The unified async-operations contract (0.10.0 PR 1): the extensible `kind`
 * vocabulary, the lifecycle statuses, the `op_<48hex>` id shape, the wire
 * params/results of `operations.get` / `operations.wait` / `operations.claim`
 * / `operations.cancel`, and the canonical `computeOperationRequestHash`
 * idempotency hash.
 *
 * Pure data, runtime guards and one dependency-free SHA-256 — no Node or
 * server imports — so the Hub, the exclave clients, the web console and the
 * tests all read the same shapes from `@muzzle/protocol/operations`.
 *
 * The `operations` table is the single source of truth for the lifecycle and
 * the human decision; capability adapters (sudo, secrets, browser — PR 2/3)
 * plug in through the `OperationMaterializer` seam the Hub's operations
 * service exposes, never through new tables.
 */

import { isNullableString, isOneOf, isRecord, isString } from "./guards";
import type { SudoGrantEnvelope } from "./sudo";
import { OPS_METHOD_NAMES, type OpsMethodName } from "./vocabulary";

// --- kinds ---------------------------------------------------------------------

/**
 * The operation kinds this release validates at the DTO surfaces. The SQLite
 * column carries only `CHECK (length(kind) > 0)` — the enum lives HERE, so
 * adding a kind (e.g. `browser.takeover`) is a list extension, never a table
 * rebuild. A kind outside this list is rejected by the validator DTOs.
 */
export const OPERATION_KINDS = [
  "sudo.exec",
  "secret.plain",
  "secret.inject",
  "secret.browser",
  "browser.takeover",
] as const;
export type OperationKind = (typeof OPERATION_KINDS)[number];

// --- statuses --------------------------------------------------------------------

/** Lifecycle of one `operations` row. */
export const OPERATION_STATUSES = [
  "pending",
  "waiting_human",
  "ready",
  "consumed",
  "denied",
  "expired",
  "cancelled",
  "revoked",
  "failed",
] as const;
export type OperationStatus = (typeof OPERATION_STATUSES)[number];

/** Statuses that still hold a live operation (quota, expiry, waiters). */
export const ACTIVE_OPERATION_STATUSES = ["pending", "waiting_human", "ready"] as const;
export type ActiveOperationStatus = (typeof ACTIVE_OPERATION_STATUSES)[number];

/** Statuses that are final: never transition out, pruned only by retention. */
export const TERMINAL_OPERATION_STATUSES = [
  "consumed",
  "denied",
  "expired",
  "cancelled",
  "revoked",
  "failed",
] as const;
export type TerminalOperationStatus = (typeof TERMINAL_OPERATION_STATUSES)[number];

// --- ids and the capability token --------------------------------------------------

/**
 * The Hub-generated operation id: `op_` + 24 random bytes as lowercase hex
 * (192 bits, 51 chars total). Immutable, unique until the 30-day retention
 * prune; generated at request time with a retry on the (negligible) PK
 * collision.
 */
export const OPERATION_ID_RE = /^op_[0-9a-f]{48}$/;
export const OPERATION_ID_LENGTH = 51;

/**
 * The capability token a client advertises in `Hello.capabilities` and reads
 * back in `Welcome.capabilities` to prove both ends speak the operations
 * protocol. It is a capability, NOT a wire method — it never appears in
 * `OPS_METHOD_NAMES`.
 */
export const OPERATIONS_CAPABILITY = "operations.v1";

/**
 * The operations wire methods — DERIVED from the shared `OPS_METHOD_NAMES`
 * catalog (SSOT-04), never listed by hand: the `operations.*` slice of the
 * catalog is this list, so a method added to the catalog is advertised here
 * automatically and a renamed one cannot drift. The equality contract test
 * pins the derivation at runtime.
 */
export type OperationsMethod = Extract<OpsMethodName, `operations.${string}`>;
export const OPERATIONS_METHODS: readonly OperationsMethod[] = OPS_METHOD_NAMES.filter(
  (name): name is OperationsMethod => name.startsWith("operations."),
);

// --- limits -------------------------------------------------------------------------

/**
 * Every bound the operations domain enforces, in one place. The Hub validates
 * against these; the clients read the same numbers, so a frame cannot drift
 * past a cap silently.
 */
export const OPERATION_LIMITS = {
  /** Active (pending/waiting_human/ready) operations per exclave. */
  maxActivePerExclave: 10,
  /** Active operations across the whole Hub. */
  maxActiveGlobal: 50,
  /** Default wait TTL of an approval-gated operation (5 min). */
  defaultWaitTtlMs: 5 * 60_000,
  /** Wait TTL bounds (30 s .. 30 min). */
  minWaitTtlMs: 30_000,
  maxWaitTtlMs: 30 * 60_000,
  /** Claim TTL once an operation is ready (60 s). */
  claimTtlMs: 60_000,
  /** Terminal-row retention before the prune frees the idempotency key. */
  retentionMs: 30 * 24 * 60 * 60_000,
  /** The expiry sweeper interval. */
  sweeperIntervalMs: 15_000,
  /** `operations.wait` `waitMs` bounds; the Hub deadline caps it lower. */
  minWaitMs: 1_000,
  maxWaitMs: 60_000,
  defaultWaitMs: 25_000,
  /** Bounded human-readable summary stored with the row. */
  maxSummaryLength: 512,
  /** Bounded idempotency key (indexed column, kept for the retention window). */
  maxIdempotencyKeyLength: 128,
} as const;

// --- error codes ----------------------------------------------------------------------
//
// SSOT-06: ONE table holds every code the operations plane answers on the
// wire AND every code persisted on an `operations` row — the list, the type
// and the singleton constants all derive from it, so a stamped code can
// never fall outside the advertised vocabulary (the pre-0.10.13 gap: the
// server stamped `operation_expired` while the advertised list omitted it).
//
// Wire codes answer `operations.*` frames (an `OperationsError` carries
// them). Persisted-only codes are stamped by the lifecycle cascades — the
// expiry sweeper, the claim materialization guard, the exclave-revocation
// cascade and the sudo gate-close cascade — and surface through the
// snapshot's `errorCode` field; they are never answered as a wire error.

/**
 * The error codes the operations wire answers with. `not_found` covers both
 * unknown ids and foreign-exclave ids (anti-IDOR: never a 403 oracle).
 * `operation_already_terminal` is the deterministic answer for a cancel or an
 * idempotent replay against a terminal row that is not `consumed`;
 * `operation_already_consumed` is the one-shot guard for `consumed`.
 * On the CLAIM path the terminal non-consumed answer is `operation_terminal`
 * (with status/decisionNote/errorCode in details) — the claim error contract
 * keeps its own code so a client can tell "I claimed a finished operation"
 * apart from "I cancelled/replayed one". `operation_failed` is a claim-time
 * TOCTOU or materialization failure; `operation_unsupported` fails closed
 * when no materializer is registered for a ready operation's kind (PR 1
 * registers none in production). `operation_conflict` is the admin decide
 * race (0.10.0 PR 2): the atomic approve/deny matched zero rows because the
 * operation left `waiting_human` or expired first — the admin REST maps it
 * to 409 with the current status; the exclave wire never answers it.
 *
 * The persisted-only members (`operation_expired`, `materialization_failed`,
 * `exclave_revoked`, `sudo_gate_closed`) are documented on
 * `OPERATION_STAMPED_ERROR_CODES` below.
 */
export const OPERATION_ERROR_CODES = [
  "not_found",
  "bad_request",
  "operation_not_ready",
  "operation_already_consumed",
  "operation_already_terminal",
  "operation_terminal",
  "operation_failed",
  "operation_unsupported",
  "operation_conflict",
  "operation_expired",
  "materialization_failed",
  "exclave_revoked",
  "sudo_gate_closed",
  "rate_limited",
  "server_error",
] as const;
export type OperationErrorCode = (typeof OPERATION_ERROR_CODES)[number];

/**
 * The error codes stamped onto `operations.error_code` by the lifecycle
 * cascades — the persisted subset of the one table above (`satisfies` keeps
 * every member inside the table at compile time; the contract test re-checks
 * it at runtime and drives each stamp path against a real database).
 *
 * - `expired`: an active operation passed its `expires_at` (sweeper or lazy
 *   expiry).
 * - `failed`: the pre-consume TOCTOU guard failed (`ready → failed`).
 * - `materializationFailed`: the post-consume materializer threw; the row
 *   stays `consumed` (strictly terminal) and carries the failure.
 * - `exclaveRevoked`: the exclave-revocation cascade revoked every active
 *   operation of the exclave.
 * - `sudoGateClosed`: the sudo gate-close cascade revoked the exclave's
 *   active `sudo.exec` operations.
 */
export const OPERATION_STAMPED_ERROR_CODES = {
  expired: "operation_expired",
  failed: "operation_failed",
  materializationFailed: "materialization_failed",
  exclaveRevoked: "exclave_revoked",
  sudoGateClosed: "sudo_gate_closed",
} as const satisfies Record<string, OperationErrorCode>;

/** The `error_code` stamped when an active operation passes its `expires_at`. */
export const OPERATION_EXPIRED_ERROR_CODE = OPERATION_STAMPED_ERROR_CODES.expired;

// --- wire params ------------------------------------------------------------------------

/** The `operations.get` params: one operation id, scoped to the caller. */
export interface OperationsGetParams {
  operationId: string;
}

/** The `operations.wait` params: one operation id plus an optional bound. */
export interface OperationsWaitParams {
  operationId: string;
  /** Bounded long-poll slice in ms (1_000..60_000); the Hub deadline caps it. */
  waitMs?: number;
}

/** The `operations.claim` params: the one-shot consume of a ready operation. */
export interface OperationsClaimParams {
  operationId: string;
}

/** The `operations.cancel` params: cancel the caller's own active operation. */
export interface OperationsCancelParams {
  operationId: string;
}

// --- wire results ------------------------------------------------------------------------

/**
 * The structured snapshot `operations.get` and `operations.wait` return.
 * `details` is the sanitized non-secret metadata the creating adapter stored
 * (`details_json`); payloads, secrets and grants NEVER ride here. A wait that
 * times out returns the current snapshot (status still active), not an error.
 */
export interface OperationSnapshot {
  operationId: string;
  kind: string;
  status: OperationStatus;
  requiresApproval: boolean;
  summary: string;
  /** Sanitized non-secret metadata; absent when the row carries none. */
  details?: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
  expiresAt: string | null;
  consumedAt?: string;
  decidedAt?: string;
  decisionActor?: string;
  decisionNote?: string;
  errorCode?: string;
  errorMessage?: string;
}

export type OperationsGetResult = OperationSnapshot;
export type OperationsWaitResult = OperationSnapshot;

/** The `operations.cancel` answer: the cancelled operation's snapshot. */
export type OperationsCancelResult = OperationSnapshot;

// --- the claim result (extensible discriminated union) --------------------------------------

/** The base every claim result carries. */
export interface OperationClaimResultBase {
  operationId: string;
  kind: string;
}

/** `sudo.exec` claim (PR 2 materializer): the freshly minted one-shot grant. */
export interface SudoExecClaimResult extends OperationClaimResultBase {
  kind: "sudo.exec";
  /** === operationId (the execd-compatible field name keeps its wire name). */
  requestId: string;
  grant: SudoGrantEnvelope;
  timeoutMs: number;
  grantExpiresAt: string;
}

/** `secret.plain` claim (PR 2 materializer): the on-the-fly revealed value. */
export interface SecretPlainClaimResult extends OperationClaimResultBase {
  kind: "secret.plain";
  value: string;
}

/** `secret.inject` claim (PR 2 materializer): the revealed field values. */
export interface SecretInjectClaimResult extends OperationClaimResultBase {
  kind: "secret.inject";
  values: Record<string, string>;
  sensitiveFields: string[];
}

/** `secret.browser` claim (PR 3 materializer): value-free fill outcome. */
export interface SecretBrowserClaimResult extends OperationClaimResultBase {
  kind: "secret.browser";
  filled: string[];
  status: string;
  challenge?: unknown;
}

/**
 * `browser.takeover` claim (HITP Phase 1 PR 3 materializer): value-free
 * release metadata. The operator already released control before the
 * operation became ready, so the claim carries no artifact — only the
 * session id and who/when released (the decision actor/timestamp the
 * release stamped on the row).
 */
export interface BrowserTakeoverClaimResult extends OperationClaimResultBase {
  kind: "browser.takeover";
  /** The browser session the takeover controlled (null when unreadable). */
  sessionId: string | null;
  /** The operator identity that released control (the decision actor). */
  releasedBy: string | null;
  /** When control was released (the decision timestamp). */
  releasedAt: string | null;
}

/**
 * The `operations.claim` answer. The known kinds are the PR 2/3 materializer
 * contracts; the open base member is the extension seam — a future kind
 * materializes through the same atomic consume and returns its own payload
 * next to `operationId`/`kind`, without changing this union's known members.
 */
export type OperationClaimResult =
  | SudoExecClaimResult
  | SecretPlainClaimResult
  | SecretInjectClaimResult
  | SecretBrowserClaimResult
  | BrowserTakeoverClaimResult
  | (OperationClaimResultBase & Record<string, unknown>);

// --- runtime guards ----------------------------------------------------------------------------

/** Runtime guard for an operation id crossing the wire. */
export function isOperationId(value: unknown): value is string {
  return typeof value === "string" && OPERATION_ID_RE.test(value);
}

/** Runtime guard for an `OperationSnapshot` crossing the wire. */
export function isOperationSnapshot(value: unknown): value is OperationSnapshot {
  if (!isRecord(value)) return false;
  return (
    isString(value.operationId) &&
    isString(value.kind) &&
    isOneOf(OPERATION_STATUSES, value.status) &&
    typeof value.requiresApproval === "boolean" &&
    isString(value.summary) &&
    (value.details === undefined || isRecord(value.details)) &&
    isString(value.createdAt) &&
    isString(value.updatedAt) &&
    isNullableString(value.expiresAt) &&
    (value.consumedAt === undefined || isString(value.consumedAt)) &&
    (value.decidedAt === undefined || isString(value.decidedAt)) &&
    (value.decisionActor === undefined || isString(value.decisionActor)) &&
    (value.decisionNote === undefined || isString(value.decisionNote)) &&
    (value.errorCode === undefined || isString(value.errorCode)) &&
    (value.errorMessage === undefined || isString(value.errorMessage))
  );
}

/** Runtime guard for an `OperationClaimResult` crossing the wire. */
export function isOperationClaimResult(value: unknown): value is OperationClaimResult {
  return isRecord(value) && isString(value.operationId) && isString(value.kind);
}

// --- canonical request hash ----------------------------------------------------------------------
//
// The idempotency guard of the permanent `(exclave_id, idempotency_key)`
// unique index: `request_hash` is the sole protection against cross-kind or
// parameter-mutated key reuse, so it must be canonical — a naive
// `JSON.stringify(params)` would false-positive on key ordering or on
// `undefined` vs omitted optional fields, and omitting `kind` would risk
// cross-kind collisions.

/**
 * Normalizes a JSON value for hashing: object keys sorted recursively,
 * `undefined` object fields and `undefined` array items stripped. Non-JSON
 * values (functions, symbols, bigint) are stripped like `undefined`.
 *
 * Objects carrying a `toJSON()` (Date, URL, custom classes) are normalized
 * through it first — the same value must hash identically whether it arrives
 * as a class instance or as its plain JSON form. Cyclic structures are
 * refused with a clear TypeError: a cycle cannot serialize, and silently
 * hashing a truncated view would let two different requests collide.
 */
function normalizeForHash(value: unknown, seen: WeakSet<object> = new WeakSet()): unknown {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return null;
    return value;
  }
  if (typeof value === "object") {
    if (seen.has(value)) {
      throw new TypeError("computeOperationRequestHash: cyclic payload cannot be canonicalized");
    }
    seen.add(value);
    try {
      // toJSON() first (Date -> ISO string, URL -> href, custom classes ->
      // their JSON form), so an instance and its JSON twin hash identically.
      // The guard above also catches a pathological toJSON returning `this`.
      const toJSON = (value as Record<string, unknown>).toJSON;
      if (typeof toJSON === "function") {
        return normalizeForHash(toJSON.call(value), seen);
      }
      if (Array.isArray(value)) {
        const items: unknown[] = [];
        for (const item of value) {
          const normalized = normalizeForHash(item, seen);
          if (normalized !== undefined) items.push(normalized);
        }
        return items;
      }
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(value).sort()) {
        const normalized = normalizeForHash((value as Record<string, unknown>)[key], seen);
        if (normalized !== undefined) out[key] = normalized;
      }
      return out;
    } finally {
      // Sibling branches may share a sub-object without being cyclic; the
      // guard tracks the current path only.
      seen.delete(value);
    }
  }
  // Functions, symbols, bigint: not JSON, stripped like undefined.
  return undefined;
}

/**
 * The deterministic JSON serialization the hash runs over: the normalized
 * value with recursively sorted keys, no whitespace.
 */
export function canonicalOperationJson(value: unknown): string {
  return JSON.stringify(normalizeForHash(value));
}

// --- dependency-free synchronous SHA-256 ------------------------------------------------------
//
// `computeOperationRequestHash` must be synchronous (it runs inside the
// service's transactional idempotency check) and dependency-free (this package
// stays browser-safe for the web console), so the digest is implemented here
// instead of importing `node:crypto` or awaiting `crypto.subtle`.

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Synchronous SHA-256 over the UTF-8 bytes of `input`, as lowercase hex. */
export function sha256HexSync(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const bitLength = bytes.length * 8;
  // Padded message: data || 0x80 || zeros || 8-byte big-endian bit length.
  const paddedLength = (((bytes.length + 8) >> 6) + 1) << 6;
  const message = new Uint8Array(paddedLength);
  message.set(bytes);
  message[bytes.length] = 0x80;
  const view = new DataView(message.buffer);
  view.setUint32(paddedLength - 8, Math.floor(bitLength / 0x100000000));
  view.setUint32(paddedLength - 4, bitLength >>> 0);

  const hash = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLength; offset += 64) {
    for (let i = 0; i < 16; i += 1) w[i] = view.getUint32(offset + i * 4);
    for (let i = 16; i < 64; i += 1) {
      const x = w[i - 15] ?? 0;
      const y = w[i - 2] ?? 0;
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = ((w[i - 16] ?? 0) + s0 + (w[i - 7] ?? 0) + s1) >>> 0;
    }
    let a = hash[0] ?? 0;
    let b = hash[1] ?? 0;
    let c = hash[2] ?? 0;
    let d = hash[3] ?? 0;
    let e = hash[4] ?? 0;
    let f = hash[5] ?? 0;
    let g = hash[6] ?? 0;
    let h = hash[7] ?? 0;
    for (let i = 0; i < 64; i += 1) {
      const s1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + (SHA256_K[i] ?? 0) + (w[i] ?? 0)) >>> 0;
      const s0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    hash[0] = ((hash[0] ?? 0) + a) >>> 0;
    hash[1] = ((hash[1] ?? 0) + b) >>> 0;
    hash[2] = ((hash[2] ?? 0) + c) >>> 0;
    hash[3] = ((hash[3] ?? 0) + d) >>> 0;
    hash[4] = ((hash[4] ?? 0) + e) >>> 0;
    hash[5] = ((hash[5] ?? 0) + f) >>> 0;
    hash[6] = ((hash[6] ?? 0) + g) >>> 0;
    hash[7] = ((hash[7] ?? 0) + h) >>> 0;
  }

  let out = "";
  for (const word of hash) out += word.toString(16).padStart(8, "0");
  return out;
}

/**
 * The canonical idempotency hash of one operation request: SHA-256 hex over
 * the deterministic JSON of `{ kind, payload }` — object keys sorted
 * recursively, `undefined` fields and array items stripped, `kind` included
 * as a top-level field so different kinds can never collide.
 *
 * The caller MUST pass an already-normalized payload: legacy fallbacks (e.g.
 * `SudoRequestParams.requestId` when the frame carries no `idempotencyKey`)
 * are excluded from the payload BEFORE hashing, so a retry normalizes
 * identically regardless of which legacy field carried the key. Different
 * kinds or different params produce different hashes; the same logical
 * request produces the same hash regardless of key order or omitted
 * optionals.
 */
export function computeOperationRequestHash(kind: string, payload: unknown): string {
  return sha256HexSync(canonicalOperationJson({ kind, payload }));
}
