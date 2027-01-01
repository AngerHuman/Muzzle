/**
 * The admin wire contract: the record shapes the server produces over REST and
 * the admin WS, plus the admin event union. The web console and the tests pin
 * both sides to these shapes; wire-crossing guards live next to their types
 * (see `isSudoRequestsResponse`) or in the web (a record crossing the wire is
 * checked before it may touch page state).
 */

import type { BrowserTakeoverStatus } from "./browser-takeover";
import type { OperationStatus } from "./operations";
import { type ExclaveSudoState, type SudoGrantAlg, type SudoRequestListItem } from "./sudo";
import type { UpdateStatus } from "./update";
import {
  type BuildTarget,
  type OpLogStatus,
  type RefreshMode,
  type SecretExclaveScope,
  type SecretModes,
  type SecretType,
} from "./vocabulary";

// --- admin request frames ---------------------------------------------------------

export type AdminReqId = string | number;

export const REQ_ID_MAX_CHARS = 64;
export const EXCLAVE_ID_MAX_CHARS = 128;

/** Floor for `resync`: a snapshot read must not become a UI-driven SQL loop. */
export const ADMIN_RESYNC_MIN_INTERVAL_MS = 1_000;

// --- exclaves and sessions -----------------------------------------------------------

/** The exclave lifecycle statuses; runtime form for the wire guards (CR22-03). */
export const EXCLAVE_STATUSES = ["active", "revoked"] as const;
export type ExclaveStatus = (typeof EXCLAVE_STATUSES)[number];

export interface ExclaveRecord {
  id: string;
  name: string;
  token: string;
  baseUrl: string;
  target: BuildTarget;
  createdAt: string;
  status: ExclaveStatus;
  sizeBytes: number;
  downloads: number;
  revokedAt?: string;
  /** Live presence reported by the hub. */
  connected: boolean;
  activeSessions: number;
  lastSeenAt: string | null;
  conflictCount: number;
  lastConflictAt: string | null;
  /**
   * Product version the exclave binary last attested in `Attest.binaryVersion`;
   * `null` when it never reported a valid one (the console shows `unknown`).
   */
  binaryVersion: string | null;
  /**
   * True when `binaryVersion` is an older SemVer than the Hub's own version.
   * Operator-facing information only: nothing about the handshake depends on it.
   */
  binaryVersionOutdated: boolean;
  /**
   * Product version of the artifact this Hub currently hands this exclave
   * (`update.check`); `null` when the stored artifact predates release metadata
   * or there is none. The console derives "update available" by ordering it
   * against `binaryVersion`.
   */
  availableVersion?: string | null;
  /** The version this Hub could roll the exclave back to; null when there is no previous artifact. */
  rollbackVersion?: string | null;
  /**
   * Self-update state the exclave last attested in its posture. Every field is
   * optional and absent until a self-updating binary connects: an older binary
   * keeps reporting exactly the record it always did.
   */
  stagedVersion?: string;
  updateStatus?: UpdateStatus;
  updateError?: string;
  /** sha256 of the binary the exclave is running (`Attest.posture.binarySha256`). */
  binarySha256?: string;
  /**
   * The sudo gate projection of the exclave. Absent when sudo was never
   * configured for it; present on every record once the sudo feature ships.
   */
  sudo?: ExclaveSudoState;
}

export interface BuildExclaveResponse {
  exclave: ExclaveRecord;
  fileName: string;
}

/** The build form the console POSTs; the server validates and consumes `port`. */
export interface BuildExclaveInput {
  name: string;
  baseUrl: string;
  port: number;
  target: BuildTarget;
}

/** One session of an exclave (`GET /api/exclaves/:id/sessions`). */
export interface ExclaveSession {
  id: string;
  exclaveId: string;
  exclaveName: string;
  connectedAt: string;
  disconnectedAt: string | null;
  lastHeartbeatAt: string;
  remoteAddr: string | null;
  userAgent: string | null;
  closeReason: string | null;
  durationSeconds: number | null;
}

// --- ops log ----------------------------------------------------------------------------

/**
 * The ops-log storage contract, owned here so the Hub's repository and the
 * web console's Logs page derive from one set of numbers instead of
 * mirroring literals (SSOT F21).
 */
/** Retention window: rows older than this many days are pruned. */
export const OPS_LOG_RETENTION_DAYS = 30;
/**
 * Per-exclave row cap (~1 GiB at max 4 KiB params + metadata ≈ 4.3 KiB/row).
 * Enforced via index-only count + rowid range delete (no blob scans).
 */
export const OPS_LOG_MAX_ROWS_PER_EXCLAVE = 250_000;
/** Stored cap for one `params` blob, in bytes: longer payloads keep their head. */
export const OPS_PARAMS_BYTES = 4_096;

/**
 * The closed set of `ops_log.traffic_tag` values a client may advertise
 * (0.9.13): harness/regression/latency/soak/e2e/test traffic is tagged so it
 * can be filtered out of product metrics; anything else stays untagged.
 * Mirrored by the client's `MUZZLE_TRAFFIC_TAG` env DTO and the Hub's HELLO
 * capability parse — one whitelist, both ends.
 */
export const TRAFFIC_TAG_VALUES = [
  "harness",
  "regression",
  "latency",
  "soak",
  "e2e",
  "test",
] as const;
export type TrafficTag = (typeof TRAFFIC_TAG_VALUES)[number];

/**
 * The HELLO capability token prefix that carries the traffic tag
 * (`traffic_tag:<value>`). Older clients omit the token (the Hub reads null);
 * older Hubs ignore the unknown token — wire-compatible, no version bump.
 */
export const TRAFFIC_TAG_CAPABILITY_PREFIX = "traffic_tag:";
/**
 * The admin WS frame cap, in bytes: events larger than this are dropped by
 * `broadcast` instead of failing the send, and inbound frames above it get a
 * clean 1009 close. One owner for the Hub's bus and its WS transport.
 */
export const ADMIN_EVENT_MAX_BYTES = 65_536;

/**
 * One row of the server's `ops_log`: an ops request an exclave made (request
 * side only). History is kept for 30 days (up to 1 GB) per exclave.
 */
export interface OpLogEntry {
  id: number;
  ts: string;
  exclaveId: string;
  exclaveName: string | null;
  sessionId: string | null;
  /** `opId` exactly as the exclave sent it (`null` when absent). */
  opId: number | null;
  method: string | null;
  /** `params` exactly as the exclave sent them, as stored text (may be clipped). */
  params: string | null;
  /** `true` when the gateway cut `params` to 4 KiB bytes; only its head is kept. */
  paramsTruncated: boolean;
  status: OpLogStatus;
  errorCode: string | null;
  durationMs: number;
  /** The source an op touched, when the op came from an external secret. */
  sourceId: string | null;
  /**
   * The traffic tag the exclave advertised in its HELLO (`traffic_tag:<value>`,
   * 0.9.13): set for harness/regression/latency/soak/e2e/test traffic, null
   * for a real agent. Optional so older admin/log consumers that never read
   * it keep working; independent of `sourceId` (secret_sources provenance).
   */
  trafficTag?: string | null;
}

// --- secrets -------------------------------------------------------------------------------

/** Where the canonical value of a secret lives. */
export type SecretOrigin = "local" | "external";

/**
 * How the value the gateway can serve was obtained: `cache` is a copy taken at
 * the last sync, `op` means the value is read from the source on every op,
 * `local` is the payload in SQLite.
 */
export type SecretFreshness =
  | { mode: "local" }
  | { mode: "cache"; syncedAt: string | null }
  | { mode: "op" };

export interface SecretRecord {
  id: string;
  key: string;
  type: SecretType;
  /** Set only when the stored payload is unreadable or type-mismatched. */
  corrupt?: boolean;
  /**
   * Per-field view of the payload: sensitive fields masked, the rest verbatim.
   * For a bound secret it is derived from presence upstream, so a sensitive
   * field holds `FIELD_PRESENT` or `FIELD_EMPTY`, never a value.
   */
  maskedFields: Record<string, unknown>;
  /**
   * Live presence projection of a bound secret: field name →
   * `FIELD_PRESENT` or `FIELD_EMPTY`, sent by the vault read-model enricher
   * next to an empty `maskedFields` (the payload lives upstream). Local
   * records omit it and keep markers, if any, in `maskedFields`.
   */
  fields?: Record<string, string>;
  /**
   * URIs at the wire top level, projected by the vault read-model enricher.
   * Only bound secrets carry this field: their `maskedFields` is empty (the
   * payload lives in the external source), so their synced URIs arrive here.
   * Local secrets keep URIs inside `maskedFields.uris` instead.
   */
  uris?: Array<{ uri: string; match: string }>;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
  /**
   * Route plain/inject access through the unified operations approval queue
   * (0.10.0 PR 2); absent on servers that predate the column (reads as false).
   */
  requireApproval?: boolean;
  /**
   * The per-exclave access scope (0.10.8 T22): `all` allows every exclave,
   * `granted` only the exclaves in `grantedExclaves`, `none` denies all.
   * Absent on servers that predate the ACL (exclave ops fail closed there).
   */
  exclaveScope?: SecretExclaveScope;
  /** The exclave ids holding an explicit grant; read only when the scope is `granted`. */
  grantedExclaves?: string[];
  /** Non-secret annotation (e.g. the host an API key belongs to), plaintext. */
  note: string;
  updatedAt: string;
  /**
   * Provenance, all of it optional: a server that predates external sources
   * sends none of these fields, and such a record is local.
   */
  origin?: SecretOrigin;
  /** Name of the owning source; null or absent for a local secret. */
  source?: string | null;
  /** Reference of the item inside the source (an id or path, never a value). */
  externalRef?: string | null;
  freshness?: SecretFreshness;
  /** `false` when the owning source is disabled. */
  sourceEnabled?: boolean;
  /** `false` when the source cannot read the item right now (locked vault, auth). */
  decryptable?: boolean;
  /** Set when the upstream item sits in the source's trash. */
  externalDeletedAt?: string | null;
  /**
   * Imported but not servable: the item's metadata is insufficient. A later
   * sync that brings the metadata clears it; the value is never the reason.
   */
  pending?: boolean;
  /** Why the item is pending; present only when `pending` is true. */
  pendingReason?: "not_decryptable" | "unknown_type" | "empty_fields";
  /** The provider's own type name for a `custom` item. */
  providerItemType?: string | null;
  /** Set when the source stopped reporting the item; policy is preserved. */
  missing?: boolean;
  /** When the item was first observed missing upstream. */
  missingSince?: string | null;
}

// --- auth ------------------------------------------------------------------------------------

export interface SessionUser {
  name: string;
  role: string;
}

/**
 * What `POST /api/auth/login` returns. The token is the server session bearer;
 * only the caller decides how to carry it (the console uses the cookie, a CLI
 * sends it back as `Authorization: Bearer`).
 */
export interface LoginResponse {
  token: string;
  user: SessionUser;
  expiresAt: string;
}

export interface SessionResponse {
  authenticated: true;
  user: SessionUser;
  expiresAt: string;
}

// --- source descriptors ---------------------------------------------------------------------------

/** The config-field types the console renders; runtime form for wire guards. */
export const CONFIG_FIELD_TYPES = ["string", "email", "env", "secret", "int", "enum"] as const;
export type ConfigFieldType = (typeof CONFIG_FIELD_TYPES)[number];

/**
 * One config field as the server describes it. The console renders exactly
 * these fields instead of coding a provider's shape into the SPA, so a new
 * provider shows up with no web change.
 */
export interface SourceConfigFieldDescriptor {
  name: string;
  type: ConfigFieldType;
  required: boolean;
  min?: number;
  max?: number;
  maxLength?: number;
  values?: readonly string[];
  label: string;
  hint?: string;
}

export interface SourceConfigDescriptor {
  fields: readonly SourceConfigFieldDescriptor[];
  together: readonly (readonly string[])[];
  atLeastOneOf: readonly string[];
}

export interface SourceKindDescriptor {
  kind: string;
  requiresBaseUrl: boolean;
  config: SourceConfigDescriptor;
}

// --- sources ------------------------------------------------------------------------------------------

/** The health/lifecycle status the server derives for a source. */
/** The source statuses the console renders; runtime form for wire guards. */
export const SOURCE_STATUSES = [
  "no_driver",
  "disabled",
  "locked",
  "degraded",
  "unprobed",
  "ready",
] as const;
export type SourceStatus = (typeof SOURCE_STATUSES)[number];

/** The source record the server produces (`GET /api/sources` and mutation events). */
export interface SourceRecord {
  id: string;
  name: string;
  /** Driver kind; the server narrows this to its own vocabulary. */
  kind: string;
  baseUrl: string | null;
  enabled: boolean;
  decryptable: boolean;
  freshness: { mode: RefreshMode; syncedAt: string | null };
  refreshTtlMs: number | null;
  maxConcurrent: number;
  /** Modes applied to items imported after this point; never retroactive. */
  defaultModes: SecretModes;
  credentialRef: string | null;
  config: Record<string, unknown>;
  /** Items imported from this source; the list route attaches the count. */
  bindingCount?: number;
  status: SourceStatus;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface SourceDeleteResult {
  id: string;
  name: string;
  /** Items the delete unbound from the source. */
  unbound: number;
}

export interface SourceSyncReport {
  checked: number;
  degraded: number;
}

/** The per-source presence sync pass report (`POST /api/sources/:id/sync`). */
export interface PresenceSyncReport {
  sourceId: string;
  /**
   * Items the provider reported this pass. Includes pre-existing trashed
   * items, which a first import skips, so it may exceed
   * created + updated + unchanged.
   */
  checked: number;
  created: number;
  updated: number;
  unchanged: number;
  /** Back-compat count of reported items written (created + updated). */
  applied: number;
  missing: string[];
}

// --- admin events ---------------------------------------------------------------------------------

/** The dashboard counters assembled by the server's stats read model. */
export interface AdminStats {
  exclaves: { total: number; active: number; revoked: number; connected: number };
  secrets: { total: number };
  sessions: { active: number; total: number };
}

/**
 * The bounded, value-free projection of one operation on the admin wire
 * (0.10.0 PR 2). It rides `operation.created` / `operation.updated` events,
 * the snapshot's `pendingApprovals` and the `GET /api/approvals` list. NO
 * secrets, grants, revealed values or full CLI argv ever ride here:
 * `details` is projected per kind (sudo.exec → `{ argsCount, argsPreview }`;
 * secret.* → metadata keys only; secret.browser → `{ secretKey, expectedHost,
 * field }`), so one event stays far below `ADMIN_EVENT_MAX_BYTES`.
 */
export interface AdminOperationProjection {
  operationId: string;
  exclaveId: string;
  kind: string;
  status: OperationStatus;
  requiresApproval: boolean;
  summary: string;
  /** Bounded value-free per-kind metadata; absent when the row carries none. */
  details?: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
  expiresAt: string | null;
  decisionActor?: string;
  decisionNote?: string;
  errorCode?: string;
}

/**
 * The compact, metadata-only takeover projection carried by the
 * `browser.takeover.updated` admin event (HITP Phase 1; PR 4 wires the
 * broadcast). Metadata only — never pixels, keystrokes, typed text,
 * coordinates, lease ids or tickets — so one event stays far below
 * `ADMIN_EVENT_MAX_BYTES`. `expiresAt` is the ISO timestamp of the current
 * state's deadline (request TTL / active max / disconnect grace), null when
 * no deadline applies; `operationId`/`claimedBy` are null for an
 * operator-initiated takeover with no linked operation.
 */
export interface BrowserTakeoverUpdatedPayload {
  sessionId: string;
  status: BrowserTakeoverStatus;
  operationId: string | null;
  reason: string | null;
  claimedBy: string | null;
  expiresAt: string | null;
}

/** Events pushed by the admin hub over `GET /ws/admin` (cookie-authenticated). */
export type AdminEvent =
  | {
      type: "snapshot";
      stats: AdminStats;
      exclaves: ExclaveRecord[];
      sessions: ExclaveSession[];
      /**
       * Pending human approvals (requires_approval = 1 AND status =
       * 'waiting_human'), bounded value-free projection (0.10.0 PR 2).
       */
      pendingApprovals?: AdminOperationProjection[];
      /**
       * The number of browser sessions with an ACTIVE operator takeover
       * (HITP Phase 1 PR 4). Present only when the composition root wires the
       * count source; unwired hubs keep the exact legacy snapshot shape.
       */
      activeTakeovers?: number;
      /** Present when this snapshot answers a `resync`. */
      reqId?: AdminReqId;
    }
  | { type: "exclave.created"; exclave: ExclaveRecord }
  | { type: "exclave.connected"; exclave: ExclaveRecord; session: ExclaveSession }
  | { type: "exclave.disconnected"; exclave: ExclaveRecord; session: ExclaveSession }
  | { type: "exclave.deleted"; exclaveId: string }
  /** Live tail row delivered to channels whose `logs.watch` filter matches. */
  | { type: "logs.entry"; entry: OpLogEntry }
  | {
      type: "session.conflict";
      exclave: ExclaveRecord;
      remoteAddr: string | null;
      occurredAt: string;
    }
  | { type: "exclave.revoked"; exclave: ExclaveRecord }
  /**
   * Sudo gate: any exclave record mutation that is not a lifecycle edge (the
   * sudo policy patch, a posture update). Carries the full record; the console
   * may patch its row from it or refetch.
   */
  | { type: "exclave.updated"; exclave: ExclaveRecord }
  /**
   * Unified operations (0.10.0 PR 2): an operation was created (request
   * received) or transitioned (decide/claim/cancel/expire/revoke; the sync
   * `always` sudo mint too). Carries the bounded value-free projection —
   * never secrets, grants or full argv. Replaces the retired `sudo.resolved`.
   */
  | { type: "operation.created"; operation: AdminOperationProjection }
  | { type: "operation.updated"; operation: AdminOperationProjection }
  /**
   * Browser takeover (HITP Phase 1): the takeover state of one browser
   * session changed (requested/claimed/released/expired). Carries the compact
   * metadata-only projection — never input payloads or frame bytes. PR 4
   * wires the broadcast; no server behavior changes before that.
   */
  | { type: "browser.takeover.updated"; takeover: BrowserTakeoverUpdatedPayload }
  // Secret mutations: the exclaves page ignores them, but they are part of
  // the admin contract (current: server/README.md §8) — the union must stay complete so
  // exhaustiveness checks keep meaning something.
  | { type: "secret.created"; secret: SecretRecord }
  | { type: "secret.updated"; secret: SecretRecord }
  | { type: "secret.deleted"; secret: SecretRecord }
  // Source mutations: the console refetches the list instead of patching
  // state from these, but they are part of the same frozen contract.
  | { type: "source.created"; source: SourceRecord }
  | { type: "source.updated"; source: SourceRecord }
  | { type: "source.deleted"; source: SourceDeleteResult }
  | { type: "source.synced"; report: SourceSyncReport | PresenceSyncReport }
  /** Answers to admin request frames; errors never close the socket. */
  | {
      type: "admin.error";
      for: string;
      code: "bad_request" | "rate_limited";
      message: string;
      /** Echo of the request's reqId, when it carried a usable one. */
      reqId?: AdminReqId;
    }
  | { type: "pong"; ts: number | null; serverTime: string };

// --- sudo gate REST ---------------------------------------------------------------------

/** One grant-signing public key, as served by `GET /api/sudo/signing-keys`. */
export interface SudoPublicKeyInfo {
  /** First 16 hex chars of `sha256(spkiDer)` — what exclave postures pin. */
  kid: string;
  /** Signature algorithm the key actually produces (truthful after drift). */
  alg: SudoGrantAlg;
  /** SPKI PEM of the public key. */
  pubPem: string;
  /** Full 64-hex `sha256` of the SPKI DER. */
  spkiSha256: string;
}

/** The `GET /api/sudo/signing-keys` answer: the active/staged key pair plus the keys file. */
export interface SudoSigningKeysResponse {
  active: SudoPublicKeyInfo;
  /** Present but null when no rotation key is staged. */
  staged: SudoPublicKeyInfo | null;
  /**
   * The `/etc/muzzle/grant-keys.json` content as served over REST:
   * pretty-printed JSON WITHOUT a trailing newline (the `\n` belongs to the
   * on-disk file format, not to this field).
   */
  grantKeysJson: string;
}

/** The `POST /api/exclaves/:id/sudo/revoke` answer. */
export interface SudoRevokeResponse {
  revoked: true;
  /** Whether the `sudo.revoke` nudge reached a live exclave socket. */
  pushed: boolean;
}

/**
 * The `GET /api/sudo/requests` envelope: one page of the sudo audit history.
 * List items carry `argsCount`/`argsPreview` instead of the full argv (F63);
 * a `requestId` query returns the single full record (the detail read).
 */
export interface SudoRequestsResponse {
  requests: SudoRequestListItem[];
  /** Opaque cursor for the next (older) page; `null` ends the history. */
  nextBefore: string | null;
}

/** Bound of the optional human decision note (`decision_note`) on the decide route. */
export const DECISION_NOTE_MAX_CHARS = 512;

/**
 * The `GET /api/approvals` envelope (0.10.0 PR 2): one page of the approval
 * queue or history. Items carry the bounded value-free projection; the
 * single-operation detail read (`GET /api/approvals/:id`) and the decide
 * answer (`POST /api/approvals/:id/decide`) return the full
 * `OperationSnapshot` from `@muzzle/protocol/operations`.
 */
export interface ApprovalsListResponse {
  approvals: AdminOperationProjection[];
  /** Opaque cursor for the next (older) page; `null` ends the list. */
  nextBefore: string | null;
}

/** One exclave in the rotation-status audit: liveness plus upgrade state. */
export interface SudoRotationExclave {
  id: string;
  lastSeenAt: string | null;
  /** Never seen (or seen outside the rotation window): it cannot block rotation. */
  stale: boolean;
  /** Its executor posture already pins the `expectKid` signing key. */
  upgraded: boolean;
}

/** The `GET /api/sudo/rotation-status` answer: whether a key rotation is safe. */
export interface SudoRotationStatus {
  rotationWindowMs: number;
  expectKid: string;
  safeToRotate: boolean;
  exclaves: SudoRotationExclave[];
}

/**
 * The `GET /api/execd/latest` answer: the newest public `execd-v*` release of
 * `muzzle-execd`, which the Hub resolves from the repository's public GitHub
 * Releases. The console compares it with the attested executor version for the
 * soft "update available" badge; it never blocks anything by itself.
 */
export interface ExecdLatestResponse {
  /** The release version without the `execd-v` prefix (`2.1.0`). */
  version: string;
  /** The release tag (`execd-v2.1.0`). */
  tag: string;
}

/**
 * Runtime guard for the requests envelope crossing the wire. Deliberately
 * shallow: individual rows are filtered through `isSudoRequestListItem` at
 * the consumer level, so a malformed row costs one row, not the whole page.
 */
export function isSudoRequestsResponse(value: unknown): value is SudoRequestsResponse {
  if (value === null || typeof value !== "object") return false;
  const payload = value as Record<string, unknown>;
  return (
    Array.isArray(payload.requests) &&
    (payload.nextBefore === null || typeof payload.nextBefore === "string")
  );
}
