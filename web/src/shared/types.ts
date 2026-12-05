export type ExclaveStatus = "active" | "revoked";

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
  /** Live presence reported by the hub; absent only in older API responses. */
  connected?: boolean;
  activeSessions?: number;
  lastSeenAt?: string | null;
  conflictCount?: number;
  lastConflictAt?: string | null;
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

/** The presence vocabulary the UI derives from a record's live fields. */
export type ExclavePresenceState = "connected" | "offline" | "revoked";

/**
 * Derives the real exclave state shown in the UI: `revoked` wins over
 * everything, then the hub's live `connected` flag, then "offline".
 */
export function deriveExclavePresence(exclave: ExclaveRecord): ExclavePresenceState {
  if (exclave.status === "revoked") return "revoked";
  return exclave.connected ? "connected" : "offline";
}

/**
 * Runtime guard for exclave records crossing the wire (REST and WS). Checks
 * every field the UI dereferences, including the live presence fields that
 * are spread into page state — a record that passes here cannot poison good
 * state with `connected: "yes"` or a non-numeric tally.
 */
export function isExclaveRecord(value: unknown): value is ExclaveRecord {
  if (value === null || typeof value !== "object") return false;
  const row = value as Record<string, unknown>;
  const optionalBoolean = (key: string): boolean => {
    const field = row[key];
    return field === undefined || typeof field === "boolean";
  };
  const optionalNumber = (key: string): boolean => {
    const field = row[key];
    return field === undefined || (typeof field === "number" && Number.isFinite(field));
  };
  const optionalStringOrNull = (key: string): boolean => {
    const field = row[key];
    return field === undefined || field === null || typeof field === "string";
  };
  return (
    typeof row.id === "string" &&
    typeof row.name === "string" &&
    typeof row.baseUrl === "string" &&
    typeof row.target === "string" &&
    typeof row.token === "string" &&
    (row.status === "active" || row.status === "revoked") &&
    typeof row.createdAt === "string" &&
    typeof row.sizeBytes === "number" &&
    typeof row.downloads === "number" &&
    optionalBoolean("connected") &&
    optionalNumber("activeSessions") &&
    optionalNumber("conflictCount") &&
    optionalStringOrNull("lastSeenAt") &&
    optionalStringOrNull("lastConflictAt") &&
    optionalStringOrNull("revokedAt")
  );
}

/**
 * Runtime guard for session records crossing the wire (REST session history
 * and the session payloads inside connection events). Checks every field the
 * detail dialog dereferences.
 */
export function isExclaveSession(value: unknown): value is ExclaveSession {
  if (value === null || typeof value !== "object") return false;
  const row = value as Record<string, unknown>;
  const optionalStringOrNull = (key: string): boolean => {
    const field = row[key];
    return field === null || typeof field === "string";
  };
  return (
    typeof row.id === "string" &&
    typeof row.exclaveId === "string" &&
    typeof row.connectedAt === "string" &&
    typeof row.lastHeartbeatAt === "string" &&
    optionalStringOrNull("exclaveName") &&
    optionalStringOrNull("disconnectedAt") &&
    optionalStringOrNull("remoteAddr") &&
    optionalStringOrNull("userAgent") &&
    optionalStringOrNull("closeReason") &&
    (row.durationSeconds === null || typeof row.durationSeconds === "number")
  );
}

/** Client-chosen correlation id, echoed by the answering frame. */
export type AdminReqId = string | number;

/** Events pushed by the admin hub over `GET /ws/admin` (cookie-authenticated). */
export type AdminEvent =
  | {
      type: "snapshot";
      stats: unknown;
      exclaves: ExclaveRecord[];
      sessions: unknown[];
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
  // Secret mutations: the exclaves page ignores them, but they are part of
  // the frozen admin contract (docs/protocol-v1.md, "Admin") — the union
  // must stay complete so exhaustiveness checks keep meaning something.
  | { type: "secret.created"; secret: unknown }
  | { type: "secret.updated"; secret: unknown }
  | { type: "secret.deleted"; secret: unknown }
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

export interface BuildExclaveInput {
  name: string;
  baseUrl: string;
  port: number;
  target: BuildTarget;
}

export interface BuildExclaveResponse {
  exclave: ExclaveRecord;
  fileName: string;
}

export type OpLogStatus = "ok" | "err";

/**
 * One row of the server's `ops_log`: an ops request an exclave made (request side
 * only). History is kept for 30 days (up to 1 GB) per exclave.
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
}

/**
 * Runtime guard for ops-log rows crossing the wire (REST pages and the
 * `logs.entry` tail). Checks every field the logs table dereferences; a row
 * with a missing or wrongly-typed field is dropped rather than rendered
 * half-wide.
 */
export function isOpLogEntry(value: unknown): value is OpLogEntry {
  if (value === null || typeof value !== "object") return false;
  const row = value as Record<string, unknown>;
  const optionalStringOrNull = (key: string): boolean => {
    const field = row[key];
    return field === null || typeof field === "string";
  };
  return (
    typeof row.id === "number" &&
    Number.isSafeInteger(row.id) &&
    typeof row.ts === "string" &&
    typeof row.exclaveId === "string" &&
    (row.status === "ok" || row.status === "err") &&
    typeof row.paramsTruncated === "boolean" &&
    typeof row.durationMs === "number" &&
    optionalStringOrNull("exclaveName") &&
    optionalStringOrNull("sessionId") &&
    optionalStringOrNull("method") &&
    optionalStringOrNull("params") &&
    optionalStringOrNull("errorCode") &&
    (row.opId === null || (typeof row.opId === "number" && Number.isSafeInteger(row.opId)))
  );
}

export interface SecretModes {
  plain: boolean;
  inject: boolean;
  rest: boolean;
}

/**
 * The three access modes in display order, with the one sentence each surface
 * shows for them: the picker in the secret form, and the legend and filter
 * chips on the list page. One list because the two copies had already drifted
 * apart — the same mode was described as "returned to the agent" in one place
 * and "handed to the agent" in the other.
 */
export const SECRET_MODE_OPTIONS: { key: keyof SecretModes; label: string; description: string }[] =
  [
    { key: "plain", label: "Plain", description: "Value is returned to the agent" },
    { key: "inject", label: "Inject", description: "Passed to a subprocess environment" },
    { key: "rest", label: "REST", description: "Request is executed by the gateway" },
  ];

export const SECRET_TYPES = ["text", "login", "card", "note", "custom"] as const;
export type SecretType = (typeof SECRET_TYPES)[number];

export const SECRET_TYPE_LABELS: Record<SecretType, string> = {
  text: "Text",
  login: "Login",
  card: "Card",
  note: "Note",
  /** An imported item whose provider type is outside this vocabulary. */
  custom: "Custom",
};

/**
 * Types a secret can be *created* as. `custom` is bind-only: the value lives in
 * the source, so offering it in the create dialog would promise local storage
 * the server refuses.
 */
export const CREATABLE_SECRET_TYPES = SECRET_TYPES.filter((type) => type !== "custom");

export interface SecretFieldDef {
  name: string;
  label: string;
  /** Masked in API responses and rendered as a password input. */
  secret?: boolean;
  /** The server requires this field to be non-empty on create. */
  required?: boolean;
  placeholder?: string;
  mono?: boolean;
}

export const SECRET_FIELDS: Record<SecretType, SecretFieldDef[]> = {
  text: [{ name: "value", label: "Value", secret: true, required: true, placeholder: "sk-…" }],
  note: [{ name: "value", label: "Note", secret: true, required: true }],
  login: [
    { name: "username", label: "Username", placeholder: "alice@example.com", mono: true },
    { name: "password", label: "Password", secret: true, required: true },
    { name: "totp", label: "TOTP secret", secret: true, mono: true },
  ],
  custom: [],
  card: [
    { name: "number", label: "Card number", secret: true, required: true, mono: true },
    { name: "cardholderName", label: "Cardholder" },
    { name: "brand", label: "Brand", placeholder: "visa" },
    { name: "expMonth", label: "Exp. month", placeholder: "08" },
    { name: "expYear", label: "Exp. year", placeholder: "2030" },
    { name: "code", label: "Security code", secret: true, mono: true },
  ],
};

/** Fields the server requires to be non-empty on create (validation parity). */
export function requiredFieldsFor(type: SecretType): string[] {
  return SECRET_FIELDS[type].filter((field) => field.required).map((field) => field.name);
}

/** Where the canonical value of a secret lives. */
export type SecretOrigin = "local" | "external";

/**
 * How the value the gateway can serve was obtained. `cache` is a copy taken at
 * the last sync, `op` means the value is read from the source on every op, and
 * `local` is the payload in SQLite (docs/adapters.md §8).
 */
export type SecretFreshness =
  | { mode: "local" }
  | { mode: "cache"; syncedAt: string | null }
  | { mode: "op" };

/**
 * What a bound secret sends instead of a value: presence only. The server never
 * returns an external value to the browser, so a field is either present
 * upstream or empty — never the secret itself.
 */
export const BOUND_FIELD_PRESENT = "<REDACTED>";
export const BOUND_FIELD_ABSENT = "EMPTY";

/**
 * True for the markers above: they stand in for a value the browser must never
 * see, so they are not content and must not be rendered or sent back as one.
 */
export function isBoundFieldMarker(value: string): boolean {
  return value === BOUND_FIELD_PRESENT || value === BOUND_FIELD_ABSENT;
}

export interface SecretRecord {
  id: string;
  key: string;
  type: SecretType;
  /** Set only when the stored payload is unreadable or type-mismatched. */
  corrupt?: boolean;
  /**
   * Per-field view of the payload: sensitive fields masked, the rest verbatim.
   * For a bound secret it is derived from presence upstream, so a sensitive
   * field holds `BOUND_FIELD_PRESENT` or `BOUND_FIELD_ABSENT`, never a value.
   */
  maskedFields: Record<string, unknown>;
  /**
   * Live presence projection of a bound secret: field name →
   * `BOUND_FIELD_PRESENT` or `BOUND_FIELD_ABSENT`, sent by the vault
   * read-model enricher next to an empty `maskedFields` (the payload lives
   * upstream). Local records omit it and keep markers, if any, in
   * `maskedFields`; readers should fall back to `maskedFields`.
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
  /** Non-secret annotation (e.g. the host an API key belongs to), plaintext. */
  note: string;
  updatedAt: string;
  /**
   * Provenance, all of it optional: a server that predates external sources
   * sends none of these fields, and such a record is local (`isBoundSecret`).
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

/**
 * Runtime guard for secret rows crossing the wire. It covers what the table,
 * the search and the form dereference: the identity a row is keyed by, the
 * type the label lookup needs (an unknown type would render an empty badge),
 * the two arrays the scope cell maps over, the note the search lowercases, and
 * the mode flags the pills and the filter chips read.
 *
 * Deliberately not checked: `maskedFields` content (its shape belongs to the
 * secret's type), `origin`, `source`, `externalRef`, `freshness` and the other
 * provenance fields. A server that predates external sources sends none of
 * them, and a row is not dropped for a field the console only passes through.
 */
export function isSecretRecord(value: unknown): value is SecretRecord {
  if (value === null || typeof value !== "object") return false;
  const row = value as Record<string, unknown>;
  const modes = row.modes;
  const optionalStringOrNull = (key: string): boolean => {
    const field = row[key];
    return field === undefined || field === null || typeof field === "string";
  };
  const strings = (field: unknown): boolean =>
    Array.isArray(field) && field.every((item) => typeof item === "string");
  const optionalStringMap = (key: string): boolean => {
    const field = row[key];
    if (field === undefined) return true;
    return (
      typeof field === "object" &&
      field !== null &&
      !Array.isArray(field) &&
      Object.values(field).every((value) => typeof value === "string")
    );
  };

  return (
    typeof row.id === "string" &&
    typeof row.key === "string" &&
    typeof row.type === "string" &&
    SECRET_TYPES.some((type) => type === row.type) &&
    typeof row.note === "string" &&
    typeof row.updatedAt === "string" &&
    typeof row.maskedFields === "object" &&
    row.maskedFields !== null &&
    typeof modes === "object" &&
    modes !== null &&
    typeof (modes as Record<string, unknown>).plain === "boolean" &&
    typeof (modes as Record<string, unknown>).inject === "boolean" &&
    typeof (modes as Record<string, unknown>).rest === "boolean" &&
    strings(row.allowedDomains) &&
    strings(row.allowedBins) &&
    optionalStringMap("fields") &&
    optionalStringOrNull("source") &&
    optionalStringOrNull("externalRef") &&
    optionalStringOrNull("externalDeletedAt")
  );
}

/**
 * True when the canonical value lives in an external source: the row is a
 * policy shell, and value/type edits cannot change anything.
 */
export function isBoundSecret(secret: SecretRecord): boolean {
  return secret.origin === "external";
}

export type BoundFieldPresence = "present" | "absent" | "unknown";

/** Presence state of a single field on a bound secret (never a value). */
export function boundPresenceOf(secret: SecretRecord, fieldName: string): BoundFieldPresence {
  const markers: Record<string, unknown> = secret.fields ?? secret.maskedFields;
  const marker = markers[fieldName];
  if (marker === BOUND_FIELD_PRESENT) return "present";
  if (marker === BOUND_FIELD_ABSENT) return "absent";
  return "unknown";
}

/**
 * True for a stored payload value the console may show verbatim: a non-empty
 * string that is neither a bound presence marker nor a masked-value bullet.
 * Used by the table subtitle and the local dialog's prefill.
 */
export function isVisibleFieldValue(value: unknown): value is string {
  return (
    typeof value === "string" && value !== "" && !isBoundFieldMarker(value) && !value.includes("•")
  );
}

/**
 * Synced URIs of a secret: top-level `secret.uris` for bound rows,
 * `maskedFields.uris` for local ones.
 */
export function urisOf(secret: SecretRecord): { uri: string; match: string }[] {
  const raw = secret.uris ?? secret.maskedFields.uris;
  if (!Array.isArray(raw)) return [];
  const entries: { uri: string; match: string }[] = [];
  for (const item of raw) {
    if (typeof item === "object" && item !== null && "uri" in item) {
      const uri = String(item.uri);
      if (uri !== "") {
        entries.push({
          uri,
          match: "match" in item && typeof item.match === "string" ? item.match : "default",
        });
      }
    }
  }
  return entries;
}

export interface SecretDraft {
  key: string;
  type: SecretType;
  /** Field name → raw value; on edit an empty string means "keep the stored one". */
  fields: Record<string, string>;
  /** Snapshot of the prefilled visible fields; a cleared one is sent as null (delete). */
  initialFields: Record<string, string>;
  /** Newline-separated URIs (login secrets only). */
  uris: string;
  /** Stored match strategy per URI; unchanged URIs keep theirs on save. */
  uriMatches: Record<string, string>;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
  /** Non-secret annotation; always sent, an empty one clears it. */
  note: string;
}

export interface SecretCreateBody {
  key: string;
  type: SecretType;
  data: Record<string, unknown>;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
  note: string;
}

export interface SecretPatchBody {
  key?: string;
  type?: SecretType;
  data?: Record<string, unknown>;
  modes?: SecretModes;
  allowedDomains?: string[];
  allowedBins?: string[];
  note?: string;
}

/** Mirror of the server caps for `uris`/`note` (features/secrets/validation.ts). */
export const MAX_URIS = 16;
export const MAX_URI_BYTES = 2048;
export const MAX_FIELD_BYTES = 64 * 1024;
export const MAX_SCOPE_ITEM_LENGTH = 255;
export const MAX_NOTE_BYTES = 4 * 1024;

/**
 * One URI per line (a URI may legitimately contain a comma); a URI that is
 * unchanged from the stored record keeps its stored match strategy.
 */
function parseUris(raw: string, matches: Record<string, string>): { uri: string; match: string }[] {
  return raw
    .split("\n")
    .map((item) => item.trim())
    .filter((item) => item.length > 0)
    .map((uri) => ({ uri, match: matches[uri] ?? "default" }));
}

/** Collects the draft fields into a `data` payload. */
function draftFields(draft: SecretDraft, includeEmptyUris = false): Record<string, unknown> {
  const data: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(draft.fields)) {
    // No trimming: the server stores field values verbatim, so a password
    // with leading/trailing spaces must survive the round-trip. Key, scopes
    // and URI lines are trimmed separately.
    if (value !== "") data[name] = value;
    else if (Object.hasOwn(draft.initialFields, name)) data[name] = null; // visible field erased → delete
  }
  if (draft.type === "login") {
    const uris = parseUris(draft.uris, draft.uriMatches);
    // An empty array is an explicit clear (the server removes stored URIs);
    // sending it on every login edit is what makes deleting URIs work.
    if (uris.length > 0 || includeEmptyUris) data.uris = uris;
  }
  return data;
}

export function draftToCreateBody(draft: SecretDraft): SecretCreateBody {
  return {
    key: draft.key,
    type: draft.type,
    data: draftFields(draft),
    modes: draft.modes,
    allowedDomains: draft.allowedDomains,
    allowedBins: draft.allowedBins,
    note: draft.note,
  };
}

/**
 * Edit payload: only filled-in fields are sent, so untouched fields keep their
 * stored values (the server merges `data`); URIs are always sent for logins —
 * an emptied textarea is an explicit clear, and unchanged URIs keep their
 * stored match strategy via `uriMatches`.
 */
export function draftToPatchBody(draft: SecretDraft): SecretPatchBody {
  const data = draftFields(draft, true);
  return {
    key: draft.key,
    type: draft.type,
    ...(Object.keys(data).length > 0 ? { data } : {}),
    modes: draft.modes,
    allowedDomains: draft.allowedDomains,
    allowedBins: draft.allowedBins,
    note: draft.note,
  };
}

/**
 * Edit payload for a secret bound to an external source: policies only. The
 * server ignores `value`/`data`/`type` on those rows (the canonical value lives
 * upstream), so sending them would claim an effect the request cannot have.
 */
export function draftToPolicyPatchBody(draft: SecretDraft): SecretPatchBody {
  return {
    key: draft.key,
    modes: draft.modes,
    allowedDomains: draft.allowedDomains,
    allowedBins: draft.allowedBins,
    note: draft.note,
  };
}

export interface SessionUser {
  name: string;
  role: string;
}

export interface LoginResponse {
  user: SessionUser;
  expiresAt: string;
}

export const BUILD_TARGETS = [
  { value: "bun-linux-x64", label: "Linux x64", os: "Linux" },
  { value: "bun-linux-arm64", label: "Linux arm64", os: "Linux" },
  { value: "bun-darwin-arm64", label: "macOS arm64", os: "macOS" },
  { value: "bun-darwin-x64", label: "macOS x64", os: "macOS" },
  { value: "bun-windows-x64", label: "Windows x64", os: "Windows" },
] as const;

export type BuildTarget = (typeof BUILD_TARGETS)[number]["value"];

export function getTargetLabel(target: string): string {
  return BUILD_TARGETS.find((item) => item.value === target)?.label ?? target;
}

export function isBuildTarget(value: string): value is BuildTarget {
  return BUILD_TARGETS.some((item) => item.value === value);
}

/**
 * Driver configuration as `GET /api/sources` exposes it: whatever keys the
 * driver declares, with secret values replaced by `has<Key>` presence flags.
 * The shape belongs to the driver, so the web does not interpret it.
 */
export type SourceConfigSummary = Record<string, unknown>;

/**
 * Modes a newly imported item of a source receives (server:
 * `DEFAULT_SOURCE_MODES` in features/sources/validation.ts). Inject only —
 * plain and rest are opt-in per source or per secret.
 */
export const DEFAULT_SOURCE_MODES: SecretModes = { plain: false, inject: true, rest: false };

/** A source's default modes, falling back for older-gateway replies. */
export function sourceDefaultModes(source: SourceSummary | null): SecretModes {
  return source?.defaultModes ?? DEFAULT_SOURCE_MODES;
}

/** One external secret source (`GET /api/sources`, admin). */
export interface SourceSummary {
  id: string;
  name: string;
  /** Driver kind, e.g. `vaultwarden`. */
  kind: string;
  baseUrl: string | null;
  enabled: boolean;
  /** `false` when the source cannot be read right now (locked vault, auth). */
  decryptable: boolean;
  /** Refresh policy of the source: `op` reads on demand, `cache` honours a TTL. */
  freshness: { mode: string; syncedAt: string | null };
  refreshTtlMs: number | null;
  maxConcurrent: number;
  /** Modes applied to items imported after this point; never retroactive. */
  defaultModes?: SecretModes;
  lastError: string | null;
  /** Name of the environment variable holding the credential, never its value. */
  credentialRef: string | null;
  config: SourceConfigSummary;
  /** Number of items imported from this source; absent in older replies. */
  bindingCount?: number;
  /**
   * Derived server-side: `no_driver` (the build has no driver for `kind`),
   * `disabled`, `locked`, `degraded`, `unprobed` or `ready`.
   */
  status: string;
  createdAt: string;
  updatedAt: string;
}

/**
 * Runtime guard for source rows crossing the wire. Covers what the table and
 * the items dialog dereference — identity, the flags that become pills, the
 * freshness pair the synced column formats, and `config`, whose shape belongs
 * to the driver and is not narrowed here.
 *
 * Deliberately not checked: `baseUrl`, `createdAt`/`updatedAt`, `refreshTtlMs`
 * and `maxConcurrent`. Nothing renders them, and a row should not be dropped
 * for a field the console never shows.
 */
export function isSourceSummary(value: unknown): value is SourceSummary {
  if (value === null || typeof value !== "object") return false;
  const row = value as Record<string, unknown>;
  const optionalStringOrNull = (key: string): boolean => {
    const field = row[key];
    return field === undefined || field === null || typeof field === "string";
  };
  const modes = row.defaultModes as Record<string, unknown> | null | undefined;
  const modesValid =
    modes === undefined ||
    (modes !== null &&
      typeof modes === "object" &&
      typeof modes.plain === "boolean" &&
      typeof modes.inject === "boolean" &&
      typeof modes.rest === "boolean");
  const freshness = row.freshness as Record<string, unknown> | null;
  return (
    typeof row.id === "string" &&
    typeof row.name === "string" &&
    typeof row.kind === "string" &&
    typeof row.enabled === "boolean" &&
    typeof row.decryptable === "boolean" &&
    typeof row.status === "string" &&
    modesValid &&
    typeof freshness === "object" &&
    freshness !== null &&
    typeof freshness.mode === "string" &&
    optionalStringOrNull("lastError") &&
    optionalStringOrNull("credentialRef") &&
    (freshness.syncedAt === undefined ||
      freshness.syncedAt === null ||
      typeof freshness.syncedAt === "string") &&
    typeof row.config === "object" &&
    row.config !== null
  );
}

/**
 * One config field as the server describes it. The console renders exactly
 * these fields instead of coding a provider's shape into the SPA, so a new
 * provider shows up with no web change.
 */
export interface SourceConfigFieldDescriptor {
  name: string;
  type: "string" | "email" | "env" | "secret" | "int" | "enum";
  required: boolean;
  min?: number;
  max?: number;
  maxLength?: number;
  values?: string[];
  label: string;
  hint?: string;
}

export interface SourceKindDescriptor {
  kind: string;
  requiresBaseUrl: boolean;
  config: {
    fields: SourceConfigFieldDescriptor[];
    together: string[][];
    atLeastOneOf: string[];
  };
}

/**
 * A descriptor is only usable if every shape the create dialog dereferences is
 * sound — not just the two relation arrays' existence. Nested garbage would
 * otherwise crash `relationHint()` or the enum/field renderers.
 */
function isConfigField(value: unknown): boolean {
  if (value === null || typeof value !== "object") return false;
  const field = value as Record<string, unknown>;
  return (
    typeof field.name === "string" &&
    typeof field.type === "string" &&
    typeof field.label === "string" &&
    typeof field.required === "boolean" &&
    (field.values === undefined ||
      (Array.isArray(field.values) && field.values.every((entry) => typeof entry === "string")))
  );
}

export function isSourceKindDescriptor(value: unknown): value is SourceKindDescriptor {
  if (value === null || typeof value !== "object") return false;
  const row = value as Record<string, unknown>;
  const config = row.config;
  if (config === null || typeof config !== "object") return false;
  const shape = config as Record<string, unknown>;
  return (
    typeof row.kind === "string" &&
    typeof row.requiresBaseUrl === "boolean" &&
    Array.isArray(shape.fields) &&
    shape.fields.every(isConfigField) &&
    Array.isArray(shape.together) &&
    shape.together.every(
      (group) => Array.isArray(group) && group.every((item) => typeof item === "string"),
    ) &&
    Array.isArray(shape.atLeastOneOf) &&
    shape.atLeastOneOf.every((item) => typeof item === "string")
  );
}
