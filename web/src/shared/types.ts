import {
  type AdminOperationProjection,
  CONFIG_FIELD_TYPES,
  type ExclaveRecord,
  type ExclaveSession,
  type OpLogEntry,
  type SecretRecord,
  SOURCE_STATUSES,
  type SourceKindDescriptor,
  type SourceRecord,
} from "@muzzle/protocol/admin";
import { OPERATION_STATUSES } from "@muzzle/protocol/operations";
import { isUpdateStatus } from "@muzzle/protocol/update";
import {
  type BuildTarget,
  compareProductVersions,
  DEFAULT_SOURCE_MODES,
  FIELD_EMPTY,
  FIELD_PRESENT,
  OPS_METHOD_NAMES,
  BUILD_TARGETS as PROTOCOL_BUILD_TARGETS,
  REFRESH_MODES,
  SECRET_FIELDS_BY_TYPE,
  SECRET_TYPES,
  type SecretModes,
  type SecretType,
} from "@muzzle/protocol/vocabulary";

// Types and values that are only passed through: re-export straight from the
// protocol package instead of importing them into this module. The browser
// entry points are admin/vocabulary — the root also exports x509 (node:crypto).
export type {
  AdminEvent,
  AdminOperationProjection,
  AdminReqId,
  ApprovalsListResponse,
  BuildExclaveInput,
  BuildExclaveResponse,
  ExclaveStatus,
  ExecdLatestResponse,
  LoginResponse,
  SecretFreshness,
  SecretOrigin,
  SessionUser,
  SourceConfigDescriptor,
  SourceConfigFieldDescriptor,
  SudoPublicKeyInfo,
  SudoRequestsResponse,
  SudoRevokeResponse,
  SudoRotationExclave,
  SudoRotationStatus,
} from "@muzzle/protocol/admin";
export { isSudoRequestsResponse } from "@muzzle/protocol/admin";
// The execd's own SemVer helpers (pure): the console compares the attested
// executor version with the latest public release and the allowed range.
export {
  compareSemVer,
  DEFAULT_EXECD_VERSION_ALLOWED,
  execdVersionSatisfies,
  parseSemVer,
} from "@muzzle/protocol/execd";
// The unified operations wire (0.10.0 PR 1/2): the approval detail read and
// the decide answer return the full `OperationSnapshot`; the queue list and
// the admin events carry the bounded `AdminOperationProjection`.
export {
  isOperationSnapshot,
  OPERATION_STATUSES,
  type OperationSnapshot,
  type OperationStatus,
  TERMINAL_OPERATION_STATUSES,
} from "@muzzle/protocol/operations";
// The sudo gate contract itself lives in `@muzzle/protocol/sudo` (the same
// pure-data module the server, the clients and the tests read); the web console
// re-exports it so pages import one module for every wire shape.
export type {
  ExclaveExecutorPosture,
  ExclavePosture,
  ExclaveSudoState,
  SudoGrantAlg,
  SudoPolicy,
  SudoRequestListItem,
  SudoRequestRecord,
  SudoRequestStatus,
} from "@muzzle/protocol/sudo";
/** A record whose `sudo` was never populated (legacy / untouched gate) — the shared protocol owner. */
export {
  canPostureElevate,
  isExclaveSudoState,
  isSudoRequestListItem,
  isSudoRequestRecord,
  isValidPosture,
  LEGACY_SUDO_STATE as LEGACY_SUDO,
  SUDO_REQUEST_STATUSES,
} from "@muzzle/protocol/sudo";
// Self-update (`docs/design/self-update.md`): the manifest contract and the
// status vocabulary the record carries. Pure data — safe in the browser.
export type { ExclaveReleaseInfo, UpdateManifest, UpdateStatus } from "@muzzle/protocol/update";
export { isUpdateStatus, UPDATE_STATUSES } from "@muzzle/protocol/update";
export type { OpLogStatus, OpsMethodName } from "@muzzle/protocol/vocabulary";
export {
  compareProductVersions,
  KEY_RE,
  MAX_FIELD_BYTES,
  MAX_KEY_LENGTH,
  MAX_NOTE_BYTES,
  MAX_PORT,
  MAX_SCOPE_ITEMS,
  MAX_SCOPE_LENGTH as MAX_SCOPE_ITEM_LENGTH,
  MAX_URI_BYTES,
  MAX_URIS,
  SOURCE_ENV_NAME_RE,
  SOURCE_NAME_MAX_LENGTH,
  SOURCE_NAME_MIN_LENGTH,
  SOURCE_NAME_RE,
} from "@muzzle/protocol/vocabulary";
// Imported above and re-exported for consumers of `web/src/shared/types`.
export {
  type BuildTarget,
  DEFAULT_SOURCE_MODES,
  type ExclaveRecord,
  type ExclaveSession,
  FIELD_EMPTY,
  FIELD_PRESENT,
  OPS_METHOD_NAMES,
  type OpLogEntry,
  SECRET_TYPES,
  type SecretModes,
  type SecretRecord,
  type SecretType,
  type SourceKindDescriptor,
  type SourceRecord,
};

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
 *
 * Deliberately not checked: the optional `sudo` field. A record whose sudo
 * projection is missing or malformed still passes — the sudo section falls
 * back to `LEGACY_SUDO` rather than the whole row being dropped.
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
    isBuildTarget(row.target) &&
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
    optionalStringOrNull("binaryVersion") &&
    optionalBoolean("binaryVersionOutdated") &&
    optionalStringOrNull("revokedAt") &&
    optionalStringOrNull("availableVersion") &&
    optionalStringOrNull("rollbackVersion") &&
    optionalStringOrNull("stagedVersion") &&
    optionalStringOrNull("updateError") &&
    optionalStringOrNull("binarySha256") &&
    (row.updateStatus === undefined || isUpdateStatus(row.updateStatus))
  );
}

/**
 * What the console should say about one exclave's release, derived from the
 * record alone (no extra request): the Hub's offer, the release the exclave has
 * staged, and whether the offer is actually newer than what is running.
 *
 * `null` means "nothing to say" — no release metadata, no attested version, or
 * a version this build cannot order. The page then shows the plain version
 * badge it always did.
 */
export type ExclaveUpdateView =
  | { kind: "staged"; version: string }
  | { kind: "failed"; error: string | null }
  | { kind: "available"; version: string }
  | null;

export function deriveUpdateView(exclave: ExclaveRecord): ExclaveUpdateView {
  if (exclave.updateStatus === "failed") {
    return { kind: "failed", error: exclave.updateError ?? null };
  }
  if (exclave.updateStatus === "staged" || exclave.stagedVersion !== undefined) {
    return { kind: "staged", version: exclave.stagedVersion ?? exclave.availableVersion ?? "" };
  }
  const available = exclave.availableVersion;
  if (!available) return null;
  if (!exclave.binaryVersion) return { kind: "available", version: available };
  const order = compareProductVersions(available, exclave.binaryVersion);
  // Equal versions are not an update; an unorderable pair is not a claim the
  // console may make. Only a strictly newer release earns the badge.
  return order !== null && order > 0 ? { kind: "available", version: available } : null;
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
    (row.opId === null || (typeof row.opId === "number" && Number.isSafeInteger(row.opId))) &&
    // `sourceId` was added after the first ops-log shape: an older gateway may
    // omit the key entirely, so absent/null/string all pass.
    (row.sourceId === undefined || row.sourceId === null || typeof row.sourceId === "string")
  );
}

/**
 * Runtime guard for the bounded operation projection crossing the wire (the
 * `operation.created`/`operation.updated` admin events and the snapshot's
 * `pendingApprovals`, 0.10.0 PR 2). Checks every required field the console
 * dereferences; the optional `details`/`decisionActor`/`decisionNote` are
 * passed through unvalidated, and `errorCode` is validated as an optional
 * string because the status pill renders it (0.10.7 T4: a `consumed` row
 * that carries one is a failed materialization, never a clean consumption).
 */
export function isAdminOperationProjection(value: unknown): value is AdminOperationProjection {
  if (value === null || typeof value !== "object") return false;
  const row = value as Record<string, unknown>;
  const optionalString = (key: string): boolean => {
    const field = row[key];
    return field === undefined || typeof field === "string";
  };
  return (
    typeof row.operationId === "string" &&
    typeof row.exclaveId === "string" &&
    typeof row.kind === "string" &&
    typeof row.status === "string" &&
    (OPERATION_STATUSES as readonly string[]).includes(row.status) &&
    typeof row.requiresApproval === "boolean" &&
    typeof row.summary === "string" &&
    typeof row.createdAt === "string" &&
    typeof row.updatedAt === "string" &&
    (row.expiresAt === null || typeof row.expiresAt === "string") &&
    optionalString("decisionActor") &&
    optionalString("decisionNote") &&
    optionalString("errorCode")
  );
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
    {
      key: "browser",
      label: "Browser",
      description: "Filled into the browser by the Hub — the value never leaves it",
    },
  ];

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

/**
 * Console presentation per form field, in display order: labels, placeholders
 * and mono rendering. Presentation only — the field NAMES, masking and
 * requiredness are derived from the protocol's field dictionary below
 * (0.10.14 T44), so a field added to the dictionary can never be omitted
 * from the form silently.
 */
const FIELD_PRESENTATION: Record<
  SecretType,
  readonly { name: string; label: string; placeholder?: string; mono?: boolean }[]
> = {
  text: [{ name: "value", label: "Value", placeholder: "sk-…" }],
  note: [{ name: "value", label: "Note" }],
  login: [
    { name: "username", label: "Username", placeholder: "alice@example.com", mono: true },
    { name: "password", label: "Password" },
    { name: "totp", label: "TOTP secret", mono: true },
  ],
  custom: [],
  card: [
    { name: "number", label: "Card number", mono: true },
    { name: "cardholderName", label: "Cardholder" },
    { name: "brand", label: "Brand", placeholder: "visa" },
    { name: "expMonth", label: "Exp. month", placeholder: "08" },
    { name: "expYear", label: "Exp. year", placeholder: "2030" },
    { name: "code", label: "Security code", mono: true },
  ],
};

/**
 * Dictionary fields the form deliberately does not render as inputs. `uris`
 * is not an input — the dialog edits it apart from the field list.
 */
export const SECRET_FIELDS_NOT_RENDERED: Record<SecretType, readonly string[]> = {
  text: [],
  note: [],
  login: ["uris"],
  custom: [],
  card: [],
};

/**
 * The form fields per secret type, DERIVED from the protocol's field
 * dictionary (SECRET_FIELDS_BY_TYPE): names, masking and requiredness come
 * from the dictionary; labels, placeholders, mono rendering and display order
 * are console presentation (FIELD_PRESENTATION). A dictionary field with no
 * presentation entry and no exclusion is appended with its name as the label,
 * so a field added to the protocol can never be omitted from the form
 * silently; a presentation entry naming a field the dictionary does not carry
 * fails loudly at module load instead of rendering a dead input.
 */
export const SECRET_FIELDS: Record<SecretType, SecretFieldDef[]> = (() => {
  const out = {} as Record<SecretType, SecretFieldDef[]>;
  for (const type of SECRET_TYPES) {
    const specs = SECRET_FIELDS_BY_TYPE[type];
    const notRendered = new Set<string>(SECRET_FIELDS_NOT_RENDERED[type]);
    const presented = new Set<string>();
    const fields: SecretFieldDef[] = [];
    for (const ui of FIELD_PRESENTATION[type]) {
      const spec = specs.find((field) => field.name === ui.name);
      if (spec === undefined) {
        throw new Error(`SECRET_FIELDS: presentation names unknown field ${type}.${ui.name}`);
      }
      presented.add(ui.name);
      fields.push({ ...ui, secret: spec.sensitive, required: spec.required });
    }
    for (const spec of specs) {
      if (presented.has(spec.name) || notRendered.has(spec.name)) continue;
      fields.push({
        name: spec.name,
        label: spec.name,
        secret: spec.sensitive,
        required: spec.required,
      });
    }
    out[type] = fields;
  }
  return out;
})();

/** Fields the server requires to be non-empty on create (validation parity). */
export function requiredFieldsFor(type: SecretType): string[] {
  return SECRET_FIELDS[type].filter((field) => field.required).map((field) => field.name);
}

/**
 * What a bound secret sends instead of a value: presence only. The server never
 * returns an external value to the browser, so a field is either present
 * upstream or empty — never the secret itself.
 */
export const BOUND_FIELD_PRESENT = FIELD_PRESENT;
export const BOUND_FIELD_ABSENT = FIELD_EMPTY;

/**
 * True for the markers above: they stand in for a value the browser must never
 * see, so they are not content and must not be rendered or sent back as one.
 */
export function isBoundFieldMarker(value: string): boolean {
  return value === BOUND_FIELD_PRESENT || value === BOUND_FIELD_ABSENT;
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
    typeof (modes as Record<string, unknown>).browser === "boolean" &&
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
  /**
   * Route plain/inject/browser access through the unified operations approval
   * queue (0.10.0 PR 2); the dialogs' "Require approval" checkbox.
   */
  requireApproval: boolean;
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
  requireApproval: boolean;
  note: string;
}

export interface SecretPatchBody {
  key?: string;
  type?: SecretType;
  data?: Record<string, unknown>;
  modes?: SecretModes;
  allowedDomains?: string[];
  allowedBins?: string[];
  requireApproval?: boolean;
  note?: string;
}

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
    requireApproval: draft.requireApproval,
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
    requireApproval: draft.requireApproval,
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
    requireApproval: draft.requireApproval,
    note: draft.note,
  };
}

/**
 * Console labels per wire target. `Record<BuildTarget, …>` is exhaustive:
 * a target the protocol gains without a label here fails the typecheck
 * instead of silently missing from the build dialog.
 */
const TARGET_LABELS: Record<BuildTarget, string> = {
  "bun-linux-x64": "Linux x64",
  "bun-linux-arm64": "Linux arm64",
  "bun-darwin-arm64": "macOS arm64",
  "bun-darwin-x64": "macOS x64",
  "bun-windows-x64": "Windows x64",
};

/** The wire targets with their console labels — driven by the protocol list. */
export const BUILD_TARGETS = PROTOCOL_BUILD_TARGETS.map((value) => ({
  value,
  label: TARGET_LABELS[value],
}));

export function getTargetLabel(target: string): string {
  return BUILD_TARGETS.find((item) => item.value === target)?.label ?? target;
}

export function isBuildTarget(value: string): value is BuildTarget {
  return BUILD_TARGETS.some((item) => item.value === value);
}

/**
 * A source's default modes, falling back for older-gateway replies
 * (the server's `DEFAULT_SOURCE_MODES` lives in `@muzzle/protocol`).
 */
export function sourceDefaultModes(source: SourceSummary | null): SecretModes {
  return source?.defaultModes ?? DEFAULT_SOURCE_MODES;
}

/**
 * One external secret source (`GET /api/sources`, admin) — the protocol wire
 * record. Older-gateway replies may lack `defaultModes`; `isSourceSummary`
 * narrows those at runtime and `sourceDefaultModes` falls back.
 */
export type SourceSummary = SourceRecord;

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
      typeof modes.browser === "boolean");
  const freshness = row.freshness as Record<string, unknown> | null;
  return (
    typeof row.id === "string" &&
    typeof row.name === "string" &&
    typeof row.kind === "string" &&
    typeof row.enabled === "boolean" &&
    typeof row.decryptable === "boolean" &&
    typeof row.status === "string" &&
    (SOURCE_STATUSES as readonly string[]).includes(row.status) &&
    modesValid &&
    typeof freshness === "object" &&
    freshness !== null &&
    typeof freshness.mode === "string" &&
    (REFRESH_MODES as readonly string[]).includes(freshness.mode) &&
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
    (CONFIG_FIELD_TYPES as readonly string[]).includes(field.type) &&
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
