import type { Database } from "bun:sqlite";
import { basename } from "node:path";
import {
  FIELD_EMPTY,
  FIELD_PRESENT,
  type FieldMarker,
  MAX_LIST_ENTRIES,
  SECRET_FIELD_NAMES_BY_TYPE,
  SENSITIVE_FIELD_NAMES_BY_TYPE,
  type SecretExclaveScope,
  type SecretSummary,
  type SecretSummaryList,
  secretModesFromFlags,
} from "@muzzle/protocol";
import { isSqliteConstraintError } from "../../core/db";
import { HttpError } from "../../core/errors";
import { isRecord } from "../../core/validation";
import type { PolicyPatchInput, SecretSummaryRow } from "./repository";
import {
  countSecrets,
  deleteSecretRow,
  existingExclaveIds,
  getSecretRow,
  getSecretRowByKey,
  hasSecretExclaveGrant,
  insertPolicyRow,
  insertSecretRow,
  insertSeedSecretRows,
  listSecretExclaveGrants,
  listSecretRows,
  listSecretSummaryRows,
  updatePolicyRow,
  updatePolicyType,
  updateSecretExclaveAclRow,
  updateSecretRow,
} from "./repository";
import {
  asSecretExclaveScope,
  asSecretType,
  defaultFieldFor,
  isProviderFieldName,
  isSafeFieldName,
  type LoginUri,
  parseStoredData,
  type ResolvedSecretPatch,
  SECRET_FIELD_NAMES,
  type SecretData,
  type SecretModes,
  type SecretPolicyRow,
  type SecretRecord,
  type SecretRow,
  type SecretType,
  URI_MATCHES,
  type UriMatch,
  type ValidatedSecretCreate,
} from "./types";
import { type ValidatedSecretPatch, validateSecretData } from "./validation";

const KNOWN_PREFIXES = ["sk-proj-", "sk-", "ghp_", "xoxb-"];

export function maskSecretValue(value: string): string {
  // Very short values are masked completely: keeping a "prefix" would reveal
  // the whole secret.
  if (value.length <= 8) return "••••••••";

  const separator = value.indexOf("=");
  // 0.10.4 T12: a "=" in the trailing padding zone is Base64 padding, NOT a
  // key/value separator — revealing everything up to it disclosed the whole
  // secret (e.g. a 12-char Base64 value lost 11 of 12 chars). Only treat
  // "=" as a separator for LONG values (13+ chars) when at least 5 chars
  // follow it, and CAP the shown prefix so a long pre-"=" run cannot
  // disclose most of the secret either. Short values (9-12 chars) never
  // reveal a prefix at all.
  if (separator >= 0 && value.length > 12 && separator + 5 < value.length) {
    return `${value.slice(0, Math.min(separator + 1, 8))}••••••••`;
  }

  for (const prefix of KNOWN_PREFIXES) {
    if (value.startsWith(prefix)) return `${prefix}••••••••`;
  }

  if (value.startsWith("eyJ")) {
    // Cap the header reveal: only when the value is long enough that 10
    // chars are a small fraction of it.
    return value.length > 14 ? `${value.slice(0, 10)}••••` : "••••••••";
  }

  // Cap the tail reveal for short secrets (9-12 chars): last 2 instead of
  // last 4, so a short secret never loses a third of its material.
  const tail = value.length > 12 ? value.slice(-4) : value.slice(-2);
  return `••••••••${tail}`;
}

function parseList(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((item): item is string => typeof item === "string")
      : [];
  } catch {
    return [];
  }
}

type AllowedBins = { kind: "deny_all" } | { kind: "list"; bins: string[] } | { kind: "invalid" };

/**
 * Enforcement-grade parser for `allowed_bins`; fail-closed. `parseList` above
 * stays deliberately lenient because it only feeds the non-authoritative REST
 * view (`toSecretRecord`), never a release decision.
 *
 * 0.10.8 T22: an EMPTY list is DENY-ALL — it used to mean "no restriction".
 * Only an explicit non-empty list allows the binaries it names; a corrupt
 * blob stays a deny (`scope_corrupt`), never an allow.
 */
function parseAllowedBins(raw: string): AllowedBins {
  const trimmed = raw.trim();
  if (trimmed === "" || trimmed === "[]") return { kind: "deny_all" };

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { kind: "invalid" };
  }

  if (!Array.isArray(parsed)) return { kind: "invalid" };
  // Any empty array is deny-all, however it was serialised (`[]`, `[ ]`).
  if (parsed.length === 0) return { kind: "deny_all" };
  if (!parsed.every((item): item is string => typeof item === "string")) {
    return { kind: "invalid" };
  }

  return { kind: "list", bins: parsed };
}

/**
 * Fields masked in the public record per type; everything else (usernames,
 * URIs, card brand, names) is shown verbatim. Derived from the protocol's
 * field dictionary — one source for masking, listing metadata and the UI form.
 */
const SENSITIVE_FIELDS: Record<SecretType, readonly string[]> = SENSITIVE_FIELD_NAMES_BY_TYPE;

/** Assignment via these names would mutate the prototype, never the payload. */
const UNSAFE_FIELD_NAMES = new Set(["__proto__", "constructor", "prototype"]);

function maskSecretFields(data: SecretData): Record<string, unknown> {
  const sensitive = new Set(SENSITIVE_FIELDS[data.type]);
  const known = new Set(SECRET_FIELD_NAMES[data.type]);
  const masked: Record<string, unknown> = Object.create(null);
  for (const [field, value] of Object.entries(data)) {
    // Whitelist: only known fields of the type surface in the record —
    // hand-edited extras (toString, hint) and prototype-dangerous names do
    // not; assigning the latter would pollute the object.
    if (field === "type" || UNSAFE_FIELD_NAMES.has(field) || !known.has(field)) continue;
    // A sensitive field is masked whatever its stored shape: a hand-edited
    // blob with a non-string password must not surface verbatim in the REST
    // view just because `parseStoredData` only checks the `type` discriminator.
    masked[field] = sensitive.has(field)
      ? typeof value === "string"
        ? maskSecretValue(value)
        : "••••••••"
      : value;
  }
  return masked;
}

export function toSecretRecord(row: SecretRow): SecretRecord {
  const modes: SecretModes = secretModesFromFlags(row.plain, row.inject, row.browser);
  const { data, corrupt } = parseStoredData(row);
  // The declared column type is kept (when known) even for corrupt rows: the
  // operator should see what the row claims to be, next to the corrupt flag.
  const type = asSecretType(row.type, "text");

  return {
    id: row.id,
    key: row.key,
    type,
    ...(corrupt ? { corrupt: true } : {}),
    maskedFields: row.data === null || corrupt ? {} : maskSecretFields(data),
    modes,
    allowedDomains: parseList(row.allowed_domains),
    allowedBins: parseList(row.allowed_bins),
    requireApproval: row.require_approval === 1,
    // 0.10.8 T22: the per-exclave ACL state, projected for the admin console.
    exclaveScope: asSecretExclaveScope(row.exclave_scope),
    grantedExclaves: parseList(row.exclave_grants_json),
    note: row.note,
    updatedAt: row.updated_at,
  };
}

export function listSecrets(db: Database): SecretRecord[] {
  return listSecretRows(db).map(toSecretRecord);
}

/**
 * Lenient parse of the projected `uris` array; malformed entries are dropped
 * and valid ones are projected to the wire shape — extra keys of a
 * hand-edited blob never reach the ops response.
 */
function parseSummaryUris(raw: string): LoginUri[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.flatMap((entry): LoginUri[] => {
      if (
        !isRecord(entry) ||
        typeof entry.uri !== "string" ||
        typeof entry.match !== "string" ||
        !(URI_MATCHES as readonly string[]).includes(entry.match)
      ) {
        return [];
      }
      return [{ uri: entry.uri, match: entry.match as UriMatch }];
    });
  } catch {
    return [];
  }
}

/**
 * Agent-safe form of a login URI: `scheme://host[:port]/path`. Query strings,
 * fragments and userinfo (`user:pass@`, `?api_key=…`) never leave the server —
 * they stay in the vault for the operator (REST view) and for future matching,
 * but the ops list is readable by every exclave holding a valid certificate.
 * Works without the URL parser so odd, non-URL strings degrade predictably.
 */
function stripUriForAgents(raw: string): string {
  // Query and fragment are cut from the whole string first: a `?`/`#` may
  // precede the first `/` (or the URI may have no path at all), and leaving
  // either in would leak tokens to every exclave through `secrets.list`.
  const withoutSuffix = raw.split(/[?#]/)[0] ?? raw;
  // 0.10.4 T12: refuse parser-confusion shapes outright instead of
  // normalizing them. Without "://" to anchor the scheme, the
  // authority/userinfo split below never runs — a protocol-relative
  // "//user:pass@host/path" (or "///", or a backslash-bearing variant)
  // would reach every exclave with its credentials intact, because the
  // leading "/" makes the "authority" empty and the userinfo rides along
  // in the emitted "path". Fail closed: redact the whole URI.
  if (withoutSuffix.startsWith("/") || withoutSuffix.includes("\\")) {
    return "<REDACTED>";
  }
  const schemeEnd = withoutSuffix.indexOf("://");
  const scheme = schemeEnd === -1 ? "" : withoutSuffix.slice(0, schemeEnd + 3);
  const body = schemeEnd === -1 ? withoutSuffix : withoutSuffix.slice(schemeEnd + 3);

  const pathStart = body.indexOf("/");
  const authority = pathStart === -1 ? body : body.slice(0, pathStart);
  const path = pathStart === -1 ? "" : body.slice(pathStart);
  const host = authority.includes("@")
    ? authority.slice(authority.lastIndexOf("@") + 1)
    : authority;

  return scheme + host + path;
}

export type { FieldMarker, SecretSummary, SecretSummaryList };
/**
 * Wire markers and the `secrets.list` shapes, re-exported for the feature's
 * consumers (the vault read-model imports them through the feature barrel).
 * The canonical definitions live in `@muzzle/protocol` (`./secrets` for the
 * shapes, `./vocabulary` for the markers) so the producer and the exclave
 * client cannot drift apart.
 */
export { FIELD_EMPTY, FIELD_PRESENT };

/** Paging params for `secrets.list`: `limit` 1..512 (default 512), `offset` ≥ 0. */
export interface SecretListQuery {
  limit?: number;
  offset?: number;
}

/** Headroom for the op envelope around the list body (frame + params + opId). */
const LIST_ENVELOPE_HEADROOM_BYTES = 1024;

/**
 * Value-free listing for ops. `truncated` is honest and covers both
 * directions: more rows beyond this page (count or byte budget), not just
 * whether this query happened to fill the page.
 */
export function listSecretSummaries(
  db: Database,
  query: SecretListQuery = {},
  maxFrameBytes?: number,
  enrich?: (ids: string[]) => Map<string, Record<string, unknown>>,
): SecretSummaryList {
  const limit = Math.min(Math.max(query.limit ?? MAX_LIST_ENTRIES, 1), MAX_LIST_ENTRIES);
  const offset = Math.max(query.offset ?? 0, 0);
  const rows = listSecretSummaryRows(db, limit, offset);
  const total = countSecrets(db);
  const extras = enrich ? enrich(rows.map((r) => r.id)) : undefined;

  // Defence in depth for the frozen "ops never close the socket" invariant:
  // a marker entry is tiny, but a hand-crafted vault (16 URIs x 2 KiB each)
  // can still make a full page exceed the client's inbound frame cap, which
  // would tear the session down. Stay inside the frame budget and say so.
  const budget =
    maxFrameBytes === undefined
      ? Number.POSITIVE_INFINITY
      : Math.max(maxFrameBytes - LIST_ENVELOPE_HEADROOM_BYTES, 256);
  let bytes = 0;
  let byteTruncated = false;
  const secrets: SecretSummary[] = [];
  for (const row of rows) {
    const base = buildSummaryEntry(row);
    const extra = extras?.get(row.id);
    const entry = extra ? ({ ...base, ...extra } as SecretSummary) : base;
    const entryBytes = Buffer.byteLength(JSON.stringify(entry), "utf8") + 1;
    if (secrets.length > 0 && bytes + entryBytes > budget) {
      byteTruncated = true;
      break;
    }
    // An oversized first entry is still included (an empty page would stall
    // paging), but it is reported as truncated so the flag stays honest.
    if (secrets.length === 0 && entryBytes > budget) byteTruncated = true;
    bytes += entryBytes;
    secrets.push(entry);
  }

  return {
    secrets,
    total,
    truncated: byteTruncated || offset + secrets.length < total,
  };
}

function buildSummaryEntry(row: SecretSummaryRow): SecretSummary {
  const type = asSecretType(row.type, "text");
  const corrupt = row.data_corrupt === 1;
  if (corrupt) {
    console.warn(`[secrets] unreadable data blob for "${row.key}"; listing it as corrupt`);
  }
  // Every string field of the type is listed; `uris` is not a string
  // field and is projected verbatim at the entry level instead. A null
  // prototype + own-only checks: inherited names (toString, constructor,
  // __proto__) can never become field markers.
  const fields: Record<string, FieldMarker> = Object.create(null);
  for (const name of SECRET_FIELD_NAMES[type]) {
    if (name === "uris") continue;
    fields[name] = FIELD_EMPTY;
  }
  if (!corrupt) {
    try {
      const parsed: unknown = JSON.parse(row.fields_json);
      if (isRecord(parsed)) {
        // Only known fields may upgrade to present: a hand-edited blob can
        // never smuggle an unknown key into the ops response.
        for (const [name, present] of Object.entries(parsed)) {
          if (present === 1 && Object.hasOwn(fields, name)) fields[name] = FIELD_PRESENT;
        }
      }
    } catch {
      // The projection already guarded against unreadable blobs; this is
      // pure defence — degrade to all-EMPTY markers, never to a leak.
    }
  }

  const uris = corrupt
    ? []
    : parseSummaryUris(row.uris_json).map((entry) => ({
        ...entry,
        uri: stripUriForAgents(entry.uri),
      }));

  return {
    key: row.key,
    type,
    modes: secretModesFromFlags(row.plain, row.inject, row.browser),
    ...(corrupt ? { corrupt: true } : {}),
    fields,
    ...(uris.length > 0 ? { uris } : {}),
    ...(row.note !== "" ? { note: row.note } : {}),
  };
}

export function createSecret(db: Database, input: ValidatedSecretCreate): SecretRecord {
  if (getSecretRowByKey(db, input.key)) {
    throw new HttpError(409, `A secret with key "${input.key}" already exists.`);
  }

  try {
    return toSecretRecord(insertSecretRow(db, input));
  } catch (error) {
    if (isSqliteConstraintError(error, "UNIQUE")) {
      throw new HttpError(409, `A secret with key "${input.key}" already exists.`);
    }
    throw error;
  }
}

/**
 * Merges a wire-level patch with the stored payload: `data` fields are applied
 * on top of the existing ones (absent means "unchanged", `null` means "delete
 * this field"), `value` rewrites the `value` field, and a type change replaces
 * the payload wholesale (the wire validator requires a full `data` in that
 * case). The merged payload is then validated as a whole, so a patch can never
 * leave the record invalid.
 */
function resolvePatch(row: SecretRow, patch: ValidatedSecretPatch): ResolvedSecretPatch {
  const type = patch.type ?? (row.type as SecretType);

  let data: SecretData;
  if (patch.type !== undefined && patch.type !== row.type) {
    data = validateSecretData(type, patch.data ?? {});
  } else {
    const merged: Record<string, unknown> = { ...parseStoredData(row).data, ...(patch.data ?? {}) };
    for (const [name, value] of Object.entries(merged)) {
      // An explicit `null` deletes the field; deleting a required one then
      // fails whole-payload validation with the missing-field message.
      if (value === null) delete merged[name];
    }
    if (patch.value !== undefined) merged.value = patch.value;
    data = validateSecretData(type, merged);
  }

  return { ...patch, type, data };
}

export function updateSecret(
  db: Database,
  row: SecretRow,
  patch: ValidatedSecretPatch,
): SecretRecord {
  if (row.data === null) {
    throw new HttpError(
      422,
      "value_managed_by_source: use updateSecretPolicy for externally bound secrets.",
    );
  }
  if (patch.key !== undefined && patch.key !== row.key) {
    const existing = getSecretRowByKey(db, patch.key);
    if (existing && existing.id !== row.id) {
      throw new HttpError(409, `A secret with key "${patch.key}" already exists.`);
    }
  }

  try {
    return toSecretRecord(updateSecretRow(db, row, resolvePatch(row, patch)));
  } catch (error) {
    if (isSqliteConstraintError(error, "UNIQUE")) {
      throw new HttpError(409, `A secret with key "${patch.key ?? row.key}" already exists.`);
    }
    throw error;
  }
}

/** Updates only policy fields on `secrets` without touching `secret_values`. */
export function updateSecretPolicy(
  db: Database,
  row: SecretRow,
  patch: PolicyPatchInput,
): SecretRecord {
  if (patch.key !== undefined && patch.key !== row.key) {
    const existing = getSecretRowByKey(db, patch.key);
    if (existing && existing.id !== row.id) {
      throw new HttpError(409, `A secret with key "${patch.key}" already exists.`);
    }
  }
  try {
    return toSecretRecord(updatePolicyRow(db, row, patch));
  } catch (error) {
    if (isSqliteConstraintError(error, "UNIQUE")) {
      throw new HttpError(409, `A secret with key "${patch.key ?? row.key}" already exists.`);
    }
    throw error;
  }
}

/** The validated admin ACL payload (0.10.8 T22): scope plus the grant list. */
export interface SecretExclaveAclInput {
  scope: SecretExclaveScope;
  exclaveIds: string[];
}

/**
 * Admin per-exclave ACL update (0.10.8 T22): sets the scope and replaces the
 * grant set in ONE transaction. Grants are only meaningful under scope
 * 'granted', so a contradictory payload (ids with 'all'/'none') is rejected
 * loudly instead of storing inert rows; every grant target must reference an
 * existing exclave. Scope 'granted' with an empty list is valid and denies
 * every exclave (fail-closed).
 */
export function updateSecretExclaveAcl(
  db: Database,
  row: SecretRow,
  input: SecretExclaveAclInput,
): SecretRecord {
  if (input.scope !== "granted" && input.exclaveIds.length > 0) {
    throw new HttpError(422, "exclaveIds are only allowed when the scope is 'granted'.");
  }
  if (input.scope === "granted") {
    const existing = existingExclaveIds(db, input.exclaveIds);
    const unknown = input.exclaveIds.filter((id) => !existing.has(id));
    if (unknown.length > 0) {
      throw new HttpError(422, `Unknown exclave id(s): ${unknown.join(", ")}.`);
    }
  }
  updateSecretExclaveAclRow(db, row.id, input.scope, input.exclaveIds);
  const updated = getSecretRow(db, row.id);
  if (!updated) throw new Error("Secret row disappeared after ACL update");
  return toSecretRecord(updated);
}

export function deleteSecret(db: Database, id: string): SecretRecord {
  const row = getSecretRow(db, id);
  if (!row) throw new HttpError(404, "Secret not found.");

  const record = toSecretRecord(row);
  deleteSecretRow(db, id);
  return record;
}

export type PolicyAuthFailure =
  | { error: "mode_forbidden"; mode: "plain" | "inject" }
  | { error: "bin_not_allowed"; command: string }
  | { error: "scope_corrupt" }
  | { error: "field_required"; type: SecretType }
  | { error: "field_not_found"; field: string };

export type PolicyAuthResult = { ok: true; target: string } | PolicyAuthFailure;

export type SecretRevealResult =
  | { value: string }
  | { error: "not_found" }
  | { error: "data_corrupt" }
  | { error: "exclave_not_granted" }
  | PolicyAuthFailure;

/**
 * The per-exclave ACL gate (0.10.8 T22): the CALLER exclave must hold access
 * to the secret before any value is revealed, injected or filled. Fail-closed:
 * scope 'all' allows every exclave (the legacy-grandfathered value), scope
 * 'granted' requires a matching row in `secret_exclave_grants`, and anything
 * else — 'none' or an unknown/hand-edited scope value — denies.
 */
export function authorizeExclaveAccess(
  db: Database,
  policy: Pick<SecretPolicyRow, "id" | "exclave_scope">,
  exclaveId: string,
): { ok: true } | { error: "exclave_not_granted" } {
  if (policy.exclave_scope === "all") return { ok: true };
  if (policy.exclave_scope === "granted" && hasSecretExclaveGrant(db, policy.id, exclaveId)) {
    return { ok: true };
  }
  return { error: "exclave_not_granted" };
}

/**
 * Policy gate, access half: mode (`plain`/`inject`) and binary allow-list
 * (`allowed_bins` for `inject`). Runs before any value store is touched.
 */
export function authorizePolicyAccess(
  policy: Pick<SecretPolicyRow, "plain" | "inject" | "allowed_bins">,
  mode: "plain" | "inject",
  command?: string,
): { ok: true } | PolicyAuthFailure {
  if (mode === "plain" && policy.plain !== 1) return { error: "mode_forbidden", mode: "plain" };
  if (mode === "inject" && policy.inject !== 1) return { error: "mode_forbidden", mode: "inject" };

  if (mode === "inject") {
    const allowed = parseAllowedBins(policy.allowed_bins);
    if (allowed.kind === "invalid") return { error: "scope_corrupt" };
    // 0.10.8 T22: an empty allow-list denies every binary (fail-closed) — it
    // used to mean "no restriction".
    if (allowed.kind === "deny_all") {
      return { error: "bin_not_allowed", command: command ?? "" };
    }
    const commandText = command ?? "";
    if (commandText.includes("/")) return { error: "bin_not_allowed", command: commandText };
    const binary = basename(commandText);
    if (!allowed.bins.includes(binary)) return { error: "bin_not_allowed", command: binary };
  }
  return { ok: true };
}

/**
 * Policy gate, field half: resolves the target field against the declared type
 * and the binding's own presence map. Pure and local; a provider whose payload
 * keys are not Bitwarden's must still be revealable, or it binds and can never
 * be read.
 */
export function authorizePolicyField(
  policy: Pick<SecretPolicyRow, "type">,
  field: string | undefined,
  presence: Record<string, boolean> | undefined,
): { ok: true; target: string } | PolicyAuthFailure {
  const type = asSecretType(policy.type, "text");
  const target = field ?? defaultFieldFor(type);
  if (target === undefined) return { error: "field_required", type };
  // `uris` is non-secret listing metadata, never a revealable string field.
  // Other names must belong to the type's vocabulary, or be declared present by
  // the binding's own provider — a provider may open names the type vocabulary
  // does not own; it may not reopen one (`totp` on a `text` secret) just
  // because upstream lists it. A `custom` item has no vocabulary of its own,
  // so any safe name is its own — refusing `password` there would hide the
  // field the item exists for.
  const declaredByType = (SECRET_FIELD_NAMES[type] as readonly string[]).includes(target);
  const providerMayDeclare =
    type === "custom" ? isSafeFieldName(target) : isProviderFieldName(target);
  const declaredByProvider = presence?.[target] === true && providerMayDeclare;
  if (target === "uris" || !(declaredByType || declaredByProvider)) {
    return { error: "field_not_found", field: target };
  }
  return { ok: true, target };
}

/**
 * Pure policy gate — runs BEFORE any value store (local or external) is touched.
 *
 * Checks mode (`plain`/`inject`), binary allow-list (`allowed_bins` for `inject`),
 * and field resolution/whitelisting against the declared secret type.
 */
export function authorizePolicy(
  policy: SecretPolicyRow,
  mode: "plain" | "inject",
  command?: string,
  field?: string,
  presence?: Record<string, boolean>,
): PolicyAuthResult {
  const access = authorizePolicyAccess(policy, mode, command);
  if ("error" in access) return access;
  return authorizePolicyField(policy, field, presence);
}

/** The reveal payload: one value per requested field, plus the sensitivity metadata. */
export interface SecretFieldsReveal {
  values: Record<string, string>;
  sensitiveFields: string[];
}

export type SecretFieldsRevealResult =
  | SecretFieldsReveal
  | Exclude<SecretRevealResult, { value: string }>;

/**
 * The sensitivity verdict for a reveal, computed from the type vocabulary only —
 * never from caller input. A requested field the type does not own (a `custom`
 * item's provider-declared fields) fails closed: it is treated as sensitive.
 */
export function sensitiveFieldsForType(type: SecretType, fields: readonly string[]): string[] {
  const vocabulary = SECRET_FIELD_NAMES_BY_TYPE[type];
  const sensitive = SENSITIVE_FIELD_NAMES_BY_TYPE[type];
  const out: string[] = [];
  for (const field of fields) {
    if (!vocabulary.includes(field) || sensitive.includes(field)) out.push(field);
  }
  return [...new Set(out)];
}

/**
 * The local reveal core: one row read, one policy-access gate, then every
 * requested field authorized and read from the same parsed snapshot. An entry
 * of `fields` that is `undefined` means "the type's default field", the form
 * `secrets.get` without an explicit `field` uses.
 *
 * Any failure — a missing, denied or empty field — returns the error with no
 * values at all, so a caller never acts on a partial reveal.
 */
export function revealSecretFields(
  db: Database,
  key: string,
  mode: "plain" | "inject",
  command: string | undefined,
  fields: readonly (string | undefined)[],
  existingRow?: SecretRow,
): SecretFieldsRevealResult {
  // Callers that already fetched the row (e.g. the vault read model) pass it
  // in, so the hot reveal path does not run the same SELECT twice.
  const row = existingRow ?? getSecretRowByKey(db, key);
  if (!row) return { error: "not_found" };

  // Mode check precedes corruption check (existing contract).
  if (mode === "plain" && row.plain !== 1) return { error: "mode_forbidden", mode: "plain" };
  if (mode === "inject" && row.inject !== 1) return { error: "mode_forbidden", mode: "inject" };

  if (row.data === null) return { error: "not_found" };

  const { data, corrupt } = parseStoredData(row);
  if (corrupt) return { error: "data_corrupt" };

  const access = authorizePolicyAccess(row, mode, command);
  if ("error" in access) return access;

  const payload = data as Record<string, unknown>;
  const values: Record<string, string> = {};
  const targets: string[] = [];
  for (const field of fields) {
    const resolved = authorizePolicyField(row, field, undefined);
    if ("error" in resolved) return resolved;
    const value = payload[resolved.target];
    // Empty is as unrevealable as absent: an empty env var would look set.
    if (typeof value !== "string" || value === "") {
      return { error: "field_not_found", field: resolved.target };
    }
    values[resolved.target] = value;
    targets.push(resolved.target);
  }

  const type = asSecretType(row.type, "text");
  return { values, sensitiveFields: sensitiveFieldsForType(type, targets) };
}

/**
 * Single-field reveal: the shared core with one field, in the `{ value }` shape
 * `secrets.get` and the REST view use.
 */
export function revealSecret(
  db: Database,
  key: string,
  mode: "plain" | "inject",
  command?: string,
  field?: string,
  existingRow?: SecretRow,
): SecretRevealResult {
  const result = revealSecretFields(db, key, mode, command, [field], existingRow);
  if ("error" in result) return result;

  const value = Object.values(result.values)[0];
  // Unreachable — the core rejects a missing, denied or empty field — but
  // indexing needs the guard under `noUncheckedIndexedAccess`.
  if (value === undefined) return { error: "field_not_found", field: field ?? "" };
  return { value };
}

/**
 * Imports the legacy flat `{ "key": "value" }` file only when the table is
 * empty. The file is optional and is never echoed to stdout.
 */
export async function importFlatSeedFile(db: Database, path: string): Promise<number> {
  if (countSecrets(db) > 0) return 0;

  const parsed: unknown = JSON.parse(await Bun.file(path).text());
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Seed file must be a flat JSON object of string values.");
  }

  const entries = Object.entries(parsed as Record<string, unknown>);
  for (const [key, value] of entries) {
    if (typeof value !== "string" || key.trim() === "") {
      throw new Error("Seed file must be a flat JSON object of string values.");
    }
  }

  insertSeedSecretRows(db, entries as Array<[string, string]>, new Date().toISOString());
  return entries.length;
}

export {
  countSecrets,
  deleteSecretRow,
  existingExclaveIds,
  getSecretRow,
  getSecretRowByKey,
  hasSecretExclaveGrant,
  insertPolicyRow,
  listSecretExclaveGrants,
  stripUriForAgents,
  updatePolicyType,
  updateSecretExclaveAclRow,
};
