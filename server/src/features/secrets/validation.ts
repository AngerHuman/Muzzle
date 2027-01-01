import {
  DEFAULT_SECRET_MODES,
  EXCLAVE_ID_MAX_CHARS,
  KEY_RE,
  MAX_DATA_BYTES,
  MAX_FIELD_BYTES,
  MAX_KEY_LENGTH,
  MAX_NOTE_BYTES,
  MAX_SCOPE_ITEMS,
  MAX_SCOPE_LENGTH,
  MAX_SECRET_EXCLAVE_GRANTS,
  MAX_URI_BYTES,
  MAX_URIS,
  SECRET_EXCLAVE_SCOPES,
  type SecretExclaveScope,
} from "@muzzle/protocol";

/**
 * The key-mismatch message: every other validation message lives in the
 * feature, so this one does too — the vocabulary carries the bound, not
 * the prose.
 */
const KEY_MESSAGE = `Key must be 1–${MAX_KEY_LENGTH} characters and use only letters, numbers, dots, dashes or underscores.`;

import {
  type ArrayOfOptions,
  type CompileOptions,
  Custom,
  Default,
  IsArrayOf,
  IsBoolean,
  IsDefined,
  IsEnum,
  IsNotEmpty,
  IsNullable,
  IsOptional,
  IsString,
  Matches,
  MaxBytes,
  STRICT_VALIDATE_OPTIONS,
  Trim,
  Type,
  ValidateNested,
  Validator,
} from "@muzzle/validator";
import { invalid, isRecord, parseDto, parseDtoPartial } from "../../core/validation";
import type { SecretModes } from "./types";
import {
  SECRET_TYPES,
  type SecretData,
  type SecretType,
  URI_MATCHES,
  type UriMatch,
  type ValidatedSecretCreate,
} from "./types";

export interface ValidatedSecretPatch {
  key?: string;
  type?: SecretType;
  /**
   * Partial payload: only the present fields are checked here; the service
   * merges them with the stored `data` and validates the result as a whole.
   */
  data?: Record<string, unknown>;
  /** Shorthand for the single `value` field of text/note secrets; merged by the service. */
  value?: string;
  modes?: Partial<SecretModes>;
  allowedDomains?: string[];
  allowedBins?: string[];
  /** Non-secret annotation; an explicit `null` clears it to "". */
  note?: string;
  /** Route plain/inject/browser access through the operations approval queue (PR 2; browser since PR 3). */
  requireApproval?: boolean;
}

const TYPE_MESSAGE = `Type must be one of: ${SECRET_TYPES.join(", ")}.`;
const MODES_MESSAGE = "Modes must be an object with boolean plain, inject and browser values.";
const DATA_OBJECT_MESSAGE = "Secret data must be an object.";
const URIS_MESSAGE = `Field "uris" must be an array of at most ${MAX_URIS} entries.`;
const URIS_OBJECT_MESSAGE = 'Each "uris" entry must be an object with "uri".';
const URI_ENTRY_MESSAGE = `Each "uris" entry must have a "uri" of at most ${MAX_URI_BYTES} bytes.`;
const URI_MATCH_MESSAGE = `"uris" match must be one of: ${URI_MATCHES.join(", ")}.`;
const NOTE_STRING_MESSAGE = 'Field "note" must be a string or null.';
const NOTE_BYTES_MESSAGE = `Field "note" must be at most ${MAX_NOTE_BYTES} bytes.`;
const CREATE_NOTE_MESSAGE = 'Field "note" must be a string.';
const REQUIRE_APPROVAL_MESSAGE = 'Field "requireApproval" must be a boolean.';
const SECRET_VALUE_REQUIRED = "Secret value is required.";
const VALUE_OR_DATA_MESSAGE = 'Provide either "value" or "data", not both.';

const REQUIRED_FIELD_MESSAGE = 'Field "$property" is required for this secret type.';
const NON_EMPTY_FIELD_MESSAGE = 'Field "$property" must be a non-empty string.';
const TOO_BIG_FIELD_MESSAGE = `Field "$property" must be at most ${MAX_FIELD_BYTES / 1024} KiB.`;

/** Manual PATCH check: the property name is known only as a loop variable. */
const nonEmptyField = (name: string) => `Field "${name}" must be a non-empty string.`;
const tooBigField = (name: string) =>
  `Field "${name}" must be at most ${MAX_FIELD_BYTES / 1024} KiB.`;

/** Type, non-empty and UTF-8 cap for one `data` string field; `$property` comes from the path. */
const secretField = (value: unknown): true | string => {
  if (typeof value !== "string" || value.length === 0) return NON_EMPTY_FIELD_MESSAGE;
  if (Buffer.byteLength(value, "utf8") > MAX_FIELD_BYTES) return TOO_BIG_FIELD_MESSAGE;
  return true;
};

/** Scope arrays (`allowedDomains` / `allowedBins`): trimmed, non-empty, capped items. */
const scopeArray = (label: string): ArrayOfOptions => ({
  message: `${label} must be an array of non-empty strings.`,
  maxSize: MAX_SCOPE_ITEMS,
  maxSizeMessage: `${label} must contain at most ${MAX_SCOPE_ITEMS} items.`,
  itemTrim: true,
  itemNonEmpty: true,
  itemMaxLength: MAX_SCOPE_LENGTH,
  itemMaxLengthMessage: `${label} items must be at most ${MAX_SCOPE_LENGTH} characters.`,
});
const DOMAINS_SCOPE = scopeArray("Allowed domains");
const BINS_SCOPE = scopeArray("Allowed binaries");

const urisArray = {
  message: URIS_MESSAGE,
  maxSize: MAX_URIS,
  nonObjectMessage: URIS_OBJECT_MESSAGE,
} satisfies ArrayOfOptions;

export class SecretUriDto extends Validator {
  @MaxBytes(MAX_URI_BYTES, URI_ENTRY_MESSAGE)
  @IsNotEmpty(URI_ENTRY_MESSAGE)
  uri: string;

  // Only an absent `match` defaults; an explicit `null` is rejected, not
  // silently read as "default".
  @IsEnum(URI_MATCHES, URI_MATCH_MESSAGE)
  @Default("default")
  match: UriMatch;

  static override readonly validateOptions: CompileOptions = STRICT_VALIDATE_OPTIONS;
}

class UrisFieldDto extends Validator {
  @IsArrayOf(() => SecretUriDto, urisArray)
  uris: SecretUriDto[];

  static override readonly validateOptions: CompileOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * `modes` rejects unknown keys (SSOT P0 F02): a typo like `injects` instead of
 * `inject` must fail loudly rather than silently dropping a policy restriction.
 * Strictness is inherited from the parent envelope's `unknownKeys: "reject"`.
 */
export class SecretModesDto extends Validator {
  @IsBoolean(MODES_MESSAGE)
  @Default(DEFAULT_SECRET_MODES.plain)
  plain: boolean;

  @IsBoolean(MODES_MESSAGE)
  @Default(DEFAULT_SECRET_MODES.inject)
  inject: boolean;

  @IsBoolean(MODES_MESSAGE)
  @Default(DEFAULT_SECRET_MODES.browser)
  browser: boolean;

  static override readonly validateOptions: CompileOptions = STRICT_VALIDATE_OPTIONS;
}

class TextSecretDataDto extends Validator {
  @Custom(secretField)
  @IsDefined(REQUIRED_FIELD_MESSAGE)
  value: string;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: DATA_OBJECT_MESSAGE,
  };
}

class LoginSecretDataDto extends Validator {
  @Custom(secretField)
  @IsDefined(REQUIRED_FIELD_MESSAGE)
  password: string;

  @Custom(secretField)
  @IsOptional()
  username?: string;

  @Custom(secretField)
  @IsOptional()
  totp?: string;

  @IsArrayOf(() => SecretUriDto, urisArray)
  @IsOptional()
  uris?: SecretUriDto[];

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: DATA_OBJECT_MESSAGE,
  };
}

class CardSecretDataDto extends Validator {
  @Custom(secretField)
  @IsDefined(REQUIRED_FIELD_MESSAGE)
  number: string;

  @Custom(secretField)
  @IsOptional()
  cardholderName?: string;

  @Custom(secretField)
  @IsOptional()
  brand?: string;

  @Custom(secretField)
  @IsOptional()
  expMonth?: string;

  @Custom(secretField)
  @IsOptional()
  expYear?: string;

  @Custom(secretField)
  @IsOptional()
  code?: string;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: DATA_OBJECT_MESSAGE,
  };
}

class SecretValueDto extends Validator {
  @MaxBytes(MAX_FIELD_BYTES, `Secret value must be at most ${MAX_FIELD_BYTES / 1024} KiB.`)
  @IsNotEmpty(SECRET_VALUE_REQUIRED)
  @IsString(SECRET_VALUE_REQUIRED)
  value: string;

  static override readonly validateOptions: CompileOptions = STRICT_VALIDATE_OPTIONS;
}

class SecretCreateEnvelopeDto extends Validator {
  @Matches(KEY_RE, KEY_MESSAGE)
  @Trim()
  key: string;

  @IsEnum(SECRET_TYPES, TYPE_MESSAGE)
  @Default("text")
  type: SecretType;

  @ValidateNested(MODES_MESSAGE)
  @Type(() => SecretModesDto)
  @Default(() => ({ ...DEFAULT_SECRET_MODES }))
  modes: SecretModes;

  @IsArrayOf("string", DOMAINS_SCOPE)
  @Default(() => [])
  allowedDomains: string[];

  @IsArrayOf("string", BINS_SCOPE)
  @Default(() => [])
  allowedBins: string[];

  /**
   * Approval gating for plain/inject/browser access (0.10.0 PR 2; browser
   * since PR 3): when true, `secrets.get`/`secrets.inject`/browser fill
   * create a waiting_human operation instead of serving synchronously.
   * 0.10.8 T22: absent means TRUE — the fail-closed default for new secrets.
   */
  @IsBoolean(REQUIRE_APPROVAL_MESSAGE)
  @Default(true)
  requireApproval: boolean;

  @MaxBytes(MAX_NOTE_BYTES, NOTE_BYTES_MESSAGE)
  @IsString(NOTE_STRING_MESSAGE)
  @Trim()
  @IsNullable()
  @IsOptional()
  note?: string | null;

  // `data` and `value` are validated separately by validateSecretData /
  // validateSecretValue (type-specific DTOs); declared here so the strict
  // unknownKeys policy does not reject them as unknown keys.
  @IsOptional()
  data?: Record<string, unknown>;

  @IsOptional()
  value?: unknown;

  static override readonly validateOptions: CompileOptions = STRICT_VALIDATE_OPTIONS;
}

/** The secret key shape: trimmed, then `KEY_RE`. Null means "invalid". */
class SecretKeyDto extends Validator {
  @Matches(KEY_RE)
  @Trim()
  @IsString()
  key: string;

  static override readonly validateOptions: CompileOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * Trimmed key used by both the REST validator and the ops envelope; null means
 * "invalid", so callers can fail closed without throwing.
 */
export function parseSecretKey(value: unknown): string | null {
  const result = SecretKeyDto.validate({ key: value });
  return result.ok ? result.value.key : null;
}

export function validateSecretValue(value: unknown): string {
  return parseDto(SecretValueDto, { value }).value;
}

function readUris(value: unknown): { uri: string; match: UriMatch }[] {
  if (value === undefined) return [];
  return parseDto(UrisFieldDto, { uris: value }).uris;
}

/** Validates a `data` payload against its secret type; throws 422 on any violation. */
export function validateSecretData(type: SecretType, raw: unknown): SecretData {
  // Strip a redundant `type` key from the data payload: the authoritative type
  // is the first argument, and the strict data DTOs reject unknown keys.
  let dataRaw = raw;
  if (isRecord(raw) && "type" in raw) {
    const { type: _redundant, ...rest } = raw;
    dataRaw = rest;
  }
  let data: SecretData;
  switch (type) {
    case "text":
    case "note":
      data = { type, ...parseDto(TextSecretDataDto, dataRaw) };
      break;
    case "login": {
      const { uris, ...rest } = parseDto(LoginSecretDataDto, dataRaw);
      data = { type, ...rest, ...(uris !== undefined && uris.length > 0 ? { uris } : {}) };
      break;
    }
    case "card":
      data = { type, ...parseDto(CardSecretDataDto, dataRaw) };
      break;
    case "custom":
      // A custom secret is a pointer at a provider item whose type is not in
      // this vocabulary: the value lives upstream, never in `secret_values`.
      return invalid("A custom secret is bound to a source and has no locally stored value.");
    default: {
      const never: never = type;
      void never;
      invalid("Unknown secret type.");
    }
  }

  if (Buffer.byteLength(JSON.stringify(data), "utf8") > MAX_DATA_BYTES) {
    invalid(`Secret data must be at most ${MAX_DATA_BYTES / 1024} KiB in total.`);
  }
  return data;
}

/**
 * Lenient per-field check for PATCH payloads: every present field must be a
 * valid value — or `null`, the explicit "delete this field" marker (the merge
 * drops it and whole-payload validation guards the required fields) — but
 * required fields may be absent: they are inherited from the stored payload.
 *
 * Documented exception to the AGENTS.md validator rule: the property name is
 * known only as a loop variable (a dynamic-key record), so no static DTO can
 * declare these fields — the per-type DTOs above validate the merged result.
 */
export function validateSecretDataPatch(raw: unknown): Record<string, unknown> {
  if (!isRecord(raw)) invalid(DATA_OBJECT_MESSAGE);

  for (const [name, value] of Object.entries(raw)) {
    if (value === null) continue;
    if (name === "uris") {
      readUris(value);
      continue;
    }
    if (typeof value !== "string" || value.length === 0) {
      invalid(`${nonEmptyField(name)} or null.`);
    }
    if (Buffer.byteLength(value, "utf8") > MAX_FIELD_BYTES) {
      invalid(tooBigField(name));
    }
  }
  return raw;
}

export function validateSecretCreate(body: Record<string, unknown>): ValidatedSecretCreate {
  const dto = parseDto(SecretCreateEnvelopeDto, body);
  if (dto.key.startsWith("ext_")) {
    invalid('Keys starting with "ext_" are reserved for externally bound secrets.');
  }
  // `note` is nullable in the envelope so PATCH can clear it; on create an
  // explicit `null` is rejected instead of silently becoming "".
  if (dto.note === null) invalid(CREATE_NOTE_MESSAGE);
  let data: SecretData;
  if (body.data !== undefined) {
    if (body.value !== undefined) {
      invalid(VALUE_OR_DATA_MESSAGE);
    }
    data = validateSecretData(dto.type, body.data);
  } else {
    // Legacy shorthand: a flat value is the single `value` field — only
    // text/note have one; login/card answer with their missing required field.
    const value = validateSecretValue(body.value);
    data = validateSecretData(dto.type, { value });
  }

  // `data` is derived above and `note` normalizes to ""; the raw `data`/
  // `value` envelope keys are re-validated from the body, never passed through.
  const { data: _data, value: _value, note, ...passThrough } = dto;
  return {
    ...passThrough,
    data,
    note: note ?? "",
  };
}

export function validateSecretPatch(
  body: Record<string, unknown>,
  // Required on purpose: the `value` shorthand and the type-change rule both
  // depend on the row's current type, and guessing "text" would silently
  // accept a shorthand that the real type forbids.
  currentType: SecretType,
  options: { external?: boolean } = {},
): ValidatedSecretPatch {
  // Same rule as create: the shorthand and a `data` payload are mutually
  // exclusive, so the merge has a single unambiguous source per field.
  if ("value" in body && "data" in body) {
    invalid(VALUE_OR_DATA_MESSAGE);
  }
  const dto = parseDtoPartial(SecretCreateEnvelopeDto, body);
  // key/type carry extra rules below, note normalizes (null clears to ""),
  // and the raw data/value envelope keys are re-validated from the body —
  // none of them pass through raw. The rest ride through with their presence
  // semantics (absent keys stay absent).
  const { key: _key, type: _type, note, data: _data, value: _value, ...passThrough } = dto;
  const patch: ValidatedSecretPatch = { ...passThrough };

  if (dto.key !== undefined) {
    if (!options.external && dto.key.startsWith("ext_")) {
      invalid('Keys starting with "ext_" are reserved for externally bound secrets.');
    }
    if (options.external && !dto.key.startsWith("ext_")) {
      invalid('Externally bound secret keys must keep the "ext_" prefix.');
    }
    patch.key = dto.key;
  }
  if ("value" in body) {
    if (currentType === "login" || currentType === "card") {
      invalid('The "value" shorthand only applies to text/note secrets; use "data".');
    }
    patch.value = validateSecretValue(body.value);
  }
  if (note !== undefined) patch.note = note ?? "";

  if (dto.type !== undefined) {
    patch.type = dto.type;
    if (dto.type !== currentType && body.data === undefined) {
      invalid('Changing the secret type requires a matching "data" payload.');
    }
  }
  if ("data" in body) {
    patch.data = validateSecretDataPatch(body.data);
  }

  return patch;
}

// --- per-exclave ACL (0.10.8 T22) ------------------------------------------------------------

const EXCLAVE_SCOPE_MESSAGE = `Scope must be one of: ${SECRET_EXCLAVE_SCOPES.join(", ")}.`;
const EXCLAVE_IDS_MESSAGE = "exclaveIds must be an array of exclave id strings.";

/**
 * The admin ACL payload of `PATCH /api/secrets/:id/exclave-acl`: the scope
 * plus the grant list. `exclaveIds` is only meaningful under scope 'granted'
 * (the service rejects a contradictory payload); absent means an empty list.
 */
class SecretExclaveAclDto extends Validator {
  @IsEnum(SECRET_EXCLAVE_SCOPES, EXCLAVE_SCOPE_MESSAGE)
  scope: SecretExclaveScope;

  @IsArrayOf("string", {
    message: EXCLAVE_IDS_MESSAGE,
    maxSize: MAX_SECRET_EXCLAVE_GRANTS,
    maxSizeMessage: `exclaveIds must contain at most ${MAX_SECRET_EXCLAVE_GRANTS} ids.`,
    itemTrim: true,
    itemNonEmpty: true,
    itemMaxLength: EXCLAVE_ID_MAX_CHARS,
    itemMaxLengthMessage: `exclaveIds items must be at most ${EXCLAVE_ID_MAX_CHARS} characters.`,
  })
  @Default(() => [])
  exclaveIds: string[];

  static override readonly validateOptions: CompileOptions = STRICT_VALIDATE_OPTIONS;
}

export interface ValidatedSecretExclaveAcl {
  scope: SecretExclaveScope;
  exclaveIds: string[];
}

/** Validates the admin ACL body; throws 422 on any violation. */
export function validateSecretExclaveAcl(body: Record<string, unknown>): ValidatedSecretExclaveAcl {
  const dto = parseDto(SecretExclaveAclDto, body);
  return { scope: dto.scope, exclaveIds: dto.exclaveIds };
}
