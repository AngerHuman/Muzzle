import {
  DEFAULT_MAX_CONCURRENT,
  DEFAULT_SOURCE_MODES,
  MAX_CONCURRENT,
  MAX_REFRESH_TTL_MS,
  MAX_URL_BYTES,
  MIN_CONCURRENT,
  MIN_REFRESH_TTL_MS,
  REFRESH_MODES,
  type RefreshMode,
  SOURCE_NAME_MAX_LENGTH,
  SOURCE_NAME_MIN_LENGTH,
  SOURCE_NAME_RE,
} from "@muzzle/protocol";
import {
  type CompileOptions,
  Default,
  IsBoolean,
  IsEnum,
  IsInt,
  IsNullable,
  IsOptional,
  Matches,
  Max,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Type,
  ValidateNested,
  Validator,
} from "@muzzle/validator";
import { invalid, parseDto, parseDtoPartial } from "../../core/validation";
import type { SourceKindSpec } from "./driver-spec";
import { SOURCE_SPECS, specFor } from "./specs";
import {
  KNOWN_SOURCE_KINDS,
  SOURCE_KINDS,
  type SourceKind,
  type ValidatedSourceCreate,
  type ValidatedSourcePatch,
} from "./types";

const NAME_MESSAGE = `Field "name" must be ${SOURCE_NAME_MIN_LENGTH}-${SOURCE_NAME_MAX_LENGTH} lowercase letters, digits or dashes.`;
const MAX_CONCURRENT_MESSAGE = `"maxConcurrent" must be an integer between ${MIN_CONCURRENT} and ${MAX_CONCURRENT}.`;
const ENABLED_MESSAGE = '"enabled" must be a boolean.';
const REFRESH_MESSAGE = '"refresh" must be an object like {"mode":"op","ttlMs":60000}.';
const REFRESH_MODE_MESSAGE = '"refresh.mode" must be "cache" or "op".';
const REFRESH_TTL_MESSAGE = `"refresh.ttlMs" must be an integer between ${MIN_REFRESH_TTL_MS} and ${MAX_REFRESH_TTL_MS}.`;
const MODES_MESSAGE =
  '"defaultModes" must be an object with boolean plain, inject and browser values.';
const unknownModesKey = (key: string) => `Unknown "defaultModes" key "${key}".`;

const REJECT_MODES = { unknownKeys: "reject", unknownKeyMessage: unknownModesKey } as const;

class DefaultModesDto {
  @IsBoolean(MODES_MESSAGE)
  @Default(DEFAULT_SOURCE_MODES.plain)
  plain: boolean;

  @IsBoolean(MODES_MESSAGE)
  @Default(DEFAULT_SOURCE_MODES.inject)
  inject: boolean;

  @IsBoolean(MODES_MESSAGE)
  @Default(DEFAULT_SOURCE_MODES.browser)
  browser: boolean;
}

class RefreshDto {
  @IsEnum(REFRESH_MODES, REFRESH_MODE_MESSAGE)
  mode: RefreshMode;

  @Max(MAX_REFRESH_TTL_MS, REFRESH_TTL_MESSAGE)
  @Min(MIN_REFRESH_TTL_MS, REFRESH_TTL_MESSAGE)
  @IsInt(REFRESH_TTL_MESSAGE)
  @IsNullable()
  @IsOptional()
  ttlMs?: number | null;
}

class SourceCreateBaseDto extends Validator {
  // Matches already rejects non-strings with the same message; a leading
  // IsString would only duplicate the check.
  @Matches(SOURCE_NAME_RE, NAME_MESSAGE)
  name: string;

  @Max(MAX_CONCURRENT, MAX_CONCURRENT_MESSAGE)
  @Min(MIN_CONCURRENT, MAX_CONCURRENT_MESSAGE)
  @IsInt(MAX_CONCURRENT_MESSAGE)
  @Default(DEFAULT_MAX_CONCURRENT)
  maxConcurrent: number;

  @IsBoolean(ENABLED_MESSAGE)
  @Default(true)
  enabled: boolean;

  @ValidateNested({ message: REFRESH_MESSAGE, strict: true })
  @Type(() => RefreshDto)
  @Default(() => ({ mode: "op", ttlMs: null }))
  refresh: RefreshDto;

  @ValidateNested({ message: MODES_MESSAGE, ...REJECT_MODES })
  @Type(() => DefaultModesDto)
  @Default(() => ({ ...DEFAULT_SOURCE_MODES }))
  defaultModes: DefaultModesDto;

  // `kind`, `baseUrl` and `config` are validated separately by parseKind /
  // parseBaseUrlFor / parseConfigFor (driver-schema-aware); declared here so
  // the strict unknownKeys policy does not reject them as unknown keys.
  @IsOptional()
  kind?: unknown;

  @IsOptional()
  baseUrl?: unknown;

  @IsOptional()
  config?: unknown;

  static override readonly validateOptions: CompileOptions = STRICT_VALIDATE_OPTIONS;
}

function parseBaseUrl(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string" || Buffer.byteLength(value, "utf8") > MAX_URL_BYTES) {
    invalid(`"baseUrl" must be a string of at most ${MAX_URL_BYTES} bytes.`);
  }
  let url: URL;
  try {
    url = new URL(value as string);
  } catch {
    invalid('"baseUrl" must be an absolute URL.');
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    invalid('"baseUrl" must use http or https.');
  }
  if (url.username !== "" || url.password !== "") {
    invalid('"baseUrl" must not carry userinfo.');
  }
  if (url.search !== "" || url.hash !== "") {
    invalid('"baseUrl" must not carry a query or fragment.');
  }
  return url.toString();
}

function parseKind(value: unknown): SourceKind {
  if (typeof value !== "string" || !(SOURCE_KINDS as readonly string[]).includes(value)) {
    if (typeof value === "string" && (KNOWN_SOURCE_KINDS as readonly string[]).includes(value)) {
      invalid(`Kind "${value}" is reserved and has no driver in this build.`);
    }
    invalid(`Kind must be one of: ${SOURCE_KINDS.join(", ")}.`);
  }
  return value as SourceKind;
}

/** Parse `baseUrl` and enforce the driver's base-URL requirement. */
function parseBaseUrlFor(
  spec: SourceKindSpec | undefined,
  kind: string,
  value: unknown,
): string | null {
  const baseUrl = parseBaseUrl(value);
  if (spec?.requiresBaseUrl && !baseUrl) {
    invalid(`"baseUrl" is required for a ${kind} source.`);
  }
  return baseUrl;
}

/**
 * Validate `config` against the driver schema. The credential ref is derived
 * from the parsed config, so `credential_ref` and the driver cannot disagree
 * about which variable holds the secret.
 */
function parseConfigFor(spec: SourceKindSpec, kind: string, value: unknown) {
  const unknown = spec.unknownKeys(value);
  if (unknown.length > 0) {
    invalid(`Unknown config field(s) for a ${kind} source: ${unknown.join(", ")}.`);
  }
  const config = spec.parseConfig(value);
  return { config, credentialRef: spec.credentialRef(config) };
}

export function validateSourceCreate(body: Record<string, unknown>): ValidatedSourceCreate {
  const dto = parseDto(SourceCreateBaseDto, body);
  const kind = parseKind(body.kind);
  const spec = SOURCE_SPECS[kind];

  const baseUrl = parseBaseUrlFor(spec, kind, body.baseUrl);
  const { config, credentialRef } = parseConfigFor(spec, kind, body.config);
  const refresh = { mode: dto.refresh.mode, ttlMs: dto.refresh.ttlMs ?? null };

  return {
    name: dto.name,
    kind,
    baseUrl,
    config,
    credentialRef,
    refreshMode: refresh.mode,
    refreshTtlMs: refresh.ttlMs,
    maxConcurrent: dto.maxConcurrent,
    defaultModes: dto.defaultModes,
    enabled: dto.enabled,
  };
}

export function validateSourcePatch(
  kind: string,
  body: Record<string, unknown>,
): ValidatedSourcePatch {
  if ("kind" in body) invalid('Field "kind" is immutable: create a new source instead.');

  // A row whose kind this build cannot drive is still an operator's row: it can
  // be disabled, retimed or rate-limited. Only the fields that need a config
  // schema require a spec.
  const spec = specFor(kind);
  const touchesSchema = "baseUrl" in body || "config" in body;
  if (touchesSchema && !spec) {
    invalid(
      `Kind "${kind}" has no driver in this build: only "enabled", "refresh" and "maxConcurrent" can be patched.`,
    );
  }

  const dto = parseDtoPartial(SourceCreateBaseDto, body);
  const patch: ValidatedSourcePatch = {};
  if (dto.name !== undefined) patch.name = dto.name;

  if ("baseUrl" in body) {
    patch.baseUrl = parseBaseUrlFor(spec, kind, body.baseUrl);
  }
  if ("config" in body && spec) {
    const { config, credentialRef } = parseConfigFor(spec, kind, body.config);
    patch.config = config;
    patch.credentialRef = credentialRef;
  }
  if (dto.refresh !== undefined) {
    patch.refreshMode = dto.refresh.mode;
    patch.refreshTtlMs = dto.refresh.ttlMs ?? null;
  }
  if (dto.maxConcurrent !== undefined) patch.maxConcurrent = dto.maxConcurrent;
  // Like `name` and `enabled`: a default-modes update needs no config schema,
  // so a row whose kind this build cannot drive stays patchable.
  if (dto.defaultModes !== undefined) patch.defaultModes = dto.defaultModes;
  if (dto.enabled !== undefined) patch.enabled = dto.enabled;
  return patch;
}
