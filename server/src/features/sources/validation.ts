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
  Custom,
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
import { insecureHttpAllowedByDefault, outboundUrlProblem } from "../../core/http/outbound";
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
const KIND_MESSAGE = `Kind must be one of: ${SOURCE_KINDS.join(", ")}.`;
const unknownModesKey = (key: string) => `Unknown "defaultModes" key "${key}".`;

const REJECT_MODES = { unknownKeys: "reject", unknownKeyMessage: unknownModesKey } as const;

/** `kind`: one of the driven kinds; a reserved kind says so explicitly. */
function kindWellFormed(value: unknown): boolean | string {
  if (typeof value === "string" && (SOURCE_KINDS as readonly string[]).includes(value)) return true;
  if (typeof value === "string" && (KNOWN_SOURCE_KINDS as readonly string[]).includes(value)) {
    return `Kind "${value}" is reserved and has no driver in this build.`;
  }
  return KIND_MESSAGE;
}

class KindDto extends Validator {
  @Custom(kindWellFormed)
  kind: string;
}

/**
 * `baseUrl`: an absolute http(s) URL without userinfo, query or fragment,
 * under the shared outbound URL policy (T14). The policy predicate is the
 * same one the outbound HTTP helper enforces at fetch time, so what can be
 * stored is exactly what can be fetched: plain http is refused in production
 * outside loopback hosts (the explicit local opt-in) and outside the dev/test
 * opt-in.
 */
function baseUrlWellFormed(value: unknown): boolean | string {
  if (typeof value !== "string" || Buffer.byteLength(value, "utf8") > MAX_URL_BYTES) {
    return `"baseUrl" must be a string of at most ${MAX_URL_BYTES} bytes.`;
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return '"baseUrl" must be an absolute URL.';
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return '"baseUrl" must use http or https.';
  }
  if (url.username !== "" || url.password !== "") {
    return '"baseUrl" must not carry userinfo.';
  }
  if (url.search !== "" || url.hash !== "") {
    return '"baseUrl" must not carry a query or fragment.';
  }
  const problem = outboundUrlProblem(url, { allowInsecureHttp: insecureHttpAllowedByDefault() });
  if (problem !== null) return `"baseUrl" ${problem}`;
  return true;
}

class BaseUrlDto extends Validator {
  @Custom(baseUrlWellFormed)
  baseUrl: string;
}

export class DefaultModesDto extends Validator {
  @IsBoolean(MODES_MESSAGE)
  @Default(DEFAULT_SOURCE_MODES.plain)
  plain: boolean;

  @IsBoolean(MODES_MESSAGE)
  @Default(DEFAULT_SOURCE_MODES.inject)
  inject: boolean;

  @IsBoolean(MODES_MESSAGE)
  @Default(DEFAULT_SOURCE_MODES.browser)
  browser: boolean;

  static override readonly validateOptions: CompileOptions = STRICT_VALIDATE_OPTIONS;
}

export class RefreshDto extends Validator {
  @IsEnum(REFRESH_MODES, REFRESH_MODE_MESSAGE)
  mode: RefreshMode;

  @Max(MAX_REFRESH_TTL_MS, REFRESH_TTL_MESSAGE)
  @Min(MIN_REFRESH_TTL_MS, REFRESH_TTL_MESSAGE)
  @IsInt(REFRESH_TTL_MESSAGE)
  @IsNullable()
  @IsOptional()
  ttlMs?: number | null;

  static override readonly validateOptions: CompileOptions = STRICT_VALIDATE_OPTIONS;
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
  const dto = parseDto(BaseUrlDto, { baseUrl: value });
  // The DTO proved the value is an absolute URL; re-parse for the normalized
  // form (trailing slash) the row stores.
  return new URL(dto.baseUrl).toString();
}

function parseKind(value: unknown): SourceKind {
  // `?? null`: an absent kind must still reach the predicate (absent fields
  // are skipped by the validator), and null fails it with the kind message.
  return parseDto(KindDto, { kind: value ?? null }).kind as SourceKind;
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
 *
 * Documented exception to the AGENTS.md validator rule: the config field set
 * is data (each driver declares its own schema), so no static DTO class can
 * describe it — the schema interpreter in config-schema.ts is the declarative
 * table itself, and this function only sequences it with the unknown-key
 * rejection.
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

  // Validated fields pass through unchanged except those re-derived above
  // (kind/baseUrl/config/credentialRef) and the `refresh` object, which is
  // renamed to the refreshMode/refreshTtlMs pair below.
  const { refresh, kind: _kind, baseUrl: _baseUrl, config: _config, ...passThrough } = dto;
  return {
    ...passThrough,
    kind,
    baseUrl,
    config,
    credentialRef,
    refreshMode: refresh.mode,
    refreshTtlMs: refresh.ttlMs ?? null,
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

  // Validated fields pass through with their presence semantics (absent keys
  // stay absent); like `name`/`enabled`, a default-modes update needs no
  // config schema, so an undrivable row stays patchable. `refresh` is renamed
  // and `baseUrl`/`config` are re-derived below, so those three are excluded.
  const { refresh, baseUrl: _baseUrl, config: _config, ...passThrough } = dto;
  const patch: ValidatedSourcePatch = { ...passThrough };
  if ("baseUrl" in body) {
    patch.baseUrl = parseBaseUrlFor(spec, kind, body.baseUrl);
  }
  if ("config" in body && spec) {
    const { config, credentialRef } = parseConfigFor(spec, kind, body.config);
    patch.config = config;
    patch.credentialRef = credentialRef;
  }
  if (refresh !== undefined) {
    patch.refreshMode = refresh.mode;
    patch.refreshTtlMs = refresh.ttlMs ?? null;
  }
  return patch;
}
