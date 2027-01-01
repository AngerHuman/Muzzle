import { CONFIG_FIELD_TYPES, SOURCE_STATUSES } from "@muzzle/protocol/admin";
import { OPERATION_STATUSES } from "@muzzle/protocol/operations";
import { UPDATE_STATUSES } from "@muzzle/protocol/update";
import {
  BUILD_TARGETS,
  OP_STATUSES,
  REFRESH_MODES,
  SECRET_TYPES,
  type SecretModes,
} from "@muzzle/protocol/vocabulary";
import {
  Custom,
  IsArrayOf,
  IsBoolean,
  IsIn,
  IsInt,
  IsNullable,
  IsNumber,
  IsObject,
  IsOptional,
  IsString,
  isRecord,
  Type,
  ValidateNested,
  Validator,
} from "@muzzle/validator";

/**
 * Wire DTOs behind the runtime guards of `./types` (CR17-02).
 *
 * AGENTS.md requires structured input to be validated by `@muzzle/validator`
 * DTO classes rather than handwritten typeof chains; these classes are the
 * declarative form of exactly what the guards checked before, field by field:
 *
 * - A field with no `@IsOptional()` requires the key to be present: an absent
 *   key reads as `undefined` and fails the type check, exactly like the old
 *   `row.field` reads did.
 * - `@IsNullable()` sits below the type check and accepts `null`; without it
 *   `null` fails, matching the old per-field null handling.
 * - Unknown keys are tolerated (the default strip policy), so pass-through
 *   fields the console never dereferences (`sudo`, `details`, provenance)
 *   still cannot cost a row, and the caller's object is never replaced — the
 *   guards read only the boolean outcome.
 *
 * Two deliberate narrowings, both documented on the guards in `./types`:
 * `SecretRecord.maskedFields` and `SourceRecord.config` now reject arrays.
 * The old `typeof === "object"` checks accepted them incidentally, but neither
 * wire type is an array and no producer ever sends one.
 */

/** `typeof value === "number"` exactly: the old guards never rejected NaN/Infinity here. */
const ANY_NUMBER = { allowNaN: true, allowInfinity: true };

/** A free-form string map (`SecretRecord.fields`): any keys, string values only. */
const isStringMap = (value: unknown): boolean =>
  isRecord(value) && Object.values(value).every((entry) => typeof entry === "string");

/** `SourceConfigDescriptor.together`: an array of string arrays. */
const isStringGroups = (value: unknown): boolean =>
  Array.isArray(value) &&
  value.every((group) => Array.isArray(group) && group.every((item) => typeof item === "string"));

/** The three access-mode flags, shared by secret rows and source defaults. */
export class SecretModesDto extends Validator {
  @IsBoolean()
  plain!: boolean;

  @IsBoolean()
  inject!: boolean;

  @IsBoolean()
  browser!: boolean;
}

export class ExclaveRecordDto extends Validator {
  @IsString()
  id!: string;

  @IsString()
  name!: string;

  @IsString()
  baseUrl!: string;

  @IsIn(BUILD_TARGETS)
  target!: string;

  @IsString()
  token!: string;

  @IsString()
  createdAt!: string;

  @IsIn(["active", "revoked"])
  status!: string;

  @IsNumber(ANY_NUMBER)
  sizeBytes!: number;

  @IsNumber(ANY_NUMBER)
  downloads!: number;

  @IsBoolean()
  @IsOptional()
  connected?: boolean;

  @IsNumber()
  @IsOptional()
  activeSessions?: number;

  @IsNumber()
  @IsOptional()
  conflictCount?: number;

  @IsString()
  @IsNullable()
  @IsOptional()
  lastSeenAt?: string | null;

  @IsString()
  @IsNullable()
  @IsOptional()
  lastConflictAt?: string | null;

  @IsString()
  @IsNullable()
  @IsOptional()
  binaryVersion?: string | null;

  @IsBoolean()
  @IsOptional()
  binaryVersionOutdated?: boolean;

  @IsString()
  @IsNullable()
  @IsOptional()
  revokedAt?: string | null;

  @IsString()
  @IsNullable()
  @IsOptional()
  availableVersion?: string | null;

  @IsString()
  @IsNullable()
  @IsOptional()
  rollbackVersion?: string | null;

  @IsString()
  @IsNullable()
  @IsOptional()
  stagedVersion?: string | null;

  @IsIn(UPDATE_STATUSES)
  @IsOptional()
  updateStatus?: string;

  @IsString()
  @IsNullable()
  @IsOptional()
  updateError?: string | null;

  @IsString()
  @IsNullable()
  @IsOptional()
  binarySha256?: string | null;
}

export class ExclaveSessionDto extends Validator {
  @IsString()
  id!: string;

  @IsString()
  exclaveId!: string;

  @IsString()
  connectedAt!: string;

  @IsString()
  lastHeartbeatAt!: string;

  // Key required, null or string: an absent key fails, like the old guard.
  @IsString()
  @IsNullable()
  exclaveName!: string | null;

  @IsString()
  @IsNullable()
  disconnectedAt!: string | null;

  @IsString()
  @IsNullable()
  remoteAddr!: string | null;

  @IsString()
  @IsNullable()
  userAgent!: string | null;

  @IsString()
  @IsNullable()
  closeReason!: string | null;

  @IsNumber(ANY_NUMBER)
  @IsNullable()
  durationSeconds!: number | null;
}

export class OpLogEntryDto extends Validator {
  @IsInt()
  id!: number;

  @IsString()
  ts!: string;

  @IsString()
  exclaveId!: string;

  @IsIn(OP_STATUSES)
  status!: string;

  @IsBoolean()
  paramsTruncated!: boolean;

  @IsNumber(ANY_NUMBER)
  durationMs!: number;

  // Key required, null or string: an absent key fails, like the old guard.
  @IsString()
  @IsNullable()
  exclaveName!: string | null;

  @IsString()
  @IsNullable()
  sessionId!: string | null;

  @IsString()
  @IsNullable()
  method!: string | null;

  @IsString()
  @IsNullable()
  params!: string | null;

  @IsString()
  @IsNullable()
  errorCode!: string | null;

  @IsInt()
  @IsNullable()
  opId!: number | null;

  // Added after the first ops-log shape: an older gateway may omit the key.
  @IsString()
  @IsNullable()
  @IsOptional()
  sourceId?: string | null;
}

export class AdminOperationProjectionDto extends Validator {
  @IsString()
  operationId!: string;

  @IsString()
  exclaveId!: string;

  @IsString()
  kind!: string;

  @IsIn(OPERATION_STATUSES)
  status!: string;

  @IsBoolean()
  requiresApproval!: boolean;

  @IsString()
  summary!: string;

  @IsString()
  createdAt!: string;

  @IsString()
  updatedAt!: string;

  // Key required, null or string: an absent key fails, like the old guard.
  @IsString()
  @IsNullable()
  expiresAt!: string | null;

  // Optional string: absent or string, never null.
  @IsString()
  @IsOptional()
  decisionActor?: string;

  @IsString()
  @IsOptional()
  decisionNote?: string;

  @IsString()
  @IsOptional()
  errorCode?: string;
}

export class SecretRecordDto extends Validator {
  @IsString()
  id!: string;

  @IsString()
  key!: string;

  @IsIn(SECRET_TYPES)
  type!: string;

  @IsString()
  note!: string;

  @IsString()
  updatedAt!: string;

  @IsObject()
  maskedFields!: Record<string, unknown>;

  @ValidateNested()
  @Type(() => SecretModesDto)
  modes!: SecretModes;

  @IsArrayOf("string")
  allowedDomains!: string[];

  @IsArrayOf("string")
  allowedBins!: string[];

  @Custom(isStringMap)
  @IsOptional()
  fields?: Record<string, string>;

  @IsString()
  @IsNullable()
  @IsOptional()
  source?: string | null;

  @IsString()
  @IsNullable()
  @IsOptional()
  externalRef?: string | null;

  @IsString()
  @IsNullable()
  @IsOptional()
  externalDeletedAt?: string | null;
}

export class SourceFreshnessDto extends Validator {
  @IsIn(REFRESH_MODES)
  mode!: string;

  @IsString()
  @IsNullable()
  @IsOptional()
  syncedAt?: string | null;
}

export class SourceSummaryDto extends Validator {
  @IsString()
  id!: string;

  @IsString()
  name!: string;

  @IsString()
  kind!: string;

  @IsBoolean()
  enabled!: boolean;

  @IsBoolean()
  decryptable!: boolean;

  @IsIn(SOURCE_STATUSES)
  status!: string;

  // Absent on older gateways; null is NOT accepted (the old check rejected it).
  @ValidateNested()
  @Type(() => SecretModesDto)
  @IsOptional()
  defaultModes?: SecretModes;

  @ValidateNested()
  @Type(() => SourceFreshnessDto)
  freshness!: { mode: string; syncedAt?: string | null };

  @IsString()
  @IsNullable()
  @IsOptional()
  lastError?: string | null;

  @IsString()
  @IsNullable()
  @IsOptional()
  credentialRef?: string | null;

  @IsObject()
  config!: Record<string, unknown>;
}

export class SourceConfigFieldDto extends Validator {
  @IsString()
  name!: string;

  @IsIn(CONFIG_FIELD_TYPES)
  type!: string;

  @IsString()
  label!: string;

  @IsBoolean()
  required!: boolean;

  // Absent or an array of strings; null fails (the old check rejected it).
  @IsArrayOf("string")
  @IsOptional()
  values?: string[];
}

export class SourceConfigDto extends Validator {
  @IsArrayOf(() => SourceConfigFieldDto)
  fields!: SourceConfigFieldDto[];

  @Custom(isStringGroups)
  together!: string[][];

  @IsArrayOf("string")
  atLeastOneOf!: string[];
}

export class SourceKindDescriptorDto extends Validator {
  @IsString()
  kind!: string;

  @IsBoolean()
  requiresBaseUrl!: boolean;

  @ValidateNested()
  @Type(() => SourceConfigDto)
  config!: SourceConfigDto;
}
