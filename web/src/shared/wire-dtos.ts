import {
  type AdminOperationProjection,
  type BrowserTakeoverUpdatedPayload,
  CONFIG_FIELD_TYPES,
  EXCLAVE_STATUSES,
  type ExclaveRecord,
  type ExclaveSession,
  type OpLogEntry,
  type SecretRecord,
  SOURCE_STATUSES,
  type SourceConfigDescriptor,
  type SourceConfigFieldDescriptor,
  type SourceKindDescriptor,
  type SourceRecord,
} from "@muzzle/protocol/admin";
import { BROWSER_TAKEOVER_STATUSES } from "@muzzle/protocol/browser-takeover";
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
  Min,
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

  @IsIn(EXCLAVE_STATUSES)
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
  // readonly to match SourceConfigFieldDescriptor.values (type-only; the
  // validator still assigns a fresh mutable array).
  @IsArrayOf("string")
  @IsOptional()
  values?: readonly string[];
}

export class SourceConfigDto extends Validator {
  // readonly property types match SourceConfigDescriptor so the compile-time
  // contract below asserts real assignability through the nested DTO-class
  // element types (type-only; the validator still assigns fresh mutable
  // arrays, which are assignable to the readonly declarations).
  @IsArrayOf(() => SourceConfigFieldDto)
  fields!: readonly SourceConfigFieldDto[];

  @Custom(isStringGroups)
  together!: readonly (readonly string[])[];

  @IsArrayOf("string")
  atLeastOneOf!: readonly string[];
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

// --- HITP Phase 1 PR 5: the browser live-view wire shapes ------------------------
//
// The producer interfaces live server-side (server/src/features/browser/
// service.ts: BrowserSessionAdminProjection / BrowserTakeoverAdminProjection,
// routes.ts answer shapes), so unlike the DTOs above there is no protocol
// interface to assert against — the runtime guards in ./types check EVERY
// field the console dereferences, which is the load-bearing half of the
// CR22-03 contract here. Only the admin-event payload has a protocol
// interface (BrowserTakeoverUpdatedPayload) and gets the compile assertion
// below.

/** The session statuses of the admin projection (server: BrowserSessionStatus). */
const BROWSER_SESSION_STATUSES = ["active", "terminated"] as const;

/**
 * The compact takeover projection carried by the sessions list (with the
 * relay-sourced `viewerCount`), the claim/release answers and the
 * `takeover_state` WS frames (without it). Never lease ids, input, pixels
 * or coordinates.
 */
export class BrowserTakeoverProjectionDto extends Validator {
  @IsIn(BROWSER_TAKEOVER_STATUSES)
  status!: string;

  @IsString()
  @IsNullable()
  operationId!: string | null;

  @IsString()
  @IsNullable()
  reason!: string | null;

  @IsString()
  @IsNullable()
  claimedBy!: string | null;

  @IsString()
  @IsNullable()
  expiresAt!: string | null;

  // Present only on the sessions-list projection (the route layer adds it
  // from the live relay); absent on claim/release answers and WS frames.
  @Min(0)
  @IsInt()
  @IsOptional()
  viewerCount?: number;
}

/** One row of `GET /api/browser/sessions` (the safe admin projection). */
export class BrowserSessionProjectionDto extends Validator {
  @IsString()
  sessionId!: string;

  @IsString()
  exclaveId!: string;

  @IsIn(BROWSER_SESSION_STATUSES)
  status!: string;

  // Hostname of the last completed navigation; null when none completed.
  @IsString()
  @IsNullable()
  urlHost!: string | null;

  @IsString()
  createdAt!: string;

  @IsString()
  grantExpiresAt!: string;

  @ValidateNested()
  @Type(() => BrowserTakeoverProjectionDto)
  takeover!: BrowserTakeoverProjectionDto;
}

/** The `POST .../live-ticket` answer: the single-use ticket, returned once. */
export class BrowserLiveTicketResponseDto extends Validator {
  @IsString()
  ticket!: string;

  @IsString()
  expiresAt!: string;
}

/** The `POST .../takeover/claim` answer. */
export class BrowserTakeoverClaimResponseDto extends Validator {
  @IsString()
  leaseId!: string;

  @IsString()
  status!: string;

  @IsString()
  @IsNullable()
  operationId!: string | null;

  @IsString()
  expiresAt!: string;

  @IsString()
  claimedBy!: string;

  @ValidateNested()
  @Type(() => BrowserTakeoverProjectionDto)
  @IsNullable()
  takeover!: BrowserTakeoverProjectionDto | null;
}

/** The `POST .../takeover/release` answer. */
export class BrowserTakeoverReleaseResponseDto extends Validator {
  @IsBoolean()
  ok!: boolean;

  @IsBoolean()
  released!: boolean;

  @IsString()
  @IsNullable()
  operationId!: string | null;

  @ValidateNested()
  @Type(() => BrowserTakeoverProjectionDto)
  @IsNullable()
  takeover!: BrowserTakeoverProjectionDto | null;
}

/** The `browser.takeover.updated` admin-event payload (protocol interface). */
export class BrowserTakeoverUpdatedPayloadDto extends Validator {
  @IsString()
  sessionId!: string;

  @IsIn(BROWSER_TAKEOVER_STATUSES)
  status!: string;

  @IsString()
  @IsNullable()
  operationId!: string | null;

  @IsString()
  @IsNullable()
  reason!: string | null;

  @IsString()
  @IsNullable()
  claimedBy!: string | null;

  @IsString()
  @IsNullable()
  expiresAt!: string | null;
}

// --- the live-view WS server frames (Hub → client, JSON control plane) ------------
//
// Unknown keys are tolerated (the default strip policy) so a hub that adds a
// field never breaks an older console; unknown frame TYPES are ignored by the
// consumer's dispatch, so old and new clients coexist.

/** The viewport dimensions of an auth_ok frame (CSS pixels). */
export class BrowserLiveViewportDto extends Validator {
  @Min(1)
  @IsInt()
  width!: number;

  @Min(1)
  @IsInt()
  height!: number;
}

/** The auth_ok frame: the relay's role decision plus the current projections. */
export class BrowserLiveAuthOkFrameDto extends Validator {
  @IsIn(["auth_ok"])
  type!: string;

  @IsIn(["controller", "viewer"])
  role!: string;

  @ValidateNested()
  @Type(() => BrowserTakeoverProjectionDto)
  @IsNullable()
  takeover!: BrowserTakeoverProjectionDto | null;

  @ValidateNested()
  @Type(() => BrowserLiveViewportDto)
  @IsNullable()
  viewport!: BrowserLiveViewportDto | null;
}

/** The frame_suppressed control frame — zero pixel bytes, credit-consuming. */
export class BrowserLiveFrameSuppressedFrameDto extends Validator {
  @IsIn(["frame_suppressed"])
  type!: string;

  @Min(0)
  @IsInt()
  seq!: number;

  @IsIn(["sensitive", "unmaskable"])
  reason!: string;
}

/** The takeover_state frame pushed on every takeover transition. */
export class BrowserLiveTakeoverStateFrameDto extends Validator {
  @IsIn(["takeover_state"])
  type!: string;

  @ValidateNested()
  @Type(() => BrowserTakeoverProjectionDto)
  takeover!: BrowserTakeoverProjectionDto;
}

/** The error frame (structured refusals, e.g. shortcut_blocked). */
export class BrowserLiveErrorFrameDto extends Validator {
  @IsIn(["error"])
  type!: string;

  @IsString()
  code!: string;

  @IsString()
  message!: string;
}

// --- compile-time protocol contract checks (CR22-03) ---------------------------
//
// Every wire DTO above mirrors a @muzzle/protocol interface. These assertions
// make a field rename or type change in the protocol break `bun run typecheck`
// here instead of silently dropping every row at runtime (the CR17-02 gap):
// `Pick<Interface, keyof Dto>` requires each DTO field to exist on the
// interface (a rename fails the key correspondence) and to be assignable to
// the DTO's declared type (a type change fails the extends). The check runs
// interface→DTO, so a DTO that is MORE lenient than the interface — wider
// `string` fields narrowed at runtime by @IsIn, nullable tolerances for older
// gateways — still passes. Intentional pass-through fields the DTO omits
// (sudo, details, provenance, baseUrl, createdAt/updatedAt, refreshTtlMs,
// maxConcurrent, …) are simply not picked. The nested config DTOs declare
// readonly property types matching their descriptor interfaces, so the strict
// assignability form holds structurally through the DTO-class element types
// (SourceConfigFieldDescriptor is assignable to SourceConfigFieldDto, and
// SourceConfigDescriptor to SourceConfigDto) — a nested element-type drift
// fails the extends just like a leaf-field drift does.

type AssertContract<T extends true> = T;

/** Strict form: every DTO field exists on the interface with a compatible type. */
type WireDtoContract<Dto, Interface> =
  Exclude<keyof Dto, keyof Interface> extends never
    ? Pick<Interface, Extract<keyof Dto, keyof Interface>> extends Dto
      ? true
      : false
    : false;

type _SecretModesContract = AssertContract<WireDtoContract<SecretModesDto, SecretModes>>;
type _ExclaveRecordContract = AssertContract<WireDtoContract<ExclaveRecordDto, ExclaveRecord>>;
type _ExclaveSessionContract = AssertContract<WireDtoContract<ExclaveSessionDto, ExclaveSession>>;
type _OpLogEntryContract = AssertContract<WireDtoContract<OpLogEntryDto, OpLogEntry>>;
type _AdminOperationProjectionContract = AssertContract<
  WireDtoContract<AdminOperationProjectionDto, AdminOperationProjection>
>;
type _SecretRecordContract = AssertContract<WireDtoContract<SecretRecordDto, SecretRecord>>;
type _SourceFreshnessContract = AssertContract<
  WireDtoContract<SourceFreshnessDto, SourceRecord["freshness"]>
>;
type _SourceSummaryContract = AssertContract<WireDtoContract<SourceSummaryDto, SourceRecord>>;
type _SourceConfigFieldContract = AssertContract<
  WireDtoContract<SourceConfigFieldDto, SourceConfigFieldDescriptor>
>;
type _SourceConfigContract = AssertContract<
  WireDtoContract<SourceConfigDto, SourceConfigDescriptor>
>;
type _SourceKindDescriptorContract = AssertContract<
  WireDtoContract<SourceKindDescriptorDto, SourceKindDescriptor>
>;
type _BrowserTakeoverUpdatedPayloadContract = AssertContract<
  WireDtoContract<BrowserTakeoverUpdatedPayloadDto, BrowserTakeoverUpdatedPayload>
>;
