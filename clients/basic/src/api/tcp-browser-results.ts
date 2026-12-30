import {
  BROWSER_ACT_ACTIONS,
  BROWSER_CHALLENGE_KINDS,
  BROWSER_PROFILE_NAME_RE,
  BROWSER_PROFILE_STATUSES,
  type BrowserChallengeKind,
  type BrowserProfileStatus,
} from "@muzzle/protocol/browser-dto";
import {
  DownloadArtifactDescriptorDto,
  EgressGrantDto,
  MediaArtifactDescriptorDto,
} from "@muzzle/protocol/egress-dto";
import type {
  DownloadArtifactDescriptor,
  EgressGrant,
  MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import { isRecord } from "@muzzle/protocol/guards";
import { isWaitingHumanResult } from "@muzzle/protocol/secrets";
import { ID_SEGMENT_RE } from "@muzzle/protocol/wire-shapes";
import {
  IsArrayOf,
  IsBoolean,
  IsIn,
  IsInt,
  IsNullable,
  IsOptional,
  IsString,
  Matches,
  Max,
  Min,
  Type,
  ValidateNested,
  type ValidationIssue,
  Validator,
} from "@muzzle/validator";
import type {
  BrowserActActionStatus,
  BrowserAction,
  BrowserActResult,
  BrowserChallengeState,
  BrowserCloseResult,
  BrowserFillSecretResult,
  BrowserFillStatus,
  BrowserInlineScreenshot,
  BrowserNavigateResult,
  BrowserProfileSummary,
  BrowserProfilesListResult,
  BrowserScreenshotOmittedReason,
  BrowserSnapshotResult,
  InjectResult,
} from ".";

/**
 * The typed result parsers of the exclave TCP client — every browser op
 * RESULT (and the `secrets.inject` answer) validated at the trust boundary.
 *
 * The browser.open GRANT and every browser op RESULT are structured input, so
 * they are validated with @muzzle/validator DTOs (AGENTS.md) — not handwritten
 * typeof/Array.isArray checks. The result DTOs use the DEFAULT options
 * (unknown keys stripped, not rejected): a newer Hub may add fields an older
 * client does not know, and tolerating them is the version-skew contract.
 * Optional fields stay optional for the same reason. The media artifact
 * descriptor keeps its own STRICT DTO (shared, @muzzle/protocol/egress-dto) —
 * a malformed descriptor fails the call closed. The egress GRANT keeps the
 * shared STRICT @muzzle/protocol/egress-dto EgressGrantDto (SSOT F04) — the
 * one grant parser every boundary uses; unknown keys inside the grant are
 * rejected (version-skew tolerance lives at the outer result level only).
 */

/**
 * Validates the `secrets.inject` answer against what was asked: every requested
 * field must come back as a string, nothing else may ride along, and the Hub's
 * `sensitiveFields` list must be present — a Hub that omits the metadata is a
 * malformed answer, never a silent "redact nothing" (or "redact everything").
 */
export function readInjectResult(
  result: Record<string, unknown>,
  env: Record<string, string>,
): InjectResult {
  const malformed = new Error("muzzle: secrets.inject returned a malformed result");
  const values = result.values;
  if (!isRecord(values)) throw malformed;
  // Null prototype: a field name like `__proto__` must never shape this object.
  const picked: Record<string, string> = Object.create(null);
  for (const field of new Set(Object.values(env))) {
    const value = values[field];
    if (typeof value !== "string") throw malformed;
    picked[field] = value;
  }
  // No unexpected extra values ride along.
  for (const key of Object.keys(values)) {
    if (!Object.hasOwn(picked, key)) throw malformed;
  }
  const sensitiveFields = result.sensitiveFields;
  if (!Array.isArray(sensitiveFields) || !sensitiveFields.every((f) => typeof f === "string")) {
    throw malformed;
  }
  return { values: picked, sensitiveFields: [...new Set<string>(sensitiveFields)] };
}

/** Session id shape of the outer open result — the shared ID_SEGMENT_RE. */
const GRANT_ID_RE = ID_SEGMENT_RE;

/**
 * The outer `browser.open` result: the sessionId plus the nested egress
 * grant. The grant rides only inside this internal result — never in MCP
 * tool results, audit rows or logs. `profile`/`profileStatus` (persistent
 * sessions, Phase 1) are optional for version skew: an older Hub answers
 * {sessionId, grant} only. The nested grant is the SHARED
 * @muzzle/protocol/egress-dto EgressGrantDto with unknown keys REJECTED —
 * identical accept/reject to calling EgressGrantDto.validate directly (the
 * e2e agent's grant-file parser), so the production client and the e2e
 * agent cannot drift (F04/F27 contract).
 */
class BrowserOpenResultDto extends Validator {
  @Matches(GRANT_ID_RE)
  @IsString()
  sessionId: string;

  @ValidateNested({ unknownKeys: "reject" })
  @Type(() => EgressGrantDto)
  grant: EgressGrant;

  @Matches(BROWSER_PROFILE_NAME_RE)
  @IsString()
  @IsOptional()
  profile?: string;

  @IsIn(BROWSER_PROFILE_STATUSES)
  @IsOptional()
  profileStatus?: BrowserProfileStatus;
}

/**
 * Map a failed result-DTO validation to the existing error wording: a bad
 * nested challenge / recording / artifact descriptor keeps its specific
 * message, everything else is the op's generic "malformed result".
 */
function malformedBrowserResult(op: string, issues: readonly ValidationIssue[]): Error {
  const path = issues[0]?.path ?? "";
  if (path === "challenge" || path.startsWith("challenge.")) {
    return new Error("muzzle: browser op returned a malformed challenge state");
  }
  if (path === "recording" || path.startsWith("recording.")) {
    return new Error(`muzzle: browser.${op} returned a malformed recording descriptor`);
  }
  if (path === "artifact" || path.startsWith("artifact.")) {
    return new Error(`muzzle: browser.${op} returned a malformed artifact descriptor`);
  }
  if (path === "download" || path.startsWith("download.")) {
    return new Error(`muzzle: browser.${op} returned a malformed download descriptor`);
  }
  if (path === "downloads" || path.startsWith("downloads")) {
    return new Error("muzzle: browser.downloads returned a malformed download descriptor");
  }
  return new Error(`muzzle: browser.${op} returned a malformed result`);
}

export function readBrowserOpenResult(
  result: Record<string, unknown>,
  configuredExclaveId: string,
): {
  sessionId: string;
  grant: EgressGrant;
  profile?: string;
  profileStatus?: BrowserProfileStatus;
} {
  const malformed = new Error("muzzle: browser.open returned a malformed result");
  const parsed = BrowserOpenResultDto.validate(result);
  if (!parsed.ok) throw malformed;
  const { sessionId, grant, profile, profileStatus } = parsed.value;
  // The grant must bind the session the outer result names — a mismatched
  // grant is a malformed answer, never a session to dial.
  if (grant.sessionId !== sessionId) throw malformed;
  // Exclave binding (F04): when the client config names an exclave id, the
  // grant must be minted for THAT exclave — a grant bound to a different
  // exclave fails the open closed. An EMPTY configured id keeps the
  // certificate-only compatibility rule: deployments that never set
  // MUZZLE_EMBED_EXCLAVE_ID/EXCLAVE_ID authenticate by mTLS client
  // certificate alone, so the exclave-id binding check is skipped. The
  // sessionId binding above is ALWAYS enforced, and the navigator ingress
  // re-checks the exclave id on every phase-1 READY (defense in depth).
  if (configuredExclaveId !== "" && grant.exclaveId !== configuredExclaveId) throw malformed;
  // Rebuild the grant field-by-field: nothing beyond the validated shape
  // rides into the EgressManager.
  return {
    sessionId,
    grant: {
      sessionId: grant.sessionId,
      exclaveId: grant.exclaveId,
      token: grant.token,
      grantExpiresAt: grant.grantExpiresAt,
      hubBootId: grant.hubBootId,
      ingressHost: grant.ingressHost,
      ingressPort: grant.ingressPort,
      ingressSpkiPins: [...grant.ingressSpkiPins],
      allowedPorts: [...grant.allowedPorts],
    },
    ...(profile !== undefined ? { profile } : {}),
    ...(profileStatus !== undefined ? { profileStatus } : {}),
  };
}

/**
 * Challenge/interstitial state nested in the navigate/snapshot/fill results.
 * `kind` is REQUIRED but nullable: `detected: true, kind: null` means
 * UNVERIFIABLE (the scan could not run) — fail-closed, never a false "clean";
 * an absent kind is malformed. Unknown extra keys are tolerated (version
 * skew): the default strip options apply.
 */
class BrowserChallengeStateDto extends Validator {
  @IsBoolean()
  detected: boolean;

  @IsIn(BROWSER_CHALLENGE_KINDS)
  @IsNullable()
  kind: BrowserChallengeKind | null;
}

/**
 * 0.9.3: the nested inline screenshot payload of a navigate/act result.
 * Optional for version skew — an older Hub never sends it; when present it
 * must be well-formed.
 */
class BrowserInlineScreenshotDto extends Validator {
  @IsString()
  imageBase64: string;

  @IsIn(["image/jpeg"])
  @IsString()
  mimeType: "image/jpeg";

  @Min(0)
  @IsInt()
  bytes: number;
}

/** The 0.9.3 screenshotOmitted reason vocabulary (shared wire shape). */
const BROWSER_SCREENSHOT_OMITTED_REASONS = [
  "too_large",
  "sensitive_page",
  "screenshot_blocked_sensitive",
  "screenshot_unmaskable",
  "screenshot_timeout",
  "screenshot_failed",
] as const;

class BrowserNavigateResultDto extends Validator {
  @IsString()
  url: string;

  @IsString()
  title: string;

  // Optional for version skew: an older Hub does not send the field.
  @ValidateNested()
  @Type(() => BrowserChallengeStateDto)
  @IsOptional()
  challenge?: BrowserChallengeState;

  // Optional HTTP status of the main-frame response (404/500 pages, etc.).
  @Max(599)
  @Min(100)
  @IsInt()
  @IsOptional()
  httpStatus?: number;

  // SpeedUp Phase 2 (includeSnapshot opt-in): optional for version skew.
  @IsString()
  @IsOptional()
  snapshot?: string;

  @IsString()
  @IsOptional()
  snapshotOmitted?: string;

  // 0.9.3 inline screenshot: optional for version skew.
  @ValidateNested()
  @Type(() => BrowserInlineScreenshotDto)
  @IsOptional()
  screenshot?: BrowserInlineScreenshot;

  @IsIn(BROWSER_SCREENSHOT_OMITTED_REASONS)
  @IsString()
  @IsOptional()
  screenshotOmitted?: BrowserScreenshotOmittedReason;

  @IsBoolean()
  @IsOptional()
  screenshotUnchanged?: boolean;
  // Navigator file download support: optional metadata-only download
  // descriptor. Optional for version skew (an older Hub never sends it);
  // when present it keeps the shared STRICT descriptor DTO — a malformed
  // descriptor fails the call closed.
  @ValidateNested({ unknownKeys: "reject" })
  @Type(() => DownloadArtifactDescriptorDto)
  @IsOptional()
  download?: DownloadArtifactDescriptor;
}

export function readBrowserNavigateResult(result: Record<string, unknown>): BrowserNavigateResult {
  const parsed = BrowserNavigateResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("navigate", parsed.issues);
  return navigateShapeResult(parsed.value);
}

/**
 * Map a validated navigate-shape result (navigate AND 0.9.19 reload share
 * the BrowserNavigateResultDto shape) field-by-field into the public result
 * — nothing beyond the validated shape rides into the MCP tool result.
 */
function navigateShapeResult(value: {
  url: string;
  title: string;
  challenge?: BrowserChallengeState;
  httpStatus?: number;
  snapshot?: string;
  snapshotOmitted?: string;
  screenshot?: BrowserInlineScreenshot;
  screenshotOmitted?: BrowserScreenshotOmittedReason;
  screenshotUnchanged?: boolean;
  download?: DownloadArtifactDescriptor;
}): BrowserNavigateResult {
  const {
    url,
    title,
    challenge,
    httpStatus,
    snapshot,
    snapshotOmitted,
    screenshot,
    screenshotOmitted,
    screenshotUnchanged,
    download,
  } = value;
  return {
    url,
    title,
    ...(challenge !== undefined ? { challenge } : {}),
    ...(httpStatus !== undefined ? { httpStatus } : {}),
    ...(snapshot !== undefined ? { snapshot } : {}),
    ...(snapshotOmitted !== undefined ? { snapshotOmitted } : {}),
    ...(screenshot !== undefined ? { screenshot } : {}),
    ...(screenshotOmitted !== undefined ? { screenshotOmitted } : {}),
    ...(screenshotUnchanged === true ? { screenshotUnchanged: true } : {}),
    ...(download !== undefined ? { download } : {}),
  };
}

/**
 * 0.9.19 `browser.reload` result reader: the reload answer carries the SAME
 * shape as the navigate answer (url/title/httpStatus/challenge/snapshot/
 * screenshot/download + the omission markers), so it reuses
 * BrowserNavigateResultDto — only the op wording in the malformed-result
 * error differs ("browser.reload", not "browser.navigate").
 */
export function readBrowserReloadResult(result: Record<string, unknown>): BrowserNavigateResult {
  const parsed = BrowserNavigateResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("reload", parsed.issues);
  return navigateShapeResult(parsed.value);
}

class BrowserSnapshotResultDto extends Validator {
  @IsString()
  snapshot: string;

  // Optional for version skew: an older Hub does not send the field.
  @ValidateNested()
  @Type(() => BrowserChallengeStateDto)
  @IsOptional()
  challenge?: BrowserChallengeState;
}

export function readBrowserSnapshotResult(result: Record<string, unknown>): BrowserSnapshotResult {
  const parsed = BrowserSnapshotResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("snapshot", parsed.issues);
  const { snapshot, challenge } = parsed.value;
  return {
    snapshot,
    ...(challenge !== undefined ? { challenge } : {}),
  };
}

/** One executed item of a batched act result (SpeedUp Phase 2). */
class BrowserActActionStatusDto extends Validator {
  // The shared action whitelist (0.9.19 adds "drag") — one author, so the
  // result parser cannot drift from the input contract.
  @IsIn(BROWSER_ACT_ACTIONS)
  @IsString()
  action: BrowserAction;

  @IsBoolean()
  ok: boolean;

  @IsString()
  @IsOptional()
  code?: string;

  @IsString()
  @IsOptional()
  message?: string;
}

class BrowserActResultDto extends Validator {
  @IsBoolean()
  ok: boolean;

  // Post-action state is optional for version skew (older Hubs answer
  // {ok} only); when present it must be well-formed.
  @IsString()
  @IsOptional()
  url?: string;

  // string|null when present — a page can have no title.
  @IsString()
  @IsNullable()
  @IsOptional()
  title?: string | null;

  @IsBoolean()
  @IsOptional()
  urlChanged?: boolean;

  // SpeedUp Phase 2 batch mode: optional for version skew (single-action
  // answers never carry these); when present they must be well-formed.
  @IsArrayOf(() => BrowserActActionStatusDto)
  @IsOptional()
  actions?: BrowserActActionStatus[];

  @IsIn(["error", "dialog", "popup"])
  @IsString()
  @IsOptional()
  stoppedReason?: "error" | "dialog" | "popup";

  @IsString()
  @IsOptional()
  snapshot?: string;

  @IsString()
  @IsOptional()
  snapshotOmitted?: string;

  // 0.9.3 inline screenshot: optional for version skew.
  @ValidateNested()
  @Type(() => BrowserInlineScreenshotDto)
  @IsOptional()
  screenshot?: BrowserInlineScreenshot;

  @IsIn(BROWSER_SCREENSHOT_OMITTED_REASONS)
  @IsString()
  @IsOptional()
  screenshotOmitted?: BrowserScreenshotOmittedReason;

  @IsBoolean()
  @IsOptional()
  screenshotUnchanged?: boolean;
  // Navigator file download support: optional metadata-only download
  // descriptor (same contract as the navigate result).
  @ValidateNested({ unknownKeys: "reject" })
  @Type(() => DownloadArtifactDescriptorDto)
  @IsOptional()
  download?: DownloadArtifactDescriptor;
}

export function readBrowserActResult(result: Record<string, unknown>): BrowserActResult {
  const parsed = BrowserActResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("act", parsed.issues);
  const {
    ok,
    url,
    title,
    urlChanged,
    actions,
    stoppedReason,
    snapshot,
    snapshotOmitted,
    screenshot,
    screenshotOmitted,
    screenshotUnchanged,
    download,
  } = parsed.value;
  const out: BrowserActResult = { ok };
  if (url !== undefined) out.url = url;
  if (title !== undefined) out.title = title;
  if (urlChanged !== undefined) out.urlChanged = urlChanged;
  if (actions !== undefined) out.actions = actions;
  if (stoppedReason !== undefined) out.stoppedReason = stoppedReason;
  if (snapshot !== undefined) out.snapshot = snapshot;
  if (snapshotOmitted !== undefined) out.snapshotOmitted = snapshotOmitted;
  if (screenshot !== undefined) out.screenshot = screenshot;
  if (screenshotOmitted !== undefined) out.screenshotOmitted = screenshotOmitted;
  if (screenshotUnchanged === true) out.screenshotUnchanged = true;
  if (download !== undefined) out.download = download;
  return out;
}

/**
 * The `browser.downloads` answer: `{ downloads: [...] }`, chronological
 * oldest first. The outer shape keeps the DEFAULT tolerant options (version
 * skew); every descriptor item keeps the shared STRICT download-descriptor
 * DTO — a malformed item fails the call closed.
 */
class BrowserDownloadsResultDto extends Validator {
  @IsArrayOf(() => DownloadArtifactDescriptorDto, { unknownKeys: "reject" })
  downloads: DownloadArtifactDescriptor[];
}

export function readBrowserDownloadsResult(
  result: Record<string, unknown>,
): DownloadArtifactDescriptor[] {
  const parsed = BrowserDownloadsResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("downloads", parsed.issues);
  return parsed.value.downloads;
}

class BrowserFillSecretResultDto extends Validator {
  @IsArrayOf("string")
  filled: string[];

  // Status/challenge are optional for version skew (older Hubs answer
  // {filled} only); when present they must be well-formed.
  @IsIn(["filled", "no_form", "challenge"])
  @IsOptional()
  status?: BrowserFillStatus;

  @ValidateNested()
  @Type(() => BrowserChallengeStateDto)
  @IsOptional()
  challenge?: BrowserChallengeState;
}

export function readBrowserFillSecretResult(
  result: Record<string, unknown>,
): BrowserFillSecretResult {
  // 0.10.0 PR 3: the approval-gated branch — the Hub created a
  // secret.browser operation; the fill executes at operations.claim. The
  // branch carries metadata only, never a value.
  if (isWaitingHumanResult(result)) {
    if (typeof result.expiresAt !== "string" || typeof result.summary !== "string") {
      throw new Error("muzzle: browser.fill_secret returned a malformed result");
    }
    return {
      status: "waiting_human",
      operationId: result.operationId,
      expiresAt: result.expiresAt,
      summary: result.summary,
    };
  }
  const parsed = BrowserFillSecretResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("fill_secret", parsed.issues);
  const { filled, status, challenge } = parsed.value;
  // The sync branch, built as its own object so the union member's optional
  // fields stay assignable.
  const out: {
    filled: string[];
    status?: BrowserFillStatus;
    challenge?: BrowserChallengeState;
  } = { filled: [...new Set<string>(filled)] };
  if (status !== undefined) out.status = status;
  if (challenge !== undefined) out.challenge = challenge;
  return out;
}

interface ParsedScreenshotResult {
  imageBase64: string;
  mimeType: string;
  artifact?: MediaArtifactDescriptor;
}

/** The legacy inline screenshot answer (Hubs without the direct-media capability). */
class BrowserScreenshotInlineDto extends Validator {
  @IsString()
  imageBase64: string;

  @IsString()
  mimeType: string;
}

/**
 * The browser.screenshot answer is a two-shape union: the legacy inline
 * `{imageBase64, mimeType}` for Hubs/clients without the direct-media
 * capability, or an `{artifact: descriptor}` the client fetches over the
 * direct :9444 path. Both arms are DTO-validated; only the union
 * discrimination is handwritten. The descriptor keeps the shared STRICT DTO.
 */
export function readBrowserScreenshotResult(
  result: Record<string, unknown>,
): ParsedScreenshotResult {
  // Union discrimination: a record `artifact` key selects the descriptor
  // answer; anything else falls back to the legacy inline shape.
  if (isRecord(result.artifact)) {
    const parsed = MediaArtifactDescriptorDto.validate(result.artifact);
    if (!parsed.ok) {
      throw new Error("muzzle: browser.screenshot returned a malformed artifact descriptor");
    }
    return {
      imageBase64: "",
      mimeType: "",
      artifact: parsed.value,
    };
  }
  const parsed = BrowserScreenshotInlineDto.validate(result);
  if (!parsed.ok) {
    throw new Error("muzzle: browser.screenshot returned a malformed result");
  }
  return { imageBase64: parsed.value.imageBase64, mimeType: parsed.value.mimeType };
}

class BrowserCloseResultDto extends Validator {
  @IsBoolean()
  ok: boolean;

  /**
   * Phase 1: an optional recording descriptor (metadata only) rides the
   * close answer when the session had recordVideo enabled. The nested
   * descriptor keeps its STRICT unknown-key policy (a malformed descriptor
   * fails closed), unlike the tolerant outer result shape.
   */
  @ValidateNested({ unknownKeys: "reject" })
  @Type(() => MediaArtifactDescriptorDto)
  @IsOptional()
  recording?: MediaArtifactDescriptor;

  /**
   * Phase 1 persistent profiles: true when the closed session was bound to
   * a named profile and its state was saved. Optional for version skew.
   */
  @IsBoolean()
  @IsOptional()
  profileSaved?: boolean;
}

export function readBrowserCloseResult(result: Record<string, unknown>): BrowserCloseResult {
  const parsed = BrowserCloseResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("close", parsed.issues);
  const { ok, recording, profileSaved } = parsed.value;
  return {
    ok,
    ...(recording !== undefined ? { recording } : {}),
    ...(profileSaved !== undefined ? { profileSaved } : {}),
  };
}

/**
 * One saved profile inside the `browser.profiles.list` answer. The name
 * keeps the shared profile-name shape; the timestamps are epoch ms numbers.
 * Tolerant default options: a newer Hub may add fields per summary.
 */
class BrowserProfileSummaryDto extends Validator {
  @Matches(BROWSER_PROFILE_NAME_RE)
  @IsString()
  name: string;

  @Min(0)
  @IsInt()
  lastUsedAt: number;

  @Min(0)
  @IsInt()
  expiresAt: number;

  @IsBoolean()
  inUse: boolean;
}

/** The `browser.profiles.list` answer: `{ profiles: [...] }`. */
class BrowserProfilesListResultDto extends Validator {
  @IsArrayOf(() => BrowserProfileSummaryDto)
  profiles: BrowserProfileSummary[];
}

export function readBrowserProfilesListResult(
  result: Record<string, unknown>,
): BrowserProfilesListResult {
  const parsed = BrowserProfilesListResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("profiles.list", parsed.issues);
  // Rebuild each summary field-by-field: nothing beyond the validated shape
  // rides into the MCP tool result.
  return {
    profiles: parsed.value.profiles.map((profile) => ({
      name: profile.name,
      lastUsedAt: profile.lastUsedAt,
      expiresAt: profile.expiresAt,
      inUse: profile.inUse,
    })),
  };
}

/** The `browser.profile.delete` answer: `{ ok: true }`. */
class BrowserProfileDeleteResultDto extends Validator {
  @IsBoolean()
  ok: boolean;
}

export function readBrowserProfileDeleteResult(result: Record<string, unknown>): { ok: boolean } {
  const parsed = BrowserProfileDeleteResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("profile.delete", parsed.issues);
  return { ok: parsed.value.ok };
}
