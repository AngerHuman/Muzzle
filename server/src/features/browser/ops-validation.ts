/**
 * Browser ops parameter DTOs (AGENTS.md: structured op input goes through
 * @muzzle/validator DTO classes, never handwritten checks).
 *
 * Extracted from ops.ts (ticket 8e4e5): the op handlers import these classes
 * and call Dto.validate(ctx.params); decorator order and error semantics are
 * unchanged from the original definitions. Field constraints that are shared
 * wire contracts (@muzzle/protocol/browser-dto field DTOs) are extended, not
 * re-declared, so the Hub, the exclave client tool and the navigator control
 * DTO cannot drift.
 */

import {
  BROWSER_LOCALE_MESSAGE,
  BROWSER_REF_RE,
  BROWSER_TIMEZONE_MESSAGE,
  BrowserActInputDto,
  BrowserNavigateFieldsDto,
  BrowserOpenProfileFieldsDto,
  BrowserReloadFieldsDto,
  BrowserRequestTakeoverFieldsDto,
  BrowserSnapshotFieldsDto,
  isValidIanaTimezone,
  LOCALE_BCP47_RE,
  MAX_LOCALE_LENGTH,
  MAX_TIMEZONE_LENGTH,
} from "@muzzle/protocol/browser-dto";
import { ID_SEGMENT_RE } from "@muzzle/protocol/wire-shapes";
import {
  Custom,
  IsBoolean,
  IsIn,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  STRICT_VALIDATE_OPTIONS,
  Transform,
  Validator,
} from "@muzzle/validator";
import { parseSecretKey } from "../secrets";

// Alnum-first (the shared @muzzle/protocol/wire-shapes ID_SEGMENT_RE — the
// navigator's SESSION_ID_RE and the exclave client import the same constant):
// a leading dot would make "."/".." valid ids. Minted session ids (bs_<uuid>)
// start alphanumeric.
export const SESSION_ID_RE = ID_SEGMENT_RE;
// The https URL shape itself is NOT re-declared here: NavigateParamsDto
// extends the shared @muzzle/protocol/browser-dto BrowserNavigateFieldsDto,
// which owns the url constraint (the shared wire-shapes NAVIGATE_URL_RE) so
// the Hub, the exclave client tool and the navigator control DTO cannot drift.

export class SessionParamsDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * `browser.snapshot` params (0.9.2): the SHARED browser_snapshot contract
 * (@muzzle/protocol/browser-dto BrowserSnapshotFieldsDto - optional `mode`
 * ("full" default / "compact" / "interactive") and optional `maxDepth`
 * 1..32) plus this surface's sessionId, so the Hub and the exclave client
 * tool cannot drift. `{}` (sessionId only) remains the backward-compatible
 * "full" capture.
 */
export class SnapshotParamsDto extends BrowserSnapshotFieldsDto {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;
}

/**
 * `browser.open` params (Phase 1): optional recordVideo opt-in and optional
 * persistent `profile` name. The profile field constraint is the SHARED
 * contract (@muzzle/protocol/browser-dto BrowserOpenProfileFieldsDto) this
 * class extends, so the Hub and the exclave client tool cannot drift. Absent
 * fields keep the existing browser_open({}) behavior unchanged.
 *
 * 0.9.18: optional `egressLocale` / `egressTimezone` — the exclave's resolved
 * egress identity, attached by the exclave client when building the opParams
 * (NOT agent-settable: the shared agent-facing base class and the pinned MCP
 * tool schema deliberately do NOT carry these fields). Declared Hub-locally
 * because this DTO is STRICT — an undeclared field would answer bad_request.
 * Validated with the shared @muzzle/protocol BCP-47 / IANA helpers so a
 * malformed value is rejected HERE as bad_request, never surfacing later as
 * a navigator launch_failed.
 */
export class OpenParamsDto extends BrowserOpenProfileFieldsDto {
  @IsBoolean()
  @IsOptional()
  recordVideo?: boolean;

  @Matches(LOCALE_BCP47_RE, BROWSER_LOCALE_MESSAGE)
  @MaxLength(MAX_LOCALE_LENGTH, BROWSER_LOCALE_MESSAGE)
  @IsString(BROWSER_LOCALE_MESSAGE)
  @IsOptional()
  egressLocale?: string;

  @Custom(isValidIanaTimezone, BROWSER_TIMEZONE_MESSAGE)
  @MaxLength(MAX_TIMEZONE_LENGTH, BROWSER_TIMEZONE_MESSAGE)
  @IsString(BROWSER_TIMEZONE_MESSAGE)
  @IsOptional()
  egressTimezone?: string;
}

/** `browser.profiles.list` params: none (strict empty object). */
export class ProfilesListParamsDto extends Validator {
  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * `browser.navigate` params: the SHARED browser_navigate contract
 * (@muzzle/protocol/browser-dto BrowserNavigateFieldsDto — the https URL
 * shape plus the SpeedUp Phase 2 options: optional waitUntil ("load"
 * default / "domcontentloaded" opt-in) and opt-in includeSnapshot) plus this
 * surface's sessionId, so the Hub and the exclave client tool cannot drift.
 */
export class NavigateParamsDto extends BrowserNavigateFieldsDto {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;
}

/**
 * `browser.reload` params (0.9.19): the SHARED browser_reload contract
 * (@muzzle/protocol/browser-dto BrowserReloadFieldsDto — the SpeedUp Phase 2
 * navigation options WITHOUT the target url: optional waitUntil, opt-in
 * includeSnapshot, the 0.9.2 snapshotMode companion rule and the 0.9.3
 * opt-in includeScreenshot) plus this surface's sessionId, so the Hub and
 * the exclave client tool cannot drift. STRICT like the shared base: a
 * `url` key (or any other unknown key) answers bad_request — reload targets
 * the session's CURRENT page, never an agent-supplied URL.
 */
export class ReloadParamsDto extends BrowserReloadFieldsDto {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;
}

/**
 * `browser.act` params: the SHARED browser_act contract
 * (@muzzle/protocol/browser-dto BrowserActInputDto — action whitelist, ref
 * shape, coordinate caps, text/key caps, the companion rule, the
 * single-or-batch mode rule for actions[] and the opt-in includeSnapshot)
 * plus this surface's sessionId. The companion and mode rules run inside the
 * shared DTO, so a missing/conflicting companion or a mixed single+batch
 * body answers bad_request here instead of reaching the navigator (which
 * enforces the same contract on its control DTO).
 */
export class ActParamsDto extends BrowserActInputDto {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;
}

export class FillSecretParamsDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  @IsString()
  @Transform(parseSecretKey)
  secretKey: string;

  @Matches(BROWSER_REF_RE)
  @IsString()
  @IsOptional()
  ref?: string;

  @IsIn(["username", "password"])
  @IsString()
  @IsOptional()
  field?: "username" | "password";

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * `browser.request_takeover` params (HITP Phase 1 PR 3): the SHARED
 * browser.request_takeover contract (@muzzle/protocol/browser-dto
 * BrowserRequestTakeoverFieldsDto — the optional trimmed `reason`, at most
 * 240 chars, no control characters) plus this surface's sessionId, so the
 * Hub and the exclave client tool cannot drift. STRICT options: unknown keys
 * are rejected, not stripped.
 */
export class RequestTakeoverParamsDto extends BrowserRequestTakeoverFieldsDto {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;
}
