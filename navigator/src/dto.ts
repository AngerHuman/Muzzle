import {
  IsBoolean,
  IsIn,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  Validator,
} from "@muzzle/validator";

/**
 * Control-API request DTOs. Every structured body the navigator accepts is
 * validated here (AGENTS.md: no handwritten typeof/regex/length checks).
 *
 * Decorator order is TC39 bottom-up — the decorator closest to the field runs
 * first — so base decorators (@IsString, @IsOptional) sit BELOW the constraint
 * decorators (@Matches, @MaxLength, @IsIn, @IsBoolean) they must precede, and
 * @IsOptional() sits at the very bottom so an absent field stops the chain
 * before @IsString sees it.
 */

/** Session id shape; also the /sessions/:id path-segment shape. */
export const SESSION_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
/** Per-session proxy URL: http(s) origin only, no path, no whitespace. */
export const PROXY_URL_RE = /^https?:\/\/[^/\s]+$/;
/** Navigation target: https origin (host[:port]) with optional path/query/fragment, no credentials, no whitespace. */
export const NAVIGATE_URL_RE = /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:[/?#][^\s]*)?$/;
/** Aria snapshot ref, e.g. "e12". */
export const ARIA_REF_RE = /^e[0-9]+$/;

export const ACT_ACTIONS = ["click", "fill", "type", "press"] as const;
export type ActAction = (typeof ACT_ACTIONS)[number];

export const SECRET_FIELDS = ["username", "password"] as const;
export type SecretField = (typeof SECRET_FIELDS)[number];

export class OpenSessionDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  @Matches(PROXY_URL_RE)
  @IsString()
  proxyUrl: string;

  @IsBoolean()
  @IsOptional()
  ignoreHTTPSErrors?: boolean;
}

export class NavigateDto extends Validator {
  @Matches(NAVIGATE_URL_RE)
  @IsString()
  url: string;
}

export class ActDto extends Validator {
  @IsIn(ACT_ACTIONS)
  @IsString()
  action: ActAction;

  @Matches(ARIA_REF_RE)
  @IsString()
  @IsOptional()
  ref?: string;

  @MaxLength(4096)
  @IsString()
  @IsOptional()
  text?: string;

  @MaxLength(64)
  @IsString()
  @IsOptional()
  key?: string;
}

export class FillSecretDto extends Validator {
  @MaxLength(1024)
  @IsString()
  @IsOptional()
  username?: string;

  @MaxLength(1024)
  @IsString()
  @IsOptional()
  password?: string;

  @Matches(ARIA_REF_RE)
  @IsString()
  @IsOptional()
  ref?: string;

  @IsIn(SECRET_FIELDS)
  @IsString()
  @IsOptional()
  field?: SecretField;

  /**
   * The host the Hub validated at fill time. REQUIRED (P0-8): the navigator
   * re-checks the live page URL against this host immediately before filling
   * (TOCTOU protection). A fill request without expectedHost is rejected —
   * the Hub must always provide it.
   */
  @MaxLength(255)
  @IsString()
  @Matches(/^[a-z0-9.-]+$/, "expectedHost must be a lowercase hostname")
  expectedHost: string;
}

/** Path-segment DTO for /sessions/:id/* routes (structured input, not a body). */
export class SessionPathDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;
}

/**
 * Body-less POST routes still run their (empty object) body through a DTO, so
 * a non-object body is rejected with 422 like any other malformed input.
 */
export class SnapshotDto extends Validator {}

export class ScreenshotDto extends Validator {}

export class CloseDto extends Validator {}

export class KillDto extends Validator {}
