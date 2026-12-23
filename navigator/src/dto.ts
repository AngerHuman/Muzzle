import {
  Custom,
  IsArrayOf,
  IsBoolean,
  IsDefined,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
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
/** Navigation target: https origin (host[:port]) with optional path/query/fragment, no credentials, no whitespace. */
export const NAVIGATE_URL_RE = /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:[/?#][^\s]*)?$/;
/**
 * Aria snapshot ref, e.g. "e12". Refs inside a (cross-origin) iframe are
 * frame-qualified by Playwright ("f1e2" — frame 1, ref 2); the aria snapshot
 * of the body pierces iframe documents, so challenge widgets living in an
 * iframe (Cloudflare Turnstile) are addressable through the same ref flow.
 */
export const ARIA_REF_RE = /^(?:f[0-9]+)?e[0-9]+$/;
/** Per-session egress token: 256 bits, hex-encoded. */
export const EGRESS_TOKEN_RE = /^[0-9a-f]{64}$/;
/** Hub boot id: randomUUID() generated once per Hub process. */
export const HUB_BOOT_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export const ACT_ACTIONS = ["click", "fill", "type", "press"] as const;
export type ActAction = (typeof ACT_ACTIONS)[number];

export const SECRET_FIELDS = ["username", "password"] as const;
export type SecretField = (typeof SECRET_FIELDS)[number];

/** Allowlist entries: trimmed, non-empty, capped hostnames. */
const ALLOWLIST_SCOPE = {
  message: "allowlist must be an array of non-empty hostnames.",
  maxSize: 64,
  maxSizeMessage: "allowlist must contain at most 64 entries.",
  itemTrim: true,
  itemNonEmpty: true,
  itemMaxLength: 253,
  itemMaxLengthMessage: "allowlist entries must be at most 253 characters.",
};

/** Every allowed port must be an integer in 1..65535 (domain rule on the DTO). */
function portsInRange(value: unknown): boolean | string {
  if (!Array.isArray(value)) return true; // the array shape check owns this
  for (const port of value) {
    if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) {
      return "allowedPorts items must be integers in 1..65535";
    }
  }
  return true;
}

export class OpenSessionDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  @Matches(SESSION_ID_RE)
  @IsString()
  exclaveId: string;

  @Matches(EGRESS_TOKEN_RE)
  @IsString()
  token: string;

  @Min(0)
  @IsInt()
  grantExpiresAt: number;

  @Matches(HUB_BOOT_ID_RE)
  @IsString()
  hubBootId: string;

  @IsArrayOf("string", ALLOWLIST_SCOPE)
  allowlist: string[];

  @Custom(portsInRange)
  @IsArrayOf("number", {
    message: "allowedPorts must be an array of port numbers.",
    maxSize: 16,
    maxSizeMessage: "allowedPorts must contain at most 16 entries.",
  })
  allowedPorts: number[];

  @IsBoolean()
  @IsOptional()
  ignoreHTTPSErrors?: boolean;

  /**
   * Per-result size budget in bytes (Hub-derived from the ops frame cap
   * minus envelope headroom). Optional: absent means the absolute caps
   * apply (local development).
   */
  @Max(16 * 1024 * 1024)
  @Min(1)
  @IsInt()
  @IsOptional()
  maxResultBytes?: number;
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

  /**
   * REQUIRED for all four actions: every whitelisted action targets an aria
   * ref from a previous snapshot (the runtime act() in sessions.ts refuses a
   * missing ref for click/fill/type/press anyway — the DTO states that
   * contract up front instead of letting a ref-less body reach the runtime).
   * Decorator order is bottom-up: @IsDefined sits closest to the field so an
   * absent ref fails with the required-message before @IsString sees it.
   */
  @Matches(ARIA_REF_RE)
  @IsString()
  @IsDefined("ref is required for every act action (click/fill/type/press)")
  ref: string;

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
   * The host the Hub validated at fill time. REQUIRED: the navigator
   * re-checks the live page URL against this host immediately before filling
   * (TOCTOU protection). A fill request without expectedHost is rejected —
   * the Hub must always provide it.
   * Decorator order is TC39 bottom-up: @IsString (bottom) runs first, then
   * @Matches, then @MaxLength — a non-string never reaches the regex.
   */
  @MaxLength(255)
  @Matches(/^[a-z0-9.-]+$/, "expectedHost must be a lowercase hostname")
  @IsString()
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

/**
 * Hub startup stale-session revoke. The Hub calls this with the boot id
 * it just minted; the navigator closes every session registered under an
 * older boot id (their grants are invalid after a Hub restart).
 */
export class RevokeStaleDto extends Validator {
  @Matches(HUB_BOOT_ID_RE)
  @IsString()
  hubBootId: string;
}
