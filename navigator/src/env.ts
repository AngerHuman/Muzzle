/**
 * Navigator environment parsing (AGENTS.md: structured env input goes through
 * @muzzle/validator DTOs, never handwritten Number()/typeof/.trim() checks).
 *
 * Kept separate from main.ts so the parsing rules are unit-testable (main.ts
 * is a top-level script that exits the process) — the same reason
 * env-knobs.ts exists.
 *
 * Decorator order is TC39 bottom-up: the decorator closest to the field runs
 * first, so base/transform decorators (@IsString, @Trim, @IsBlankAsAbsent,
 * @IsOptional, @CoerceNumber) sit BELOW the constraint decorators
 * (@Max/@Min/@IsInt/@MaxLength) they must precede. In particular
 * @IsBlankAsAbsent runs before @CoerceNumber, or "" would coerce to 0.
 */
import {
  CoerceNumber,
  IsBlankAsAbsent,
  IsInt,
  IsNotEmpty,
  IsOptional,
  IsString,
  Max,
  MaxLength,
  Min,
  Trim,
  Validator,
} from "@muzzle/validator";

/**
 * Port env (NAVIGATOR_PORT, NAVIGATOR_EGRESS_INGRESS_PORT). Run order:
 * @IsString -> @Trim -> @IsBlankAsAbsent -> @CoerceNumber -> @IsInt ->
 * @Min/@Max, so a blank port reads as absent and takes the caller's fallback
 * instead of coercing to 0.
 */
class PortEnvDto extends Validator {
  @Max(65535)
  @Min(1)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

/** NAVIGATOR_CONTROL_TOKEN: required, non-empty bearer token. */
class ControlTokenEnvDto extends Validator {
  @IsNotEmpty()
  @IsString()
  value: string;
}

/**
 * Optional path env (TLS key/cert paths, browser executable/home, egress
 * ingress host): absent, blank or whitespace-only reads as undefined; a
 * present value is trimmed. Run order: @IsOptional -> @IsString -> @Trim ->
 * @IsBlankAsAbsent.
 */
class OptionalPathEnvDto extends Validator {
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  @IsOptional()
  value?: string;
}

/**
 * Control API bind address (NAVIGATOR_CONTROL_HOST): absent, blank or
 * whitespace-only reads as undefined (the caller falls back to loopback); a
 * present value is trimmed and length-capped. Bun.serve fails closed at
 * startup when the address cannot be bound. Run order: @IsOptional ->
 * @IsString -> @Trim -> @IsBlankAsAbsent -> @MaxLength.
 */
class ControlHostEnvDto extends Validator {
  @MaxLength(255)
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  @IsOptional()
  value?: string;
}

/** Port env with a fallback: absent/blank/junk/out-of-range reads as the fallback. */
export function envPort(raw: string | undefined, fallback: number): number {
  const result = PortEnvDto.validate({ value: raw });
  return result.ok && result.value.value !== undefined ? result.value.value : fallback;
}

/** Control token env: null when absent/empty (the caller exits fail-closed). */
export function envControlToken(raw: string | undefined): string | null {
  const result = ControlTokenEnvDto.validate({ value: raw });
  return result.ok ? result.value.value : null;
}

/**
 * Optional path env: undefined when absent/blank/whitespace-only/invalid,
 * otherwise the trimmed value. No handwritten re-checks — the DTO's validated
 * value is used as-is.
 */
export function envOptionalPath(raw: string | undefined): string | undefined {
  const result = OptionalPathEnvDto.validate({ value: raw });
  return result.ok ? result.value.value : undefined;
}

/** Control bind host; loopback default so an unconfigured bind stays local. */
export function envControlHost(raw: string | undefined): string {
  const result = ControlHostEnvDto.validate({ value: raw });
  return result.ok && result.value.value !== undefined ? result.value.value : "127.0.0.1";
}

/**
 * Upper bound for a quota/TTL env value (bytes, inodes, seconds): 1e12.
 * Absurdly large for any real deployment; the cap exists so a junk or
 * malicious value cannot silently disable a quota via overflow-style
 * inputs. Run order (bottom-up): @IsString -> @Trim -> @IsBlankAsAbsent ->
 * @CoerceNumber -> @IsInt -> @Min/@Max, so blank reads as absent (caller
 * fallback) instead of coercing to 0 — 0 is the explicit "disabled" value
 * and must never be produced by accident.
 */
class QuotaEnvDto extends Validator {
  @Max(1_000_000_000_000)
  @Min(0)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

/**
 * 0.10.9 (T31) quota/TTL env (NAVIGATOR_PROFILE_QUOTA_BYTES,
 * NAVIGATOR_PROFILE_QUOTA_INODES, NAVIGATOR_PROFILES_QUOTA_BYTES,
 * NAVIGATOR_PROFILES_QUOTA_INODES, NAVIGATOR_PROFILE_STAGING_TTL_SECONDS):
 * absent, blank, junk or out-of-range reads as the caller's fallback (the
 * ProfileStore default) — a malformed value never disables a quota; an
 * explicit "0" is the documented opt-out and passes through as 0.
 */
export function envQuota(raw: string | undefined, fallback: number): number {
  const result = QuotaEnvDto.validate({ value: raw });
  return result.ok && result.value.value !== undefined ? result.value.value : fallback;
}
