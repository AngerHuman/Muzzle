/**
 * The shared environment-variable contracts (0.10.12 DRY-06 / SSOT-14): ONE
 * set of `@muzzle/validator` DTOs and pure parsers for the env shapes every
 * runtime redeclared — the strict boolean security opt-in, the "0"/"1" flag,
 * the TCP port and NODE_ENV. The Hub (server), the navigator and the exclave
 * client (clients/basic) all read these from `@muzzle/protocol/env`, so the
 * same variable can never parse differently in two processes.
 *
 * Runtime-pure (no node:/bun: imports). The parsers never warn themselves:
 * they return the raw junk text so each caller keeps its own warning text,
 * variable name and fallback.
 *
 * Decorator order is TC39 bottom-up (the decorator closest to the field runs
 * first): base/transform decorators sit BELOW the constraints they precede.
 */

import {
  CoerceNumber,
  IsBlankAsAbsent,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Max,
  Min,
  Transform,
  Trim,
  Validator,
} from "@muzzle/validator";
import { MAX_PORT } from "./vocabulary";

// --- strict boolean (security opt-ins: MUZZLE_ENROLL_ALLOW_HTTP, ...) ---------

/**
 * Strict boolean env DTO: only the explicit keywords parse — blank reads as
 * absent, anything else is junk the caller warns about and fails closed on.
 * Unlike a truthy-set parse, a security opt-in must not let a typo or a
 * stray value read as enabled.
 */
export class StrictBooleanEnvDto extends Validator {
  @IsIn(["1", "true", "yes", "0", "false", "no"], "expected a boolean (1/0, true/false, yes/no)")
  @Transform((value: never) =>
    typeof value === "string" ? (value as string).toLowerCase() : value,
  )
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  @IsOptional()
  value?: string;
}

const STRICT_BOOLEAN_TRUTHY = new Set(["1", "true", "yes"]);

export interface StrictBooleanEnvResult {
  /**
   * The parsed value. The explicit truthy keywords (`1`/`true`/`yes`, any
   * case, trimmed) enable; absent, blank, an explicit falsy keyword and junk
   * all read false — fail-closed by construction.
   */
  value: boolean;
  /**
   * The raw text when it was present, non-blank and NOT a valid keyword —
   * the caller warns loudly naming the variable and this value. `null` when
   * the input was absent, blank or a valid keyword.
   */
  junk: string | null;
}

/**
 * Parses one strict-boolean env value. Hub and exclave agree on every input
 * because both delegate here; the caller maps `junk` to its own warning.
 */
export function parseStrictBooleanEnv(raw: string | undefined): StrictBooleanEnvResult {
  const result = StrictBooleanEnvDto.validate<{ value?: string }>({ value: raw });
  if (result.ok) {
    const value = result.value.value;
    return { value: value !== undefined && STRICT_BOOLEAN_TRUTHY.has(value), junk: null };
  }
  return { value: false, junk: raw !== undefined && raw.trim() !== "" ? raw : null };
}

// --- "0"/"1" flag -----------------------------------------------------------------

/**
 * A "0"/"1" flag env value (DTO-parsed); absent, blank or junk reads as
 * unset. Strict on purpose: a padded or otherwise decorated value is junk,
 * never a silently-trimmed enable — the fail-closed direction for the
 * harness-allowance flags this shape guards.
 */
export class FlagEnvDto extends Validator {
  @IsIn(["0", "1"])
  @IsString()
  @IsOptional()
  value?: string;
}

/** DTO-parsed "0"/"1" flag: true only for the exact string `"1"`. */
export function parseFlagEnv(raw: string | undefined): boolean {
  const result = FlagEnvDto.validate({ value: raw });
  return result.ok && result.value.value === "1";
}

// --- TCP port ------------------------------------------------------------------------

/**
 * TCP port env value: an integer in 1..`MAX_PORT`. Blank reads as absent
 * (caller fallback) and never coerces to 0; out-of-range and junk read as
 * absent too — a port above 65535 is not a usable port and must never reach
 * a dialer or listener. `Number()` coercion quirks (padding, hex, exponent)
 * are part of the contract and preserved.
 */
export class PortEnvDto extends Validator {
  @Max(MAX_PORT)
  @Min(1)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  @IsOptional()
  value?: number;
}

/**
 * Parses one port env value: the port when present and valid, `undefined`
 * when absent, blank, junk or out of range (the caller applies its fallback).
 */
export function parsePortEnv(raw: string | undefined): number | undefined {
  const result = PortEnvDto.validate<{ value?: number }>({ value: raw });
  return result.ok ? result.value.value : undefined;
}

// --- NODE_ENV --------------------------------------------------------------------------

/** NODE_ENV value; only the exact string "production" is the production signal. */
export class NodeEnvDto extends Validator {
  @IsString()
  @IsOptional()
  value?: string;
}

/** Whether one raw NODE_ENV value reads as production. */
export function isProductionNodeEnv(raw: string | undefined): boolean {
  const result = NodeEnvDto.validate({ value: raw });
  return result.ok && result.value.value === "production";
}
