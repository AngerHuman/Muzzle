/**
 * Env-configurable egress knobs for the exclave client (MUZZLE_EGRESS_*).
 *
 * This module lives INSIDE clients/basic/src/egress on purpose: the tree is
 * deployed self-contained (the browser-e2e image copies only this directory,
 * see e2e/browser/Dockerfile), so nothing here may import from outside it —
 * enforced by scripts/check-boundaries.test.ts ("egress tree is
 * self-contained").
 *
 * All parsing goes through @muzzle/validator DTOs (AGENTS.md): no handwritten
 * typeof/trim/Number.is* checks on structured input.
 */
import { EGRESS_READY_POOL_CAP } from "@muzzle/protocol/egress-policy";
import { INSECURE_KNOB_ALLOWANCE_ENV, insecureKnobRefusal } from "@muzzle/protocol/insecure-knobs";
import {
  CoerceNumber,
  IsBlankAsAbsent,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Max,
  Min,
  Trim,
  Validator,
} from "@muzzle/validator";

export const DEFAULT_POOL_SIZE = 4;
export const MIN_POOL_SIZE = 1;
/**
 * Hard cap on the configured pool size — the shared EGRESS_READY_POOL_CAP
 * (@muzzle/protocol/egress-policy), the same constant the navigator's
 * MAX_READY_PER_SESSION derives from: a larger client pool would hit 429
 * pool_full on every excess phase-1 request. pool_full itself is treated as
 * nonfatal (backoff retry) so a transient navigator-side full pool cannot
 * kill live egress.
 */
export const MAX_POOL_SIZE = EGRESS_READY_POOL_CAP;
/** Default deadline for the first READY after browser.open (fail-closed). */
export const READY_TIMEOUT_MS = 30_000;

class PoolSizeEnvDto extends Validator {
  @Max(MAX_POOL_SIZE)
  @Min(MIN_POOL_SIZE)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

class ReadyTimeoutEnvDto extends Validator {
  @Max(600_000)
  @Min(1_000)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

class AllowPrivateEnvDto extends Validator {
  // TC39 decorators apply bottom-up: @IsString (bottom) runs first, then
  // @Trim, then @IsBlankAsAbsent, then @IsIn — the same order as the numeric
  // DTOs above. @IsString stays below the transforms so the type check runs
  // first and a non-string value fails validation instead of throwing.
  @IsIn(["0", "1"])
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: string;
}

/** NODE_ENV value; only the exact string "production" is the production signal. */
class NodeEnvDto extends Validator {
  @IsString()
  @IsOptional()
  value?: string;
}

/** The explicit dev/test harness allowance flag (MUZZLE_ALLOW_INSECURE_KNOBS). */
class HarnessAllowanceEnvDto extends Validator {
  @IsIn(["0", "1"])
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: string;
}

export interface EgressEnvOptions {
  poolSize: number;
  readyTimeoutMs: number;
  /**
   * Test-only knob; false unless explicitly set to "1". REFUSED at startup
   * under NODE_ENV=production without the explicit harness allowance
   * (MUZZLE_ALLOW_INSECURE_KNOBS=1) — see @muzzle/protocol/insecure-knobs.
   */
  allowPrivateTargets: boolean;
}

/**
 * Egress knobs from the process env. MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS is
 * a TEST-ONLY escape hatch (the e2e harness sets it because its target
 * resolves to a private compose address); production never sets it and the
 * default denies every non-public answer. The shared production gate
 * (@muzzle/protocol/insecure-knobs) REFUSES the knob at startup under
 * NODE_ENV=production unless the explicit dev/test harness allowance
 * (MUZZLE_ALLOW_INSECURE_KNOBS=1) is set — throwing here fails the client
 * fast, before any pool dial.
 */
export function egressOptionsFromEnv(env: NodeJS.ProcessEnv = process.env): EgressEnvOptions {
  const pool = PoolSizeEnvDto.validate({ value: env.MUZZLE_EGRESS_POOL_SIZE });
  const ready = ReadyTimeoutEnvDto.validate({ value: env.MUZZLE_EGRESS_READY_TIMEOUT_MS });
  const priv = AllowPrivateEnvDto.validate({ value: env.MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS });
  const allowPrivateTargets = priv.ok && priv.value.value === "1";
  const nodeEnv = NodeEnvDto.validate({ value: env.NODE_ENV });
  const allowance = HarnessAllowanceEnvDto.validate({
    value: env[INSECURE_KNOB_ALLOWANCE_ENV],
  });
  const refusal = insecureKnobRefusal({
    knob: "MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS",
    enabled: allowPrivateTargets,
    production: nodeEnv.ok && nodeEnv.value.value === "production",
    allowance: allowance.ok && allowance.value.value === "1",
  });
  if (refusal !== null) {
    throw new Error(refusal);
  }
  return {
    poolSize: pool.ok && pool.value.value !== undefined ? pool.value.value : DEFAULT_POOL_SIZE,
    readyTimeoutMs:
      ready.ok && ready.value.value !== undefined ? ready.value.value : READY_TIMEOUT_MS,
    allowPrivateTargets,
  };
}
