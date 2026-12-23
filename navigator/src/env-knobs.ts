/**
 * Navigator env-knob resolution + the production gate for the navigator's
 * test-only/insecure knobs. The gate policy itself is the shared
 * @muzzle/protocol/insecure-knobs definition (one policy across the Hub, the
 * navigator and the exclave client); this module only parses the env with
 * @muzzle/validator DTOs (AGENTS.md) and applies it.
 *
 * Gated knob:
 * - NAVIGATOR_ALLOW_INSECURE_HTTP  dev-only opt-in for a plaintext HTTP
 *   control channel. Under NODE_ENV=production it is REFUSED at startup
 *   unless the explicit dev/test harness allowance
 *   (MUZZLE_ALLOW_INSECURE_KNOBS=1) is also set — the browser e2e overlay
 *   sets that flag; production deployments never do.
 *
 * Kept separate from main.ts so the resolution/gate logic is unit-testable
 * (main.ts is a top-level script that exits the process).
 */
import { INSECURE_KNOB_ALLOWANCE_ENV, insecureKnobRefusal } from "@muzzle/protocol/insecure-knobs";
import { IsIn, IsOptional, IsString, Validator } from "@muzzle/validator";

/** NODE_ENV value; only the exact string "production" is the production signal. */
class NodeEnvDto extends Validator {
  @IsString()
  @IsOptional()
  value?: string;
}

/** A "0"/"1" flag env value; blank/absent/junk reads as unset (false). */
class FlagEnvDto extends Validator {
  @IsIn(["0", "1"])
  @IsString()
  @IsOptional()
  value?: string;
}

function flagEnv(raw: string | undefined): boolean {
  const result = FlagEnvDto.validate({ value: raw });
  return result.ok && result.value.value === "1";
}

function isProductionEnv(raw: string | undefined): boolean {
  const result = NodeEnvDto.validate({ value: raw });
  return result.ok && result.value.value === "production";
}

export interface NavigatorKnobEnv {
  /** NAVIGATOR_ALLOW_INSECURE_HTTP resolved (dev-only plaintext opt-in). */
  allowInsecureHttp: boolean;
  /** Startup-blocking refusal messages (empty when startup may proceed). */
  refusals: string[];
}

/**
 * Resolve the navigator's insecure knobs and apply the shared production
 * gate. Returns the resolved knob values plus any refusal messages —
 * main.ts exits with them before binding anything.
 */
export function resolveNavigatorKnobEnv(
  env: Record<string, string | undefined> = process.env,
): NavigatorKnobEnv {
  const allowInsecureHttp = flagEnv(env.NAVIGATOR_ALLOW_INSECURE_HTTP);
  const refusal = insecureKnobRefusal({
    knob: "NAVIGATOR_ALLOW_INSECURE_HTTP",
    enabled: allowInsecureHttp,
    production: isProductionEnv(env.NODE_ENV),
    allowance: flagEnv(env[INSECURE_KNOB_ALLOWANCE_ENV]),
  });
  return {
    allowInsecureHttp,
    refusals: refusal === null ? [] : [refusal],
  };
}
