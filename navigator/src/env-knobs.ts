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
import { isProductionNodeEnv, parseFlagEnv } from "@muzzle/protocol/env";
import { INSECURE_KNOB_ALLOWANCE_ENV, insecureKnobRefusal } from "@muzzle/protocol/insecure-knobs";

// 0.10.12 (DRY-06): the flag and NODE_ENV contracts are the shared
// @muzzle/protocol/env parsers — one rule across the Hub, the navigator and
// the exclave client.
const flagEnv = parseFlagEnv;
const isProductionEnv = isProductionNodeEnv;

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
