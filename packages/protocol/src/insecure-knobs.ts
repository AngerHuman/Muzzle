/**
 * Shared production gate for test-only / insecure environment knobs — the
 * single policy definition used by the Hub (server), the navigator and the
 * exclave client (clients/basic) so the three cannot drift apart.
 *
 * The gated knobs today:
 * - NAVIGATOR_ALLOW_INSECURE_HTTP            (navigator: plaintext control API)
 * - MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR (Hub: http:// navigator URL, no CA pin)
 * - MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS      (Hub: ignoreHTTPSErrors contexts)
 * - MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS      (exclave: dial private IPs)
 *
 * Policy matrix (fail-closed):
 *
 * | runtime mode                            | knob=1, no allowance | knob=1 + allowance=1 |
 * |-----------------------------------------|----------------------|----------------------|
 * | local dev (NODE_ENV unset/development)  | allowed              | allowed              |
 * | unit tests (NODE_ENV=test)              | allowed              | allowed              |
 * | production (NODE_ENV=production)        | REFUSED at startup    | allowed (harness only) |
 *
 * The allowance flag is MUZZLE_ALLOW_INSECURE_KNOBS — an EXPLICIT dev/test
 * harness opt-in (the browser e2e compose overlay sets it). It exists so a
 * test harness can run production-like images (the Dockerfiles set
 * NODE_ENV=production) while keeping the knobs unmistakably opt-in;
 * production deployments never set it.
 *
 * Env parsing stays at the call sites (AGENTS.md: structured env input goes
 * through @muzzle/validator DTOs, and this package is dependency-free) —
 * callers pass already-parsed booleans into insecureKnobRefusal.
 */

/** Explicit dev/test harness allowance for the insecure knobs (="1"). */
export const INSECURE_KNOB_ALLOWANCE_ENV = "MUZZLE_ALLOW_INSECURE_KNOBS";

export interface InsecureKnobGateInput {
  /** Env var name of the knob (used in the refusal message). */
  knob: string;
  /** Whether the knob resolves to enabled (DTO-parsed by the caller). */
  enabled: boolean;
  /** Whether the runtime is production (NODE_ENV=production, DTO-parsed). */
  production: boolean;
  /** Whether the explicit dev/test harness allowance is set (DTO-parsed). */
  allowance: boolean;
}

/**
 * The startup-blocking refusal message when the knob must be refused, else
 * null. Fail-closed: only an explicit harness allowance lifts the production
 * refusal; dev/test modes never refuse.
 */
export function insecureKnobRefusal(input: InsecureKnobGateInput): string | null {
  if (!input.enabled || !input.production || input.allowance) return null;
  return (
    `${input.knob}=1 is a dev/test-only knob and is refused at startup when ` +
    `NODE_ENV=production; set ${INSECURE_KNOB_ALLOWANCE_ENV}=1 only in an explicit ` +
    "dev/test harness (never in a production deployment)"
  );
}
