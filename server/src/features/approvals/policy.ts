import type { OperationKind } from "@muzzle/protocol/operations";
import type { SudoPolicy } from "@muzzle/protocol/sudo";

/**
 * The capability policy evaluator (0.10.0 PR 2): the single hook every
 * capability adapter (sudo, secrets plain/inject, browser — PR 3) consults
 * before serving a request, returning allow | deny | require_approval plus
 * an optional `policyMeta` persisted to `operations.policy_meta_json`.
 *
 * The reserved risk-scoring seam: a future scoring evaluator REPLACES or
 * WRAPS `StaticCapabilityPolicyEvaluator` and fills `policyMeta` — the state
 * machine, the tables and the approval mechanics do not change. 0.10.0 ships
 * NO scoring logic.
 */

/**
 * The capability kinds the evaluator scores — an alias of the protocol
 * `OperationKind` (SSOT-17), never a redeclared union: a kind added to
 * `@muzzle/protocol/operations` is accepted here automatically.
 */
export type CapabilityKind = OperationKind;

/**
 * The facts one evaluation needs, already read by the calling adapter (the
 * evaluator stays pure and database-free). `summary`/`details` are the
 * adapter-prepared, sanitized non-secret texts a require_approval decision
 * echoes into the created operation.
 */
export interface CapabilityPolicyContext {
  kind: CapabilityKind;
  exclaveId: string;
  /** The exclave's sudo policy (sudo.exec only). */
  sudoPolicy?: SudoPolicy;
  /** The secret row's require_approval flag (secret.* only). */
  secretRequireApproval?: boolean;
  /** The sanitized human summary a require_approval decision echoes. */
  summary?: string;
  /** The sanitized non-secret metadata a require_approval decision echoes. */
  details?: Record<string, unknown>;
}

/** The evaluation outcome (the docs/design/capability.md contract). */
export type PolicyDecision =
  | { decision: "allow"; policyMeta?: Record<string, unknown> }
  | { decision: "deny"; code: string; message: string; policyMeta?: Record<string, unknown> }
  | {
      decision: "require_approval";
      summary: string;
      details: Record<string, unknown>;
      policyMeta?: Record<string, unknown>;
    };

/** The evaluator seam every capability adapter consults. */
export interface CapabilityPolicyEvaluator {
  evaluate(ctx: CapabilityPolicyContext): PolicyDecision;
}

/**
 * The 0.10.0 static policy: no scoring, no external inputs.
 *
 * - sudo.exec: `always` → allow (the sync grant mint), `approve` →
 *   require_approval (the unified operations queue), `lease` → deny with the
 *   stable `policy_not_supported` code.
 * - secret.* (plain / inject / browser): the row's `require_approval` flag
 *   decides allow vs require_approval. For `secret.browser` (0.10.0 PR 3)
 *   the browser mode flag and the `allowed_domains` policy are enforced by
 *   the adapter's own fail-closed preflight BEFORE the evaluation (a secret
 *   with browser mode off never reaches the evaluator), so the evaluator
 *   decision itself is driven by `secretRequireApproval` like the other
 *   secret kinds.
 *
 * `policyMeta` is NULL for every static decision in 0.10.0 — the column
 * exists for the future scoring evaluator.
 */
export class StaticCapabilityPolicyEvaluator implements CapabilityPolicyEvaluator {
  evaluate(ctx: CapabilityPolicyContext): PolicyDecision {
    if (ctx.kind === "sudo.exec") {
      const policy = ctx.sudoPolicy ?? "always";
      if (policy === "always") return { decision: "allow" };
      if (policy === "lease") {
        return {
          decision: "deny",
          code: "policy_not_supported",
          message: "Sudo policy 'lease' is not supported.",
        };
      }
      return {
        decision: "require_approval",
        summary: ctx.summary ?? "Sudo execution requires approval.",
        details: ctx.details ?? {},
      };
    }
    if (ctx.secretRequireApproval === true) {
      return {
        decision: "require_approval",
        summary: ctx.summary ?? "Secret access requires approval.",
        details: ctx.details ?? {},
      };
    }
    return { decision: "allow" };
  }
}
