/**
 * The neutral browser-policy-change contract shared by the feature route
 * modules and the browser feature itself.
 *
 * It lives in `core/` (not `features/browser`) so every feature can import it
 * without a cross-feature import cycle (the architecture rule): the exclaves,
 * external, secrets and sources routes all notify policy changes through this
 * one type, and the composition root wires the browser feature's
 * implementation into each of them — the wiring is the type-checked contract.
 */

/**
 * The scope of a browser-relevant policy/credential change.
 * `exclaveId` scopes SESSION termination (absent = global, the pre-profile
 * behavior); the remaining fields drive the persistent-profile cascade.
 */
export interface BrowserPolicyChangeScope {
  exclaveId?: string;
  /** Revoke every profile that has filled from this secret key. */
  secretKey?: string;
  /** Revoke every profile that has filled from a secret bound to this source. */
  sourceId?: string;
  /**
   * Pre-snapshotted secret keys for the source cascade. Used when the
   * secret_bindings rows are ALREADY gone at cascade time (a force-deleted
   * source removes its bindings before the policy-change hook runs) — the
   * route snapshots the keys before the delete and passes them here. When
   * present it takes precedence over the sourceId lookup (which would
   * return [] against the deleted bindings).
   */
  secretKeys?: string[];
  /** Revoke every profile in the registry (used sparingly). */
  revokeAllProfiles?: boolean;
}

/**
 * Notified after a policy-changing mutation; may be async (profile
 * revocation). The composition root never lets it throw into the request
 * path — failures are logged, never propagated.
 */
export type BrowserPolicyChangedCallback = (
  scope: BrowserPolicyChangeScope,
  reason: string,
) => void | Promise<void>;
