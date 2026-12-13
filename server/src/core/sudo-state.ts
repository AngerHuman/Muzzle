import {
  type ExclavePosture,
  type ExclaveSudoState,
  isValidPosture,
  SUDO_POLICIES,
  type SudoPolicy,
} from "@muzzle/protocol/sudo";

/**
 * The one decoder of the `exclaves` sudo-gate columns, shared by the sudo
 * gate (`features/sudo`) and the admin record projection (`features/exclaves`).
 *
 * It lives in `core/` — not in `@muzzle/protocol` — because
 * `boolean | number` and the serialized `*Json: string` columns are the
 * SQLite storage representation, not a wire contract. Both consumers sit
 * above `core/` in the dependency graph, so the `exclaves ↔ sudo` cycle stays
 * impossible.
 *
 * The legacy `sudo_allowed_bins` column is intentionally NOT decoded here:
 * v2 is an allow-all mediated channel with no bin scope, so the column is
 * kept in the schema (nullable compatibility for existing databases) but
 * carries no gate meaning anymore.
 */

/** The raw sudo-gate columns of one `exclaves` row, as the row decoders read them. */
export interface ExclaveSudoColumns {
  enabled: boolean | number;
  policy: string;
  leaseExpiresAt: string | null;
  postureJson: string | null;
  postureAt: string | null;
}

/**
 * The one decoder of the `exclaves` sudo columns. Nothing throws: an unknown
 * policy falls back to `always` (the v1 default), `enabled` accepts the DB
 * `1` or a boolean, and an absent or malformed posture reads as `null` —
 * the fail-closed shape of "no sudo yet". The posture carries the agent uid
 * (`agentUid`) the allow-all gate's setup command is prefilled with; the
 * executor no longer reports a policy hash.
 */
export function parseExclaveSudoState(input: ExclaveSudoColumns): ExclaveSudoState {
  const policy: SudoPolicy = (SUDO_POLICIES as readonly string[]).includes(input.policy)
    ? (input.policy as SudoPolicy)
    : "always";

  let posture: ExclavePosture | null = null;
  if (input.postureJson !== null) {
    try {
      const parsed: unknown = JSON.parse(input.postureJson);
      if (isValidPosture(parsed)) posture = parsed;
    } catch {
      posture = null;
    }
  }

  return {
    enabled: input.enabled === 1 || input.enabled === true,
    policy,
    leaseExpiresAt: input.leaseExpiresAt,
    posture,
    lastPostureAt: input.postureAt,
  };
}
