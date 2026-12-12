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
 */

/** The raw sudo-gate columns of one `exclaves` row, as the row decoders read them. */
export interface ExclaveSudoColumns {
  enabled: boolean | number;
  policy: string;
  allowedBinsJson: string;
  leaseExpiresAt: string | null;
  postureJson: string | null;
  postureAt: string | null;
}

/** The shared decoder output: the projected state plus the corrupt-scope flag. */
export interface ParsedExclaveSudo {
  state: ExclaveSudoState;
  allowedBinsCorrupt: boolean;
}

/**
 * The one decoder of the `exclaves` sudo columns. Nothing throws: a corrupt
 * `allowedBinsJson` degrades to an empty scope flagged `allowedBinsCorrupt`
 * (the gate answers `server_error` on it), an unknown policy falls back to
 * `always` (the v1 default), `enabled` accepts the DB `1` or a boolean, and an
 * absent or malformed posture reads as `null` — the fail-closed shape of
 * "no sudo yet".
 */
export function parseExclaveSudoState(input: ExclaveSudoColumns): ParsedExclaveSudo {
  const policy: SudoPolicy = (SUDO_POLICIES as readonly string[]).includes(input.policy)
    ? (input.policy as SudoPolicy)
    : "always";

  let allowedBins: string[] = [];
  let allowedBinsCorrupt = false;
  try {
    const parsed: unknown = JSON.parse(input.allowedBinsJson);
    if (Array.isArray(parsed) && parsed.every((entry) => typeof entry === "string")) {
      allowedBins = parsed as string[];
    } else {
      allowedBinsCorrupt = true;
    }
  } catch {
    allowedBinsCorrupt = true;
  }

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
    state: {
      enabled: input.enabled === 1 || input.enabled === true,
      policy,
      allowedBins,
      ...(allowedBinsCorrupt ? { allowedBinsCorrupt: true } : {}),
      leaseExpiresAt: input.leaseExpiresAt,
      posture,
      lastPostureAt: input.postureAt,
    },
    allowedBinsCorrupt,
  };
}
