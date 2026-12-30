/**
 * The shared argv-JSON mechanics (0.10.12 DRY-10): `parseArgsJson`, the
 * preview cap and the preview formatter — one implementation for the legacy
 * sudo migration (core/db.ts) and the two admin projections
 * (features/approvals/projection.ts, features/sudo/repository.ts), which used
 * to decode and format `args_json` independently.
 */

/** Cap for the joined-argv preview (F63): the full argv never leaves the detail read. */
export const ARGS_PREVIEW_CHARS = 200;

/**
 * Decodes an `args_json` blob. A corrupt blob degrades to `[]` (the rest of
 * the row stays intact) instead of throwing.
 */
export function parseArgsJson(argsJson: string): string[] {
  try {
    const parsed: unknown = JSON.parse(argsJson);
    if (Array.isArray(parsed) && parsed.every((entry) => typeof entry === "string")) {
      return parsed as string[];
    }
  } catch {
    // A corrupt args blob reads as empty; nothing else about the row is lost.
  }
  return [];
}

/**
 * The bounded joined-argv preview: the argv joined with spaces, ellipsized
 * past `ARGS_PREVIEW_CHARS` so a page of rows cannot carry megabytes of
 * exclave-supplied text.
 */
export function argsPreview(args: string[]): string {
  const joined = args.join(" ");
  return joined.length > ARGS_PREVIEW_CHARS ? `${joined.slice(0, ARGS_PREVIEW_CHARS)}…` : joined;
}
