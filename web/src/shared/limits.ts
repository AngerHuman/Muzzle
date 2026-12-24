/**
 * The numbers the Logs page states or enforces, named once so the copy, the
 * feed and the tests cannot drift apart.
 *
 * Server-contract numbers are DERIVED from their authoritative constants in
 * `@muzzle/protocol/admin` (the same module the Hub's logs repository imports),
 * so a server-side change moves this page with it:
 * - retention window: `OPS_LOG_RETENTION_DAYS`
 * - per-exclave size cap: `OPS_LOG_MAX_ROWS_PER_EXCLAVE` (250 000 rows ≈ 1 GiB
 *   at the max row size — the GiB figure below is the rounded UI copy of that
 *   cap, not an independent number)
 * - stored params head: `OPS_PARAMS_BYTES` (4 KiB)
 */
import { OPS_LOG_RETENTION_DAYS, OPS_PARAMS_BYTES } from "@muzzle/protocol/admin";

export const HISTORY_RETENTION_DAYS = OPS_LOG_RETENTION_DAYS;
/**
 * Rounded UI copy of the per-exclave row cap (`OPS_LOG_MAX_ROWS_PER_EXCLAVE`
 * rows at the max row size ≈ this many GiB) — display text, not an enforced
 * number, so it stays a literal next to the constant it summarizes.
 */
export const HISTORY_RETENTION_GIB = 1;
export const PARAMS_STORED_KIB = OPS_PARAMS_BYTES / 1024;

/** Preview lengths the feed clips to (the full value rides the tooltip). */
export const PARAMS_PREVIEW_CHARS = 70;
export const REASON_PREVIEW_CHARS = 60;
/** Placeholder rows while the first read is in flight. */
export const LOG_SKELETON_ROWS = 5;

/**
 * Feed timing. The row-fresh and copy-feedback durations are visualized by
 * CSS animations (`.log-row--arrive`, the copy button's feedback) — keep the
 * stylesheet in sync when these change.
 */
export const ROW_FRESH_MS = 1_500;
export const COPY_FEEDBACK_MS = 1_500;
/** Debounce for the silent sudo re-read a nudge or lifecycle op triggers. */
export const SUDO_MERGE_DEBOUNCE_MS = 300;
/** Unique ops held while paused before overflow is counted but not stored. */
export const PAUSE_BUFFER_CAP = 1_000;
/** Scrolling past this depth pauses the tail automatically (design §6). */
export const AUTO_PAUSE_SCROLL_PX = 120;
