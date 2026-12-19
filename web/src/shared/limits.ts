/**
 * The numbers the Logs page states or enforces, named once so the copy, the
 * feed and the tests cannot drift apart.
 *
 * Server-contract numbers point at their authoritative constant — when the
 * server changes one, this file changes with it:
 * - retention window: `OPS_LOG_RETENTION_DAYS` (server/src/features/logs/repository.ts)
 * - per-exclave size cap: `OPS_LOG_MAX_ROWS_PER_EXCLAVE` (same file; 250 000
 *   rows ≈ 1 GiB at the max row size)
 * - stored params head: `OPS_PARAMS_BYTES` (same file; 4 KiB)
 */
export const HISTORY_RETENTION_DAYS = 30;
export const HISTORY_RETENTION_GIB = 1;
export const PARAMS_STORED_KIB = 4;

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
