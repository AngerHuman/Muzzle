const dateFormatter = new Intl.DateTimeFormat("en-US", {
  month: "short",
  day: "numeric",
  year: "numeric",
});

const dateTimeFormatter = new Intl.DateTimeFormat("en-US", {
  month: "short",
  day: "numeric",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});

/**
 * The instant as the table prints it. A string the browser cannot parse is a
 * dash: `Intl.DateTimeFormat` throws a `RangeError` on an invalid date, and a
 * broken row must cost one cell, not the page.
 */
export function formatDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  return dateFormatter.format(date);
}

/**
 * Local date and time in one compact label (`Dec 12, 2026, 10:04`), used for
 * expiry instants where a bare date or a raw ISO string is not readable.
 * An unparseable instant is a dash, like `formatDate`.
 */
export function formatDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  return dateTimeFormatter.format(date);
}

/**
 * The instant as a normalised ISO string, or `null` for a missing or
 * unparseable one. `new Date(bad).toISOString()` throws; a tooltip must not.
 */
export function isoOf(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

export function formatRelative(iso: string): string {
  const timestamp = new Date(iso).getTime();
  if (Number.isNaN(timestamp)) return "—";

  const seconds = Math.max(0, Math.floor((Date.now() - timestamp) / 1000));
  if (seconds < 60) return "just now";

  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;

  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;

  const days = Math.floor(hours / 24);
  if (days < 7) return `${days}d ago`;

  return formatDate(iso);
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "—";

  const units = ["B", "KB", "MB", "GB"];
  const exponent = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / 1024 ** exponent;
  return `${value.toFixed(value >= 10 || exponent === 0 ? 0 : 1)} ${units[exponent]}`;
}

export function tokenSuffix(token: string): string {
  return `…${token.slice(-8)}`;
}

/**
 * Clips a preview at a word boundary within `max` characters, so a raw payload
 * is never cut mid-token; the ellipsis marks that more text exists. The full
 * value rides the element's tooltip.
 */
export function clipPreview(text: string, max: number): string {
  if (text.length <= max) return text;
  const window = text.slice(0, max);
  const boundary = window.lastIndexOf(" ");
  const cut = boundary > max * 0.5 ? boundary : max;
  return `${text.slice(0, cut).trimEnd()}…`;
}

/**
 * Duration as the console states it: `<1000 ms` in ms, `<60 s` with one
 * decimal, longer in whole minutes plus seconds. `null` is "not reported
 * yet", never a zero.
 */
export function formatDuration(ms: number | null): string {
  if (ms === null) return "—";
  if (ms < 1_000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1_000).toFixed(1)} s`;
  const minutes = Math.floor(ms / 60_000);
  const seconds = Math.floor((ms % 60_000) / 1_000);
  return `${minutes}m ${seconds}s`;
}

/**
 * Byte counts where zero is a real measurement: `0 B` for 0, the null dash
 * for "never reported". `formatBytes(0)` answers `—`, which would read as
 * missing data instead of an empty output.
 */
export function formatByteCount(bytes: number | null): string {
  if (bytes === null) return "—";
  if (bytes === 0) return "0 B";
  return formatBytes(bytes);
}

const LOG_TIME_MONTHS = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
] as const;

function pad2(value: number): string {
  return String(value).padStart(2, "0");
}

/**
 * The feed's time column: a crisp `HH:MM:SS` for events of today, `MMM D
 * HH:MM` for older ones. The exact ISO instant rides the cell's tooltip, so
 * the column stays narrow without hiding precision. An unparseable instant
 * is a dash — a broken row costs one cell, not the page.
 */
export function formatLogTime(iso: string, now: Date = new Date()): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  const time = `${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();
  if (sameDay) return time;
  const month = LOG_TIME_MONTHS[date.getMonth()] ?? "—";
  return `${month} ${date.getDate()} ${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
}

/**
 * The absolute clock time with milliseconds (`20:43:44.102`) — the lifecycle
 * and timestamp displays pair it with a relative age, so an operator can read
 * both the exact instant and how long ago it was.
 */
export function formatClockMs(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  const ms = String(date.getMilliseconds()).padStart(3, "0");
  return `${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}.${ms}`;
}

/**
 * A relative age that never falls back to a date (`12d ago`, not "Dec 12,
 * 2026") — pairing it with `formatDate` would print the same day twice.
 */
export function formatAgeShort(iso: string): string {
  const timestamp = new Date(iso).getTime();
  if (Number.isNaN(timestamp)) return "—";
  const seconds = Math.max(0, Math.floor((Date.now() - timestamp) / 1000));
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

/**
 * A long hex/id value shortened in the middle (`9f86d081884c…c15b0f00a08`)
 * so hashes stay on one line; the full value rides the tooltip and the copy
 * button.
 */
export function formatMiddleEllipsis(value: string, head = 12, tail = 8): string {
  if (value.length <= head + tail + 1) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

/**
 * A grant expiry as a countdown, not an age: `formatRelative` reads a future
 * instant as "just now" (it clamps negative ages to zero), which would claim
 * an expiring grant already lapsed. Future instants read "in 42s" / "in 3m" /
 * "in 2h"; past ones read "expired".
 */
export function formatGrantExpiry(iso: string, now: number = Date.now()): string {
  const timestamp = new Date(iso).getTime();
  if (Number.isNaN(timestamp)) return "—";
  const seconds = Math.round((timestamp - now) / 1000);
  if (seconds <= 0) return "expired";
  if (seconds < 60) return `in ${seconds}s`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `in ${minutes}m`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `in ${hours}h`;
  return `in ${Math.round(hours / 24)}d`;
}
