/**
 * Native browser-UI guard for browser_act (round-3 findings E02/E04/E23).
 *
 * Problem: some browser_act inputs target UI that belongs to the BROWSER
 * CHROME, not the page:
 * - `press` with a browser-chrome shortcut (Control+t/w/n, zoom
 *   Control+plus/minus/0, tab switching, address-bar focus, ...) — the
 *   browser intercepts the combo before the page ever sees it, and the
 *   input dispatch wedges until the full 30 s action timeout, then surfaces
 *   as an opaque navigator_error;
 * - `click` on a native picker control (<input type=date/time/color/file>)
 *   — the click opens a browser-native dialog (date picker, color picker,
 *   file dialog) that wedges the click dispatch the same way.
 *
 * Fix: refuse both FAST with structured codes (act_native_shortcut /
 * act_native_control) BEFORE any input is dispatched. This is fail-closed
 * for the page-confinement invariant — a refused shortcut can never open or
 * close a tab/window or move focus into the address bar — and it removes
 * the 30 s latency + opaque error per action.
 *
 * Why a denylist is safe (cannot break legitimate page interactions): every
 * combo listed here is RESERVED by the browser chrome — Firefox/Chrome
 * intercept it before page JS, so a page can never legitimately receive it.
 * Combos observed to stay page-confined fast no-ops (Control+p/s/f) are
 * deliberately NOT listed; the list covers the observed wedge families plus
 * their direct siblings (tab/window management, tab switching, zoom,
 * chrome-window openers, chrome focus).
 *
 * The matcher is deliberately lenient in normalization (case, whitespace,
 * modifier aliases, key-code aliases like "plus"/"Digit0") so that any
 * spelling Playwright would accept is recognized; an unparseable key is NOT
 * denied here (Playwright's own validation rejects it fast).
 */

/** Modifier name aliases — normalized to a canonical modifier name. */
const MODIFIER_ALIASES: Readonly<Record<string, string>> = {
  control: "control",
  ctrl: "control",
  alt: "alt",
  shift: "shift",
  meta: "meta",
  cmd: "meta",
  command: "meta",
  win: "meta",
  super: "meta",
};

/** Base-key aliases — normalized to a canonical base key. */
const BASE_KEY_ALIASES: Readonly<Record<string, string>> = {
  " ": "space",
  spacebar: "space",
  plus: "+",
  add: "+",
  numpadadd: "+",
  minus: "-",
  subtract: "-",
  numpadsubtract: "-",
  equal: "=",
  esc: "escape",
  return: "enter",
  del: "delete",
  pgup: "pageup",
  pgdn: "pagedown",
};

/**
 * Denied browser-chrome combos in canonical form
 * `<sorted modifiers joined by +>|<base key>` (no modifiers: `|<base>`).
 *
 * Families:
 * - tab management: new tab / reopen closed tab;
 * - tab/window close: close tab, close window (browser and OS level);
 * - new window (incl. private);
 * - tab switching and jump-to-tab (escapes the tracked page);
 * - zoom in/out/reset;
 * - chrome windows and chrome focus: downloads, history, bookmarks,
 *   clear-data dialog, address bar, search bar, focus cycle, homepage.
 */
const DENIED_CHROME_SHORTCUTS: ReadonlySet<string> = new Set([
  // Tab management.
  "control|t",
  "control+shift|t",
  // Tab/window close.
  "control|w",
  "control+shift|w",
  "control|f4",
  "alt|f4",
  // New window.
  "control|n",
  "control+shift|n",
  // Tab switching (escapes the tracked page).
  "control|tab",
  "control+shift|tab",
  "control|pageup",
  "control|pagedown",
  // Jump to tab N.
  "control|1",
  "control|2",
  "control|3",
  "control|4",
  "control|5",
  "control|6",
  "control|7",
  "control|8",
  "control|9",
  // Zoom in / out / reset.
  "control|+",
  "control|=",
  "control|-",
  "control|0",
  // Chrome windows and chrome focus.
  "control|l",
  "control|k",
  "control|j",
  "control|h",
  "control+shift|o",
  "control+shift|delete",
  "|f6",
  "alt|home",
]);

/**
 * Input types whose interaction opens a browser-native dialog (picker or
 * file dialog) outside the page — clicking them wedges the input dispatch
 * for the full action timeout (round-3 E23). `file` is included on purpose:
 * the fill gate already refuses file inputs so fill never reaches a native
 * file dialog (ticket T9); the click gate extends the same rule.
 */
const NATIVE_PICKER_INPUT_TYPES: ReadonlySet<string> = new Set([
  "date",
  "time",
  "datetime-local",
  "month",
  "week",
  "color",
  "file",
]);

/** Whether an <input> type opens a browser-native picker/file dialog. */
export function isNativePickerInputType(type: string): boolean {
  return NATIVE_PICKER_INPUT_TYPES.has(type.trim().toLowerCase());
}

/** Normalize one base-key segment; null when empty. */
function normalizeBaseKey(base: string): string | null {
  if (base === "") return null;
  const alias = BASE_KEY_ALIASES[base];
  if (alias !== undefined) return alias;
  // Key codes: Digit0..Digit9 normalize to the digit itself.
  const digit = /^digit([0-9])$/.exec(base);
  if (digit !== null) return digit[1] as string;
  return base;
}

/**
 * The canonical modifier name of a key («Control» → "control", «Cmd» →
 * "meta"), or null when the key is not a modifier. Exported for the shared
 * input gate (navigator/src/input-gate.ts), which tracks currently-held
 * modifiers per session.
 */
export function normalizeModifierKey(key: string): string | null {
  const canonical = MODIFIER_ALIASES[key.trim().toLowerCase()];
  return canonical ?? null;
}

/**
 * Compose the canonical combo of the CURRENTLY-HELD modifiers with a new
 * key/action — the stateful form of the browser-chrome shortcut check (HITP
 * Phase 1): an atomic `press("Control+w")` is one combo, but
 * `key_down("Control")` followed by `key_down("w")` / `key_press("w")` must
 * be detected as the SAME denied combo ("control|w"), which a per-call check
 * cannot see.
 *
 * The key string is parsed exactly like isBrowserChromeShortcut always did
 * (case/whitespace/alias lenient, "Control++" base-plus handling, DigitN
 * codes); the held modifiers are normalized through the same alias table and
 * unioned with any modifiers spelled inside the key string itself. Returns
 * the canonical `<sorted modifiers joined by +>|<base key>` string, or null
 * when the key cannot be normalized (empty, or an unknown modifier — those
 * are NOT denied here; Playwright's own validation rejects them fast).
 *
 * Pure and exported for the unit tests.
 */
export function composeCombo(heldModifiers: Iterable<string>, key: string): string | null {
  const mods = new Set<string>();
  for (const held of heldModifiers) {
    const canonical = normalizeModifierKey(held);
    if (canonical !== null) mods.add(canonical);
  }
  let working = key.trim();
  let baseOverride: string | null = null;
  if (working.endsWith("++")) {
    // "Control++" — the base key is the plus sign itself.
    working = working.slice(0, -1);
    baseOverride = "+";
  }
  const parts = working
    .split("+")
    .map((part) => part.trim().toLowerCase())
    .filter((part) => part !== "");
  if (parts.length === 0) return null;
  const base = baseOverride ?? (parts[parts.length - 1] as string);
  const modParts = baseOverride !== null ? parts : parts.slice(0, -1);
  for (const mod of modParts) {
    const canonical = MODIFIER_ALIASES[mod];
    if (canonical === undefined) return null; // unknown modifier — not denied here
    mods.add(canonical);
  }
  const normalizedBase = normalizeBaseKey(base);
  if (normalizedBase === null) return null;
  return `${[...mods].sort().join("+")}|${normalizedBase}`;
}

/** Whether a canonical combo (from composeCombo) is on the denylist. */
export function isDeniedChromeCombo(combo: string): boolean {
  return DENIED_CHROME_SHORTCUTS.has(combo);
}

/**
 * Whether a `press` key combo is a denied browser-chrome shortcut.
 * Pure and exported for the unit tests. With no held modifiers this is
 * exactly the pre-HITP atomic check — composeCombo([], key) parses the combo
 * string the same way the original matcher did.
 */
export function isBrowserChromeShortcut(key: string): boolean {
  const combo = composeCombo([], key);
  return combo !== null && isDeniedChromeCombo(combo);
}
