import { useCallback, useEffect, useRef, useState } from "react";

export type ThemePreference = "system" | "light" | "dark";
export type ResolvedTheme = "light" | "dark";

export const THEME_STORAGE_KEY = "muzzle.theme";

const MEDIA_QUERY = "(prefers-color-scheme: light)";

/** Canvas + browser-chrome color per resolved theme (matches the CSS --bg). */
export const THEME_COLORS: Record<ResolvedTheme, string> = {
  dark: "#08090b",
  light: "#fbfcfd",
};

const NEXT_PREFERENCE: Record<ThemePreference, ThemePreference> = {
  system: "light",
  light: "dark",
  dark: "system",
};

export interface Theme {
  /** The stored preference: "system" follows the OS live. */
  pref: ThemePreference;
  /** The theme actually painted right now. */
  resolved: ResolvedTheme;
  /**
   * Monotonic counter bumped ONLY by explicit user commits (setPref/cycle).
   * Live OS flips and cross-tab storage sync never bump it, so UI can announce
   * explicit selections while staying silent for external changes.
   */
  revision: number;
  setPref: (next: ThemePreference) => void;
  /** system -> light -> dark -> system. */
  cycle: () => void;
}

function isPreference(value: unknown): value is ThemePreference {
  return value === "system" || value === "light" || value === "dark";
}

function readStoredPreference(): ThemePreference {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    return isPreference(saved) ? saved : "system";
  } catch {
    // Private browsing / restricted environments: fall back to system.
    return "system";
  }
}

function systemTheme(): ResolvedTheme {
  try {
    if (typeof window.matchMedia === "function") {
      return window.matchMedia(MEDIA_QUERY).matches ? "light" : "dark";
    }
  } catch {
    // matchMedia unavailable or throwing: dark is the product default.
  }
  return "dark";
}

function resolve(pref: ThemePreference): ResolvedTheme {
  return pref === "system" ? systemTheme() : pref;
}

/**
 * Initial state reads what the index.html boot script already applied to
 * <html>, so the first React render never disagrees with the first paint.
 */
function readAppliedTheme(): { pref: ThemePreference; resolved: ResolvedTheme } {
  const dataset = document.documentElement.dataset;
  const pref = isPreference(dataset.themePref) ? dataset.themePref : readStoredPreference();
  const applied = dataset.theme;
  const resolved = applied === "light" || applied === "dark" ? applied : resolve(pref);
  return { pref, resolved };
}

/**
 * Applies a theme to <html> WITHOUT persisting it and without touching inline
 * styles. The boot script's inline background/color-scheme exist only for
 * first paint; once React has mounted, the stylesheet's
 * `html { background: var(--bg) }` and the `:root` color-scheme rules follow
 * data-theme — which also lets `@media print` override them.
 */
function applyToDom(pref: ThemePreference, resolved: ResolvedTheme): void {
  const root = document.documentElement;
  root.dataset.theme = resolved;
  root.dataset.themePref = pref;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute("content", THEME_COLORS[resolved]);
}

/** Persists an explicit user choice. Never called for OS/cross-tab changes. */
function persist(pref: ThemePreference): void {
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, pref);
  } catch {
    // Storage unavailable: the theme still applies for this tab.
  }
}

/**
 * Tri-state theme (system / light / dark) with localStorage persistence,
 * live OS prefers-color-scheme tracking while on "system", and cross-tab sync
 * via the storage event. Mount once at the shell root and pass the result
 * down; the hook installs the global listeners. The visible ThemeToggle
 * control is the only way to change the preference — there is no global
 * keyboard shortcut (browser/OS-reserved chords are unreliable).
 *
 * Only explicit user commits (setPref/cycle) persist to localStorage and bump
 * `revision`; live OS changes and cross-tab storage events apply to the DOM
 * without writing back and without bumping it, so announcements stay silent
 * for external changes. Every applied change runs under the
 * `.theme-switching` transition suppressor.
 */
export function useTheme(): Theme {
  const [state, setState] = useState(readAppliedTheme);
  const stateRef = useRef(state);
  stateRef.current = state;
  const [revision, setRevision] = useState(0);
  /** Monotonic flip counter: only the latest flip's cleanup may remove the
   *  suppressor class, so an earlier flip's nested rAF cannot cut a later
   *  flip's suppression short. */
  const flipGeneration = useRef(0);

  /** Applies a resolved change with transitions suppressed across the tree. */
  const applySuppressed = useCallback((pref: ThemePreference, resolved: ResolvedTheme) => {
    const root = document.documentElement;
    const generation = ++flipGeneration.current;
    root.classList.add("theme-switching");
    applyToDom(pref, resolved);
    setState({ pref, resolved });
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        if (flipGeneration.current === generation) root.classList.remove("theme-switching");
      });
    });
  }, []);

  /** Explicit user commit: the only path that persists the preference and
   *  bumps the announcement revision. */
  const commit = useCallback(
    (pref: ThemePreference) => {
      persist(pref);
      setRevision((current) => current + 1);
      applySuppressed(pref, resolve(pref));
    },
    [applySuppressed],
  );

  const setPref = useCallback((next: ThemePreference) => commit(next), [commit]);

  const cycle = useCallback(() => commit(NEXT_PREFERENCE[stateRef.current.pref]), [commit]);

  // Mount: drop the boot script's inline first-paint overrides (the
  // stylesheet follows data-theme from here, and @media print must be able to
  // win), and reconcile the DOM if the boot script never ran — without
  // persisting anything.
  useEffect(() => {
    const root = document.documentElement;
    root.style.background = "";
    root.style.colorScheme = "";
    const dataset = root.dataset;
    const prefApplied = isPreference(dataset.themePref);
    const themeApplied = dataset.theme === "light" || dataset.theme === "dark";
    if (!prefApplied || !themeApplied) {
      applyToDom(stateRef.current.pref, stateRef.current.resolved);
    }
  }, []);

  // Live OS tracking while the preference is "system" (never persists).
  useEffect(() => {
    if (state.pref !== "system" || typeof window.matchMedia !== "function") return;
    let media: MediaQueryList;
    try {
      media = window.matchMedia(MEDIA_QUERY);
    } catch {
      return;
    }
    const onChange = () => {
      applySuppressed("system", media.matches ? "light" : "dark");
    };
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, [state.pref, applySuppressed]);

  // Cross-tab sync (never persists back). key === null means
  // localStorage.clear(); a null newValue means the key was removed — both
  // fall back to the system default. Unrelated keys and other storage areas
  // are ignored.
  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.storageArea && event.storageArea !== window.localStorage) return;
      if (event.key !== null && event.key !== THEME_STORAGE_KEY) return;
      const next = event.key === null ? null : event.newValue;
      const pref: ThemePreference = isPreference(next) ? next : "system";
      applySuppressed(pref, resolve(pref));
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, [applySuppressed]);

  return { pref: state.pref, resolved: state.resolved, revision, setPref, cycle };
}
