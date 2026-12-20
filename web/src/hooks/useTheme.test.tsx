import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { cleanup, render } from "../../test/render";
import {
  THEME_COLORS,
  THEME_STORAGE_KEY,
  type Theme,
  type ThemePreference,
  useTheme,
} from "./useTheme";

let current: Theme | null = null;

function Probe() {
  current = useTheme();
  return null;
}

function theme(): Theme {
  if (!current) throw new Error("probe not rendered");
  return current;
}

/** Controllable matchMedia stub: `setLight` flips the OS preference and
 *  notifies listeners, exactly like a real MediaQueryList change event. */
function stubMatchMedia(initialLight: boolean) {
  const state = { light: initialLight };
  const listeners = new Set<() => void>();
  const original = window.matchMedia;
  window.matchMedia = ((query: string) => ({
    get matches() {
      return query.includes("light") ? state.light : !state.light;
    },
    media: query,
    onchange: null,
    addEventListener: (_type: string, cb: () => void) => {
      listeners.add(cb);
    },
    removeEventListener: (_type: string, cb: () => void) => {
      listeners.delete(cb);
    },
    addListener: (cb: () => void) => {
      listeners.add(cb);
    },
    removeListener: (cb: () => void) => {
      listeners.delete(cb);
    },
    dispatchEvent: () => true,
  })) as unknown as typeof window.matchMedia;
  return {
    setLight(next: boolean) {
      state.light = next;
      for (const cb of listeners) cb();
    },
    restore() {
      window.matchMedia = original;
    },
  };
}

/** Map-backed localStorage spy: counts setItem calls so tests can assert
 *  which paths persist and which must not. */
function spyStorage() {
  const original = Object.getOwnPropertyDescriptor(window, "localStorage");
  const data = new Map<string, string>();
  const calls = { setItem: 0 };
  Object.defineProperty(window, "localStorage", {
    configurable: true,
    value: {
      getItem: (key: string) => data.get(key) ?? null,
      setItem: (key: string, value: string) => {
        calls.setItem += 1;
        data.set(key, String(value));
      },
      removeItem: (key: string) => {
        data.delete(key);
      },
      clear: () => data.clear(),
    },
  });
  return {
    calls,
    data,
    restore() {
      if (original) Object.defineProperty(window, "localStorage", original);
    },
  };
}

function resetDocument() {
  const root = document.documentElement;
  delete root.dataset.theme;
  delete root.dataset.themePref;
  root.style.colorScheme = "";
  root.style.background = "";
  root.classList.remove("theme-switching");
  window.localStorage.clear();
  document.head.querySelectorAll("meta[name='theme-color']").forEach((m) => {
    m.remove();
  });
}

function dispatchStorageEvent(init: {
  key: string | null;
  newValue?: string | null;
  storageArea?: Storage;
}) {
  const event = new Event("storage");
  Object.defineProperty(event, "key", { value: init.key });
  Object.defineProperty(event, "newValue", { value: init.newValue ?? null });
  if (init.storageArea) Object.defineProperty(event, "storageArea", { value: init.storageArea });
  window.dispatchEvent(event);
}

let media: ReturnType<typeof stubMatchMedia>;
let storage: ReturnType<typeof spyStorage> | null = null;

beforeEach(() => {
  resetDocument();
  media = stubMatchMedia(false);
  current = null;
});

afterEach(() => {
  cleanup();
  media.restore();
  storage?.restore();
  storage = null;
  resetDocument();
  current = null;
});

describe("useTheme initialization", () => {
  test("reads the theme the index.html boot script already applied", () => {
    document.documentElement.dataset.theme = "light";
    document.documentElement.dataset.themePref = "light";
    render(<Probe />);
    expect(theme().pref).toBe("light");
    expect(theme().resolved).toBe("light");
  });

  test("falls back to the stored preference when no dataset was applied", () => {
    window.localStorage.setItem(THEME_STORAGE_KEY, "dark");
    render(<Probe />);
    expect(theme().pref).toBe("dark");
    expect(theme().resolved).toBe("dark");
  });

  test("an invalid stored value falls back to system", () => {
    window.localStorage.setItem(THEME_STORAGE_KEY, "blue");
    render(<Probe />);
    expect(theme().pref).toBe("system");
    expect(theme().resolved).toBe("dark");
  });

  test("system resolves through matchMedia", () => {
    media.setLight(true);
    render(<Probe />);
    expect(theme().pref).toBe("system");
    expect(theme().resolved).toBe("light");
  });

  test("matchMedia throwing falls back to dark", () => {
    const original = window.matchMedia;
    window.matchMedia = (() => {
      throw new Error("denied");
    }) as unknown as typeof window.matchMedia;
    try {
      render(<Probe />);
      expect(theme().pref).toBe("system");
      expect(theme().resolved).toBe("dark");
      expect(document.documentElement.dataset.theme).toBe("dark");
    } finally {
      window.matchMedia = original;
    }
  });

  test("matchMedia unavailable falls back to dark", () => {
    const original = window.matchMedia;
    window.matchMedia = undefined as unknown as typeof window.matchMedia;
    try {
      render(<Probe />);
      expect(theme().resolved).toBe("dark");
    } finally {
      window.matchMedia = original;
    }
  });
});

describe("useTheme mounting", () => {
  test("removes the boot script's inline first-paint overrides", () => {
    const root = document.documentElement;
    root.dataset.theme = "dark";
    root.dataset.themePref = "dark";
    root.style.background = THEME_COLORS.dark;
    root.style.colorScheme = "dark";
    render(<Probe />);
    expect(root.style.background).toBe("");
    expect(root.style.colorScheme).toBe("");
    // The applied dataset is left untouched.
    expect(root.dataset.theme).toBe("dark");
    expect(root.dataset.themePref).toBe("dark");
  });

  test("reconciles the DOM when the boot script never ran, without persisting", () => {
    storage = spyStorage();
    storage.data.set(THEME_STORAGE_KEY, "dark");
    render(<Probe />);
    const root = document.documentElement;
    expect(root.dataset.theme).toBe("dark");
    expect(root.dataset.themePref).toBe("dark");
    expect(storage.calls.setItem).toBe(0);
  });
});

describe("useTheme switching", () => {
  test("setPref persists, applies to <html> and updates the meta theme-color", () => {
    const meta = document.createElement("meta");
    meta.setAttribute("name", "theme-color");
    meta.setAttribute("content", THEME_COLORS.dark);
    document.head.appendChild(meta);

    render(<Probe />);
    act(() => theme().setPref("light"));

    expect(theme().pref).toBe("light");
    expect(theme().resolved).toBe("light");
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe("light");
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(document.documentElement.dataset.themePref).toBe("light");
    expect(document.querySelector("meta[name='theme-color']")?.getAttribute("content")).toBe(
      THEME_COLORS.light,
    );
    // Inline first-paint overrides stay cleared: the stylesheet follows
    // data-theme (and @media print can override it).
    expect(document.documentElement.style.background).toBe("");
    expect(document.documentElement.style.colorScheme).toBe("");
  });

  test("cycle walks system -> light -> dark -> system", () => {
    render(<Probe />);
    expect(theme().pref).toBe("system");
    act(() => theme().cycle());
    expect(theme().pref).toBe("light");
    act(() => theme().cycle());
    expect(theme().pref).toBe("dark");
    act(() => theme().cycle());
    expect(theme().pref).toBe("system");
  });

  test("a throwing localStorage never breaks switching", () => {
    const original = Object.getOwnPropertyDescriptor(window, "localStorage");
    Object.defineProperty(window, "localStorage", {
      configurable: true,
      value: {
        getItem: () => {
          throw new Error("denied");
        },
        setItem: () => {
          throw new Error("denied");
        },
      },
    });
    try {
      render(<Probe />);
      expect(theme().pref).toBe("system");
      act(() => theme().setPref("dark"));
      expect(theme().pref).toBe("dark");
      expect(document.documentElement.dataset.theme).toBe("dark");
    } finally {
      if (original) Object.defineProperty(window, "localStorage", original);
    }
  });

  test("the theme-switching suppressor wraps a flip for exactly two frames", () => {
    const originalRaf = globalThis.requestAnimationFrame;
    const queue: FrameRequestCallback[] = [];
    globalThis.requestAnimationFrame = ((cb: FrameRequestCallback) => {
      queue.push(cb);
      return queue.length;
    }) as unknown as typeof requestAnimationFrame;
    try {
      render(<Probe />);
      act(() => theme().setPref("light"));
      expect(document.documentElement.classList.contains("theme-switching")).toBe(true);
      // First frame schedules the second; only after both ran is it removed.
      act(() => {
        const first = queue.shift();
        first?.(0);
      });
      expect(document.documentElement.classList.contains("theme-switching")).toBe(true);
      act(() => {
        while (queue.length > 0) queue.shift()?.(0);
      });
      expect(document.documentElement.classList.contains("theme-switching")).toBe(false);
    } finally {
      globalThis.requestAnimationFrame = originalRaf;
    }
  });

  test("rapid consecutive flips: an earlier flip's cleanup cannot cut a later flip short", () => {
    const originalRaf = globalThis.requestAnimationFrame;
    const queue: FrameRequestCallback[] = [];
    globalThis.requestAnimationFrame = ((cb: FrameRequestCallback) => {
      queue.push(cb);
      return queue.length;
    }) as unknown as typeof requestAnimationFrame;
    try {
      render(<Probe />);
      act(() => theme().setPref("light")); // flip 1 (generation 1)
      act(() => theme().setPref("dark")); // flip 2 (generation 2)
      expect(document.documentElement.classList.contains("theme-switching")).toBe(true);
      // Run flip 1's entire nested cleanup while flip 2 is still pending.
      act(() => {
        queue.shift()?.(0); // flip 1 frame 1 -> schedules flip 1 frame 2
      });
      act(() => {
        const stale = queue.splice(1, 1)[0]; // flip 1 frame 2 (queue: [flip2 f1, flip1 f2])
        stale?.(0);
      });
      // The stale cleanup must NOT have removed the class.
      expect(document.documentElement.classList.contains("theme-switching")).toBe(true);
      // Flip 2's own cleanup removes it.
      act(() => {
        while (queue.length > 0) queue.shift()?.(0);
      });
      expect(document.documentElement.classList.contains("theme-switching")).toBe(false);
    } finally {
      globalThis.requestAnimationFrame = originalRaf;
    }
  });
});

describe("useTheme live tracking", () => {
  test("system follows OS prefers-color-scheme changes live without persisting", () => {
    storage = spyStorage();
    render(<Probe />);
    expect(theme().resolved).toBe("dark");
    act(() => media.setLight(true));
    expect(theme().pref).toBe("system");
    expect(theme().resolved).toBe("light");
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(storage.calls.setItem).toBe(0);
  });

  test("live OS flips run under the transition suppressor", () => {
    const originalRaf = globalThis.requestAnimationFrame;
    const queue: FrameRequestCallback[] = [];
    globalThis.requestAnimationFrame = ((cb: FrameRequestCallback) => {
      queue.push(cb);
      return queue.length;
    }) as unknown as typeof requestAnimationFrame;
    try {
      render(<Probe />);
      act(() => media.setLight(true));
      expect(document.documentElement.classList.contains("theme-switching")).toBe(true);
      act(() => {
        while (queue.length > 0) queue.shift()?.(0);
      });
      expect(document.documentElement.classList.contains("theme-switching")).toBe(false);
    } finally {
      globalThis.requestAnimationFrame = originalRaf;
    }
  });

  test("cross-tab storage flips run under the transition suppressor", () => {
    const originalRaf = globalThis.requestAnimationFrame;
    const queue: FrameRequestCallback[] = [];
    globalThis.requestAnimationFrame = ((cb: FrameRequestCallback) => {
      queue.push(cb);
      return queue.length;
    }) as unknown as typeof requestAnimationFrame;
    try {
      render(<Probe />);
      act(() => dispatchStorageEvent({ key: THEME_STORAGE_KEY, newValue: "light" }));
      expect(document.documentElement.classList.contains("theme-switching")).toBe(true);
      act(() => {
        while (queue.length > 0) queue.shift()?.(0);
      });
      expect(document.documentElement.classList.contains("theme-switching")).toBe(false);
    } finally {
      globalThis.requestAnimationFrame = originalRaf;
    }
  });

  test("an explicit preference ignores OS changes", () => {
    render(<Probe />);
    act(() => theme().setPref("dark"));
    act(() => media.setLight(true));
    expect(theme().pref).toBe("dark");
    expect(theme().resolved).toBe("dark");
  });

  test("a storage event with a new value syncs without persisting back", () => {
    storage = spyStorage();
    render(<Probe />);
    act(() => dispatchStorageEvent({ key: THEME_STORAGE_KEY, newValue: "light" }));
    expect(theme().pref).toBe("light");
    expect(theme().resolved).toBe("light");
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(storage.calls.setItem).toBe(0);
  });

  test("a removed key (null newValue) falls back to system", () => {
    window.localStorage.setItem(THEME_STORAGE_KEY, "dark");
    render(<Probe />);
    expect(theme().pref).toBe("dark");
    act(() => dispatchStorageEvent({ key: THEME_STORAGE_KEY, newValue: null }));
    expect(theme().pref).toBe("system");
  });

  test("localStorage.clear (null key) falls back to system", () => {
    window.localStorage.setItem(THEME_STORAGE_KEY, "light");
    render(<Probe />);
    expect(theme().pref).toBe("light");
    act(() => dispatchStorageEvent({ key: null }));
    expect(theme().pref).toBe("system");
  });

  test("an invalid newValue falls back to system", () => {
    render(<Probe />);
    act(() => dispatchStorageEvent({ key: THEME_STORAGE_KEY, newValue: "blue" }));
    expect(theme().pref).toBe("system");
  });

  test("storage events for other keys are ignored", () => {
    render(<Probe />);
    act(() => dispatchStorageEvent({ key: "something-else", newValue: "light" }));
    expect(theme().pref).toBe("system");
  });

  test("storage events from other storage areas are ignored", () => {
    render(<Probe />);
    const sessionLike = { getItem: () => null } as unknown as Storage;
    act(() =>
      dispatchStorageEvent({ key: THEME_STORAGE_KEY, newValue: "light", storageArea: sessionLike }),
    );
    expect(theme().pref).toBe("system");
  });
});

describe("useTheme announcement revision", () => {
  test("explicit commits bump the revision", () => {
    render(<Probe />);
    expect(theme().revision).toBe(0);
    act(() => theme().setPref("light"));
    expect(theme().revision).toBe(1);
    act(() => theme().cycle());
    expect(theme().revision).toBe(2);
  });

  test("live OS flips never bump the revision", () => {
    render(<Probe />);
    act(() => media.setLight(true));
    expect(theme().resolved).toBe("light");
    expect(theme().revision).toBe(0);
  });

  test("cross-tab storage sync never bumps the revision", () => {
    render(<Probe />);
    act(() => dispatchStorageEvent({ key: THEME_STORAGE_KEY, newValue: "light" }));
    expect(theme().pref).toBe("light");
    expect(theme().revision).toBe(0);
  });
});

describe("useTheme preference type", () => {
  test("setPref accepts every preference", () => {
    render(<Probe />);
    const prefs: ThemePreference[] = ["light", "dark", "system"];
    for (const pref of prefs) {
      act(() => theme().setPref(pref));
      expect(theme().pref).toBe(pref);
    }
  });
});
