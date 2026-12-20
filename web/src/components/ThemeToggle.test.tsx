import { afterEach, describe, expect, test } from "bun:test";
import { act, StrictMode, useState } from "react";
import { cleanup, click, interact, render } from "../../test/render";
import type { Theme, ThemePreference } from "../hooks/useTheme";
import { ThemeToggle } from "./ThemeToggle";

afterEach(cleanup);

/**
 * Stateful harness mirroring useTheme's contract: explicit commits bump
 * `revision`, while the extra buttons simulate external changes (live OS
 * flip, cross-tab storage sync) that change pref/resolved WITHOUT a revision
 * bump — those must never announce.
 */
function Harness({ compact = false }: { compact?: boolean }) {
  const [pref, setPref] = useState<ThemePreference>("system");
  const [resolved, setResolved] = useState<"light" | "dark">("dark");
  const [revision, setRevision] = useState(0);
  const commit = (next: ThemePreference) => {
    setPref(next);
    setResolved(next === "system" ? resolved : next);
    setRevision((current) => current + 1);
  };
  const theme: Theme = {
    pref,
    resolved,
    revision,
    setPref: commit,
    cycle: () => commit(pref === "system" ? "light" : pref === "light" ? "dark" : "system"),
  };
  return (
    <div>
      <ThemeToggle theme={theme} compact={compact} />
      <button
        type="button"
        data-testid="os-flip"
        onClick={() => setResolved(resolved === "dark" ? "light" : "dark")}
      >
        os
      </button>
      <button
        type="button"
        data-testid="storage-sync"
        onClick={() => {
          setPref("light");
          setResolved("light");
        }}
      >
        sync
      </button>
    </div>
  );
}

function inertTheme(pref: ThemePreference = "system"): Theme {
  return { pref, resolved: "dark", revision: 0, setPref: () => {}, cycle: () => {} };
}

function liveRegion(container: HTMLElement): HTMLElement | null {
  return container.querySelector("[aria-live='polite']");
}

function pressKey(el: Element, key: string, init: KeyboardEventInit = {}): void {
  interact(() => {
    el.dispatchEvent(
      new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true, ...init }),
    );
  });
}

describe("ThemeToggle segmented control", () => {
  test("renders three labeled options with aria-pressed state", () => {
    const { container } = render(<ThemeToggle theme={inertTheme("dark")} />);
    const options = container.querySelectorAll(".theme-toggle__option");
    expect(options.length).toBe(3);
    const labels = Array.from(options).map((el) => el.textContent?.trim());
    expect(labels).toEqual(["System", "Light", "Dark"]);
    const pressed = Array.from(options).filter((el) => el.getAttribute("aria-pressed") === "true");
    expect(pressed.length).toBe(1);
    expect(pressed.at(0)?.textContent?.trim()).toBe("Dark");
  });

  test("the System option carries the resolved theme in its accessible name", () => {
    const { container } = render(<ThemeToggle theme={inertTheme("system")} />);
    const system = container.querySelector(".theme-toggle__option");
    expect(system?.getAttribute("aria-label")).toBe("System theme — currently Dark");
    expect(system?.getAttribute("title")).toBe("System theme — currently Dark");
  });

  test("clicking an option selects that preference and announces it once", () => {
    const { container } = render(<Harness />);
    click(".theme-toggle__option[aria-label='Light theme']", container);
    const pressed = container.querySelector(".theme-toggle__option[aria-pressed='true']");
    expect(pressed?.textContent?.trim()).toBe("Light");
    expect(liveRegion(container)?.textContent).toBe("Theme set to Light");
  });

  test("live OS flips and cross-tab storage sync never announce", () => {
    const { container } = render(<Harness />);
    click("[data-testid='os-flip']", container);
    expect(liveRegion(container)?.textContent).toBe("");
    click("[data-testid='storage-sync']", container);
    expect(liveRegion(container)?.textContent).toBe("");
    // The storage sync did change the pressed state — silently.
    const pressed = container.querySelector(".theme-toggle__option[aria-pressed='true']");
    expect(pressed?.textContent?.trim()).toBe("Light");
  });

  test("an explicit selection announces even when the resolved theme is unchanged", () => {
    const { container } = render(<Harness />);
    // OS is light; preference is still system (resolved light).
    click("[data-testid='os-flip']", container);
    expect(liveRegion(container)?.textContent).toBe("");
    // Explicit System -> Light: resolved stays light, but the choice is real.
    click(".theme-toggle__option[aria-label='Light theme']", container);
    expect(liveRegion(container)?.textContent).toBe("Theme set to Light");
  });
});

describe("ThemeToggle menu (compact / narrow viewports)", () => {
  test("the trigger shows the current preference with a caret and menu semantics", () => {
    const { container } = render(<ThemeToggle theme={inertTheme("system")} compact />);
    const trigger = container.querySelector(".theme-toggle__trigger");
    expect(trigger?.textContent?.trim()).toBe("System");
    expect(trigger?.querySelector("svg")).not.toBeNull();
    expect(trigger?.getAttribute("aria-haspopup")).toBe("menu");
    expect(trigger?.getAttribute("aria-expanded")).toBe("false");
    expect(trigger?.getAttribute("aria-label")).toBe("Color theme");
    expect(container.querySelector(".theme-toggle__popover")).toBeNull();
  });

  test("opening focuses the checked row and exposes aria-controls", () => {
    const { container } = render(<Harness compact />);
    click(".theme-toggle__trigger", container);
    const trigger = container.querySelector(".theme-toggle__trigger");
    const popover = container.querySelector(".theme-toggle__popover");
    expect(trigger?.getAttribute("aria-expanded")).toBe("true");
    expect(popover?.getAttribute("role")).toBe("menu");
    expect(trigger?.getAttribute("aria-controls")).toBe(popover?.id);
    const items = container.querySelectorAll("[role='menuitemradio']");
    expect(items.length).toBe(3);
    const checked = container.querySelector("[role='menuitemradio'][aria-checked='true']");
    expect(checked?.textContent).toContain("System");
    expect(checked?.textContent).toContain("(Dark)");
    expect(document.activeElement).toBe(checked);
  });

  test("arrow keys, Home and End move focus between rows", () => {
    const { container } = render(<Harness compact />);
    click(".theme-toggle__trigger", container);
    const popover = container.querySelector(".theme-toggle__popover");
    if (!popover) throw new Error("menu did not open");
    const items = Array.from(container.querySelectorAll("[role='menuitemradio']"));
    expect(document.activeElement).toBe(items[0] ?? null);
    pressKey(popover, "ArrowDown");
    expect(document.activeElement).toBe(items[1] ?? null);
    pressKey(popover, "ArrowDown");
    expect(document.activeElement).toBe(items[2] ?? null);
    pressKey(popover, "ArrowDown");
    expect(document.activeElement).toBe(items[0] ?? null); // wraps
    pressKey(popover, "ArrowUp");
    expect(document.activeElement).toBe(items[2] ?? null);
    pressKey(popover, "Home");
    expect(document.activeElement).toBe(items[0] ?? null);
    pressKey(popover, "End");
    expect(document.activeElement).toBe(items[2] ?? null);
  });

  test("Escape closes the menu and restores focus to the trigger", () => {
    const { container } = render(<Harness compact />);
    click(".theme-toggle__trigger", container);
    const popover = container.querySelector(".theme-toggle__popover");
    if (!popover) throw new Error("menu did not open");
    pressKey(popover, "Escape");
    expect(container.querySelector(".theme-toggle__popover")).toBeNull();
    expect(document.activeElement).toBe(container.querySelector(".theme-toggle__trigger"));
    expect(liveRegion(container)?.textContent).toBe("");
  });

  test("selecting a row applies the choice, announces once, closes and refocuses the trigger", () => {
    const { container } = render(<Harness compact />);
    click(".theme-toggle__trigger", container);
    const items = container.querySelectorAll("[role='menuitemradio']");
    interact(() => {
      items[1]?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    expect(container.querySelector(".theme-toggle__popover")).toBeNull();
    expect(container.querySelector(".theme-toggle__trigger")?.textContent?.trim()).toBe("Light");
    expect(document.activeElement).toBe(container.querySelector(".theme-toggle__trigger"));
    expect(liveRegion(container)?.textContent).toBe("Theme set to Light");
  });

  test("a click outside closes the menu without announcing", () => {
    const { container } = render(<Harness compact />);
    click(".theme-toggle__trigger", container);
    expect(container.querySelector(".theme-toggle__popover")).not.toBeNull();
    interact(() => {
      document.body.dispatchEvent(new Event("pointerdown", { bubbles: true }));
    });
    expect(container.querySelector(".theme-toggle__popover")).toBeNull();
    expect(liveRegion(container)?.textContent).toBe("");
  });

  test("the compact variant is marked for the login corner", () => {
    const { container } = render(<ThemeToggle theme={inertTheme()} compact />);
    expect(container.querySelector(".theme-toggle--compact")).not.toBeNull();
    expect(container.querySelector(".theme-toggle__trigger")).not.toBeNull();
  });
});

describe("ThemeToggle announcements", () => {
  test("no announcement fires on first render", () => {
    const { container } = render(<ThemeToggle theme={inertTheme("light")} />);
    expect(liveRegion(container)?.textContent).toBe("");
  });

  test("StrictMode double-effects stay silent on mount and announce changes once", () => {
    const { container } = render(
      <StrictMode>
        <Harness />
      </StrictMode>,
    );
    expect(liveRegion(container)?.textContent).toBe("");
    click(".theme-toggle__option[aria-label='Light theme']", container);
    expect(liveRegion(container)?.textContent).toBe("Theme set to Light");
  });

  test("re-clicking the active option does not re-announce", () => {
    const { container } = render(<Harness />);
    click(".theme-toggle__option[aria-label='Light theme']", container);
    expect(liveRegion(container)?.textContent).toBe("Theme set to Light");
    act(() => {
      // Clear the region the way a screen reader would after speaking.
      const live = liveRegion(container);
      if (live) live.textContent = "";
    });
    click(".theme-toggle__option[aria-label='Light theme']", container);
    expect(liveRegion(container)?.textContent).toBe("");
  });
});
