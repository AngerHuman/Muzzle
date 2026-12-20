import { useEffect, useId, useRef, useState } from "react";
import type { Theme, ThemePreference } from "../hooks/useTheme";
import { Icon } from "../icons";

const OPTIONS = [
  { pref: "system", icon: "monitor", label: "System" },
  { pref: "light", icon: "sun", label: "Light" },
  { pref: "dark", icon: "moon", label: "Dark" },
] as const;

/** Labels and the cycle order derive from OPTIONS — one source of truth. */
function optionFor(pref: ThemePreference) {
  return OPTIONS.find((option) => option.pref === pref) ?? OPTIONS[0];
}

function announcement(pref: ThemePreference, resolved: "light" | "dark"): string {
  return pref === "system"
    ? `Theme set to System (${resolved === "light" ? "Light" : "Dark"})`
    : `Theme set to ${optionFor(pref).label}`;
}

function resolvedLabel(resolved: "light" | "dark"): string {
  return resolved === "light" ? "Light" : "Dark";
}

/**
 * Tri-state theme switcher with two presentations of the same choices:
 *
 * - Wide viewports get a labeled segmented control (System / Light / Dark)
 *   with `aria-pressed` buttons; the System button's accessible name carries
 *   the live resolved theme.
 * - Narrow viewports and the compact (login) variant get a labeled menu
 *   button that opens a popover of direct choices (`role="menu"` with
 *   `menuitemradio` rows, check state, and the resolved theme on the System
 *   row). The trigger always shows the current preference as icon + label +
 *   caret, so an explicit choice is visible even when the resolved theme does
 *   not change (System -> Light on a light OS).
 *
 * Announcements fire only for explicit user selections: `useTheme` bumps
 * `revision` solely on user commits, so live OS flips and cross-tab sync stay
 * silent. The menu trigger keeps a constant accessible name ("Color theme")
 * so restoring focus to it after a selection cannot double-announce the live
 * region's message.
 */
export function ThemeToggle({ theme, compact = false }: { theme: Theme; compact?: boolean }) {
  const [open, setOpen] = useState(false);
  const [message, setMessage] = useState("");
  const menuId = useId();
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const wrapRef = useRef<HTMLDivElement>(null);
  const lastAnnounced = useRef({
    revision: theme.revision,
    pref: theme.pref,
    resolved: theme.resolved,
  });

  useEffect(() => {
    const last = lastAnnounced.current;
    if (theme.revision === last.revision) return; // OS flip / cross-tab sync: silent
    lastAnnounced.current = {
      revision: theme.revision,
      pref: theme.pref,
      resolved: theme.resolved,
    };
    if (theme.pref === last.pref && theme.resolved === last.resolved) return; // no visible change
    setMessage(announcement(theme.pref, theme.resolved));
  }, [theme.revision, theme.pref, theme.resolved]);

  // Click-outside close.
  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: PointerEvent) => {
      const root = wrapRef.current;
      if (root && event.target instanceof Node && !root.contains(event.target)) {
        setOpen(false);
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    return () => document.removeEventListener("pointerdown", onPointerDown);
  }, [open]);

  // Focus the checked row (or the first row) when the menu opens.
  useEffect(() => {
    if (!open) return;
    const menu = menuRef.current;
    const target =
      menu?.querySelector<HTMLElement>('[aria-checked="true"]') ??
      menu?.querySelector<HTMLElement>('[role="menuitemradio"]');
    target?.focus();
  }, [open]);

  const close = (restoreFocus: boolean) => {
    setOpen(false);
    if (restoreFocus) triggerRef.current?.focus();
  };

  const select = (pref: ThemePreference) => {
    theme.setPref(pref);
    close(true);
  };

  const onTriggerKeyDown = (event: React.KeyboardEvent<HTMLButtonElement>) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      setOpen(true);
    } else if (event.key === "Escape" && open) {
      event.preventDefault();
      close(true);
    }
  };

  const onMenuKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    const items = Array.from(
      menuRef.current?.querySelectorAll<HTMLElement>('[role="menuitemradio"]') ?? [],
    );
    if (items.length === 0) return;
    const index = items.indexOf(document.activeElement as HTMLElement);
    switch (event.key) {
      case "ArrowDown":
        event.preventDefault();
        items[(index + 1) % items.length]?.focus();
        break;
      case "ArrowUp":
        event.preventDefault();
        items[(index - 1 + items.length) % items.length]?.focus();
        break;
      case "Home":
        event.preventDefault();
        items[0]?.focus();
        break;
      case "End":
        event.preventDefault();
        items[items.length - 1]?.focus();
        break;
      case "Escape":
        event.preventDefault();
        close(true);
        break;
      case "Tab":
        // Let focus move on naturally; the menu closes behind it.
        setOpen(false);
        break;
    }
  };

  const current = optionFor(theme.pref);
  const systemLabel = `System theme — currently ${resolvedLabel(theme.resolved)}`;

  return (
    <div className={compact ? "theme-toggle theme-toggle--compact" : "theme-toggle"}>
      <fieldset className="theme-toggle__group" aria-label="Color theme">
        {OPTIONS.map((option) => {
          const label = option.pref === "system" ? systemLabel : `${option.label} theme`;
          return (
            <button
              key={option.pref}
              type="button"
              className="theme-toggle__option"
              aria-pressed={theme.pref === option.pref}
              aria-label={label}
              title={label}
              onClick={() => theme.setPref(option.pref)}
            >
              <Icon name={option.icon} size={14} />
              <span className="theme-toggle__option-label">{option.label}</span>
            </button>
          );
        })}
      </fieldset>

      <div className="theme-toggle__menu" ref={wrapRef}>
        <button
          ref={triggerRef}
          type="button"
          className="theme-toggle__trigger"
          aria-haspopup="menu"
          aria-expanded={open}
          aria-controls={open ? menuId : undefined}
          aria-label="Color theme"
          title={`Color theme: ${current.label}${
            theme.pref === "system" ? ` (currently ${resolvedLabel(theme.resolved)})` : ""
          }`}
          onClick={() => setOpen((value) => !value)}
          onKeyDown={onTriggerKeyDown}
        >
          <Icon name={current.icon} size={15} />
          <span className="theme-toggle__trigger-label">{current.label}</span>
          <Icon name="chevron-down" size={12} />
        </button>
        {open ? (
          <div
            ref={menuRef}
            role="menu"
            id={menuId}
            aria-label="Color theme"
            className="theme-toggle__popover"
            onKeyDown={onMenuKeyDown}
          >
            {OPTIONS.map((option) => {
              const checked = theme.pref === option.pref;
              return (
                <button
                  key={option.pref}
                  type="button"
                  role="menuitemradio"
                  aria-checked={checked}
                  tabIndex={-1}
                  className="theme-toggle__menu-item"
                  onClick={() => select(option.pref)}
                >
                  <Icon name={option.icon} size={14} />
                  <span className="theme-toggle__menu-item-label">{option.label}</span>
                  {option.pref === "system" ? (
                    <span className="theme-toggle__menu-resolved">
                      ({resolvedLabel(theme.resolved)})
                    </span>
                  ) : null}
                  {checked ? (
                    <span className="theme-toggle__menu-check">
                      <Icon name="check" size={14} />
                    </span>
                  ) : null}
                </button>
              );
            })}
          </div>
        ) : null}
      </div>

      <span className="visually-hidden theme-toggle__live" aria-live="polite">
        {message}
      </span>
    </div>
  );
}
