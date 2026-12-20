import type { RefObject } from "react";
import type { Theme } from "../hooks/useTheme";
import { Icon } from "../icons";
import { IconButton } from "./Button";
import { ThemeToggle } from "./ThemeToggle";

export function Topbar({
  title,
  mockApi,
  theme,
  menuOpen,
  onOpenMenu,
  menuButtonRef,
}: {
  title: string;
  mockApi: boolean;
  theme: Theme;
  menuOpen: boolean;
  onOpenMenu: () => void;
  /** Forwarded to the menu trigger so the shell can restore focus on close. */
  menuButtonRef: RefObject<HTMLButtonElement | null>;
}) {
  return (
    <header className="topbar">
      <div className="topbar__left">
        <IconButton
          ref={menuButtonRef}
          className="topbar__menu"
          icon="menu"
          size={19}
          label="Open navigation"
          aria-expanded={menuOpen}
          aria-controls="app-sidebar"
          onClick={onOpenMenu}
        />
        <div className="breadcrumb" aria-current="page">
          <span className="breadcrumb__root">Console</span>
          <span className="breadcrumb__sep">/</span>
          <span className="breadcrumb__current">{title}</span>
        </div>
      </div>

      <div className="topbar__right">
        {mockApi ? (
          <span className="env-pill" title="Mock API · in-memory data">
            <span className="status-dot status-dot--pulse" />
            <span>Mock API</span>
          </span>
        ) : null}
        <span className="topbar__chat">
          <Icon name="shield" size={14} />
          Zero-exposure
        </span>
        <ThemeToggle theme={theme} />
      </div>
    </header>
  );
}
