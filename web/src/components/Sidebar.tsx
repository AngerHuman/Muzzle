import type { MouseEvent } from "react";
import { Icon, LogoMark } from "../icons";
import { SHELL_ROUTES } from "../shared/routes";
import type { SessionUser } from "../shared/types";
import { IconButton } from "./Button";

/**
 * A plain left click is the shell's to handle; Cmd/Ctrl/Shift/Alt and a
 * non-primary button are the browser's (new tab, new window, download). Taking
 * those would break links that look like links.
 */
function isPlainClick(event: MouseEvent<HTMLAnchorElement>): boolean {
  return event.button === 0 && !(event.metaKey || event.ctrlKey || event.shiftKey || event.altKey);
}

export function Sidebar({
  path,
  user,
  mockApi,
  version,
  commit,
  menuOpen,
  pendingCount = 0,
  onNavigate,
  onLogout,
  onCloseMenu,
}: {
  path: string;
  user: SessionUser;
  mockApi: boolean;
  /** Product version reported by `/api/health`; `null` until the probe answers. */
  version: string | null;
  /** Commit reported by `/api/health`; shown as the version's tooltip. */
  commit: string | null;
  menuOpen: boolean;
  /** Live pending-approval count behind the Approvals badge (0 hides it). */
  pendingCount?: number;
  onNavigate: (path: string) => void;
  onLogout: () => void;
  onCloseMenu: () => void;
}) {
  return (
    <>
      {/* A real control, not a decorative div: a mouse user could dismiss the
          menu by clicking the scrim and a keyboard user could not. It leaves
          the tab order while the menu is closed. */}
      <button
        type="button"
        className={`sidebar-scrim ${menuOpen ? "is-open" : ""}`}
        onClick={onCloseMenu}
        tabIndex={menuOpen ? 0 : -1}
        aria-label="Close navigation"
      />
      <aside id="app-sidebar" className={`sidebar ${menuOpen ? "is-open" : ""}`}>
        <div className="sidebar__brand">
          <a
            className="brand"
            href="/exclaves"
            onClick={(event) => {
              if (!isPlainClick(event)) return;
              event.preventDefault();
              onNavigate("/exclaves");
              onCloseMenu();
            }}
          >
            <span className="brand__mark">
              <LogoMark size={22} />
            </span>
            <span className="brand__text">
              <span className="brand__name">Muzzle</span>
              <span className="brand__tag">Web console</span>
            </span>
          </a>
          <IconButton
            className="sidebar__close"
            icon="x"
            label="Close navigation"
            onClick={onCloseMenu}
          />
        </div>

        <nav className="sidebar__nav" aria-label="Main navigation">
          <div className="sidebar__label">Workspace</div>
          {SHELL_ROUTES.map((item) => {
            const active = path === item.path || path.startsWith(`${item.path}/`);
            const showBadge = item.path === "/approvals" && pendingCount > 0;
            return (
              <a
                key={item.path}
                className={`nav-item ${active ? "is-active" : ""}`}
                href={item.path}
                aria-current={active ? "page" : undefined}
                onClick={(event) => {
                  if (!isPlainClick(event)) return;
                  event.preventDefault();
                  onNavigate(item.path);
                  onCloseMenu();
                }}
              >
                <span className="nav-item__icon">
                  <Icon name={item.icon} size={17} />
                </span>
                <span className="nav-item__copy">
                  <span className="nav-item__label">{item.title}</span>
                  <span className="nav-item__hint">{item.hint}</span>
                </span>
                {showBadge ? (
                  <>
                    {/* The count itself is decorative for AT: the hidden text
                        next to it carries the meaning (PR 4 review). */}
                    <span
                      className="nav-item__badge"
                      aria-hidden="true"
                      title={`${pendingCount} pending approval${pendingCount === 1 ? "" : "s"}`}
                    >
                      {pendingCount}
                    </span>
                    <span className="visually-hidden">
                      {pendingCount} pending approval{pendingCount === 1 ? "" : "s"}
                    </span>
                  </>
                ) : null}
                {/* The badge already marks the item; a second auto-margin pip
                    next to it would collide (PR 4 review). */}
                {active && !showBadge ? <span className="nav-item__pip" /> : null}
              </a>
            );
          })}
        </nav>

        <div className="sidebar__bottom">
          {mockApi ? (
            <div className="mock-card">
              <div className="mock-card__head">
                <span className="status-dot status-dot--pulse" />
                <span>Mock API</span>
              </div>
              <p>Exclaves and secrets are served from an in-memory demo store.</p>
            </div>
          ) : null}

          <div className="sidebar__user">
            <span className="avatar">{initials(user.name)}</span>
            <span className="sidebar__user-copy">
              <span className="sidebar__user-name">{user.name}</span>
              <span className="sidebar__user-role">{user.role}</span>
            </span>
            <IconButton icon="logout" label="Sign out" title="Sign out" onClick={onLogout} />
          </div>

          <div className="sidebar__version">
            {/* The version comes from the Hub, not from the bundle: a bumped
                product version never needs a console rebuild to show. */}
            <span title={commit ? `commit ${commit}` : undefined}>
              {version ? `Muzzle v${version}` : "Muzzle"}
            </span>
            <span>Zero-exposure gateway</span>
          </div>
        </div>
      </aside>
    </>
  );
}

function initials(name: string): string {
  return name
    .split(/[\s_-]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase() ?? "")
    .join("");
}
