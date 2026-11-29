import { Icon, type IconName, LogoMark } from "../icons";
import type { SessionUser } from "../shared/types";

interface NavItem {
  path: string;
  label: string;
  icon: IconName;
  hint: string;
}

const navigation: NavItem[] = [
  { path: "/exclaves", label: "Exclaves", icon: "exclaves", hint: "Build & download agents" },
  { path: "/secrets", label: "Secrets", icon: "key", hint: "Access modes & scope" },
  { path: "/sources", label: "Sources", icon: "server", hint: "External secret stores" },
  { path: "/logs", label: "Logs", icon: "clock", hint: "Exclave ops activity" },
];

export function Sidebar({
  path,
  user,
  mockApi,
  menuOpen,
  onNavigate,
  onLogout,
  onCloseMenu,
}: {
  path: string;
  user: SessionUser;
  mockApi: boolean;
  menuOpen: boolean;
  onNavigate: (path: string) => void;
  onLogout: () => void;
  onCloseMenu: () => void;
}) {
  return (
    <>
      <div
        className={`sidebar-scrim ${menuOpen ? "is-open" : ""}`}
        onClick={onCloseMenu}
        aria-hidden="true"
      />
      <aside className={`sidebar ${menuOpen ? "is-open" : ""}`}>
        <div className="sidebar__brand">
          <a
            className="brand"
            href="/exclaves"
            onClick={(event) => {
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
          <button
            className="icon-button sidebar__close"
            type="button"
            onClick={onCloseMenu}
            aria-label="Close navigation"
          >
            <Icon name="x" size={17} />
          </button>
        </div>

        <nav className="sidebar__nav" aria-label="Main navigation">
          <div className="sidebar__label">Workspace</div>
          {navigation.map((item) => {
            const active = path === item.path || path.startsWith(`${item.path}/`);
            return (
              <a
                key={item.path}
                className={`nav-item ${active ? "is-active" : ""}`}
                href={item.path}
                aria-current={active ? "page" : undefined}
                onClick={(event) => {
                  event.preventDefault();
                  onNavigate(item.path);
                  onCloseMenu();
                }}
              >
                <span className="nav-item__icon">
                  <Icon name={item.icon} size={17} />
                </span>
                <span className="nav-item__copy">
                  <span className="nav-item__label">{item.label}</span>
                  <span className="nav-item__hint">{item.hint}</span>
                </span>
                {active ? <span className="nav-item__pip" /> : null}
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
            <button
              className="icon-button"
              type="button"
              onClick={onLogout}
              aria-label="Sign out"
              title="Sign out"
            >
              <Icon name="logout" size={17} />
            </button>
          </div>

          <div className="sidebar__version">
            <span>Muzzle v0.1.0</span>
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
