import { Icon } from "../icons";

export function Topbar({
  title,
  mockApi,
  onOpenMenu,
}: {
  title: string;
  mockApi: boolean;
  onOpenMenu: () => void;
}) {
  return (
    <header className="topbar">
      <div className="topbar__left">
        <button
          className="icon-button topbar__menu"
          type="button"
          onClick={onOpenMenu}
          aria-label="Open navigation"
        >
          <Icon name="menu" size={19} />
        </button>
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
            <span className="env-pill__label">Mock API</span>
          </span>
        ) : null}
        <span className="topbar__chat">
          <Icon name="shield" size={14} />
          Zero-exposure
        </span>
      </div>
    </header>
  );
}
