import { Icon } from "../icons";
import { IconButton } from "./Button";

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
        <IconButton
          className="topbar__menu"
          icon="menu"
          size={19}
          label="Open navigation"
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
      </div>
    </header>
  );
}
