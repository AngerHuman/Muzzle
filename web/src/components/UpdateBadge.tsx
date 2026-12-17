import { Icon } from "../icons";
import { deriveUpdateView, type ExclaveRecord, type ExclaveUpdateView } from "../shared/types";

/**
 * The self-update badge for one exclave (`docs/design/self-update.md`).
 *
 * Three states, all derived from the record the hub already pushed — no extra
 * request, and nothing is invented for a record without release metadata:
 *
 * - `available` — the Hub has a release newer than the attested version;
 * - `staged` — the exclave verified it and is waiting for an idle moment;
 * - `failed` — the last attempt failed; the tooltip carries the reason.
 *
 * The Hub's offer is per-exclave: it is the artifact built with that exclave's
 * own certificate, not a shared fleet binary.
 */
export function UpdateBadge({ exclave }: { exclave: ExclaveRecord }) {
  const view: ExclaveUpdateView = deriveUpdateView(exclave);
  if (view === null) return null;

  if (view.kind === "staged") {
    return (
      <span
        className="update-badge update-badge--staged"
        title={`v${view.version} is verified and installs in place at the next idle moment.`}
      >
        <Icon name="clock" size={11} />
        staged v{view.version}
      </span>
    );
  }

  if (view.kind === "failed") {
    return (
      <span
        className="update-badge update-badge--failed"
        title={view.error ?? "The last update attempt failed; the running binary is unchanged."}
      >
        <Icon name="alert" size={11} />
        update failed
      </span>
    );
  }

  return (
    <span className="update-badge" title="The Hub has a newer release for this exclave.">
      <Icon name="download" size={11} />
      update v{view.version}
    </span>
  );
}
