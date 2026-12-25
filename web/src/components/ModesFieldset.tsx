import type { ReactNode } from "react";
import { Icon } from "../icons";
import { SECRET_MODE_OPTIONS, type SecretModes } from "../shared/types";

interface Props {
  modes: SecretModes;
  /** Toggles one mode; the caller clears its error state here. */
  onToggleMode: (mode: keyof SecretModes) => void;
  /**
   * The hint under the picker. Each dialog words it for its own flow (create
   * vs. edit), so it is a prop rather than shared text.
   */
  hint: string;
  /** Content of the plain-access warning callout, shown while `plain` is on. */
  plainWarning: ReactNode;
  legend?: string;
}

/**
 * The access-mode picker shared by the source dialogs: one fieldset, one
 * option list, one callout shape. `SECRET_MODE_OPTIONS` keeps the semantics
 * and ordering in a single list; the dialogs differ only in their hint and
 * warning wording, which stay props.
 */
export function ModesFieldset({
  modes,
  onToggleMode,
  hint,
  plainWarning,
  legend = "Default access modes",
}: Props) {
  return (
    <>
      <fieldset className="field field--modes">
        <legend className="field__label">{legend}</legend>
        <div className="mode-picker">
          {SECRET_MODE_OPTIONS.map((option) => (
            <button
              className={`mode-picker__option ${modes[option.key] ? "is-on" : ""}`}
              type="button"
              key={option.key}
              onClick={() => onToggleMode(option.key)}
              aria-pressed={modes[option.key]}
            >
              <span className="mode-picker__mark">
                {modes[option.key] ? <Icon name="check" size={12} /> : null}
              </span>
              <span className="mode-picker__copy">
                <strong>{option.label}</strong>
                <span>{option.description}</span>
              </span>
            </button>
          ))}
        </div>
        <span className="field__hint">{hint}</span>
      </fieldset>

      {modes.plain ? (
        <div className="callout">
          <Icon name="alert" size={17} />
          <p>{plainWarning}</p>
        </div>
      ) : null}
    </>
  );
}

/**
 * The plain-access warning both source dialogs show while `plain` is on —
 * identical wording in create and edit, so it lives here once.
 */
export const SOURCE_PLAIN_WARNING: ReactNode = (
  <>
    <strong>Plain access is dangerous.</strong> Items imported from this source will be readable in
    the clear by any agent holding their key. Prefer <code>inject</code>.
  </>
);
