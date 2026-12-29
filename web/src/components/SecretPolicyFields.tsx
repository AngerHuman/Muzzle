import { Icon } from "../icons";
import {
  MAX_NOTE_BYTES,
  MAX_SCOPE_ITEM_LENGTH,
  SECRET_MODE_OPTIONS,
  type SecretModes,
} from "../shared/types";

export const KEY_RE = /^[A-Za-z0-9_.-]{1,128}$/;

/** Client-side parity for the server's key rule, shared by both secret dialogs. */
export function validateSecretKey(key: string): { error: string } | { key: string } {
  const cleanKey = key.trim();
  if (!KEY_RE.test(cleanKey)) {
    return {
      error:
        "Key must be 1–128 characters and use only letters, numbers, dots, dashes or underscores.",
    };
  }
  return { key: cleanKey };
}
const SCOPE_SEPARATOR = /[,\n]/;
const MAX_SCOPE_ITEMS = 32;
const textEncoder = new TextEncoder();

export function byteLength(value: string): number {
  return textEncoder.encode(value).length;
}

/** Comma- or newline-separated list, trimmed and de-duplicated in place. */
function parseScope(raw: string): string[] {
  const items = raw
    .split(SCOPE_SEPARATOR)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);

  return [...new Set(items)];
}

export function scopeText(items: string[]): string {
  return items.join(", ");
}

/**
 * Validates the policy fields shared by local and bound secret dialogs.
 * Returns either a validation error message or the parsed scope arrays.
 */
export function validatePolicyFields(input: {
  domains: string;
  bins: string;
  note: string;
}): { error: string } | { allowedDomains: string[]; allowedBins: string[]; note: string } {
  const allowedDomains = parseScope(input.domains);
  const allowedBins = parseScope(input.bins);
  if (allowedDomains.length > MAX_SCOPE_ITEMS || allowedBins.length > MAX_SCOPE_ITEMS) {
    return { error: `Each scope list holds at most ${MAX_SCOPE_ITEMS} entries.` };
  }
  const tooLongScope = [...allowedDomains, ...allowedBins].find(
    (item) => item.length > MAX_SCOPE_ITEM_LENGTH,
  );
  if (tooLongScope !== undefined) {
    return { error: `Scope items must be at most ${MAX_SCOPE_ITEM_LENGTH} characters.` };
  }
  if (allowedBins.some((bin) => bin.includes("/"))) {
    return { error: "Allowed binaries must be bare names — no paths." };
  }
  if (byteLength(input.note) > MAX_NOTE_BYTES) {
    return { error: `Note must be at most ${Math.floor(MAX_NOTE_BYTES / 1024)} KiB.` };
  }
  return { allowedDomains, allowedBins, note: input.note.trim() };
}

interface Props {
  modes: SecretModes;
  onToggleMode: (mode: keyof SecretModes) => void;
  /**
   * Approval gating (0.10.0 PR 2/4): when the handler is provided, the
   * "Require approval" toggle renders and the draft carries the flag; surfaces
   * that do not wire it yet omit both props and see no toggle.
   */
  requireApproval?: boolean;
  onRequireApprovalChange?: (value: boolean) => void;
  domains: string;
  onDomainsChange: (value: string) => void;
  bins: string;
  onBinsChange: (value: string) => void;
  note: string;
  onNoteChange: (value: string) => void;
}

/** Shared gateway policy controls: access modes, allowed domains/binaries, and note. */
export function SecretPolicyFields({
  modes,
  onToggleMode,
  requireApproval,
  onRequireApprovalChange,
  domains,
  onDomainsChange,
  bins,
  onBinsChange,
  note,
  onNoteChange,
}: Props) {
  return (
    <>
      <fieldset className="field field--modes">
        <legend className="field__label">Access modes</legend>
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
      </fieldset>

      {onRequireApprovalChange !== undefined ? (
        <div className="field">
          <span className="field__label">Approval</span>
          <div className="mode-picker">
            <button
              id="secret-require-approval"
              className={`mode-picker__option ${requireApproval === true ? "is-on" : ""}`}
              type="button"
              aria-pressed={requireApproval === true}
              onClick={() => onRequireApprovalChange(requireApproval !== true)}
            >
              <span className="mode-picker__mark">
                {requireApproval === true ? <Icon name="check" size={12} /> : null}
              </span>
              <span className="mode-picker__copy">
                <strong>Require approval</strong>
                <span>
                  Plain, inject and browser access wait for a human decision in the Approvals queue
                </span>
              </span>
            </button>
          </div>
        </div>
      ) : null}

      {modes.plain ? (
        <div className="callout">
          <Icon name="alert" size={17} />
          <p>
            <strong>Plain access is dangerous.</strong> Any agent holding this key can read the raw
            value. Prefer <code>inject</code> or <code>browser</code>.
          </p>
        </div>
      ) : null}

      <div className="field-row field-row--stacked">
        <div className="field">
          <label className="field__label" htmlFor="secret-domains">
            Allowed domains
          </label>
          <input
            id="secret-domains"
            className="input input--mono"
            value={domains}
            onChange={(event) => onDomainsChange(event.target.value)}
            placeholder="api.openai.com, grafana.example.com"
            autoComplete="off"
            spellCheck={false}
          />
          <span className="field__hint">Comma-separated, used by Browser mode.</span>
        </div>

        <div className="field">
          <label className="field__label" htmlFor="secret-bins">
            Allowed binaries
          </label>
          <input
            id="secret-bins"
            className="input input--mono"
            value={bins}
            onChange={(event) => onBinsChange(event.target.value)}
            placeholder="git, psql"
            autoComplete="off"
            spellCheck={false}
          />
          <span className="field__hint">
            Empty means allow-all. Values containing a path are rejected.
          </span>
        </div>
      </div>

      <div className="field">
        <label className="field__label" htmlFor="secret-note">
          Note
        </label>
        <textarea
          id="secret-note"
          className="input input--area"
          value={note}
          onChange={(event) => onNoteChange(event.target.value)}
          placeholder="http://192.0.2.10:8096 — Media on the media host"
          autoComplete="off"
          spellCheck={false}
          rows={2}
        />
        <span className="field__hint">
          Not secret: stored in plaintext and shown to agents in list_secrets.
        </span>
      </div>
    </>
  );
}
