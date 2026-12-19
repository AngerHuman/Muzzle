import { Fragment, type KeyboardEvent, type RefObject, useRef, useState } from "react";
import { Icon } from "../icons";
import { type ExclaveRecord, OPS_METHOD_NAMES } from "../shared/types";
import {
  countAdvancedFilters,
  hasActiveFilters,
  LOG_CATEGORIES,
  type LogCategory,
  OUTCOME_LABELS,
  opFamily,
  UNIFIED_OUTCOMES,
  type UnifiedFilterState,
  type UnifiedOutcome,
} from "../shared/unified-logs";
import { Button } from "./Button";
import { SelectWrap } from "./SelectWrap";

export interface LogsFilterBarProps {
  filter: UnifiedFilterState;
  exclaves: ExclaveRecord[] | null;
  /** A deep-linked exclave the fleet list does not know: shown as a chip. */
  unknownExclaveId: string | null;
  /** Loaded rows per family, for the pill counts (honors non-family filters). */
  counts: Record<LogCategory, number>;
  /** Rows the Errors & Denied preset would keep, for its badge. */
  triageCount: number;
  onChange: (patch: Partial<UnifiedFilterState>) => void;
  onClear: () => void;
  searchRef: RefObject<HTMLInputElement | null>;
}

/**
 * The two-tier filter bar of the unified feed.
 *
 * Row 1 is the primary segmented control — category pills plus the one-click
 * Errors & Denied triage preset. The pills are a `radiogroup` with roving
 * tabindex and arrow-key selection (one tab stop; arrows move and check),
 * not a `tablist`: they filter one unified view rather than swapping panels.
 * Row 2 holds the instant search (always visible, `/` focuses it) and the
 * advanced controls — exclave, outcome, method, Clear — which collapse
 * behind a Filters (N) toggle on narrow screens.
 *
 * Exclave, method and the outcome routing ride the server reads and the
 * watch frame (see `deriveServerScope`); family and search filter the loaded
 * rows in place. Anything still refined client-side is stated by the scope
 * hint so an operator never confuses it with a full-history search.
 */
export function LogsFilterBar({
  filter,
  exclaves,
  unknownExclaveId,
  counts,
  triageCount,
  onChange,
  onClear,
  searchRef,
}: LogsFilterBarProps) {
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const radioRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const { family, errorsOnly, outcome, exclaveId, method, q } = filter;
  // A method names an op; the Sudo category is the sudo_rows lifecycle,
  // which carries no method — the select is contextual and disabled there.
  const methodDisabled = family === "sudo";
  // Method options follow the category so an impossible pairing cannot be
  // picked; the active value stays visible even when it predates the category.
  const methodOptions = OPS_METHOD_NAMES.filter(
    (name) => family === "all" || opFamily(name) === family || name === method,
  );
  const secondaryActive = countAdvancedFilters(filter);
  const anyActive = hasActiveFilters(filter);

  /** Roving radiogroup: arrows move the selection and the focus together. */
  const onCatsKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const keys = ["ArrowRight", "ArrowDown", "ArrowLeft", "ArrowUp"];
    if (!keys.includes(event.key)) return;
    event.preventDefault();
    event.stopPropagation();
    const current = LOG_CATEGORIES.findIndex((category) => category.value === family);
    const delta = event.key === "ArrowRight" || event.key === "ArrowDown" ? 1 : -1;
    const next = (current + delta + LOG_CATEGORIES.length) % LOG_CATEGORIES.length;
    const nextCategory = LOG_CATEGORIES[next];
    if (!nextCategory) return;
    onChange({ family: nextCategory.value });
    radioRefs.current[next]?.focus();
  };

  return (
    <div className="logs-toolbar">
      <div className="logs-toolbar__row">
        <div
          className="logs-cats"
          role="radiogroup"
          aria-label="Log category"
          onKeyDown={onCatsKeyDown}
        >
          {LOG_CATEGORIES.map((category, index) => (
            <Fragment key={category.value}>
              {/* biome-ignore lint/a11y/useSemanticElements: the pills are a styled segmented control — native radio inputs cannot render as pills — and the radiogroup semantics (exactly one category active) are the point, per the approved design */}
              <button
                ref={(element) => {
                  radioRefs.current[index] = element;
                }}
                type="button"
                role="radio"
                aria-checked={family === category.value}
                tabIndex={family === category.value ? 0 : -1}
                className="logs-cat"
                onClick={() => onChange({ family: category.value })}
              >
                {category.label}
                <span className="logs-cat__count">{counts[category.value]}</span>
              </button>
            </Fragment>
          ))}
        </div>
        <button
          type="button"
          aria-pressed={errorsOnly}
          className="logs-triage"
          title="Keeps err, denied and revoked rows across both sources; expired and reported-without-exit-code rows are excluded"
          onClick={() => onChange({ errorsOnly: !errorsOnly })}
        >
          <Icon name="alert" size={12} />
          Errors &amp; Denied
          <span className="logs-cat__count">{triageCount}</span>
        </button>
        <button
          type="button"
          className="logs-advanced-toggle"
          aria-expanded={advancedOpen}
          aria-controls="logs-advanced-panel"
          onClick={() => setAdvancedOpen((open) => !open)}
        >
          Filters{secondaryActive > 0 ? ` (${secondaryActive})` : ""}
        </button>
      </div>

      <div className="logs-toolbar__row">
        <div className="logs-search">
          <Icon name="search" size={14} />
          <input
            ref={searchRef}
            type="text"
            value={q}
            placeholder="Search key, command, arg, error, id…  ( / )"
            aria-label="Search loaded events"
            title="Instant search over the loaded rows — press / to focus, Esc to clear"
            onChange={(event) => onChange({ q: event.target.value })}
          />
          {q !== "" ? (
            <button
              type="button"
              className="logs-search__clear"
              aria-label="Clear search"
              onClick={() => onChange({ q: "" })}
            >
              <Icon name="x" size={12} />
            </button>
          ) : null}
        </div>
        <div
          id="logs-advanced-panel"
          className={advancedOpen ? "logs-advanced logs-advanced--open" : "logs-advanced"}
        >
          <SelectWrap
            iconSize={14}
            aria-label="Filter by exclave"
            value={exclaveId}
            onChange={(event) => onChange({ exclaveId: event.target.value })}
          >
            <option value="">All exclaves</option>
            {unknownExclaveId !== null ? (
              <option value={unknownExclaveId}>{unknownExclaveId} (unknown)</option>
            ) : null}
            {(exclaves ?? []).map((exclave) => (
              <option key={exclave.id} value={exclave.id}>
                {exclave.name}
              </option>
            ))}
          </SelectWrap>
          <SelectWrap
            iconSize={14}
            aria-label="Filter by outcome"
            value={outcome}
            onChange={(event) => onChange({ outcome: event.target.value as "" | UnifiedOutcome })}
          >
            <option value="">All outcomes</option>
            {UNIFIED_OUTCOMES.map((value) => (
              <option key={value} value={value}>
                {OUTCOME_LABELS[value]}
              </option>
            ))}
          </SelectWrap>
          <SelectWrap
            iconSize={14}
            aria-label="Filter by method"
            value={method}
            disabled={methodDisabled}
            title={
              methodDisabled
                ? "Sudo rows carry no op method"
                : "Lifecycle methods (sudo.request/status/report) render raw: with a method active the sudo source is not fetched, so folding cannot hide them"
            }
            onChange={(event) => onChange({ method: event.target.value })}
          >
            <option value="">All methods</option>
            {methodOptions.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </SelectWrap>
          {anyActive ? (
            <Button variant="quiet" size="small" icon="x" onClick={onClear}>
              Clear
            </Button>
          ) : null}
        </div>
      </div>

      {unknownExclaveId !== null ? (
        <div className="logs-unknown-exclave">
          <span>
            Filtering to unknown exclave <code>{unknownExclaveId}</code> — it is not in the current
            fleet list.
          </span>
          <Button variant="quiet" size="small" icon="x" onClick={() => onChange({ exclaveId: "" })}>
            Clear exclave
          </Button>
        </div>
      ) : null}
    </div>
  );
}
