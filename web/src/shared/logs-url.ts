import {
  EMPTY_FILTER_STATE,
  isUnifiedUid,
  normalizeFilter,
  parseLogCategory,
  parseOpsMethod,
  parseUnifiedOutcome,
  type UnifiedFilterState,
} from "./unified-logs";

/** The filter/selection state the Logs URL carries, so a view can be deep-linked. */
export interface LogsUrlState {
  filter: UnifiedFilterState;
  inspect: string | null;
}

/** The one parameter-name table for the Logs deep link. */
const URL_PARAMS = {
  family: "family",
  errors: "errors",
  outcome: "outcome",
  exclave: "exclave",
  method: "method",
  q: "q",
  inspect: "inspect",
} as const;

/**
 * Parses the deep-link state out of a query string. Every value is validated
 * against its vocabulary — an unknown family, outcome or method is dropped
 * rather than trusted; an unknown exclave is kept (the filter bar shows a
 * removable chip for it once the fleet list loads); an incompatible method
 * under the Sudo category is cleared by `normalizeFilter`; a malformed
 * inspect uid is dropped.
 */
export function parseLogsUrl(search: string): LogsUrlState {
  const params = new URLSearchParams(search);
  const filter = normalizeFilter({
    family: parseLogCategory(params.get(URL_PARAMS.family)),
    errorsOnly: params.get(URL_PARAMS.errors) === "1",
    outcome: parseUnifiedOutcome(params.get(URL_PARAMS.outcome)),
    exclaveId: params.get(URL_PARAMS.exclave) ?? "",
    method: parseOpsMethod(params.get(URL_PARAMS.method)),
    q: params.get(URL_PARAMS.q) ?? "",
  });
  const inspect = params.get(URL_PARAMS.inspect);
  return { filter, inspect: isUnifiedUid(inspect) ? inspect : null };
}

/**
 * Serializes the state back into a query string (no leading `?`). Empty
 * values are omitted, so the honest default state is the bare path.
 */
export function serializeLogsUrl(state: LogsUrlState): string {
  const { filter } = state;
  const params = new URLSearchParams();
  if (filter.family !== "all") params.set(URL_PARAMS.family, filter.family);
  if (filter.errorsOnly) params.set(URL_PARAMS.errors, "1");
  if (filter.outcome !== "") params.set(URL_PARAMS.outcome, filter.outcome);
  if (filter.exclaveId !== "") params.set(URL_PARAMS.exclave, filter.exclaveId);
  if (filter.method !== "") params.set(URL_PARAMS.method, filter.method);
  if (filter.q !== "") params.set(URL_PARAMS.q, filter.q);
  if (state.inspect !== null) params.set(URL_PARAMS.inspect, state.inspect);
  return params.toString();
}

/** The deep-link state of a bare URL: every filter empty, nothing inspected. */
export const EMPTY_LOGS_URL: LogsUrlState = {
  filter: { ...EMPTY_FILTER_STATE },
  inspect: null,
};
