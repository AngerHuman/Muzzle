import {
  type ExclaveRecord,
  OPS_METHOD_NAMES,
  type OpLogEntry,
  type OpLogStatus,
  type OpsMethodName,
  type SudoRequestListItem,
  type SudoRequestStatus,
} from "./types";

/**
 * The canonical client-side model of the unified Logs feed ("the host flight
 * recorder"): one chronological ledger over two server sources — `ops_log`
 * rows (`GET /api/logs`) and `sudo_requests` rows (`GET /api/sudo/requests`).
 *
 * Sudo lifecycle RPCs (`sudo.request` / `sudo.status` / `sudo.report`) are
 * folded into the single rich `sudo:` row they belong to instead of appearing
 * as three noisy op rows. The fold is a *positive claim*: an op row is
 * suppressed only when a loaded sudo row provably owns it (matching
 * `requestId`, or — for a `sudo.request` without an idempotency key — the
 * same exclave and command within a ±2 s window). Anything unclaimed stays
 * visible, so a page-depth drift between the two sources can never silently
 * hide an event, and a failed `sudo.request` (which never created a
 * `sudo_requests` row) is always kept.
 */

/** The visual family an event belongs to; drives the row rail and kind badge. */
export type LogFamily = "secrets" | "sudo" | "system";

/** The category pills: one unified view, filtered by family. */
export type LogCategory = "all" | LogFamily;

/**
 * The unified outcome vocabulary. Op rows carry `ok`/`err` only; sudo rows
 * fold their lifecycle into the same scale so one Outcome filter and one
 * Errors & Denied preset work across both sources. `unknown` is a reported
 * run whose exclave sent neither an exit code nor a signal — neither a
 * success nor a failure may be claimed for it, so it reads muted and stays
 * out of the triage preset and the Outcome dropdown.
 */
export type UnifiedOutcome =
  | "ok"
  | "err"
  | "pending"
  | "denied"
  | "revoked"
  | "expired"
  | "unknown";

/** The Outcome dropdown options, in display order. */
export const UNIFIED_OUTCOMES: readonly UnifiedOutcome[] = [
  "ok",
  "err",
  "pending",
  "denied",
  "revoked",
  "expired",
];

/** Outcomes the one-click triage preset keeps. */
export const TRIAGE_OUTCOMES: readonly UnifiedOutcome[] = ["err", "denied", "revoked"];

/** True when the Errors & Denied preset keeps this outcome. */
export function isTriageOutcome(outcome: UnifiedOutcome): boolean {
  return TRIAGE_OUTCOMES.includes(outcome);
}

/** Outcomes no ops row can ever carry: the ops source is skipped for them. */
export const SUDO_ONLY_OUTCOMES: readonly UnifiedOutcome[] = [
  "pending",
  "denied",
  "revoked",
  "expired",
];

/** True when no ops row can carry this outcome (sudo lifecycle only). */
export function isSudoOnlyOutcome(outcome: UnifiedOutcome): boolean {
  return SUDO_ONLY_OUTCOMES.includes(outcome);
}

/** Human-readable labels for the Outcome dropdown (the value stays the wire word). */
export const OUTCOME_LABELS: Record<UnifiedOutcome, string> = {
  ok: "Success (ok)",
  err: "Error (err)",
  pending: "Pending",
  denied: "Denied",
  revoked: "Revoked",
  expired: "Expired",
  unknown: "Reported · no exit code",
};

/** Hard ceiling on kept rows: the history is deep, the browser is not. */
export const MAX_UNIFIED_ROWS = 2_000;

/** Page size for both sources; the sudo REST cap is 200, ops allows more. */
export const UNIFIED_PAGE_LIMIT = 200;

// --- the sudo method vocabulary ------------------------------------------------

/** The sudo lifecycle RPCs, typed against the protocol's ops catalog. */
export const SUDO_REQUEST_METHOD: OpsMethodName = "sudo.request";
export const SUDO_STATUS_METHOD: OpsMethodName = "sudo.status";
export const SUDO_REPORT_METHOD: OpsMethodName = "sudo.report";
/** The pre-HELLO mTLS installer token mint: sudo family, but never folded. */
export const SUDO_EXECD_TOKEN_METHOD: OpsMethodName = "sudo.execdDownloadToken";

/** The sudo lifecycle RPCs that fold into a `sudo:` row when claimed. */
export const SUDO_LIFECYCLE_METHODS: readonly OpsMethodName[] = [
  SUDO_REQUEST_METHOD,
  SUDO_STATUS_METHOD,
  SUDO_REPORT_METHOD,
];

/** True for the three lifecycle RPCs that fold into a sudo row. */
export function isSudoLifecycleMethod(method: string | null | undefined): boolean {
  return (
    method !== null &&
    method !== undefined &&
    SUDO_LIFECYCLE_METHODS.includes(method as OpsMethodName)
  );
}

/**
 * True for the live ops that can create or finish a sudo row and therefore
 * nudge a silent sudo re-read. `sudo.status` polling cannot change a row, so
 * it schedules nothing.
 */
export function nudgesSudoRow(method: string | null | undefined): boolean {
  return method === SUDO_REQUEST_METHOD || method === SUDO_REPORT_METHOD;
}

/** The window (ms) a keyless `sudo.request` op may drift from its row. */
const SUDO_CLAIM_WINDOW_MS = 2_000;

// --- row identity -----------------------------------------------------------------

/** The unified uid of an ops row. */
export function opUid(id: number): string {
  return `op:${id}`;
}

/** The unified uid of a sudo row. */
export function sudoUid(id: string): string {
  return `sudo:${id}`;
}

/** True for a well-formed unified uid (`op:<id>` / `sudo:<requestId>`). */
export function isUnifiedUid(value: string | null): value is string {
  return value !== null && /^(op|sudo):[^\s]+$/.test(value);
}

/** One event of the unified feed. */
export interface UnifiedLogItem {
  /** Globally unique key: `op:${id}` or `sudo:${requestId}`. */
  uid: string;
  kind: "op" | "sudo";
  family: LogFamily;
  /** Canonical sort timestamp: `entry.ts` or `sudo.createdAt`. */
  ts: string;
  tsMs: number;
  exclaveId: string;
  /** Snapshot name (ops carry their own; sudo rows resolve from the fleet). */
  exclaveName: string | null;
  /** Primary monospace subject: the secret key, the sudo command, the method. */
  subject: string;
  /** Secondary preview: the op method, the args preview, the request id. */
  subtitle: string | null;
  outcome: UnifiedOutcome;
  durationMs: number | null;
  /** Present when kind === "op". */
  op?: OpLogEntry;
  /** Present when kind === "sudo". */
  sudo?: SudoRequestListItem;
}

// --- filter state and server-scope routing -----------------------------------

/**
 * The complete filter state of the Logs page. The hook owns it so a change
 * can clear the rows synchronously (old rows never render under a new
 * label); the page reads it for the controls and the URL sync.
 */
export interface UnifiedFilterState {
  family: LogCategory;
  errorsOnly: boolean;
  outcome: "" | UnifiedOutcome;
  exclaveId: string;
  method: string;
  q: string;
}

/** Every filter empty: the honest "show me everything" state. */
export const EMPTY_FILTER_STATE: Readonly<UnifiedFilterState> = {
  family: "all",
  errorsOnly: false,
  outcome: "",
  exclaveId: "",
  method: "",
  q: "",
};

/** The category pills, in display order — one list for bar, tally and tests. */
export const LOG_CATEGORIES: readonly { value: LogCategory; label: string }[] = [
  { value: "all", label: "All" },
  { value: "secrets", label: "Secrets" },
  { value: "sudo", label: "Sudo" },
  { value: "system", label: "System" },
];

/** The per-family tally of loaded rows, zero-initialized for every pill. */
export function tallyCategories(items: readonly UnifiedLogItem[]): Record<LogCategory, number> {
  const tally: Record<LogCategory, number> = { all: 0, secrets: 0, sudo: 0, system: 0 };
  for (const item of items) {
    tally.all += 1;
    tally[item.family] += 1;
  }
  return tally;
}

/**
 * The filter normalized for use: a method names an op, so the Sudo category
 * — the sudo_rows lifecycle, which carries no method — never keeps one.
 * Applied in exactly one place per entry point (URL parse, changeFilter).
 */
export function normalizeFilter(filter: UnifiedFilterState): UnifiedFilterState {
  return filter.family === "sudo" && filter.method !== "" ? { ...filter, method: "" } : filter;
}

/** How many advanced controls (exclave, outcome, method, search) are active. */
export function countAdvancedFilters(filter: Readonly<UnifiedFilterState>): number {
  return (
    (filter.exclaveId !== "" ? 1 : 0) +
    (filter.outcome !== "" ? 1 : 0) +
    (filter.method !== "" ? 1 : 0) +
    (filter.q !== "" ? 1 : 0)
  );
}

/** How many filters of any kind are active. */
export function countActiveFilters(filter: Readonly<UnifiedFilterState>): number {
  return (
    countAdvancedFilters(filter) + (filter.family !== "all" ? 1 : 0) + (filter.errorsOnly ? 1 : 0)
  );
}

/** True when any filter is active (the Clear button, the empty-state copy). */
export function hasActiveFilters(filter: Readonly<UnifiedFilterState>): boolean {
  return countActiveFilters(filter) > 0;
}

// --- shared vocabulary validation (URL deep links) ------------------------------

/** A URL family value, or "all" when it names no known category. */
export function parseLogCategory(raw: string | null): LogCategory {
  return raw === "secrets" || raw === "sudo" || raw === "system" ? raw : "all";
}

/** A URL outcome value, or "" when it names no dropdown outcome. */
export function parseUnifiedOutcome(raw: string | null): "" | UnifiedOutcome {
  return raw !== null && UNIFIED_OUTCOMES.includes(raw as UnifiedOutcome)
    ? (raw as UnifiedOutcome)
    : "";
}

/** A URL method value, or "" when it is not in the protocol's ops catalog. */
export function parseOpsMethod(raw: string | null): string {
  return raw !== null && OPS_METHOD_NAMES.includes(raw as OpsMethodName) ? raw : "";
}

/**
 * What the REST endpoints and the live watch are asked for, derived from the
 * filter state. Only the fields the servers can honor route here — family
 * and search stay client-side so category pills switch instantly.
 *
 * Routing rules (each is honored by an existing endpoint parameter, no
 * contract change):
 * - `pending` / `denied` / `revoked` / `expired` are sudo-only outcomes: the
 *   ops source is skipped entirely and the sudo source is queried with its
 *   `status` parameter.
 * - `ok` routes ops `status=ok` and sudo `status=approved`; `err` and the
 *   Errors & Denied preset route ops `status=err`. The sudo half of `ok`,
 *   `err` and the preset is not representable in one status parameter, so
 *   those sudo rows are refined client-side over the loaded pages (the page
 *   says so with a scope hint — `sudoClientRefined`).
 * - An active method filter makes the sudo source irrelevant (sudo rows
 *   carry no method): it is not fetched, which also keeps lifecycle folding
 *   from suppressing the very ops the operator asked for — they render raw.
 */
export interface UnifiedServerScope {
  exclaveId: string;
  method: string;
  opsStatus: OpLogStatus | null;
  sudoStatus: SudoRequestStatus | null;
  opsInScope: boolean;
  sudoInScope: boolean;
  /**
   * The sudo half of the outcome routing is refined client-side over the
   * loaded pages (no single status parameter represents it) — the page states
   * this with a scope hint.
   */
  sudoClientRefined: boolean;
}

export function deriveServerScope(filter: Readonly<UnifiedFilterState>): UnifiedServerScope {
  const sudoOnly = filter.outcome !== "" && SUDO_ONLY_OUTCOMES.includes(filter.outcome);
  const opsInScope = !sudoOnly;
  // A method names an op; sudo rows carry none, so an active method filter
  // makes the sudo source irrelevant (and keeps folding from hiding the
  // requested ops — they render raw instead).
  const sudoInScope = filter.method === "";

  let opsStatus: OpLogStatus | null = null;
  if (filter.errorsOnly || filter.outcome === "err") opsStatus = "err";
  else if (filter.outcome === "ok") opsStatus = "ok";

  let sudoStatus: SudoRequestStatus | null = null;
  switch (filter.outcome) {
    case "pending":
    case "denied":
    case "revoked":
    case "expired":
      sudoStatus = filter.outcome;
      break;
    case "ok":
      sudoStatus = "approved";
      break;
    default:
      sudoStatus = null;
  }

  return {
    exclaveId: filter.exclaveId,
    method: filter.method,
    opsStatus: opsInScope ? opsStatus : null,
    sudoStatus: sudoInScope ? sudoStatus : null,
    opsInScope,
    sudoInScope,
    sudoClientRefined:
      sudoInScope && (filter.errorsOnly || filter.outcome === "ok" || filter.outcome === "err"),
  };
}

/**
 * The fields that change what the servers are asked for. A change here
 * clears the loaded rows and re-reads; anything else (family, search) filters
 * the loaded rows in place. Also the memo key for the live watch frame: a
 * search or category change must not re-send `logs.watch`.
 */
export function serverScopeKey(scope: Readonly<UnifiedServerScope>): string {
  return [
    scope.exclaveId,
    scope.method,
    scope.opsStatus ?? "",
    scope.sudoStatus ?? "",
    scope.opsInScope ? "1" : "0",
    scope.sudoInScope ? "1" : "0",
  ].join("|");
}

// --- exclave name resolution ------------------------------------------------------

/** The fleet's id → name map, built once per snapshot by the feed hook. */
export function exclaveNamesMap(
  exclaves: readonly ExclaveRecord[] | null,
): ReadonlyMap<string, string> {
  return new Map((exclaves ?? []).map((exclave) => [exclave.id, exclave.name]));
}

/** Display name for an item's exclave, with the deleted-exclave fallback. */
export function displayExclaveName(
  item: UnifiedLogItem,
  namesMap: ReadonlyMap<string, string>,
): string {
  return item.exclaveName ?? namesMap.get(item.exclaveId) ?? "deleted exclave";
}

// --- method → family -----------------------------------------------------------------

/**
 * The family a method belongs to. Prefix-based on purpose: a future
 * `secrets.*`/`sudo.*` op is categorized without anyone touching this
 * function. `sudo.execdDownloadToken` (the pre-HELLO mTLS installer token
 * mint) reads as sudo — it belongs to the sudo gate, not to generic system
 * ops — and stays visible because no `sudo_requests` row claims it.
 */
export function opFamily(method: string | null | undefined): LogFamily {
  if (method?.startsWith("secrets.")) return "secrets";
  if (method?.startsWith("sudo.")) return "sudo";
  return "system";
}

/**
 * Parses stored params text into an object, or `null` when it does not parse.
 * `params` is stored text and a clipped payload may not be valid JSON, so
 * callers that need one field fall back to `completePairOf` below.
 */
function parseParams(params: string | null): Record<string, unknown> | null {
  if (!params) return null;
  try {
    const parsed: unknown = JSON.parse(params);
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/**
 * A complete `"field": "…"` pair out of stored params text — JSON first, then
 * a regex for a pair that survived a mid-payload cut. The clip only ever cuts
 * the tail, so a value cut mid-string is not a value worth claiming.
 */
function completePairOf(params: string | null, field: string): string | null {
  const parsed = parseParams(params);
  if (parsed !== null) {
    const value = parsed[field];
    return typeof value === "string" && value !== "" ? value : null;
  }
  if (!params) return null;
  const match = new RegExp(`"${field}"\\s*:\\s*"([^"\\\\]*)"`).exec(params);
  return match?.[1] ? match[1] : null;
}

/** The `key` field of an op's params (the secret a `secrets.*` op asked for). */
export function secretKeyOf(entry: OpLogEntry): string | null {
  return completePairOf(entry.params, "key");
}

/** The `command` field of an op's params (a `sudo.request` command). */
export function commandOf(entry: OpLogEntry): string | null {
  return completePairOf(entry.params, "command");
}

/** The `requestId` field of an op's params (the sudo row an RPC belongs to). */
export function requestIdOf(entry: OpLogEntry): string | null {
  return completePairOf(entry.params, "requestId");
}

/**
 * True when a loaded sudo row provably owns this op row, so the op folds into
 * it instead of rendering as a duplicate.
 *
 * Only `ok` lifecycle ops are ever folded: a failed `sudo.request` never
 * created a `sudo_requests` row and must stay visible, and a failed
 * `sudo.status`/`sudo.report` is evidence the audit trail itself broke.
 * `sudo.execdDownloadToken` has no sudo row at all and is never folded.
 *
 * The claim is positive: a matching `requestId` wins; a keyless
 * `sudo.request` matches on exclave + command within ±2 s; anything else is
 * kept visible rather than guessed away.
 */
export function claimsSudoRow(
  entry: OpLogEntry,
  sudoRows: readonly SudoRequestListItem[],
): boolean {
  if (!isSudoLifecycleMethod(entry.method)) return false;
  if (entry.status !== "ok") return false;
  if (sudoRows.length === 0) return false;

  const requestId = requestIdOf(entry);
  if (requestId !== null) {
    return sudoRows.some((row) => row.id === requestId);
  }
  // `sudo.status`/`sudo.report` always carry a requestId; without one there
  // is no positive claim, so the row stays visible.
  if (entry.method !== SUDO_REQUEST_METHOD) return false;

  const command = commandOf(entry);
  if (command === null) return false;
  const tsMs = Date.parse(entry.ts);
  if (Number.isNaN(tsMs)) return false;
  return sudoRows.some(
    (row) =>
      row.exclaveId === entry.exclaveId &&
      row.command === command &&
      Math.abs(Date.parse(row.createdAt) - tsMs) <= SUDO_CLAIM_WINDOW_MS,
  );
}

// --- sudo row semantics ------------------------------------------------------------

/** The pill tone an outcome renders with. */
export type OutcomeTone = "ok" | "err" | "warn" | "offline";

export interface OutcomePresentation {
  tone: OutcomeTone;
  label: string;
  /** Pulsing dot: a live state (pending decision, unspent grant). */
  pulse: boolean;
}

/**
 * The canonical semantics of one sudo row — every presentation of the row
 * (outcome pill, feed telemetry, lifecycle stepper, inspector) derives from
 * this one descriptor so the branches cannot drift apart.
 */
export interface SudoRowSemantics {
  /** The unified outcome the row folds to. */
  outcome: UnifiedOutcome;
  /** The pill tone, label and pulse of the outcome. */
  tone: OutcomeTone;
  label: string;
  pulse: boolean;
  /** The decision is made (anything but pending). */
  decided: boolean;
  /** The exclave reported back (reportedAt set). */
  reported: boolean;
  /** Terminal without a report: denied, revoked or expired. */
  terminal: boolean;
  /**
   * The honest report line the feed telemetry states — the signal, the exit
   * code, or "no exit code" — or null while the run is unreported.
   */
  reportSummary: string | null;
}

/**
 * One sudo row's semantics, folded from its lifecycle fields. An approved
 * grant that was never spent is a success still in flight (pulsing); a
 * signal or a non-zero exit is a failure; a report that carries neither an
 * exit code nor a signal claims neither (muted "reported", never pulsing).
 */
export function sudoRowSemantics(row: SudoRequestListItem): SudoRowSemantics {
  const decided = row.status !== "pending";
  const reported = row.reportedAt !== null;
  const terminal = row.status === "denied" || row.status === "revoked" || row.status === "expired";
  // The honest report line, for any reported row whatever its status: the
  // signal, the exit code, or an explicit "no exit code" — never an implied
  // success. Null while the run is unreported.
  const reportSummary = reported
    ? row.signal !== null
      ? row.signal
      : row.exitCode !== null
        ? row.exitCode === 0
          ? "exit 0"
          : `exit ${row.exitCode}`
        : "reported · no exit code"
    : null;
  const base = { decided, reported, terminal, reportSummary };

  switch (row.status) {
    case "pending":
      return { ...base, outcome: "pending", tone: "warn", label: "pending", pulse: true };
    case "denied":
      return { ...base, outcome: "denied", tone: "err", label: "denied", pulse: false };
    case "revoked":
      return { ...base, outcome: "revoked", tone: "err", label: "revoked", pulse: false };
    case "expired":
      return { ...base, outcome: "expired", tone: "offline", label: "expired", pulse: false };
    case "approved": {
      if (row.signal !== null) {
        return { ...base, outcome: "err", tone: "warn", label: row.signal, pulse: false };
      }
      if (row.exitCode !== null) {
        const clean = row.exitCode === 0;
        return {
          ...base,
          outcome: clean ? "ok" : "err",
          tone: clean ? "ok" : "err",
          label: clean ? "approved · exit 0" : `exit ${row.exitCode}`,
          pulse: false,
        };
      }
      // Reported without an exit code or signal: neither success nor failure
      // may be claimed — muted, and never pulsing like an unspent grant.
      if (reported) {
        return { ...base, outcome: "unknown", tone: "offline", label: "reported", pulse: false };
      }
      return { ...base, outcome: "ok", tone: "ok", label: "approved", pulse: true };
    }
  }
}

/** The unified outcome of a sudo row, folded from its lifecycle fields. */
export function sudoOutcome(row: SudoRequestListItem): UnifiedOutcome {
  return sudoRowSemantics(row).outcome;
}

/**
 * How one sudo row's outcome reads: the pill tone, the label, and whether
 * the dot pulses. Derived from `sudoRowSemantics` so the pill, the telemetry
 * and the stepper can never disagree.
 */
export function sudoOutcomePresentation(row: SudoRequestListItem): OutcomePresentation {
  const semantics = sudoRowSemantics(row);
  return { tone: semantics.tone, label: semantics.label, pulse: semantics.pulse };
}

function toTsMs(ts: string): number {
  const parsed = Date.parse(ts);
  return Number.isNaN(parsed) ? 0 : parsed;
}

/**
 * Normalizes one ops-log row into the unified model. Lifecycle folding is
 * NOT decided here — `claimsSudoRow` needs the loaded sudo rows, so the
 * feed hook applies it while merging.
 */
export function normalizeOpLog(entry: OpLogEntry): UnifiedLogItem {
  const family = opFamily(entry.method);
  const method = entry.method;
  let subject: string;
  let subtitle: string | null = null;

  if (family === "secrets") {
    subject = secretKeyOf(entry) ?? method ?? "—";
    subtitle = subject === method ? null : method;
  } else if (method === SUDO_REQUEST_METHOD) {
    subject = commandOf(entry) ?? method;
    subtitle = subject === method ? null : method;
  } else if (method === SUDO_EXECD_TOKEN_METHOD) {
    subject = "execd download token";
    subtitle = method;
  } else if (method === SUDO_STATUS_METHOD || method === SUDO_REPORT_METHOD) {
    // Unclaimed or failed lifecycle RPCs stay visible as raw rows; the
    // request id is the one field that says which elevation they belong to.
    subject = method;
    subtitle = requestIdOf(entry);
  } else {
    subject = method ?? "—";
  }

  return {
    uid: opUid(entry.id),
    kind: "op",
    family,
    ts: entry.ts,
    tsMs: toTsMs(entry.ts),
    exclaveId: entry.exclaveId,
    exclaveName: entry.exclaveName,
    subject,
    subtitle,
    outcome: entry.status === "ok" ? "ok" : "err",
    durationMs: entry.durationMs,
    op: entry,
  };
}

/** Normalizes one `sudo_requests` list row into the unified model. */
export function normalizeSudoRequest(
  row: SudoRequestListItem,
  exclaveName: string | null = null,
): UnifiedLogItem {
  return {
    uid: sudoUid(row.id),
    kind: "sudo",
    family: "sudo",
    ts: row.createdAt,
    tsMs: toTsMs(row.createdAt),
    exclaveId: row.exclaveId,
    exclaveName,
    subject: row.command,
    subtitle: row.argsCount > 0 ? row.argsPreview : null,
    outcome: sudoOutcome(row),
    durationMs: row.durationMs,
    sudo: row,
  };
}

/** Newest first; ties break by uid descending so the order is total. */
export function compareUnified(a: UnifiedLogItem, b: UnifiedLogItem): number {
  if (a.tsMs !== b.tsMs) return b.tsMs - a.tsMs;
  if (a.uid === b.uid) return 0;
  return a.uid < b.uid ? 1 : -1;
}

/**
 * The canonical ordering of the derived view: newest first, capped. The two
 * sources are already deduplicated by identity upstream (ops by id, sudo rows
 * by request id, and the `op:`/`sudo:` uid prefixes cannot collide), so this
 * is a pure sort + slice — no merge path exists here.
 */
export function sortUnifiedLogs(
  items: readonly UnifiedLogItem[],
  cap: number = MAX_UNIFIED_ROWS,
): UnifiedLogItem[] {
  return [...items].sort(compareUnified).slice(0, cap);
}

/**
 * The instant-search predicate over loaded rows. Case-insensitive; matches
 * the subject, the subtitle, the exclave identity, and the source payload
 * fields an operator would grep for (method, error code, params text, sudo
 * request id, command, args, reason). Client-side by design: the hint next
 * to the search box says how many loaded rows are being searched.
 */
export function matchesUnifiedQuery(item: UnifiedLogItem, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (q === "") return true;
  const haystacks: Array<string | null | undefined> = [
    item.subject,
    item.subtitle,
    item.exclaveId,
    item.exclaveName,
    item.uid,
  ];
  if (item.op) {
    haystacks.push(
      item.op.method,
      item.op.errorCode,
      item.op.params,
      item.op.sessionId,
      item.op.sourceId,
    );
  }
  if (item.sudo) {
    haystacks.push(
      item.sudo.id,
      item.sudo.command,
      item.sudo.argsPreview,
      item.sudo.reason,
      item.sudo.status,
      item.sudo.signal,
      item.sudo.execPath,
      item.sudo.sessionId,
    );
  }
  return haystacks.some((field) => field?.toLowerCase().includes(q) ?? false);
}

/**
 * Applies the client-side view filter to the loaded unified items. The
 * server-routed fields (exclave, method, outcome status) already shaped what
 * was loaded; this refines family, the triage preset, the exact outcome and
 * the instant search over what is on screen.
 */
export function applyUnifiedViewFilter(
  items: readonly UnifiedLogItem[],
  filter: Readonly<UnifiedFilterState>,
): UnifiedLogItem[] {
  return items.filter((item) => {
    if (filter.family !== "all" && item.family !== filter.family) return false;
    if (filter.errorsOnly && !isTriageOutcome(item.outcome)) return false;
    if (filter.outcome !== "" && item.outcome !== filter.outcome) return false;
    // A method names an op; sudo rows carry no method and drop out.
    if (filter.method !== "" && (item.kind !== "op" || item.op?.method !== filter.method)) {
      return false;
    }
    if (!matchesUnifiedQuery(item, filter.q)) return false;
    return true;
  });
}

/**
 * How one item's outcome reads in the feed: the pill tone, the label, and
 * whether the dot pulses. Sudo rows state their lifecycle honestly — an
 * approved-but-unspent grant is not an exit 0, and a signal kill is amber,
 * not a green success.
 */
export function outcomePresentation(item: UnifiedLogItem): OutcomePresentation {
  if (item.kind === "op") {
    if (item.outcome === "ok") return { tone: "ok", label: "ok", pulse: false };
    const code = item.op?.errorCode;
    return { tone: "err", label: code ? `err · ${code}` : "err", pulse: false };
  }
  const row = item.sudo;
  if (!row) return { tone: "offline", label: item.outcome, pulse: false };
  return sudoOutcomePresentation(row);
}

/** The kind badge label per family. */
export const FAMILY_LABELS: Record<LogFamily, string> = {
  secrets: "Secret",
  sudo: "Sudo",
  system: "System",
};

// --- horizon policy ------------------------------------------------------------

/**
 * The dual-cursor horizon policy. The two sources page independently, so a
 * 200-row ops page can cover twenty minutes while the sudo page covers days:
 * without a policy the feed would silently mix days-old sudo rows under an
 * unloaded ops gap. While the ops source still has older pages (`opsHasMore`),
 * sudo rows older than the oldest loaded op are hidden and counted — the
 * footer states the count and Load older converges the horizons. When the ops
 * source is exhausted (or out of scope), everything loaded is shown.
 */
export function applyHorizonPolicy(
  items: readonly UnifiedLogItem[],
  oldestOpsTsMs: number | null,
): { items: UnifiedLogItem[]; hiddenSudo: number } {
  if (oldestOpsTsMs === null) return { items: [...items], hiddenSudo: 0 };
  let hiddenSudo = 0;
  const shown = items.filter((item) => {
    if (item.kind === "sudo" && item.tsMs < oldestOpsTsMs) {
      hiddenSudo += 1;
      return false;
    }
    return true;
  });
  return { items: shown, hiddenSudo };
}
