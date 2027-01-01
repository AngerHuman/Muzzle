import type {
  ApprovalsListResponse,
  BrowserLiveTicketResponse,
  BrowserSessionProjection,
  BrowserTakeoverClaimResponse,
  BrowserTakeoverReleaseResponse,
  BuildExclaveInput,
  BuildExclaveResponse,
  ExclaveRecord,
  ExclaveReleaseInfo,
  ExclaveSession,
  ExecdLatestResponse,
  OperationSnapshot,
  OperationStatus,
  OpLogEntry,
  OpLogStatus,
  SecretDraft,
  SecretModes,
  SecretRecord,
  SessionUser,
  SourceKindDescriptor,
  SourceSummary,
  SudoPolicy,
  SudoRequestStatus,
  SudoRequestsResponse,
  SudoRevokeResponse,
} from "./shared/types";
import {
  draftToCreateBody,
  draftToPatchBody,
  draftToPolicyPatchBody,
  isBrowserLiveTicketResponse,
  isBrowserSessionProjection,
  isBrowserTakeoverClaimResponse,
  isBrowserTakeoverReleaseResponse,
} from "./shared/types";

export const UNAUTHORIZED_EVENT = "muzzle:unauthorized";

/**
 * API origin. Empty (same-origin) in production, where the SPA is served by
 * the Muzzle process itself; the Vite dev server injects the real Muzzle
 * origin via `import.meta.env.VITE_API_BASE` (MUZZLE_URL), so the SPA talks
 * to it directly over CORS instead of through a proxy.
 */
export const API_BASE = import.meta.env?.VITE_API_BASE ?? "";

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

/**
 * The server answered, but not in a shape the page can use (a list of rows
 * where none is a row). A page throws this from its read so the failure can be
 * stated as its own kind of wrong instead of degrading into an empty list.
 */
export class MalformedReply extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MalformedReply";
  }
}

/** One place to turn an API failure into a display message. */
export function apiErrorMessage(cause: unknown, fallback: string): string {
  return cause instanceof ApiError ? cause.message : fallback;
}

/** The HTTP status a failure came with, or `null` when there was no answer. */
export function apiErrorStatus(cause: unknown): number | null {
  return cause instanceof ApiError ? cause.status : null;
}

export interface SessionResponse {
  authenticated: true;
  user: SessionUser;
  expiresAt: string;
}

/**
 * `mock: true` means the Hub answers exclave builds with a mock manifest
 * instead of compiling a binary (`MUZZLE_BUILD_MOCK`, server
 * features/exclaves/build.ts) — it says nothing about where data lives.
 */
export interface HealthResponse {
  ok: true;
  mock: boolean;
  /** Product version of the Hub this console talks to (the root `version.txt`). */
  version: string;
  /** Commit the Hub runs from; `dev` for a working tree, the image SHA otherwise. */
  commit: string;
}

export function fetchHealth(): Promise<HealthResponse> {
  return request<HealthResponse>("/api/health");
}

async function errorMessage(response: Response): Promise<string> {
  try {
    const payload = (await response.json()) as { error?: unknown };
    if (typeof payload.error === "string" && payload.error.length > 0) return payload.error;
  } catch {
    // Fall through to the generic message.
  }

  return `Request failed with status ${response.status}.`;
}

function notifyUnauthorized(response: Response) {
  if (response.status === 401) {
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (init?.body && !headers.has("content-type")) {
    headers.set("content-type", "application/json");
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
    credentials: "include",
    cache: "no-store",
  });

  notifyUnauthorized(response);

  if (!response.ok) {
    throw new ApiError(await errorMessage(response), response.status);
  }

  // 204 responses (DELETE) carry no body.
  if (response.status === 204) return undefined as T;

  return (await response.json()) as T;
}

/**
 * List URL with its query string: absent and
 * empty-string fields are skipped, `?` appears only when a field is set.
 * Field order follows the object literal, so callers pin the wire order.
 */
function withQuery(path: string, fields: Record<string, string | number | undefined>): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(fields)) {
    if (value === undefined || value === "") continue;
    params.set(key, String(value));
  }
  const qs = params.toString();
  return qs === "" ? path : `${path}?${qs}`;
}

/**
 * Unwraps a list envelope; a missing or
 * non-array key is MalformedReply, not an empty list (T15).
 */
async function listEnvelope<T>(path: string, key: string): Promise<T[]> {
  const payload = await request<Record<string, unknown>>(path);
  const rows = payload?.[key];
  if (!Array.isArray(rows)) {
    throw new MalformedReply(`GET ${path} did not answer a \`${key}\` array.`);
  }
  return rows as T[];
}

/**
 * A mutation with a JSON body; no-body
 * mutations (logout, syncSource, updateExclave, updateAllExclaves) keep
 * calling request() directly rather than sending a fake empty body.
 */
function sendJson<T>(path: string, method: "POST" | "PATCH", payload: unknown): Promise<T> {
  return request<T>(path, { method, body: JSON.stringify(payload) });
}

/**
 * Cheap auth probe for long-lived sockets: a `GET /api/auth/session` with a
 * 401 dispatches `UNAUTHORIZED_EVENT`, which is the only way the app learns
 * that a live socket's upgrade is being refused because the session expired
 * (a browser WS close cannot tell 401 from a network failure). `false` means
 * "not authenticated"; a network error is thrown to the caller.
 */
export async function probeSession(): Promise<boolean> {
  const session = await fetchSession();
  if (session === null) {
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
    return false;
  }
  return true;
}

export async function fetchSession(): Promise<SessionResponse | null> {
  const response = await fetch(`${API_BASE}/api/auth/session`, {
    credentials: "include",
    cache: "no-store",
  });

  if (response.status === 401) return null;
  if (!response.ok) {
    throw new ApiError(await errorMessage(response), response.status);
  }

  return (await response.json()) as SessionResponse;
}

export function logout(): Promise<{ ok: true }> {
  return request<{ ok: true }>("/api/auth/logout", { method: "POST" });
}

/**
 * Exchanges a pairing code for the HttpOnly session cookie. The server sets
 * the cookie on the response; page JavaScript never sees the raw token, only
 * the identity it may show.
 */
export async function redeemPairCode(
  code: string,
): Promise<{ ok: true; user: SessionUser; expiresAt: string }> {
  // Deliberately not the shared request() helper: a 401 here means "wrong
  // code at the login form", not "session expired", so it must NOT dispatch
  // UNAUTHORIZED_EVENT (which would yank an already-open page to /login).
  const response = await fetch(`${API_BASE}/api/auth/pair/redeem`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ code }),
    credentials: "include",
    cache: "no-store",
  });

  if (!response.ok) {
    throw new ApiError(await errorMessage(response), response.status);
  }

  return (await response.json()) as { ok: true; user: SessionUser; expiresAt: string };
}

export function listExclaves(): Promise<ExclaveRecord[]> {
  return request<ExclaveRecord[]>("/api/exclaves");
}

export function listSecrets(): Promise<SecretRecord[]> {
  return request<SecretRecord[]>("/api/secrets");
}

export interface LogsQuery {
  exclaveId?: string;
  method?: string;
  status?: OpLogStatus;
  /** Exclusive cursor: only rows older than this ops_log id come back. */
  before?: number;
  limit?: number;
}

/**
 * Newest-first ops log entries (`GET /api/logs`). Paging is REST by design:
 * the admin socket carries only the live tail, so a page request survives a
 * dead socket and needs no protocol correlation.
 */
export function listLogs(query: LogsQuery = {}): Promise<OpLogEntry[]> {
  const { exclaveId, method, status, before } = query;
  return request<OpLogEntry[]>(
    withQuery("/api/logs", { exclaveId, method, status, before, limit: query.limit ?? 200 }),
  );
}

/** Session history for one exclave, newest first (limit 100, same as the hub). */
export function listExclaveSessions(id: string): Promise<ExclaveSession[]> {
  return request<ExclaveSession[]>(`/api/exclaves/${encodeURIComponent(id)}/sessions`);
}

export function createSecret(draft: SecretDraft): Promise<SecretRecord> {
  return sendJson<SecretRecord>("/api/secrets", "POST", draftToCreateBody(draft));
}

/**
 * Edit a secret. `bound` marks a secret whose value lives in an external
 * source: the body then carries policies only, because the server strips
 * `value`/`data`/`type` on those rows anyway (ops wire:
 * `packages/wire/src/messages/ops.ts`).
 */
export function updateSecret(
  id: string,
  draft: SecretDraft,
  options: { bound?: boolean } = {},
): Promise<SecretRecord> {
  const body = options.bound ? draftToPolicyPatchBody(draft) : draftToPatchBody(draft);
  return sendJson<SecretRecord>(`/api/secrets/${encodeURIComponent(id)}`, "PATCH", body);
}

/**
 * External sources (`GET /api/sources`, admin). The wire is an envelope, not a
 * bare array, so health fields can be added without a new endpoint. Created and
 * renamed from this console; the rest of a row is edited through the API.
 *
 * A reply whose `sources` is not an array is MALFORMED, not empty (T15): the
 * page must state the failure as its own kind of wrong instead of degrading
 * into "no sources configured".
 */
export function listSources(): Promise<SourceSummary[]> {
  return listEnvelope<SourceSummary>("/api/sources", "sources");
}

/**
 * Every supported kind with the config it expects. The page renders its create
 * form from this, so the SPA holds no provider-specific field lists. A reply
 * whose `kinds` is not an array is malformed, not an empty form (T15).
 */
export function listSourceKinds(): Promise<SourceKindDescriptor[]> {
  return listEnvelope<SourceKindDescriptor>("/api/sources/kinds", "kinds");
}

export interface CreateSourceInput {
  name: string;
  kind: string;
  baseUrl?: string | null;
  config: Record<string, unknown>;
  /** Modes items of this source are imported with; defaults server-side. */
  defaultModes?: SecretModes;
}

export function createSource(input: CreateSourceInput): Promise<SourceSummary> {
  return sendJson<SourceSummary>("/api/sources", "POST", {
    name: input.name,
    kind: input.kind,
    ...(input.baseUrl ? { baseUrl: input.baseUrl } : {}),
    config: input.config,
    ...(input.defaultModes ? { defaultModes: input.defaultModes } : {}),
  });
}

export interface UpdateSourceInput {
  /** The server refuses a name another row already answers to with a 409. */
  name?: string;
  /** Applied to future imports only; existing secrets keep their modes. */
  defaultModes?: SecretModes;
}

export function updateSource(id: string, input: UpdateSourceInput): Promise<SourceSummary> {
  return sendJson<SourceSummary>(`/api/sources/${encodeURIComponent(id)}`, "PATCH", {
    ...(input.name !== undefined ? { name: input.name } : {}),
    ...(input.defaultModes !== undefined ? { defaultModes: input.defaultModes } : {}),
  });
}

/**
 * Imports and reconciles every item the source reports, then returns the
 * report. This is the only path items enter the vault through: no manual bind.
 */
export function syncSource(
  id: string,
): Promise<{ report: { sourceId: string; created: number; updated: number; missing: string[] } }> {
  return request(`/api/sources/${encodeURIComponent(id)}/sync`, { method: "POST" });
}

export function deleteSecret(id: string): Promise<void> {
  return request<void>(`/api/secrets/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export async function buildExclave(input: BuildExclaveInput): Promise<BuildExclaveResponse> {
  const response = await sendJson<{ exclave: ExclaveRecord; fileName: string }>(
    "/api/exclaves/build",
    "POST",
    input,
  );

  return { exclave: response.exclave, fileName: response.fileName };
}

/** Hard-deletes the exclave: its record, stored artifact and live session. */
export function deleteExclave(id: string): Promise<void> {
  return request<void>(`/api/exclaves/${encodeURIComponent(id)}`, { method: "DELETE" });
}

// --- self-update -----------------------------------------------------------------------

/**
 * Rebuilds one exclave's artifact and offers it as its next release. The exclave
 * pulls it on its own schedule and swaps itself in during an idle moment, so
 * this answers with the updated record, not with "updated" — the version badge
 * moves when the exclave reports back.
 */
export function updateExclave(id: string): Promise<ExclaveRecord> {
  return request<ExclaveRecord>(`/api/exclaves/${encodeURIComponent(id)}/update`, {
    method: "POST",
  });
}

/** Rebuilds every active exclave; one failure does not stop the fleet. */
export function updateAllExclaves(): Promise<{
  updated: string[];
  failed: Array<{ id: string; name: string; error: string }>;
}> {
  return request(`/api/exclaves/update-all`, { method: "POST" });
}

/**
 * Puts one exclave back on its previous release. `allowDowngrade` is required:
 * the running host is on a newer version, and only an explicit confirmation may
 * install something older.
 */
export function rollbackExclave(id: string): Promise<ExclaveRecord> {
  return sendJson<ExclaveRecord>(`/api/exclaves/${encodeURIComponent(id)}/rollback`, "POST", {
    allowDowngrade: true,
  });
}

/** The release metadata of one exclave (`GET /api/exclaves/:id/release`). */
export function fetchExclaveRelease(id: string): Promise<ExclaveReleaseInfo> {
  return request<ExclaveReleaseInfo>(`/api/exclaves/${encodeURIComponent(id)}/release`);
}

export async function downloadExclaveArtifact(id: string): Promise<string> {
  const response = await fetch(`${API_BASE}/api/exclaves/${encodeURIComponent(id)}/download`, {
    credentials: "include",
    cache: "no-store",
  });

  notifyUnauthorized(response);

  if (!response.ok) {
    throw new ApiError(await errorMessage(response), response.status);
  }

  const blob = await response.blob();
  const disposition = response.headers.get("content-disposition") ?? "";
  const fileName = /filename="?([^";]+)"?/i.exec(disposition)?.[1] ?? "muzzle-exclave.json";
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = url;
  link.download = fileName;
  document.body.append(link);
  link.click();
  link.remove();

  window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
  return fileName;
}

// --- sudo gate -----------------------------------------------------------------------

/**
 * Operator mutation of one exclave's sudo gate. The patch carries the
 * `enabled` toggle and/or the `policy` (`always` auto-approves behind the
 * posture gate; `approve` routes every request through the unified approval
 * queue — `lease` stays unsupported server-side and is never sent). The
 * server confirms with the full record; the caller applies its `sudo`
 * projection through `AdminLive.patchSudo`.
 */
export function updateExclaveSudo(
  id: string,
  patch: { enabled?: boolean; policy?: SudoPolicy },
): Promise<ExclaveRecord> {
  return sendJson<ExclaveRecord>(`/api/exclaves/${encodeURIComponent(id)}/sudo`, "PATCH", patch);
}

/**
 * The latest public `execd-v*` release (admin session): the Hub resolves it
 * from the repository's public GitHub Releases. The console compares it with
 * the attested executor version for the soft "update available" badge.
 */
export function fetchExecdLatest(): Promise<ExecdLatestResponse> {
  return request<ExecdLatestResponse>("/api/execd/latest");
}

/**
 * Revokes every grant of one exclave, killing the in-flight run by default.
 * `pushed` is honest about whether the hub's WS delivered the revocation.
 */
export function revokeExclaveSudo(id: string, killInFlight = true): Promise<SudoRevokeResponse> {
  return sendJson<SudoRevokeResponse>(
    `/api/exclaves/${encodeURIComponent(id)}/sudo/revoke`,
    "POST",
    {
      killInFlight,
    },
  );
}

export interface SudoRequestsQuery {
  exclaveId?: string;
  status?: SudoRequestStatus;
  /** Exclusive opaque cursor: a previous page's `nextBefore`, sent verbatim. */
  before?: string;
  limit?: number;
  /** Detail read: one full record (with the complete argv) for this id. */
  requestId?: string;
}

/**
 * Sudo request history (`GET /api/sudo/requests`), newest first. Paging is
 * cursor-based: `before` is the opaque `nextBefore` of the previous page, not
 * an ops_log id. Only set fields are sent; the server applies its own
 * defaults and validates the rest.
 */
export function listSudoRequests(query: SudoRequestsQuery = {}): Promise<SudoRequestsResponse> {
  const { exclaveId, status, before, limit, requestId } = query;
  return request<SudoRequestsResponse>(
    withQuery("/api/sudo/requests", { exclaveId, status, before, limit, requestId }),
  );
}

// --- approvals (0.10.0 PR 2/4) -----------------------------------------------------------

export interface ApprovalsQuery {
  /** Status filter (`waiting_human` for the pending queue); absent lists all. */
  status?: OperationStatus;
  /** Exclusive opaque cursor: a previous page's `nextBefore`, sent verbatim. */
  before?: string;
  limit?: number;
}

/**
 * The approval queue/history (`GET /api/approvals`), newest first: the
 * `requires_approval = 1` operations through the bounded value-free
 * projection. Paging is cursor-based like the sudo audit list.
 */
export function listApprovals(query: ApprovalsQuery = {}): Promise<ApprovalsListResponse> {
  const { status, before, limit } = query;
  return request<ApprovalsListResponse>(withQuery("/api/approvals", { status, before, limit }));
}

/**
 * The single-operation detail read (`GET /api/approvals/:id`): the full
 * `OperationSnapshot` — sanitized non-secret `details` only, never values,
 * grants or the full argv (the sudo argv detail rides `listSudoRequests`).
 */
export function getApproval(operationId: string): Promise<OperationSnapshot> {
  return request<OperationSnapshot>(`/api/approvals/${encodeURIComponent(operationId)}`);
}

export interface DecideApprovalInput {
  decision: "approve" | "deny";
  /** Optional human note, stored as `decision_note` (bounded by `DECISION_NOTE_MAX_CHARS`). */
  note?: string;
}

/**
 * The human decision (`POST /api/approvals/:id/decide`): approve moves a
 * `waiting_human` operation to `ready`, deny to `denied`. A lost race or an
 * expired row answers 409 with the current status; an unknown id 404. The
 * shared `request()` maps a 401 onto the global `UNAUTHORIZED_EVENT`.
 */
export function decideApproval(
  operationId: string,
  input: DecideApprovalInput,
): Promise<OperationSnapshot> {
  return sendJson<OperationSnapshot>(
    `/api/approvals/${encodeURIComponent(operationId)}/decide`,
    "POST",
    {
      decision: input.decision,
      ...(input.note !== undefined && input.note !== "" ? { note: input.note } : {}),
    },
  );
}

// --- browser live view (HITP Phase 1 PR 5) -----------------------------------------
//
// The operator surfaces PR 4 shipped (server/src/features/browser/routes.ts):
// the sessions list, the single-use live-ticket mint, and the takeover
// claim/release. Every mutation carries a JSON body (`{}` for the ticket and
// the claim) — the strict cookie-CSRF guard requires a JSON Content-Type on
// cookie-carrying mutations, so sendJson is used even for the empty bodies.
// Every answer is runtime-guarded: a malformed reply is MalformedReply, never
// a silently degraded page.

/**
 * The live browser sessions (`GET /api/browser/sessions`): the safe admin
 * projection — hostname only, takeover projection + viewerCount, never the
 * raw session. A missing/non-array `sessions` key or any malformed row is
 * MalformedReply (listEnvelope alone only checks the array; the rows are
 * guarded here).
 */
export async function listBrowserSessions(): Promise<BrowserSessionProjection[]> {
  const payload = await request<Record<string, unknown>>("/api/browser/sessions");
  const rows = payload?.sessions;
  if (!Array.isArray(rows)) {
    throw new MalformedReply("GET /api/browser/sessions did not answer a `sessions` array.");
  }
  if (!rows.every(isBrowserSessionProjection)) {
    throw new MalformedReply("GET /api/browser/sessions answered a malformed session row.");
  }
  return rows;
}

/**
 * Mints a single-use, session- and operator-bound live-view ticket
 * (`POST /api/browser/sessions/:id/live-ticket`, body `{}`). The ticket is
 * returned exactly once, in this response body — it never rides a URL.
 */
export async function createBrowserLiveTicket(
  sessionId: string,
): Promise<BrowserLiveTicketResponse> {
  const payload = await sendJson<unknown>(
    `/api/browser/sessions/${encodeURIComponent(sessionId)}/live-ticket`,
    "POST",
    {},
  );
  if (!isBrowserLiveTicketResponse(payload)) {
    throw new MalformedReply("The live-ticket answer was malformed.");
  }
  return payload;
}

/**
 * Claims the exclusive operator lease (`POST .../takeover/claim`, body
 * `{}`). A 409 means another operator holds the lease — the caller maps it
 * onto a conflict notice.
 */
export async function claimBrowserTakeover(
  sessionId: string,
): Promise<BrowserTakeoverClaimResponse> {
  const payload = await sendJson<unknown>(
    `/api/browser/sessions/${encodeURIComponent(sessionId)}/takeover/claim`,
    "POST",
    {},
  );
  if (!isBrowserTakeoverClaimResponse(payload)) {
    throw new MalformedReply("The takeover claim answer was malformed.");
  }
  return payload;
}

/** Releases the operator lease (`POST .../takeover/release`, body `{leaseId}`). */
export async function releaseBrowserTakeover(
  sessionId: string,
  leaseId: string,
): Promise<BrowserTakeoverReleaseResponse> {
  const payload = await sendJson<unknown>(
    `/api/browser/sessions/${encodeURIComponent(sessionId)}/takeover/release`,
    "POST",
    { leaseId },
  );
  if (!isBrowserTakeoverReleaseResponse(payload)) {
    throw new MalformedReply("The takeover release answer was malformed.");
  }
  return payload;
}

/**
 * The live-view WebSocket URL (`/ws/browser/sessions/:id/live`), derived the
 * same way the admin socket derives `/ws/admin`: the API base (empty =
 * same-origin) with http→ws, the base path kept for subpath reverse proxies,
 * and NO query or ticket in the URL — the single-use ticket travels as the
 * first WS frame, never in a URL.
 */
export function browserLiveWsUrl(sessionId: string): string {
  const docOrigin = globalThis.location?.origin;
  const baseOrigin = docOrigin && docOrigin !== "null" ? docOrigin : "http://localhost";
  const url = new URL(API_BASE || baseOrigin, baseOrigin);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  url.pathname = `${url.pathname.replace(/\/+$/, "")}/ws/browser/sessions/${encodeURIComponent(sessionId)}/live`;
  url.search = "";
  url.hash = "";
  return url.toString();
}
