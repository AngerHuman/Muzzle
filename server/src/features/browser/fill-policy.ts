/**
 * Browser feature: fill_secret policy and secret resolution.
 *
 * The secret is addressed by its key only. Every policy check runs FIRST and
 * fail-closed, before any provider is touched: (1) the secret exists,
 * (2) the CALLER exclave holds access under the per-exclave ACL (0.10.8 T22),
 * (3) the secret's `browser` mode flag is set (0.10.0 PR 3 — the fill opt-in;
 * renamed from the never-enforced `rest` placeholder), (4) the secret's own
 * `allowed_domains` policy covers the session's live host (an empty list is
 * deny-all since 0.10.8 T22), (5) login secret type, (6) no TOTP/MFA
 * material, (7) binding/source state.
 * There is no separate opt-in key list and no egress domain allowlist — the
 * fill policy relies on the secret itself and its existing attributes.
 * Session binding (exclave + Hub tunnel session) and the HTTPS live-URL
 * check are enforced by the ops layer before this resolver is called.
 *
 * `preflightBrowserFill` is the shared ZERO-external-provider-I/O gate: the
 * browser.fill_secret request path, the secret.browser claim materializer
 * (pre-consume TOCTOU re-check) and `resolveBrowserFill` all run it, so the
 * three cannot drift. Approval gating (require_approval) is NOT checked here
 * — it lives in the ops handler (request time) and the claim materializer,
 * which is why an approved fill can resolve a gated secret post-consume.
 *
 * Local-vault login secrets resolve from the local value store. Provider-bound
 * (external) secrets resolve username/password through the same
 * `ProviderRegistry` + reveal single-flight the vault read model uses — but
 * browser fill never grants or consumes the plain/inject policy modes to
 * get there: the browser policy checks above are the only gate. Every
 * binding/source/provider state fails closed and maps onto the shared op error
 * vocabulary (the same codes `secrets.get`/`secrets.inject` answer).
 *
 * Values returned here travel Hub -> navigator only, inside the fill request;
 * they are never returned to the agent, logged, or audited. Error messages
 * stay generic: no secret values and no raw provider payloads.
 */
import type { Database } from "bun:sqlite";
import { openRevalidateGate, PolicyChangedError } from "../../core/policy-epoch";
import {
  type ProviderError,
  type ProviderRegistry,
  type RegistryErrorCode,
} from "../../core/providers/port";
import type { SingleFlight } from "../../core/providers/singleflight";
import { type BindingView, getBindingView, revealExternalBinding } from "../external";
import {
  authorizeExclaveAccess,
  getSecretRowByKey,
  parseStoredData,
  type SecretRow,
} from "../secrets";
import { BrowserServiceError, type BrowserServiceErrorCode } from "./service";

export interface BrowserFillValues {
  username?: string;
  password?: string;
}

export type FillResolution =
  | { ok: true; values: BrowserFillValues }
  | { ok: false; error: BrowserServiceError };

/** Provider access for external (provider-bound) secrets; absent ⇒ fail closed. */
export interface BrowserFillProviders {
  registry?: ProviderRegistry;
  flight?: SingleFlight;
}

type Fail = (code: BrowserServiceErrorCode, message: string) => FillResolution;

/**
 * The abort check as a function call: TypeScript narrowing of
 * `signal?.aborted === true` would otherwise persist across the awaits and
 * mark the later boundary checks dead, while the Hub deadline can fire at
 * any await in between.
 */
function aborted(signal: AbortSignal | undefined): boolean {
  return signal?.aborted === true;
}

/** The ok branch of the shared preflight: the row and its optional binding. */
export interface BrowserFillPreflightOk {
  row: SecretRow;
  binding: BindingView | undefined;
}

export type BrowserFillPreflightResult =
  | { ok: true; row: SecretRow; binding: BindingView | undefined }
  | { ok: false; error: BrowserServiceError };

/**
 * The shared cheap policy gate for one browser fill: every check that needs
 * no external provider I/O, in the order the request path answers them.
 *
 * - the secret exists;
 * - the CALLER exclave holds access under the per-exclave ACL (0.10.8 T22) —
 *   fail-closed `not_allowed` BEFORE any mode, domain or provider work, so an
 *   ungranted exclave cannot oracle the policy flags either;
 * - the `browser` mode flag is set (0.10.0 PR 3) — fail-closed `not_allowed`
 *   BEFORE any domain or provider work;
 * - the `allowed_domains` policy covers the session host — an EMPTY list is
 *   deny-all (0.10.8 T22; it used to mean "no restriction"), corrupt policy
 *   JSON denies, it never becomes allow-all;
 * - binding/source state (external) or the local payload shape (local):
 *   source enabled, not deleted/missing upstream, decryptable, no pending
 *   reason, login item type, no TOTP/MFA material, and the requested
 *   field(s) present.
 *
 * `requestedField` narrows the field-presence checks to a single field: a
 * caller asking for "password" must not fail because the item's username is
 * missing (and vice versa). When absent, password is required and username
 * is optional — the pre-existing behavior.
 *
 * `exclaveId` (0.10.8 T22) is the CALLER exclave the ACL gate checks.
 */
export function preflightBrowserFill(
  db: Database,
  secretKey: string,
  sessionHost: string | null,
  exclaveId: string,
  requestedField?: "username" | "password",
): BrowserFillPreflightResult {
  const fail = (code: BrowserServiceErrorCode, message: string): BrowserFillPreflightResult => ({
    ok: false,
    error: new BrowserServiceError(code, message),
  });

  const row = getSecretRowByKey(db, secretKey);
  if (!row) return fail("secret_unsupported", "Secret not found.");

  // 0.10.8 T22: the per-exclave ACL gate — the caller exclave must hold a
  // grant (or the secret's scope must be 'all') before anything else.
  const acl = authorizeExclaveAccess(db, row, exclaveId);
  if ("error" in acl) {
    return fail("not_allowed", "This exclave is not granted access to this secret.");
  }

  // 0.10.0 PR 3: the browser mode flag is the fill opt-in. A secret whose
  // operator left it off is refused HERE — before the domain policy, before
  // any binding read that could lead to provider I/O, and before any value
  // is resolved.
  if (row.browser !== 1) {
    return fail("not_allowed", "Browser fill is disabled for this secret.");
  }

  // The secret's own domain policy must cover the live host. 0.10.8 T22: an
  // EMPTY list is deny-all (fail-closed) — it used to mean "no domain
  // restriction". Corrupt policy JSON denies too, never becomes allow-all.
  const allowedDomains = parseAllowedDomains(row.allowed_domains);
  if (sessionHost === null || !hostMatchesDomains(allowedDomains, sessionHost)) {
    return fail("not_allowed", "Secret domain policy does not cover the session host.");
  }

  // Only require presence of the fields the caller actually requested.
  const needPassword = requestedField === undefined || requestedField === "password";
  const needUsername = requestedField === "username";

  const binding = getBindingView(db, row.id);
  if (binding) {
    // Cheap binding/source state checks — still zero provider calls.
    if (!binding.sourceEnabled) {
      return fail("upstream_unavailable", "External secret source is disabled.");
    }
    if (binding.deletedAt) {
      return fail("not_found", "Secret item is deleted upstream.");
    }
    if (binding.missing) {
      return fail("not_found", "Secret item is no longer reported by its source.");
    }
    if (!binding.decryptable) {
      return fail("upstream_auth", "External secret source cannot decrypt this item.");
    }
    // Unknown provider type or zero revealable fields: there is nothing to ask
    // the provider for, so the request fails closed with the reason. (The
    // "not_decryptable" pending reason is covered by the decryptable check.)
    if (binding.pendingReason === "unknown_type" || binding.pendingReason === "empty_fields") {
      return fail("secret_pending", "Secret is pending metadata from its external source.");
    }
    if (binding.itemType !== "login") {
      return fail("secret_unsupported", "Browser fill supports login secrets only.");
    }
    // TOTP/MFA material refuses as needing a human — before any provider call.
    if (binding.presence.totp === true) {
      return fail(
        "human_required",
        "This secret carries TOTP/MFA material; human takeover is out of current scope.",
      );
    }
    if (needPassword && binding.presence.password !== true) {
      return fail("secret_unsupported", "Secret has no password to fill.");
    }
    if (needUsername && binding.presence.username !== true) {
      return fail("secret_unsupported", "Secret has no username to fill.");
    }
    return { ok: true, row, binding };
  }

  // Local value store path: the payload shape checks (the value extraction
  // itself happens in resolveLocalFill, after every gate passed).
  const { data, corrupt } = parseStoredData(row);
  if (corrupt) return fail("secret_unsupported", "Secret data is unreadable.");
  if (data.type !== "login") {
    return fail("secret_unsupported", "Browser fill supports login secrets only.");
  }
  if (typeof data.totp === "string" && data.totp !== "") {
    return fail(
      "human_required",
      "This secret carries TOTP/MFA material; human takeover is out of current scope.",
    );
  }
  if (needPassword && (typeof data.password !== "string" || data.password === "")) {
    return fail("secret_unsupported", "Secret has no password to fill.");
  }
  if (needUsername && (typeof data.username !== "string" || data.username === "")) {
    return fail("secret_unsupported", "Secret has no username to fill.");
  }
  return { ok: true, row, binding };
}

/**
 * Resolves the fill values for one secret key against the session host.
 * Every failure is fail-closed and carries no value material.
 *
 * Runs the shared preflight first (zero provider I/O), then resolves values:
 * local extraction, or the external reveal through the ProviderRegistry +
 * single-flight. `signal` (0.10.0 PR 3, the secret.browser claim path) is
 * honored at every I/O boundary — the Hub claim deadline aborts the resolve
 * before the provider is touched, mid-flight (T21: the signal rides into the
 * external reveal core, cancelling the upstream fetch once the last waiter
 * of a shared call detaches), or before its answer is used.
 *
 * `requestedField` narrows resolution to a single field. When set,
 * only that field is required and validated — a caller asking for "password"
 * must not fail because the external item's username is missing (and vice
 * versa). When absent, the existing behavior is preserved: password is
 * required, username is included when present.
 *
 * `exclaveId` (0.10.8 T22) is the CALLER exclave, threaded into the shared
 * preflight so the ACL gate runs on this path too.
 */
export async function resolveBrowserFill(
  db: Database,
  secretKey: string,
  sessionHost: string | null,
  exclaveId: string,
  providers: BrowserFillProviders = {},
  requestedField?: "username" | "password",
  signal?: AbortSignal,
): Promise<FillResolution> {
  const fail: Fail = (code, message) => ({
    ok: false,
    error: new BrowserServiceError(code, message),
  });

  if (aborted(signal)) {
    return fail("fill_aborted", "Browser fill was aborted before the secret was resolved.");
  }

  const preflight = preflightBrowserFill(db, secretKey, sessionHost, exclaveId, requestedField);
  if (!preflight.ok) return preflight;

  if (preflight.binding) {
    return resolveExternalFill(preflight.binding, providers, fail, requestedField, signal);
  }
  return resolveLocalFill(preflight.row, fail, requestedField);
}

/**
 * Local value store path — value extraction only; every shape check ran in
 * the preflight. The defensive re-checks stay fail-closed rather than
 * trusting the caller ordered things correctly.
 */
function resolveLocalFill(
  row: SecretRow,
  fail: Fail,
  requestedField?: "username" | "password",
): FillResolution {
  const { data, corrupt } = parseStoredData(row);
  if (corrupt) return fail("secret_unsupported", "Secret data is unreadable.");
  if (data.type !== "login") {
    return fail("secret_unsupported", "Browser fill supports login secrets only.");
  }

  const values: BrowserFillValues = {};
  if (typeof data.password === "string" && data.password !== "") {
    values.password = data.password;
  }
  if (typeof data.username === "string" && data.username !== "") {
    values.username = data.username;
  }
  // The preflight guaranteed the requested field is present; fail closed
  // rather than return an empty fill if that ever changes.
  if (requestedField === "password" && values.password === undefined) {
    return fail("secret_unsupported", "Secret has no password to fill.");
  }
  if (requestedField === "username" && values.username === undefined) {
    return fail("secret_unsupported", "Secret has no username to fill.");
  }
  return { ok: true, values };
}

/**
 * External (provider-bound) path — the reveal itself. Every binding/source
 * state check ran in the preflight (zero provider calls there); this function
 * is the ONLY place a provider is touched, and every returned value is
 * validated before any of them is returned.
 *
 * `requestedField` narrows which fields are required and validated.
 * A password-only request must not fail because the item's username is
 * missing upstream (and vice versa). The validate-before-return invariant is
 * preserved: every requested value is validated before any is returned.
 *
 * T16: a RevalidateGate opened at entry is checked after the reveal await —
 * a policy mutation that landed during the provider round-trip refuses the
 * fill fail-closed (fill_aborted) instead of injecting values resolved under
 * stale policy.
 */
async function resolveExternalFill(
  binding: BindingView,
  providers: BrowserFillProviders,
  fail: Fail,
  requestedField?: "username" | "password",
  signal?: AbortSignal,
): Promise<FillResolution> {
  // T16: opened before the first await of this path.
  const gate = openRevalidateGate();
  const registry = providers.registry;
  if (!registry) {
    return fail("upstream_unavailable", "External secret sources are disabled.");
  }

  // A deadline that fired before the reveal stops here, before the provider
  // is touched.
  if (aborted(signal)) {
    return fail("fill_aborted", "Browser fill was aborted before the secret was resolved.");
  }

  // Resolve only the fields that were requested. Generic fill (no
  // requestedField) resolves password always and username when present —
  // the pre-existing behavior.
  const targets: Array<"username" | "password"> = [];
  if (requestedField === "username") {
    targets.push("username");
  } else if (requestedField === "password") {
    targets.push("password");
  } else {
    if (binding.presence.username === true) targets.push("username");
    targets.push("password");
  }

  // ONE reveal call serves every requested field — the shared neutral core
  // (features/external revealExternalBinding), exactly like the vault read
  // model: single-flight deduped, registry concurrency gated, cache-revision
  // guarded, and validate-before-return over every requested target.
  // T21: the signal rides into the core, so an aborted fill cancels the
  // in-flight provider fetch (once the last waiter of a shared call detaches).
  const revealed = await revealExternalBinding(
    registry,
    providers.flight,
    binding,
    targets,
    signal,
  );
  // A deadline that fired during the reveal still stops here, before any
  // revealed value is used.
  if (aborted(signal)) {
    return fail("fill_aborted", "Browser fill was aborted before the secret was resolved.");
  }
  // T16 post-await revalidation: a policy mutation that landed during the
  // provider round-trip refuses the fill fail-closed, before any revealed
  // value is used.
  try {
    gate.check();
  } catch (error) {
    if (error instanceof PolicyChangedError) {
      return fail(
        "fill_aborted",
        "Browser fill was aborted because the policy changed while it was in flight.",
      );
    }
    throw error;
  }
  if (!revealed.ok) {
    const failure = revealed.failure;
    switch (failure.kind) {
      case "registry":
        return fail(mapRegistryError(failure.code), "External secret source is unavailable.");
      case "driver":
        return fail("upstream_unavailable", "External secret source is unavailable.");
      case "provider":
        // Generic message only: provider details never cross to the agent.
        return fail(
          mapProviderError(failure.code),
          "External secret source could not reveal this item.",
        );
      case "field_invalid":
        return fail("secret_unsupported", "Secret cannot be used for browser fill.");
    }
  }

  const values: BrowserFillValues = {};
  for (const target of targets) {
    const value = revealed.values[target];
    // Unreachable — the core validates every target before answering ok — but
    // fail closed rather than skip a requested field.
    if (value === undefined) {
      return fail("secret_unsupported", "Secret cannot be used for browser fill.");
    }
    if (target === "password") values.password = value;
    else values.username = value;
  }
  return { ok: true, values };
}

/** Registry-level failures onto the browser/op error vocabulary. */
function mapRegistryError(code: RegistryErrorCode): BrowserServiceErrorCode {
  return code === "inflight_overflow" ? "rate_limited" : "upstream_unavailable";
}

/**
 * Provider reveal failures onto the browser/op error vocabulary — the same
 * mapping `secrets.get`/`secrets.inject` apply, so agents see one vocabulary
 * across the ops plane. Messages stay generic either way.
 */
function mapProviderError(code: ProviderError): BrowserServiceErrorCode {
  switch (code) {
    case "not_found":
    case "deleted":
    case "missing":
    case "revision_mismatch":
      return "not_found";
    case "locked":
    case "not_decryptable":
      return "upstream_auth";
    case "disabled":
      return "upstream_unavailable";
    case "upstream_unavailable":
    case "upstream_auth":
    case "upstream_timeout":
    case "upstream_rate_limited":
      return code;
    case "field_missing":
      // Presence said the field exists; the provider's word is the only
      // signal about which field went missing upstream.
      return "secret_unsupported";
    default:
      // invalid_response, size: the upstream payload was unusable.
      return "server_error";
  }
}

/**
 * Secret `allowed_domains` matching: exact host or "*.example.com"
 * (subdomains only), case-insensitive, entries trimmed. There is deliberately
 * NO allow-all entry — an EMPTY list matches nothing (0.10.8 T22: empty means
 * deny-all, fail-closed), and degenerate entries (empty, "*.") never match
 * anything, so a legacy "*" entry denies rather than allowing everything.
 */
function hostMatchesDomains(domains: string[], host: string): boolean {
  const h = host.toLowerCase();
  return domains.some((entry) => {
    const e = entry.toLowerCase().trim();
    if (e === "") return false;
    if (e.startsWith("*.")) {
      const suffix = e.slice(1); // ".example.com"
      if (suffix === ".") return false; // "*." — empty suffix
      return h.endsWith(suffix) && h.length > suffix.length;
    }
    return h === e;
  });
}

/**
 * The stored allowed_domains JSON list. Handwritten parse of an
 * operator-configured policy blob (domain logic, not a wire DTO shape).
 *
 * Fail-closed semantics (0.10.8 T22): an EMPTY list (empty string,
 * whitespace, "[]") is DENY-ALL — it used to mean "no domain restriction".
 * Only an explicit non-empty list allows the hosts it names. "Corrupt"
 * (invalid JSON, non-array, or entries that are not non-empty strings) means
 * the policy blob is unreadable and must DENY, not silently become "no
 * restriction" (which would be allow-all): it parses to a list that matches
 * no host.
 */
function parseAllowedDomains(raw: string): string[] {
  const trimmed = raw.trim();
  if (trimmed === "" || trimmed === "[]") return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    // Corrupt JSON: deny. An impossible domain makes every
    // hostMatchesDomains check fail.
    return ["\0corrupt\0"];
  }
  if (!Array.isArray(parsed)) return ["\0corrupt\0"];
  // Fail closed on ANY invalid entry — a partially-corrupt policy blob
  // (e.g. `["example.com", 123]`) must deny, not silently drop the bad entry
  // and proceed with the remaining ones.
  for (const entry of parsed) {
    if (typeof entry !== "string" || entry.trim() === "") {
      return ["\0corrupt\0"];
    }
  }
  // An empty array denies every host (fail-closed), like the empty string.
  return parsed as string[];
}
