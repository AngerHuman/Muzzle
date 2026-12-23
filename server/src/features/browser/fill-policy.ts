/**
 * Browser feature: fill_secret policy and secret resolution.
 *
 * The secret is addressed by its key only. Every policy check runs FIRST and
 * fail-closed, before any provider is touched: (1) the secret exists,
 * (2) the secret's own `allowed_domains` policy (when configured) covers the
 * session's live host, (3) login secret type, (4) no TOTP/MFA material.
 * There is no separate opt-in key list and no egress domain allowlist — the
 * fill policy relies on the secret itself and its existing attributes.
 * Session binding (exclave + Hub tunnel session) and the HTTPS live-URL
 * check are enforced by the ops layer before this resolver is called.
 *
 * Local-vault login secrets resolve from the local value store. Provider-bound
 * (external) secrets resolve username/password through the same
 * `ProviderRegistry` + reveal single-flight the vault read model uses — but
 * browser mode never grants or consumes the plain/inject/rest policy modes to
 * get there: the browser policy checks above are the only gate. Every
 * binding/source/provider state fails closed and maps onto the shared op error
 * vocabulary (the same codes `secrets.get`/`secrets.inject` answer).
 *
 * Values returned here travel Hub -> navigator only, inside the fill request;
 * they are never returned to the agent, logged, or audited. Error messages
 * stay generic: no secret values and no raw provider payloads.
 */
import type { Database } from "bun:sqlite";
import {
  type ProviderError,
  type ProviderRegistry,
  type ProviderReveal,
  RegistryError,
  type RegistryErrorCode,
} from "../../core/providers/port";
import type { SingleFlight } from "../../core/providers/singleflight";
import { type BindingView, getBindingView } from "../external";
import { getSecretRowByKey, parseStoredData, type SecretRow } from "../secrets";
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
 * Resolves the fill values for one secret key against the session host.
 * Every failure is fail-closed and carries no value material.
 *
 * `requestedField` narrows resolution to a single field. When set,
 * only that field is required and validated — a caller asking for "password"
 * must not fail because the external item's username is missing (and vice
 * versa). When absent, the existing behavior is preserved: password is
 * required, username is included when present.
 */
export async function resolveBrowserFill(
  db: Database,
  secretKey: string,
  sessionHost: string | null,
  providers: BrowserFillProviders = {},
  requestedField?: "username" | "password",
): Promise<FillResolution> {
  const fail: Fail = (code, message) => ({
    ok: false,
    error: new BrowserServiceError(code, message),
  });

  const row = getSecretRowByKey(db, secretKey);
  if (!row) return fail("secret_unsupported", "Secret not found.");

  // The secret's own domain policy (when configured) must cover the live
  // host. Corrupt policy JSON denies (fail-closed), it never becomes
  // allow-all. An unconfigured policy means NO domain restriction.
  const allowedDomains = parseAllowedDomains(row.allowed_domains);
  if (
    allowedDomains.configured &&
    (sessionHost === null || !hostMatchesDomains(allowedDomains.domains, sessionHost))
  ) {
    return fail("not_allowed", "Secret domain policy does not cover the session host.");
  }

  const binding = getBindingView(db, row.id);
  if (binding) {
    return resolveExternalFill(binding, providers, fail, requestedField);
  }
  return resolveLocalFill(row, fail, requestedField);
}

/** Local value store path — the pre-existing behavior, unchanged. */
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
  if (typeof data.totp === "string" && data.totp !== "") {
    return fail(
      "human_required",
      "This secret carries TOTP/MFA material; human takeover is out of current scope.",
    );
  }

  // Only require the fields the caller actually requested. A
  // username-only fill must not fail because the secret has no password.
  const needPassword = requestedField === undefined || requestedField === "password";
  const needUsername = requestedField === "username";

  if (needPassword && (typeof data.password !== "string" || data.password === "")) {
    return fail("secret_unsupported", "Secret has no password to fill.");
  }
  if (needUsername && (typeof data.username !== "string" || data.username === "")) {
    return fail("secret_unsupported", "Secret has no username to fill.");
  }

  const values: BrowserFillValues = {};
  if (typeof data.password === "string" && data.password !== "") {
    values.password = data.password;
  }
  if (typeof data.username === "string" && data.username !== "") {
    values.username = data.username;
  }
  return { ok: true, values };
}

/**
 * External (provider-bound) path. Binding/source state checks run before the
 * registry is touched; the provider is called only after every check passed,
 * and every returned value is validated before any of them is returned.
 *
 * `requestedField` narrows which fields are required and validated.
 * A password-only request must not fail because the item's username is
 * missing upstream (and vice versa). The validate-before-return invariant is
 * preserved: every requested value is validated before any is returned.
 */
async function resolveExternalFill(
  binding: BindingView,
  providers: BrowserFillProviders,
  fail: Fail,
  requestedField?: "username" | "password",
): Promise<FillResolution> {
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

  // Only require presence of the fields the caller actually requested.
  // A password-only fill must not fail because the item has no username.
  const needPassword = requestedField === undefined || requestedField === "password";
  const needUsername = requestedField === "username";

  if (needPassword && binding.presence.password !== true) {
    return fail("secret_unsupported", "Secret has no password to fill.");
  }
  if (needUsername && binding.presence.username !== true) {
    return fail("secret_unsupported", "Secret has no username to fill.");
  }

  const registry = providers.registry;
  if (!registry) {
    return fail("upstream_unavailable", "External secret sources are disabled.");
  }

  const sourceId = binding.sourceId;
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

  // ONE reveal call serves every requested field (single-flight deduped +
  // registry concurrency gated), exactly like the vault read model.
  let revealed: ProviderReveal;
  try {
    const call = (): Promise<ProviderReveal> =>
      registry.withProvider(sourceId, (provider) =>
        provider.reveal({
          sourceId,
          ref: binding.externalRef,
          // A revision guards a *cached* copy against going stale; an `op`
          // read is fresh by definition (same rule as the vault read model).
          ...(binding.refreshMode === "cache" && binding.revision
            ? { revision: binding.revision }
            : {}),
        }),
      );
    revealed = providers.flight
      ? await providers.flight.run(`${sourceId} ${binding.externalRef}`, call)
      : await call();
  } catch (error) {
    if (error instanceof RegistryError) {
      return fail(mapRegistryError(error.code), "External secret source is unavailable.");
    }
    return fail("upstream_unavailable", "External secret source is unavailable.");
  }

  if ("error" in revealed) {
    // Generic message only: provider details never cross to the agent.
    return fail(
      mapProviderError(revealed.error),
      "External secret source could not reveal this item.",
    );
  }

  // Validate every requested value BEFORE returning any of them: one bad
  // field fails the whole fill with zero values (validate-before-return).
  const values: BrowserFillValues = {};
  for (const target of targets) {
    const value = revealed.fields[target];
    if (typeof value !== "string" || value === "") {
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
 * NO allow-all entry — an unconfigured list already means "no domain
 * restriction", and degenerate entries (empty, "*.") never match anything, so
 * a legacy "*" entry denies rather than allowing everything.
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
 * Fail-closed semantics: "unconfigured" (empty string, whitespace, "[]")
 * means NO domain restriction. "Corrupt" (invalid JSON, non-array, or
 * entries that are not non-empty strings) means the policy blob is
 * unreadable and must DENY, not silently become "no restriction" (which
 * would be allow-all).
 */
function parseAllowedDomains(raw: string): { configured: boolean; domains: string[] } {
  const trimmed = raw.trim();
  if (trimmed === "" || trimmed === "[]") return { configured: false, domains: [] };
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    // Corrupt JSON: deny. Returning "configured with an impossible domain"
    // makes every hostMatchesDomains check fail.
    return { configured: true, domains: ["\0corrupt\0"] };
  }
  if (!Array.isArray(parsed)) return { configured: true, domains: ["\0corrupt\0"] };
  // Fail closed on ANY invalid entry — a partially-corrupt policy blob
  // (e.g. `["example.com", 123]`) must deny, not silently drop the bad entry
  // and proceed with the remaining ones.
  for (const entry of parsed) {
    if (typeof entry !== "string" || entry.trim() === "") {
      return { configured: true, domains: ["\0corrupt\0"] };
    }
  }
  const domains = parsed as string[];
  return { configured: domains.length > 0, domains };
}
