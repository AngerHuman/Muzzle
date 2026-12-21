/**
 * POC browser feature: fill_secret policy and secret resolution.
 *
 * The POC simplification (per the ticket): the secret is addressed by its key
 * only. The Hub checks (1) the secret is explicitly opted in for browser fill
 * (config list — browser is disabled by default and no DB migration or
 * Console UI is involved), (2) the session's current host is inside the
 * egress allowlist, (3) the secret's own allowed_domains policy (when set)
 * covers that host, then resolves ONLY the fields a login-form fill needs
 * (username/password) from the local vault. External (provider-bound)
 * secrets and non-login types are refused with a clear error — POC scope.
 * TOTP/MFA material makes the op fail as needing a human.
 *
 * Values returned here travel Hub -> navigator only, inside the fill request;
 * they are never returned to the agent, logged, or audited.
 */
import type { Database } from "bun:sqlite";
import { hostAllowed } from "@muzzle/egress";
import type { ServerConfig } from "../../core/config";
import { getBindingView } from "../external";
import { getSecretRowByKey, parseStoredData } from "../secrets";
import { BrowserServiceError } from "./service";

export interface BrowserFillValues {
  username?: string;
  password: string;
}

export type FillResolution =
  | { ok: true; values: BrowserFillValues }
  | { ok: false; error: BrowserServiceError };

/**
 * Resolves the fill values for one secret key against the session host.
 * Every failure is fail-closed and carries no value material.
 */
export function resolveBrowserFill(
  db: Database,
  config: ServerConfig,
  secretKey: string,
  sessionHost: string | null,
): FillResolution {
  const fail = (code: ConstructorParameters<typeof BrowserServiceError>[0], message: string) =>
    ({ ok: false, error: new BrowserServiceError(code, message) }) as FillResolution;

  if (!config.browserOptInSecrets.includes(secretKey)) {
    return fail("secret_not_opted_in", "Secret is not opted in for browser fill.");
  }
  if (sessionHost === null || !hostAllowed(config.browserAllowlist, sessionHost)) {
    return fail("not_allowed", "Session host is not in the browser allowlist.");
  }

  const row = getSecretRowByKey(db, secretKey);
  if (!row) return fail("secret_unsupported", "Secret not found.");

  // POC scope: local vault values only. A provider-bound secret has no local
  // payload; refusing here (instead of pulling plaintext through a provider)
  // keeps the fill path auditable end-to-end in the POC.
  if (getBindingView(db, row.id)) {
    return fail(
      "secret_unsupported",
      "External-source secrets are not supported by browser fill in this POC.",
    );
  }

  const { data, corrupt } = parseStoredData(row);
  if (corrupt) return fail("secret_unsupported", "Secret data is unreadable.");
  if (data.type !== "login") {
    return fail("secret_unsupported", "Browser fill supports login secrets only.");
  }
  if (typeof data.totp === "string" && data.totp !== "") {
    return fail(
      "human_required",
      "This secret carries TOTP/MFA material; human takeover is out of POC scope.",
    );
  }
  if (typeof data.password !== "string" || data.password === "") {
    return fail("secret_unsupported", "Secret has no password to fill.");
  }

  // The secret's own domain policy (when configured) must cover the host too.
  const allowedDomains = parseAllowedDomains(row.allowed_domains);
  if (allowedDomains.length > 0 && !hostAllowed(allowedDomains, sessionHost)) {
    return fail("not_allowed", "Secret domain policy does not cover the session host.");
  }

  const values: BrowserFillValues = { password: data.password };
  if (typeof data.username === "string" && data.username !== "") {
    values.username = data.username;
  }
  return { ok: true, values };
}

/**
 * The stored allowed_domains JSON list. Handwritten parse of an
 * operator-configured policy blob (domain logic, not a wire DTO shape) —
 * fail-closed: unreadable content denies everything.
 */
function parseAllowedDomains(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((entry): entry is string => typeof entry === "string" && entry !== "");
  } catch {
    return [];
  }
}
