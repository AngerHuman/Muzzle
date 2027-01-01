import {
  insecureHttpAllowedByDefault,
  OutboundHttpError,
  outboundFetch,
} from "../../../core/http/outbound";
import type {
  ExternalRef,
  ProviderError,
  ProviderListResult,
  ProviderProbe,
  ProviderReveal,
  ProviderSecretMeta,
  ProviderUri,
  SecretProvider,
} from "../../../core/providers/port";
import { sanitizeDiagnostic } from "../../../core/providers/process";
import { createSingleFlight } from "../../../core/providers/singleflight";
import { defineSpec } from "../driver-spec";
import { VAULTWARDEN_CONFIG, type VaultwardenConfig } from "./vaultwarden-config";
import {
  decryptCipherBytes,
  decryptCipherString,
  deriveMasterKey,
  deriveMasterPasswordHash,
  type KdfParams,
  MAX_KDF_ITERATIONS,
  type SymmetricKey,
  stretchMasterKey,
  unlockOrgKey,
  unlockUserKey,
  zeroSymmetricKey,
} from "./vaultwarden-crypto";

const BW_CIPHER_TYPE: Record<number, "login" | "note" | "card" | "text"> = {
  1: "login",
  2: "note",
  3: "card",
  4: "text",
};

const BW_URI_MATCH: Record<number, string> = {
  0: "default",
  1: "host",
  2: "startsWith",
  3: "exact",
  4: "regex",
  5: "never",
};

/**
 * The client version Muzzle reports as on identity token requests.
 *
 * Vaultwarden 1.38+ mirrors Bitwarden's `ClientVersionValidator`: every login
 * on `POST /identity/connect/token` (password, personal API key, SSO, passkey)
 * is rejected with HTTP 400 `version_header_missing` when the
 * `Bitwarden-Client-Version` header is missing or not strict semver, and
 * accounts with V2 encryption additionally require a client of at least
 * 2026.10.1 (2026.10.2 for desktop device types). The value below is strict
 * semver in Bitwarden's calendar versioning and clears both minimums, so it is
 * accepted for V1 and V2 accounts alike.
 *
 * Only the token endpoint enforces the header: `/identity/accounts/prelogin`
 * does not read it and `/api/sync` treats it as optional, so it is sent on the
 * token request only.
 */
export const BITWARDEN_CLIENT_VERSION = "2026.11.0";

const TYPE_FIELDS: Record<"login" | "note" | "card" | "text", readonly string[]> = {
  login: ["username", "password", "totp"],
  card: ["cardholderName", "brand", "number", "expMonth", "expYear", "code"],
  text: ["value"],
  note: ["value"],
};

/**
 * AGENTS.md documented exception (external format): the upstream
 * Vaultwarden/Bitwarden JSON this driver parses is an OS/external format
 * whose field set is data — the upstream server's version decides the
 * shape, answers arrive under EITHER camelCase or PascalCase keys, and
 * unknown keys are tolerated for version skew. The parsing is also fused
 * with E2EE domain logic (per-field fail-closed decryption, key zeroing on
 * every path), which is not a DTO shape. The handwritten typeof checks
 * below are therefore the documented exception, not missing Validator
 * DTOs; the alias pickers centralize the one repeated pattern.
 */

/**
 * Reads an upstream field that answers under either its camelCase or
 * PascalCase name. The camel key wins when present AND correctly typed; a
 * wrong-typed camel value falls through to the Pascal key — exactly the
 * handwritten ternaries this replaces.
 */
function pickString(
  record: Record<string, unknown>,
  camel: string,
  pascal: string,
): string | undefined {
  const c = record[camel];
  if (typeof c === "string") return c;
  const p = record[pascal];
  return typeof p === "string" ? p : undefined;
}

/** Number-typed variant of pickString (same fall-through semantics). */
function pickNumber(
  record: Record<string, unknown>,
  camel: string,
  pascal: string,
): number | undefined {
  const c = record[camel];
  if (typeof c === "number") return c;
  const p = record[pascal];
  return typeof p === "number" ? p : undefined;
}

/**
 * The fail-closed meta for a cipher that stays visible but undecryptable
 * (missing base key, anomalous revisionDate, unreadable per-item key):
 * metadata only, no fields, decryptable false. `deletedAt` is preserved
 * per path — the bad-revision path computed it, the key paths answer null.
 */
function undecryptableMeta(id: string, type: string, deletedAt: string | null): ProviderSecretMeta {
  return { externalRef: id, type, fieldPresence: {}, deletedAt, decryptable: false };
}

/**
 * Non-2xx status → provider error code. Every mapped status answers the
 * same envelope (detail `HTTP <status>`, status echoed), so only the code
 * varies; unmapped statuses are upstream_unavailable.
 */
const STATUS_ERROR_CODES: Record<number, ProviderError> = {
  401: "upstream_auth",
  403: "upstream_auth",
  404: "not_found",
  429: "upstream_rate_limited",
};

export interface VaultwardenDriverOptions {
  baseUrl: string;
  config: VaultwardenConfig;
  timeoutMs: number;
  outputCapBytes: number;
  /**
   * Explicit dev/test opt-in for a plain-http baseUrl (T14). Defaults to the
   * shared NODE_ENV gate — production refuses plain http outside loopback.
   */
  allowInsecureHttp?: boolean;
}

interface TokenState {
  accessToken: string;
  expiresAtMs: number;
}

interface UnlockedKeys {
  userKey: SymmetricKey;
  orgKeys: Map<string, SymmetricKey>;
}

/**
 * Direct HTTP + E2EE driver for Bitwarden / Vaultwarden.
 * No `bw` CLI subprocess needed: authenticates with API key (`client_credentials`),
 * unlocks the symmetric key in memory from `masterPasswordEnv`, and decrypts
 * ciphers directly over HTTPS/HTTP.
 */
export class VaultwardenDriver implements SecretProvider {
  private readonly baseUrl: string;
  private readonly config: VaultwardenConfig;
  private readonly timeoutMs: number;
  private readonly outputCapBytes: number;
  private readonly allowInsecureHttp: boolean;

  private token: TokenState | null = null;
  private keys: UnlockedKeys | null = null;
  private kdfParams: KdfParams | null = null;
  private readonly flight = createSingleFlight();

  constructor(options: VaultwardenDriverOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/u, "");
    this.config = options.config;
    this.timeoutMs = options.config.timeoutMs ?? options.timeoutMs;
    this.outputCapBytes = options.config.outputCapBytes ?? options.outputCapBytes;
    this.allowInsecureHttp = options.allowInsecureHttp ?? insecureHttpAllowedByDefault();
  }

  private resolveCreds():
    | { ok: true; clientId: string | null; clientSecret: string | null; masterPassword: string }
    | { ok: false; missing: string } {
    const masterPassword = this.config.masterPassword;
    if (!masterPassword) {
      return { ok: false, missing: "masterPassword" };
    }
    return {
      ok: true,
      clientId: this.config.clientId ?? null,
      clientSecret: this.config.clientSecret ?? null,
      masterPassword,
    };
  }

  /**
   * T21: `callerSignal` is the calling op's Hub-internal cancellation signal
   * (never on the wire, never logged). It is combined with this driver's own
   * timeout via `AbortSignal.any`, so EITHER the caller cancelling the op OR
   * the timeout firing aborts the fetch.
   *
   * T14: the request goes through the shared outbound helper — validated
   * scheme/host, manual redirects with per-hop validation, the streamed byte
   * cap with an incremental SHA-256, and the combined timeout.
   */
  private async fetchJson(
    path: string,
    init: { method?: string; headers?: Record<string, string>; body?: string },
    redactValues: readonly string[],
    callerSignal?: AbortSignal,
  ): Promise<
    | { ok: true; status: number; data: unknown }
    | { ok: false; error: ProviderError; detail: string; status?: number }
  > {
    let res: Awaited<ReturnType<typeof outboundFetch>>;
    try {
      res = await outboundFetch(`${this.baseUrl}${path}`, {
        method: init.method,
        headers: init.headers,
        body: init.body,
        timeoutMs: this.timeoutMs,
        signal: callerSignal,
        maxBytes: this.outputCapBytes,
        allowInsecureHttp: this.allowInsecureHttp,
      });
    } catch (error) {
      if (error instanceof OutboundHttpError) {
        if (error.code === "aborted") {
          // The caller (Hub op deadline / peer OP_CANCEL / slot release)
          // cancelled the work — not an upstream failure.
          return {
            ok: false,
            error: "upstream_unavailable",
            detail: "request aborted by caller",
          };
        }
        if (error.code === "timeout") {
          return {
            ok: false,
            error: "upstream_timeout",
            detail: `timed out after ${this.timeoutMs}ms`,
          };
        }
        if (error.code === "size") {
          return {
            ok: false,
            error: "size",
            detail: `response exceeded ${this.outputCapBytes} bytes`,
          };
        }
        return {
          ok: false,
          error: "upstream_unavailable",
          detail: sanitizeDiagnostic(error.message, redactValues),
        };
      }
      const msg = error instanceof Error ? error.message : String(error);
      return {
        ok: false,
        error: "upstream_unavailable",
        detail: sanitizeDiagnostic(msg, redactValues),
      };
    }

    const text = new TextDecoder().decode(res.body);
    if (res.status < 200 || res.status >= 300) {
      return {
        ok: false,
        error: STATUS_ERROR_CODES[res.status] ?? "upstream_unavailable",
        detail: `HTTP ${res.status}`,
        status: res.status,
      };
    }

    try {
      return { ok: true, status: res.status, data: JSON.parse(text) };
    } catch {
      return { ok: false, error: "invalid_response", detail: "upstream did not return JSON" };
    }
  }

  private async ensureToken(
    creds: { clientId: string | null; clientSecret: string | null; masterPassword: string },
    forceRefresh = false,
    signal?: AbortSignal,
  ): Promise<
    { ok: true; accessToken: string } | { ok: false; error: ProviderError; detail: string }
  > {
    if (!forceRefresh && this.token && Date.now() < this.token.expiresAtMs) {
      return { ok: true, accessToken: this.token.accessToken };
    }

    let form: URLSearchParams;
    const redacts = [creds.masterPassword];
    if (creds.clientId && creds.clientSecret) {
      redacts.push(creds.clientId, creds.clientSecret);
      form = new URLSearchParams({
        grant_type: "client_credentials",
        scope: "api",
        client_id: creds.clientId,
        client_secret: creds.clientSecret,
        device_type: "21",
        device_identifier: "muzzle-gateway",
        device_name: "muzzle",
      });
    } else {
      const kdf = await this.ensureKdf(creds, signal);
      if (!kdf.ok) return kdf;
      const masterKey = await deriveMasterKey(creds.masterPassword, this.config.email, kdf.kdf);
      const pwHash = deriveMasterPasswordHash(masterKey, creds.masterPassword);
      masterKey.fill(0);
      redacts.push(pwHash);
      form = new URLSearchParams({
        grant_type: "password",
        scope: "api offline_access",
        client_id: "web",
        username: this.config.email,
        password: pwHash,
        deviceType: "21",
        deviceIdentifier: "muzzle-gateway",
        deviceName: "muzzle",
      });
    }

    const res = await this.fetchJson(
      "/identity/connect/token",
      {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "bitwarden-client-version": BITWARDEN_CLIENT_VERSION,
        },
        body: form.toString(),
      },
      redacts,
      signal,
    );
    if (!res.ok) return res;

    const obj = res.data as Record<string, unknown>;
    if (typeof obj.access_token !== "string" || obj.access_token === "") {
      return { ok: false, error: "upstream_auth", detail: "token response missing access_token" };
    }
    const expiresInSec = typeof obj.expires_in === "number" ? obj.expires_in : 3600;
    this.token = {
      accessToken: obj.access_token,
      expiresAtMs: Date.now() + Math.max(30, expiresInSec - 60) * 1000,
    };
    return { ok: true, accessToken: obj.access_token };
  }

  private async ensureKdf(
    creds: {
      clientId: string | null;
      clientSecret: string | null;
      masterPassword: string;
    },
    signal?: AbortSignal,
  ): Promise<{ ok: true; kdf: KdfParams } | { ok: false; error: ProviderError; detail: string }> {
    if (this.kdfParams) return { ok: true, kdf: this.kdfParams };

    const res = await this.fetchJson(
      "/identity/accounts/prelogin",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: this.config.email }),
      },
      [creds.clientId ?? "", creds.clientSecret ?? "", creds.masterPassword],
      signal,
    );
    if (!res.ok) return res;

    const obj = res.data as Record<string, unknown>;
    const kdf = pickNumber(obj, "kdf", "Kdf") ?? 0;
    const kdfIterations = pickNumber(obj, "kdfIterations", "KdfIterations") ?? 600_000;

    // T14: the prelogin answer is untrusted upstream input. Refuse an
    // unsupported KDF or an out-of-range iteration count HERE, before any
    // derivation runs, so the refusal is a clean provider error instead of
    // an exception deep in the crypto layer (which also re-checks, fail-closed).
    if (kdf !== 0) {
      return {
        ok: false,
        error: "invalid_response",
        detail: `prelogin reported unsupported KDF type ${kdf} (only PBKDF2 kdf=0 is supported).`,
      };
    }
    if (
      !Number.isSafeInteger(kdfIterations) ||
      kdfIterations < 1 ||
      kdfIterations > MAX_KDF_ITERATIONS
    ) {
      return {
        ok: false,
        error: "invalid_response",
        detail: `prelogin reported kdfIterations=${kdfIterations} outside 1..${MAX_KDF_ITERATIONS}; refusing to derive.`,
      };
    }

    this.kdfParams = { kdf, kdfIterations };
    return { ok: true, kdf: this.kdfParams };
  }

  private async authedGet(
    path: string,
    creds: { clientId: string | null; clientSecret: string | null; masterPassword: string },
    signal?: AbortSignal,
  ) {
    const tok = await this.ensureToken(creds, false, signal);
    if (!tok.ok) return tok;

    const first = await this.fetchJson(
      path,
      { headers: { authorization: `Bearer ${tok.accessToken}` } },
      [creds.clientId ?? "", creds.clientSecret ?? "", creds.masterPassword, tok.accessToken],
      signal,
    );
    if (first.ok || first.status !== 401) return first;

    // Retry once on 401 with a fresh token.
    const refreshed = await this.ensureToken(creds, true, signal);
    if (!refreshed.ok) return refreshed;
    return this.fetchJson(
      path,
      { headers: { authorization: `Bearer ${refreshed.accessToken}` } },
      [creds.clientId ?? "", creds.clientSecret ?? "", creds.masterPassword, refreshed.accessToken],
      signal,
    );
  }

  private async unlockFromProfile(
    profile: Record<string, unknown>,
    masterPassword: string,
    kdf: KdfParams,
  ): Promise<
    { ok: true; keys: UnlockedKeys } | { ok: false; error: ProviderError; detail: string }
  > {
    const protectedKey = pickString(profile, "key", "Key") ?? null;
    if (!protectedKey) {
      return { ok: false, error: "invalid_response", detail: "sync profile missing protected key" };
    }

    try {
      const masterKey = await deriveMasterKey(masterPassword, this.config.email, kdf);
      const stretched = stretchMasterKey(masterKey);
      const userKey = unlockUserKey(protectedKey, stretched);
      masterKey.fill(0);
      zeroSymmetricKey(stretched);

      const orgKeys = new Map<string, SymmetricKey>();
      const encPrivKey = pickString(profile, "privateKey", "PrivateKey");
      const orgs = (profile.organizations ?? profile.Organizations) as unknown;
      if (encPrivKey && Array.isArray(orgs)) {
        const privDer = decryptCipherBytes(encPrivKey, userKey);
        for (const entry of orgs) {
          if (!entry || typeof entry !== "object") continue;
          const org = entry as Record<string, unknown>;
          const orgId = pickString(org, "id", "Id");
          const orgKeyStr = pickString(org, "key", "Key");
          if (orgId && orgKeyStr) {
            try {
              orgKeys.set(orgId, unlockOrgKey(orgKeyStr, privDer));
            } catch {
              // Skip unreadable org key; personal items still work.
            }
          }
        }
        privDer.fill(0);
      }

      // Atomically swap `this.keys` without zeroing the previous buffers: an
      // in-flight decrypt may still hold a reference to them.
      this.keys = { userKey, orgKeys };
      return { ok: true, keys: this.keys };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      return {
        ok: false,
        error: "upstream_auth",
        detail: sanitizeDiagnostic(msg, [masterPassword]),
      };
    }
  }

  private async ensureUnlocked(
    creds: {
      clientId: string | null;
      clientSecret: string | null;
      masterPassword: string;
    },
    signal?: AbortSignal,
  ): Promise<
    | { ok: true; keys: UnlockedKeys; syncData?: Record<string, unknown> }
    | { ok: false; error: ProviderError; detail: string }
  > {
    if (this.keys) return { ok: true, keys: this.keys };

    // T21: the caller's signal is the WAITER signal of the shared unlock —
    // this caller stops waiting when it aborts, and the shared unlock's
    // fetches (which run under the flight's own signal) are aborted once the
    // last waiter detaches.
    return this.flight.run(
      "unlock",
      async (shared) => {
        if (this.keys) return { ok: true, keys: this.keys };

        const kdf = await this.ensureKdf(creds, shared);
        if (!kdf.ok) return kdf;

        const sync = await this.authedGet("/api/sync", creds, shared);
        if (!sync.ok) return sync;

        const data = sync.data as Record<string, unknown>;
        const profile = (data.profile ?? data.Profile) as Record<string, unknown> | undefined;
        if (!profile || typeof profile !== "object") {
          return { ok: false, error: "invalid_response", detail: "sync response missing profile" };
        }

        const unlocked = await this.unlockFromProfile(profile, creds.masterPassword, kdf.kdf);
        if (!unlocked.ok) return unlocked;
        return { ok: true, keys: unlocked.keys, syncData: data };
      },
      signal,
    );
  }

  private decryptOpt(value: unknown, key: SymmetricKey): string | undefined {
    if (typeof value !== "string" || value === "") return undefined;
    try {
      const dec = decryptCipherString(value, key);
      return dec !== "" ? dec : undefined;
    } catch {
      return undefined;
    }
  }

  private decodeCipher(
    raw: unknown,
    keys: UnlockedKeys,
  ): { meta: ProviderSecretMeta; fields: Record<string, string> } | null {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
    const item = raw as Record<string, unknown>;
    const id = pickString(item, "id", "Id") ?? "";
    if (!id) return null;

    const typeNum = pickNumber(item, "type", "Type") ?? 0;
    const knownType = BW_CIPHER_TYPE[typeNum];
    // An unrecognized cipher type (e.g. Bitwarden's SSH key, type 5) is still
    // an item the source reports: it imports as a `custom` policy row with the
    // provider's own type name, pending until a sync can say more. Dropping it
    // would make it invisible instead.
    const type = knownType ?? `cipher_${typeNum}`;

    const orgId = pickString(item, "organizationId", "OrganizationId");
    const baseKey = orgId ? keys.orgKeys.get(orgId) : keys.userKey;

    if (!baseKey) {
      return { fields: {}, meta: undecryptableMeta(id, type, null) };
    }

    // T14: revisionDate feeds freshness and revision-mismatch decisions, so
    // it is validated instead of trusted. An unparseable value is an upstream
    // anomaly: fail closed — the item stays visible but undecryptable, and no
    // revision value crosses the wire.
    const revision = revisionDateOf(item);
    const deletedAt = deletedDateOf(item);
    if (revision === null) {
      return { fields: {}, meta: undecryptableMeta(id, type, deletedAt) };
    }

    // Modern Bitwarden/Vaultwarden clients wrap each cipher in its own per-item
    // 64-byte symmetric key (`cipher.key`), encrypted under `userKey` or `orgKey`.
    let key = baseKey;
    let ownedItemKey: SymmetricKey | null = null;
    const cipherKeyStr = pickString(item, "key", "Key");
    if (cipherKeyStr) {
      try {
        ownedItemKey = unlockUserKey(cipherKeyStr, baseKey);
        key = ownedItemKey;
      } catch {
        return { fields: {}, meta: undecryptableMeta(id, type, null) };
      }
    }

    // Unknown cipher types carry no field mapping (type/field mapping is out of
    // scope): report metadata only, with an empty field map, so the item
    // imports as a pending `custom` row instead of vanishing. The label is
    // decrypted with the item key, exactly like a known type.
    if (!knownType) {
      const label = this.decryptOpt(item.name ?? item.Name, key);
      if (ownedItemKey) zeroSymmetricKey(ownedItemKey);
      return {
        fields: {},
        meta: {
          externalRef: id,
          type,
          fieldPresence: {},
          ...(label ? { label } : {}),
          ...(revision ? { revision, updatedAt: revision } : {}),
          deletedAt,
          decryptable: true,
        },
      };
    }

    const fields: Record<string, string> = {};
    const put = (name: string, val: string | undefined) => {
      if (val !== undefined && val !== "") fields[name] = val;
    };

    const uris: ProviderUri[] = [];
    if (knownType === "login") {
      const login = (item.login ?? item.Login ?? {}) as Record<string, unknown>;
      put("username", this.decryptOpt(login.username ?? login.Username, key));
      put("password", this.decryptOpt(login.password ?? login.Password, key));
      put("totp", this.decryptOpt(login.totp ?? login.Totp, key));
      const rawUris = (login.uris ?? login.Uris) as unknown;
      if (Array.isArray(rawUris)) {
        for (const u of rawUris) {
          if (!u || typeof u !== "object") continue;
          const urec = u as Record<string, unknown>;
          const decUri = this.decryptOpt(urec.uri ?? urec.Uri, key);
          if (!decUri) continue;
          const m = typeof urec.match === "number" ? BW_URI_MATCH[urec.match] : undefined;
          uris.push(m ? { uri: decUri, match: m } : { uri: decUri });
        }
      }
    } else if (knownType === "card") {
      const card = (item.card ?? item.Card ?? {}) as Record<string, unknown>;
      put("cardholderName", this.decryptOpt(card.cardholderName ?? card.CardholderName, key));
      put("brand", this.decryptOpt(card.brand ?? card.Brand, key));
      put("number", this.decryptOpt(card.number ?? card.Number, key));
      put("expMonth", this.decryptOpt(card.expMonth ?? card.ExpMonth, key));
      put("expYear", this.decryptOpt(card.expYear ?? card.ExpYear, key));
      put("code", this.decryptOpt(card.code ?? card.Code, key));
    } else {
      put("value", this.decryptOpt(item.notes ?? item.Notes, key));
    }

    const presence: Record<string, boolean> = {};
    for (const name of TYPE_FIELDS[knownType]) {
      presence[name] = (fields[name] ?? "") !== "";
    }

    const label = this.decryptOpt(item.name ?? item.Name, key);

    if (ownedItemKey) zeroSymmetricKey(ownedItemKey);

    return {
      fields,
      meta: {
        externalRef: id,
        type,
        fieldPresence: presence,
        ...(uris.length > 0 ? { uris } : {}),
        ...(label ? { label } : {}),
        ...(revision ? { revision, updatedAt: revision } : {}),
        deletedAt,
        decryptable: Object.values(fields).some((v) => v !== ""),
      },
    };
  }

  async probe(): Promise<ProviderProbe> {
    const creds = this.resolveCreds();
    if (!creds.ok) {
      return {
        ok: false,
        status: "upstream_auth",
        syncedAt: null,
        detail: `config field ${creds.missing} is not set`,
      };
    }

    const unlocked = await this.ensureUnlocked(creds);
    if (!unlocked.ok) {
      return { ok: false, status: unlocked.error, syncedAt: null, detail: unlocked.detail };
    }
    return { ok: true, status: "unlocked", syncedAt: new Date().toISOString() };
  }

  async list(): Promise<ProviderListResult> {
    const creds = this.resolveCreds();
    if (!creds.ok) {
      return {
        error: "upstream_auth",
        detail: `config field ${creds.missing} is not set`,
      };
    }

    const unlocked = await this.ensureUnlocked(creds);
    if (!unlocked.ok) return { error: unlocked.error, detail: unlocked.detail };

    let syncData = unlocked.syncData;
    if (!syncData) {
      const sync = await this.authedGet("/api/sync", creds);
      if (!sync.ok) return { error: sync.error, detail: sync.detail };
      syncData = sync.data as Record<string, unknown>;
    }

    const ciphers = (syncData.ciphers ?? syncData.Ciphers) as unknown;
    if (!Array.isArray(ciphers)) {
      return { error: "invalid_response", detail: "sync response missing ciphers array" };
    }

    const items: ProviderSecretMeta[] = [];
    for (const raw of ciphers) {
      const decoded = this.decodeCipher(raw, unlocked.keys);
      if (decoded) items.push(decoded.meta);
    }
    return { items };
  }

  /**
   * T21: `signal` is the calling op's Hub-internal cancellation signal — an
   * aborted reveal stops the upstream fetches instead of lingering.
   */
  async reveal(ref: ExternalRef, signal?: AbortSignal): Promise<ProviderReveal> {
    const creds = this.resolveCreds();
    if (!creds.ok) {
      return {
        error: "upstream_auth",
        detail: `config field ${creds.missing} is not set`,
      };
    }

    const unlocked = await this.ensureUnlocked(creds, signal);
    if (!unlocked.ok) return { error: unlocked.error, detail: unlocked.detail };

    const res = await this.authedGet(`/api/ciphers/${encodeURIComponent(ref.ref)}`, creds, signal);
    if (!res.ok) return { error: res.error, detail: res.detail };

    const decoded = this.decodeCipher(res.data, unlocked.keys);
    if (!decoded) {
      return { error: "invalid_response", detail: "cipher response could not be decoded" };
    }
    // Defence in depth behind the pending gate: a cipher type with no field
    // mapping has nothing to reveal even when the pending state was bypassed.
    if (!Object.values(BW_CIPHER_TYPE).includes(decoded.meta.type as never)) {
      return { error: "invalid_response", detail: "unsupported cipher type" };
    }
    if (!decoded.meta.decryptable) {
      return { error: "not_decryptable", detail: "cipher could not be decrypted" };
    }
    if (decoded.meta.deletedAt) {
      return {
        error: "deleted",
        detail: `item is in the upstream trash (${decoded.meta.deletedAt})`,
      };
    }
    // T14: a pinned revision fail-closed — the fresh cipher must still
    // carry a revision, and it must match. A revision that vanished (or was
    // anomalous and withheld by decodeCipher) is treated as a change.
    if (ref.revision !== undefined) {
      if (decoded.meta.revision === undefined || ref.revision !== decoded.meta.revision) {
        return { error: "revision_mismatch", detail: `item changed since ${ref.revision}` };
      }
    }

    return {
      fields: decoded.fields,
      ...(decoded.meta.revision !== undefined ? { revision: decoded.meta.revision } : {}),
      ...(decoded.meta.updatedAt !== undefined ? { updatedAt: decoded.meta.updatedAt } : {}),
      freshness: "op",
    };
  }

  private clearKeys(): void {
    if (!this.keys) return;
    zeroSymmetricKey(this.keys.userKey);
    for (const k of this.keys.orgKeys.values()) zeroSymmetricKey(k);
    this.keys.orgKeys.clear();
    this.keys = null;
  }

  dispose(): void {
    this.clearKeys();
    this.token = null;
    this.kdfParams = null;
  }
}

/**
 * T14: reads a cipher's revisionDate, validated. Returns the raw string when
 * it parses as a date, `null` when the field is present but anomalous
 * (unparseable — decodeCipher fails closed on it), and `undefined` when
 * absent. The raw string is kept verbatim so revision comparisons stay
 * stable across upgrades.
 */
function revisionDateOf(item: Record<string, unknown>): string | null | undefined {
  const raw = pickString(item, "revisionDate", "RevisionDate");
  if (raw === undefined) return undefined;
  return Number.isNaN(Date.parse(raw)) ? null : raw;
}

/** Reads a cipher's deletedDate (absent reads as null). */
function deletedDateOf(item: Record<string, unknown>): string | null {
  return pickString(item, "deletedDate", "DeletedDate") ?? null;
}

/**
 * The same driver, as data: what its config looks like, what must never cross
 * the wire, and how to build one. Written here rather than in the registry so
 * everything about this provider sits in one folder; the registry only maps the
 * kind to this object.
 */
export const VAULTWARDEN_SPEC = defineSpec<VaultwardenConfig, typeof VAULTWARDEN_CONFIG>({
  schema: VAULTWARDEN_CONFIG,
  requiresBaseUrl: true,
  build({ baseUrl, config, server, maxConcurrent }) {
    if (!baseUrl) throw new Error("A vaultwarden source requires a base URL.");
    return {
      provider: new VaultwardenDriver({
        baseUrl,
        config,
        timeoutMs: server.sourceTimeoutMs,
        outputCapBytes: server.sourceOutputCapBytes,
      }),
      maxConcurrent,
    };
  },
});
