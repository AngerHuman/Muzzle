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
import { runProcess, sanitizeDiagnostic } from "../../../core/providers/process";
import type { BitwardenCliConfig } from "../types";

const DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin";
const STATUS_ARGS = ["status", "--nointeraction", "--response"] as const;
const LIST_ITEMS_ARGS = ["list", "items", "--nointeraction", "--response"] as const;
const GET_ITEM_ARGS = ["get", "item"] as const;
const NOINTERACTION_FLAG = "--nointeraction";
const RESPONSE_FLAG = "--response";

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

const TYPE_FIELDS: Record<"login" | "note" | "card" | "text", readonly string[]> = {
  login: ["username", "password", "totp"],
  card: ["cardholderName", "brand", "number", "expMonth", "expYear", "code"],
  text: ["value"],
  note: ["value"],
};

export interface BitwardenCliDriverOptions {
  config: BitwardenCliConfig;
  credentialEnv: string | null;
  timeoutMs: number;
  outputCapBytes: number;
}

function hasControlChar(text: string): boolean {
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

export class BitwardenCliDriver implements SecretProvider {
  readonly kind = "bitwarden-cli" as const;

  private readonly config: BitwardenCliConfig;
  private readonly credentialEnv: string | null;
  private readonly timeoutMs: number;
  private readonly outputCapBytes: number;

  constructor(options: BitwardenCliDriverOptions) {
    this.config = options.config;
    this.credentialEnv = options.credentialEnv;
    this.timeoutMs = options.config.timeoutMs ?? options.timeoutMs;
    this.outputCapBytes = options.config.outputCapBytes ?? options.outputCapBytes;
  }

  private resolveCredential(): { missing: boolean; value: string | null } {
    if (!this.credentialEnv) return { missing: false, value: null };
    const value = process.env[this.credentialEnv];
    if (value === undefined || value === "") return { missing: true, value: null };
    return { missing: false, value };
  }

  private buildEnv(credential: string | null): Record<string, string> {
    const env: Record<string, string> = {};
    for (const [k, v] of Object.entries(this.config.env)) env[k] = v;
    // Gateway-controlled variables always win over `config.env`.
    env.PATH = process.env.PATH ?? DEFAULT_PATH;
    env.HOME = process.env.HOME as string;
    env.NO_COLOR = "1";
    env.BITWARDENCLI_APPDATA_DIR = this.config.appDataDir;
    if (credential !== null && this.credentialEnv) {
      env[this.credentialEnv] = credential;
    }
    return env;
  }

  private async exec(
    args: string[],
  ): Promise<{ ok: true; stdout: string } | { ok: false; error: ProviderError; detail: string }> {
    const cred = this.resolveCredential();
    if (cred.missing) {
      return {
        ok: false,
        error: "upstream_auth",
        detail: `environment variable ${this.credentialEnv} is not set`,
      };
    }

    const home = process.env.HOME;
    if (home === undefined || home === "") {
      return {
        ok: false,
        error: "upstream_unavailable",
        detail: "HOME is not set; the CLI state directory needs a real home",
      };
    }

    const result = await runProcess({
      argv: [this.config.cliPath, ...args],
      env: this.buildEnv(cred.value),
      timeoutMs: this.timeoutMs,
      outputCapBytes: this.outputCapBytes,
      redactValues: [cred.value],
    });

    if (result.kind === "timeout") {
      return { ok: false, error: "upstream_timeout", detail: result.detail };
    }
    if (result.kind === "size") {
      return { ok: false, error: "size", detail: result.detail };
    }
    if (result.kind === "spawn_error") {
      return { ok: false, error: "upstream_unavailable", detail: result.detail };
    }

    if (result.code !== 0) {
      // Never fall back to raw stdout in diagnostics: partial JSON could carry plaintext.
      const diag = result.stderr.trim();
      return {
        ok: false,
        error: diag !== "" ? classifyFailure(diag) : "upstream_unavailable",
        detail: diag !== "" ? sanitizeDiagnostic(diag, [cred.value]) : `exit ${result.code}`,
      };
    }

    return { ok: true, stdout: result.stdout };
  }

  async probe(): Promise<ProviderProbe> {
    const res = await this.exec([...STATUS_ARGS]);
    if (!res.ok) return { ok: false, status: res.error, syncedAt: null, detail: res.detail };

    const status = parseStatus(res.stdout);
    if (!status) {
      return {
        ok: false,
        status: "invalid_response",
        syncedAt: null,
        detail: "bw status did not return the expected JSON",
      };
    }
    return {
      ok: status.state === "unlocked",
      status: status.state,
      syncedAt: status.syncedAt,
      ...(status.state === "unlocked" ? {} : { detail: `vault is ${status.state}` }),
    };
  }

  async list(): Promise<ProviderListResult> {
    const res = await this.exec([...LIST_ITEMS_ARGS]);
    if (!res.ok) return { error: res.error, detail: res.detail };

    let payload: unknown;
    try {
      payload = unwrapEnvelope(res.stdout);
    } catch (error) {
      if (error instanceof EnvelopeFailure) {
        return { error: error.code, detail: error.message };
      }
      return { error: "invalid_response", detail: "bw list items did not return JSON" };
    }
    if (!Array.isArray(payload)) {
      return { error: "invalid_response", detail: "bw list items did not return an array" };
    }

    const items: ProviderSecretMeta[] = [];
    for (const raw of payload) {
      const decoded = decodeItem(raw);
      if (decoded) items.push(decoded.meta);
    }
    return { items };
  }

  async reveal(ref: ExternalRef): Promise<ProviderReveal> {
    const target = ref.ref.trim();
    if (target === "" || target.startsWith("-") || hasControlChar(target)) {
      return { error: "not_found", detail: "malformed reference" };
    }

    const res = await this.exec([...GET_ITEM_ARGS, target, NOINTERACTION_FLAG, RESPONSE_FLAG]);
    if (!res.ok) return { error: res.error, detail: res.detail };

    let payload: unknown;
    try {
      payload = unwrapEnvelope(res.stdout);
    } catch (error) {
      if (error instanceof EnvelopeFailure) {
        return { error: error.code, detail: error.message };
      }
      return { error: "invalid_response", detail: "bw get item did not return JSON" };
    }

    const decoded = decodeItem(payload);
    if (!decoded) {
      return { error: "invalid_response", detail: "bw get item returned an unreadable shape" };
    }
    if (decoded.meta.deletedAt) {
      return { error: "deleted", detail: `item is in the upstream trash (${decoded.meta.deletedAt})` };
    }
    if (
      ref.revision !== undefined &&
      decoded.meta.revision !== undefined &&
      ref.revision !== decoded.meta.revision
    ) {
      return { error: "revision_mismatch", detail: `item changed since ${ref.revision}` };
    }

    return {
      fields: decoded.fields,
      ...(decoded.meta.revision !== undefined ? { revision: decoded.meta.revision } : {}),
      ...(decoded.meta.updatedAt !== undefined ? { updatedAt: decoded.meta.updatedAt } : {}),
      freshness: "cache",
    };
  }
}

function unwrapEnvelope(text: string): unknown {
  const parsed: unknown = JSON.parse(text);
  if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
    const obj = parsed as Record<string, unknown>;
    if (obj.success === false) {
      const msg = typeof obj.message === "string" ? obj.message : "command failed";
      throw new EnvelopeFailure(classifyFailure(msg), msg);
    }
    if ("data" in obj && ("success" in obj || "status" in obj)) {
      return obj.data;
    }
  }
  return parsed;
}

class EnvelopeFailure extends Error {
  constructor(
    readonly code: ProviderError,
    message: string,
  ) {
    super(message);
  }
}

function parseStatus(text: string): { state: string; syncedAt: string | null } | null {
  try {
    const raw = unwrapEnvelope(text);
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
    const obj = raw as Record<string, unknown>;
    const inner =
      obj.template && typeof obj.template === "object"
        ? (obj.template as Record<string, unknown>)
        : obj;
    const state = typeof inner.status === "string" ? inner.status : "unknown";
    const syncedAt = typeof inner.lastSync === "string" ? inner.lastSync : null;
    return { state, syncedAt };
  } catch {
    return null;
  }
}

function put(target: Record<string, string>, name: string, value: unknown): void {
  if (typeof value === "string" && value !== "") target[name] = value;
}

function decodeUris(raw: unknown): ProviderUri[] {
  if (!Array.isArray(raw)) return [];
  const out: ProviderUri[] = [];
  for (const entry of raw) {
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) continue;
    const rec = entry as Record<string, unknown>;
    if (typeof rec.uri !== "string" || rec.uri === "") continue;
    const match = typeof rec.match === "number" ? BW_URI_MATCH[rec.match] : undefined;
    out.push(match ? { uri: rec.uri, match } : { uri: rec.uri });
  }
  return out;
}

function decodeItem(
  raw: unknown,
): { meta: ProviderSecretMeta; fields: Record<string, string> } | null {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
  const item = raw as Record<string, unknown>;
  const id = typeof item.id === "string" ? item.id : "";
  if (id === "") return null;

  const type = BW_CIPHER_TYPE[typeof item.type === "number" ? item.type : 0];
  if (!type) return null;

  const fields: Record<string, string> = {};
  if (type === "login") {
    const login = (item.login ?? {}) as Record<string, unknown>;
    put(fields, "username", login.username);
    put(fields, "password", login.password);
    put(fields, "totp", login.totp);
  } else if (type === "card") {
    const card = (item.card ?? {}) as Record<string, unknown>;
    put(fields, "cardholderName", card.cardholderName);
    put(fields, "brand", card.brand);
    put(fields, "number", card.number);
    put(fields, "expMonth", card.expMonth);
    put(fields, "expYear", card.expYear);
    put(fields, "code", card.code);
  } else {
    const secureNote = (item.secureNote ?? {}) as Record<string, unknown>;
    put(fields, "value", secureNote.value ?? item.notes);
  }

  const presence: Record<string, boolean> = {};
  for (const name of TYPE_FIELDS[type]) {
    presence[name] = (fields[name] ?? "") !== "";
  }

  const uris = decodeUris((item.login as Record<string, unknown> | undefined)?.uris);
  const revision = typeof item.revisionDate === "string" ? item.revisionDate : undefined;
  const deletedAt = typeof item.deletedDate === "string" ? item.deletedDate : null;
  const collections = Array.isArray(item.collectionIds)
    ? (item.collectionIds as unknown[]).filter((v): v is string => typeof v === "string")
    : [];

  return {
    fields,
    meta: {
      externalRef: id,
      type,
      fieldPresence: presence,
      ...(uris.length > 0 ? { uris } : {}),
      ...(typeof item.name === "string" && item.name !== "" ? { label: item.name } : {}),
      ...(collections.length > 0 ? { collection: collections[0] } : {}),
      ...(revision ? { revision, updatedAt: revision } : {}),
      deletedAt,
      decryptable: Object.values(fields).some((v) => v !== ""),
    },
  };
}

function classifyFailure(stderr: string): ProviderError {
  const text = stderr.toLowerCase();
  if (/timeout|timed out|etimedout/u.test(text)) return "upstream_timeout";
  if (/429|too many requests|rate.?limit/u.test(text)) return "upstream_rate_limited";
  if (/cannot parse|could not parse|unexpected token|invalid json/u.test(text)) {
    return "invalid_response";
  }
  if (
    /not logged in|no session|mac validation|token expired|expired token|invalid token|unauthor|invalid grant|401|locked|master password/u.test(
      text,
    )
  ) {
    return "upstream_auth";
  }
  if (/cannot find|can not find|not found|does not exist|no item/u.test(text)) return "not_found";
  return "upstream_unavailable";
}
