/**
 * Everything this feature must know about one provider kind, in one table.
 *
 * `SOURCE_CODECS` is declared `satisfies Record<SourceKind, SourceCodec>`, so a
 * new member in `SOURCE_KINDS` without a codec here fails to compile. That is
 * the point: the old `if (row.kind === "vaultwarden")` chain let a new kind
 * compile green and then fall through to Vaultwarden's parser and driver.
 *
 * Adding a provider means adding one entry — its config validator, its driver
 * factory, and the facts the rest of the feature used to hardcode (which
 * config keys hold secrets, which name environment variables, which one is the
 * source credential, and whether the kind is addressed by a URL).
 */

import type { ServerConfig } from "../../core/config";
import type { ProviderSlot } from "../../core/providers/port";
import { invalid } from "../../core/validation";
import { VaultwardenDriver } from "./drivers/vaultwarden";
import {
  KNOWN_SOURCE_KINDS,
  SOURCE_KINDS,
  type SourceDriverConfig,
  type SourceKind,
  type ValidatedSourceCreate,
  type ValidatedSourcePatch,
  type VaultwardenConfig,
} from "./types";
import {
  NAME_RE,
  parseBaseUrl,
  parseMaxConcurrent,
  parseRefresh,
  validateVaultwardenConfig,
} from "./validation";

export interface SourceCodec<C extends SourceDriverConfig = SourceDriverConfig> {
  /** Validate a raw `config_json` payload into this kind's config. */
  parseConfig(raw: unknown): C;
  /** Whether rows of this kind are addressed by `base_url` (a CLI one is not). */
  requiresBaseUrl: boolean;
  /** Config keys naming environment variables; scrubbed from the build env. */
  envConfigKeys: readonly string[];
  /** The env-var name this config declares as the source credential, if any. */
  credentialRef(config: C): string | null;
  /** Config keys holding secret material; never echoed by the API. */
  secretConfigKeys: readonly string[];
  /** Build the provider slot for a row whose config already validated. */
  build(input: {
    baseUrl: string | null;
    config: C;
    server: ServerConfig;
    maxConcurrent: number;
  }): ProviderSlot;
}

type CodecFacts<C extends SourceDriverConfig> = {
  parseConfig(raw: unknown): C;
  requiresBaseUrl: boolean;
  envConfigKeys: readonly (keyof C & string)[];
  credentialRef(config: C): string | null;
  secretConfigKeys: readonly (keyof C & string)[];
  build(input: {
    baseUrl: string | null;
    config: C;
    server: ServerConfig;
    maxConcurrent: number;
  }): ProviderSlot;
};

/**
 * Authoring helper: the fact lists are typed against the config they describe,
 * so a key that `C` does not have — or a secret key left out of
 * `secretConfigKeys` because of a typo — fails to compile. What the feature
 * consumes is the erased `SourceCodec`.
 */
function defineCodec<C extends SourceDriverConfig>(codec: CodecFacts<C>): SourceCodec {
  return codec;
}

const VAULTWARDEN: SourceCodec = defineCodec<VaultwardenConfig>({
  parseConfig(raw) {
    return validateVaultwardenConfig(raw);
  },
  requiresBaseUrl: true,
  envConfigKeys: ["clientIdEnv", "clientSecretEnv", "masterPasswordEnv"],
  credentialRef(config) {
    return config.masterPasswordEnv ?? null;
  },
  secretConfigKeys: ["masterPassword"],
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

export const SOURCE_CODECS = {
  vaultwarden: VAULTWARDEN,
} satisfies Record<SourceKind, SourceCodec>;

/** The codec for a stored `kind`, or undefined when no driver claims it. */
export function codecFor(kind: string): SourceCodec | undefined {
  // Own keys only: a stored kind of "toString" is not a codec, and a truthy
  // prototype member would silently disable both redaction and `no_driver`.
  if (!Object.hasOwn(SOURCE_CODECS, kind)) return undefined;
  return (SOURCE_CODECS as Partial<Record<string, SourceCodec>>)[kind];
}

function parseKind(value: unknown): SourceKind {
  if (typeof value !== "string" || !(SOURCE_KINDS as readonly string[]).includes(value)) {
    if (typeof value === "string" && (KNOWN_SOURCE_KINDS as readonly string[]).includes(value)) {
      invalid(`Kind "${value}" is reserved and has no driver in this build.`);
    }
    invalid(`Kind must be one of: ${SOURCE_KINDS.join(", ")}.`);
  }
  return value as SourceKind;
}

export function validateSourceCreate(body: Record<string, unknown>): ValidatedSourceCreate {
  if (typeof body.name !== "string" || !NAME_RE.test(body.name)) {
    invalid('Field "name" must be 1-32 lowercase letters, digits or dashes.');
  }
  const kind = parseKind(body.kind);
  const codec = SOURCE_CODECS[kind];

  const baseUrl = parseBaseUrl(body.baseUrl);
  if (codec.requiresBaseUrl && !baseUrl) {
    invalid(`"baseUrl" is required for a ${kind} source.`);
  }
  const config = codec.parseConfig(body.config);
  const refresh = parseRefresh(body.refresh);

  return {
    name: body.name as string,
    kind,
    baseUrl,
    config,
    credentialRef: codec.credentialRef(config),
    refreshMode: refresh.mode,
    refreshTtlMs: refresh.ttlMs,
    maxConcurrent: parseMaxConcurrent(body.maxConcurrent),
    enabled: body.enabled === undefined ? true : body.enabled === true,
  };
}

export function validateSourcePatch(
  kind: string,
  body: Record<string, unknown>,
): ValidatedSourcePatch {
  const patch: ValidatedSourcePatch = {};
  if ("name" in body) invalid('Field "name" is immutable: create a new source to rename it.');
  if ("kind" in body) invalid('Field "kind" is immutable: create a new source instead.');

  // A row whose kind this build cannot drive is still an operator's row: it can
  // be disabled, retimed or rate-limited. Only the fields that need a config
  // schema require a codec.
  const codec = codecFor(kind);
  const touchesSchema = "baseUrl" in body || "config" in body;
  if (touchesSchema && !codec) {
    invalid(
      `Kind "${kind}" has no driver in this build: only "enabled", "refresh" and "maxConcurrent" can be patched.`,
    );
  }

  if ("baseUrl" in body) {
    const baseUrl = parseBaseUrl(body.baseUrl);
    if (codec?.requiresBaseUrl && !baseUrl) {
      invalid(`"baseUrl" is required for a ${kind} source.`);
    }
    patch.baseUrl = baseUrl;
  }
  if ("config" in body && codec) {
    const config = codec.parseConfig(body.config);
    patch.config = config;
    // Derived from the parsed config, so `credential_ref` and the driver cannot
    // disagree about which variable holds the secret.
    patch.credentialRef = codec.credentialRef(config);
  }
  if ("refresh" in body) {
    const refresh = parseRefresh(body.refresh);
    patch.refreshMode = refresh.mode;
    patch.refreshTtlMs = refresh.ttlMs;
  }
  if ("maxConcurrent" in body) patch.maxConcurrent = parseMaxConcurrent(body.maxConcurrent);
  if ("enabled" in body) {
    if (typeof body.enabled !== "boolean") invalid('"enabled" must be a boolean.');
    patch.enabled = body.enabled;
  }
  return patch;
}
