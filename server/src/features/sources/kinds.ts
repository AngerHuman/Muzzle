/**
 * Everything this feature must know about one provider kind, in one table.
 *
 * `SOURCE_CODECS` is declared `satisfies Record<SourceKind, SourceCodec>`, so a
 * new member in `SOURCE_KINDS` without a codec here fails to compile. That is
 * the point: the old `if (row.kind === "vaultwarden")` chain let a new kind
 * compile green and then fall through to Vaultwarden's parser and driver.
 *
 * A codec also describes its config schema (`./config-schema.ts`), and the
 * schema is the single source for validation, the redaction set and the console
 * form. Adding a provider means one schema, one driver factory and one entry —
 * there is no second list of "secret keys" or "env keys" to keep in sync.
 */

import type { ServerConfig } from "../../core/config";
import type { ProviderSlot } from "../../core/providers/port";
import { invalid } from "../../core/validation";
import {
  type ConfigSchema,
  credentialKeyOf,
  describeConfig,
  envKeysOf,
  type SourceConfigDescriptor,
  secretKeysOf,
  unknownConfigKeys,
  validateConfig,
} from "./config-schema";
import { VaultwardenDriver } from "./drivers/vaultwarden";
import { VAULTWARDEN_CONFIG } from "./drivers/vaultwarden-config";
import {
  KNOWN_SOURCE_KINDS,
  SOURCE_KINDS,
  type SourceDriverConfig,
  type SourceKind,
  type ValidatedSourceCreate,
  type ValidatedSourcePatch,
  type VaultwardenConfig,
} from "./types";
import { NAME_RE, parseBaseUrl, parseMaxConcurrent, parseRefresh } from "./validation";

/** What the console needs to render a create form, with no provider knowledge of its own. */
export interface SourceKindDescriptor {
  kind: SourceKind;
  requiresBaseUrl: boolean;
  config: SourceConfigDescriptor;
}

export interface SourceCodec<C extends SourceDriverConfig = SourceDriverConfig> {
  /** Validate a raw `config_json` payload into this kind's config. */
  parseConfig(raw: unknown): C;
  /** Whether rows of this kind are addressed by `base_url` (a CLI one is not). */
  requiresBaseUrl: boolean;
  /** Config keys naming environment variables, derived from the schema. */
  envConfigKeys: readonly string[];
  /** Config keys holding secret material, derived from the schema. */
  secretConfigKeys: readonly string[];
  /** The env-var name this config declares as the source credential, if any. */
  credentialRef(config: C): string | null;
  /** Config keys this codec does not know, for rejecting typos on write. */
  unknownKeys(raw: unknown): string[];
  /** Build the provider slot for a row whose config already validated. */
  build(input: {
    baseUrl: string | null;
    config: C;
    server: ServerConfig;
    maxConcurrent: number;
  }): ProviderSlot;
  /** The same facts as data, for the console. */
  describe(): SourceKindDescriptor;
}

interface CodecFacts<C extends SourceDriverConfig, S extends ConfigSchema> {
  schema: S;
  requiresBaseUrl: boolean;
  build(input: {
    baseUrl: string | null;
    config: C;
    server: ServerConfig;
    maxConcurrent: number;
  }): ProviderSlot;
}

type ConfigDrift<C extends SourceDriverConfig, S extends ConfigSchema> =
  | Exclude<Extract<keyof C, string>, S["fields"][number]["name"] & string>
  | Exclude<S["fields"][number]["name"] & string, Extract<keyof C, string>>;

type AssertSchemaCoversConfig<C extends SourceDriverConfig, S extends ConfigSchema> = [
  ConfigDrift<C, S>,
] extends [never]
  ? unknown
  : { readonly driftedConfigFields: ConfigDrift<C, S> };

/**
 * Authoring helper: the schema validates, and the config type is the schema's
 * promise about the normalized record. The cast in `parseConfig` is the seam
 * between "the schema knows the field types" and "TypeScript knows the
 * interface".
 *
 * The `AssertSchemaCoversConfig` intersection closes that seam for every kind,
 * not just the first one: a schema that names a field the config type does not
 * have, or a config field the schema forgets, fails here with the offending
 * names instead of compiling green and dropping the field at parse time.
 */
function defineCodec<C extends SourceDriverConfig, S extends ConfigSchema>(
  kind: SourceKind,
  facts: CodecFacts<C, S> & AssertSchemaCoversConfig<C, S>,
): SourceCodec<C> {
  return {
    parseConfig(raw) {
      return validateConfig(facts.schema, raw) as unknown as C;
    },
    requiresBaseUrl: facts.requiresBaseUrl,
    envConfigKeys: envKeysOf(facts.schema),
    secretConfigKeys: secretKeysOf(facts.schema),
    credentialRef(config) {
      const key = credentialKeyOf(facts.schema);
      if (key === null) return null;
      // The schema names the key, so this read is sound for any config shape;
      // the widening is only about config types without an index signature.
      const value = (config as unknown as Record<string, unknown>)[key];
      return typeof value === "string" && value !== "" ? value : null;
    },
    unknownKeys(raw) {
      return unknownConfigKeys(facts.schema, raw);
    },
    build(input) {
      return facts.build(input as { baseUrl: string | null; config: C } & typeof input);
    },
    describe() {
      return {
        kind,
        requiresBaseUrl: facts.requiresBaseUrl,
        config: describeConfig(facts.schema),
      };
    },
  };
}

const VAULTWARDEN = defineCodec<VaultwardenConfig, typeof VAULTWARDEN_CONFIG>("vaultwarden", {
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

/**
 * The table is widened to `Record<SourceKind, SourceCodec>` on purpose. Indexed
 * with a union of kinds, the literal object would yield a union of codecs with
 * distinct config types, and a union of `credentialRef(config: A)` and
 * `credentialRef(config: B)` demands an `A & B` argument — which no real config
 * satisfies. That made a second provider require a cast in shared code, i.e. an
 * edit outside the provider's own folder. Widening keeps every call site honest
 * about the one thing it actually knows: the kind it just validated.
 */
export const SOURCE_CODECS: Record<SourceKind, SourceCodec> = {
  vaultwarden: VAULTWARDEN,
} satisfies Record<SourceKind, SourceCodec>;

/** The codec for a stored `kind`, or undefined when no driver claims it. */
export function codecFor(kind: string): SourceCodec | undefined {
  // Own keys only: a stored kind of "toString" is not a codec, and a truthy
  // prototype member would silently disable both redaction and `no_driver`.
  if (!Object.hasOwn(SOURCE_CODECS, kind)) return undefined;
  return (SOURCE_CODECS as Partial<Record<string, SourceCodec>>)[kind];
}

/** Every supported kind with the config it expects — the console's contract. */
export function describeSourceKinds(): SourceKindDescriptor[] {
  return SOURCE_KINDS.map((kind) => SOURCE_CODECS[kind].describe());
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
  const unknown = codec.unknownKeys(body.config);
  if (unknown.length > 0) {
    invalid(`Unknown config field(s) for a ${kind} source: ${unknown.join(", ")}.`);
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
    const unknown = codec.unknownKeys(body.config);
    if (unknown.length > 0) {
      invalid(`Unknown config field(s) for a ${kind} source: ${unknown.join(", ")}.`);
    }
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
