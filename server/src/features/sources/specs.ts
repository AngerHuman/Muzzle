/**
 * Everything this feature must know about one provider kind, in one table.
 *
 * `SOURCE_SPECS` is declared `satisfies Record<SourceKind, SourceKindSpec>`, so a
 * new member in `SOURCE_KINDS` without an entry here fails to compile. That is
 * the point: the old `if (row.kind === "vaultwarden")` chain let a new kind
 * compile green and then fall through to Vaultwarden's parser and driver.
 *
 * A spec also describes its config schema (`./config-schema.ts`), and the schema
 * is the single source for validation, the redaction set and the console form.
 * Adding a provider means one schema, one driver factory and one entry — there
 * is no second list of "secret keys" or "env keys" to keep in sync.
 *
 * This module is the registry only: it knows nothing about HTTP payloads. The
 * REST validators live in `./validation.ts` next to the parsers they call, so a
 * driver author reads one file and a route author reads another.
 */

import type { ServerConfig } from "../../core/config";
import type { ProviderSlot } from "../../core/providers/port";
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
  SOURCE_KINDS,
  type SourceDriverConfig,
  type SourceKind,
  type VaultwardenConfig,
} from "./types";

/** What the console needs to render a create form, with no provider knowledge of its own. */
export interface SourceKindDescriptor {
  kind: SourceKind;
  requiresBaseUrl: boolean;
  config: SourceConfigDescriptor;
}

/** The same facts without the kind, which the table's key supplies. */
export type SourceKindShape = Omit<SourceKindDescriptor, "kind">;

export interface SourceKindSpec<C extends SourceDriverConfig = SourceDriverConfig> {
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
  /** Config keys this spec does not know, for rejecting typos on write. */
  unknownKeys(raw: unknown): string[];
  /** Build the provider slot for a row whose config already validated. */
  build(input: {
    baseUrl: string | null;
    config: C;
    server: ServerConfig;
    maxConcurrent: number;
  }): ProviderSlot;
  /** The same facts as data, for the console. */
  describe(): SourceKindShape;
}

interface SpecFacts<C extends SourceDriverConfig, S extends ConfigSchema> {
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
 *
 * The kind is deliberately not a parameter: the table's key is the one place it
 * is written, so `describe()` cannot report a kind other than the one it is
 * registered under.
 */
function defineSpec<C extends SourceDriverConfig, S extends ConfigSchema>(
  facts: SpecFacts<C, S> & AssertSchemaCoversConfig<C, S>,
): SourceKindSpec<C> {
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
      return { requiresBaseUrl: facts.requiresBaseUrl, config: describeConfig(facts.schema) };
    },
  };
}

const VAULTWARDEN = defineSpec<VaultwardenConfig, typeof VAULTWARDEN_CONFIG>({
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
 * The table is widened to `Record<SourceKind, SourceKindSpec>` on purpose.
 * Indexed with a union of kinds, the literal object would yield a union of specs
 * with distinct config types, and a union of `credentialRef(config: A)` and
 * `credentialRef(config: B)` demands an `A & B` argument — which no real config
 * satisfies. That made a second provider require a cast in shared code, i.e. an
 * edit outside the provider's own folder. Widening keeps every call site honest
 * about the one thing it actually knows: the kind it just validated.
 */
export const SOURCE_SPECS: Record<SourceKind, SourceKindSpec> = {
  vaultwarden: VAULTWARDEN,
} satisfies Record<SourceKind, SourceKindSpec>;

/** The spec for a stored `kind`, or undefined when no driver claims it. */
export function specFor(kind: string): SourceKindSpec | undefined {
  // Own keys only: a stored kind of "toString" is not a spec, and a truthy
  // prototype member would silently disable both redaction and `no_driver`.
  if (!Object.hasOwn(SOURCE_SPECS, kind)) return undefined;
  return (SOURCE_SPECS as Partial<Record<string, SourceKindSpec>>)[kind];
}

/** Every supported kind with the config it expects — the console's contract. */
export function describeSourceKinds(): SourceKindDescriptor[] {
  return SOURCE_KINDS.map((kind) => ({ kind, ...SOURCE_SPECS[kind].describe() }));
}
