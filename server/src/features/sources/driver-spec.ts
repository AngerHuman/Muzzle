/**
 * What a driver spec is, and the helper that builds one.
 *
 * A spec is everything a driver answers about itself: how its config is
 * validated, which config keys are secret and which name environment
 * variables, whether rows need a base URL, how to instantiate the provider, and
 * the same facts as data for the console.
 *
 * The contract lives here rather than in `./specs.ts` so a driver can build its
 * own spec without importing the registry, which in turn imports every driver.
 * That keeps the dependency pointing from driver to contract to registry, and
 * the registry a plain table.
 */

import type { SourceKindDescriptor as WireSourceKindDescriptor } from "@muzzle/protocol";
import type { ServerConfig } from "../../core/config";
import type { ProviderSlot } from "../../core/providers/port";
import {
  type ConfigSchema,
  credentialKeyOf,
  describeConfig,
  envKeysOf,
  secretKeysOf,
  unknownConfigKeys,
  validateConfig,
} from "./config-schema";
import type { SourceDriverConfig, SourceKind } from "./types";

/**
 * What the console needs to render a create form, with no provider knowledge
 * of its own. The wire shape lives in `@muzzle/protocol`; the server narrows
 * `kind` to its own vocabulary.
 */
export interface SourceKindDescriptor extends Omit<WireSourceKindDescriptor, "kind"> {
  kind: SourceKind;
}

/** The same facts without the kind, which the registry's key supplies. */
export type SourceKindShape = Omit<SourceKindDescriptor, "kind">;

/**
 * Written once, as a method: a method's parameter is bivariant, which is what
 * lets the registry hold specs with different config types side by side.
 */
export interface SlotBuilder<C> {
  build(input: {
    baseUrl: string | null;
    config: C;
    server: ServerConfig;
    maxConcurrent: number;
  }): ProviderSlot;
}

export interface SourceKindSpec<C extends SourceDriverConfig = SourceDriverConfig>
  extends SlotBuilder<C> {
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
  /** The same facts as data, for the console. */
  describe(): SourceKindShape;
}

interface SpecFacts<C extends SourceDriverConfig, S extends ConfigSchema> extends SlotBuilder<C> {
  schema: S;
  requiresBaseUrl: boolean;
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
 * The kind is deliberately not a parameter: the registry's key is the one place
 * it is written, so `describe()` cannot report a kind other than the one the
 * spec is registered under.
 */
export function defineSpec<C extends SourceDriverConfig, S extends ConfigSchema>(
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
