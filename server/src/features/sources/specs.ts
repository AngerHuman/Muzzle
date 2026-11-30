/**
 * The registry: one entry per provider kind, nothing else.
 *
 * `SOURCE_SPECS` is declared `satisfies Record<SourceKind, SourceKindSpec>`, so a
 * new member in `SOURCE_KINDS` without an entry here fails to compile. That is
 * the point: the old `if (row.kind === "vaultwarden")` chain let a new kind
 * compile green and then fall through to Vaultwarden's parser and driver.
 *
 * Each spec is built next to the driver it describes (`./drivers/*.ts`), so a
 * provider's validation, redaction set, console form and factory stay in one
 * folder. This module only registers them, and knows nothing about HTTP
 * payloads: the REST validators live in `./validation.ts` next to the parsers
 * they call.
 */

import type { SourceKindDescriptor, SourceKindSpec } from "./driver-spec";
import { VAULTWARDEN_SPEC } from "./drivers/vaultwarden";
import { SOURCE_KINDS, type SourceKind } from "./types";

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
  vaultwarden: VAULTWARDEN_SPEC,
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
