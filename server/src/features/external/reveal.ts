import {
  type FreshnessMode,
  type ProviderError,
  type ProviderRegistry,
  type ProviderReveal,
  RegistryError,
  type RegistryErrorCode,
} from "../../core/providers/port";
import type { SingleFlight } from "../../core/providers/singleflight";

/** The binding slice the reveal core needs; a `BindingView` satisfies this. */
export interface RevealBindingRef {
  sourceId: string;
  externalRef: string;
  refreshMode: FreshnessMode;
  revision: string | null;
}

/**
 * A neutral reveal failure. The calling surface owns its error vocabulary:
 * the vault read model maps these onto `ExternalFailure`/`field_not_found`,
 * the browser fill policy onto its generic op codes — the core itself carries
 * no surface-specific codes or messages.
 */
export type ExternalRevealFailure =
  | { kind: "registry"; code: RegistryErrorCode; message: string }
  | { kind: "driver" }
  | { kind: "provider"; code: ProviderError; detail?: string }
  | { kind: "field_invalid"; field: string };

export type ExternalRevealResult =
  | { ok: true; values: Record<string, string> }
  | { ok: false; failure: ExternalRevealFailure };

/**
 * The neutral external-reveal core shared by the vault read model and the
 * browser fill policy: ONE `provider.reveal` call per (source, ref) —
 * single-flight deduped and registry concurrency gated — with the
 * cache-revision guard, then validate-before-return over the requested
 * targets (one bad field fails the whole reveal with zero values).
 *
 * Everything around the core stays with the calling surface: the pre-flight
 * policy/binding gates, the post-flight error mapping and messages, and what
 * the validated values are used for.
 */
export async function revealExternalBinding(
  registry: ProviderRegistry,
  flight: SingleFlight | undefined,
  binding: RevealBindingRef,
  targets: readonly string[],
): Promise<ExternalRevealResult> {
  const { sourceId, externalRef } = binding;
  let revealed: ProviderReveal;
  try {
    const call = (): Promise<ProviderReveal> =>
      registry.withProvider(sourceId, (provider) =>
        provider.reveal({
          sourceId,
          ref: externalRef,
          // A revision guards a *cached* copy against going stale. An `op` read
          // is fresh by definition, so demanding a token there would turn every
          // upstream edit into an unreadable secret until the next sync pass.
          ...(binding.refreshMode === "cache" && binding.revision
            ? { revision: binding.revision }
            : {}),
        }),
      );
    revealed = flight ? await flight.run(`${sourceId} ${externalRef}`, call) : await call();
  } catch (error) {
    if (error instanceof RegistryError) {
      return { ok: false, failure: { kind: "registry", code: error.code, message: error.message } };
    }
    return { ok: false, failure: { kind: "driver" } };
  }

  if ("error" in revealed) {
    return {
      ok: false,
      failure: {
        kind: "provider",
        code: revealed.error,
        ...(revealed.detail ? { detail: revealed.detail } : {}),
      },
    };
  }

  // Validate every value BEFORE returning any of them: one bad field fails
  // the whole reveal with zero values.
  const values: Record<string, string> = {};
  for (const target of targets) {
    const value = revealed.fields[target];
    if (typeof value !== "string" || value === "") {
      return { ok: false, failure: { kind: "field_invalid", field: target } };
    }
    values[target] = value;
  }
  return { ok: true, values };
}
