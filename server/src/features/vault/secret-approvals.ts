import type { Database } from "bun:sqlite";
import { OPERATION_LIMITS } from "@muzzle/protocol/operations";
import { openRevalidateGate, PolicyChangedError } from "../../core/policy-epoch";
import type { ProviderError, ProviderRegistry } from "../../core/providers/port";
import type { SingleFlight } from "../../core/providers/singleflight";
import { isRecord } from "../../core/validation";
import { type BindingView, getBindingView } from "../external";
import {
  type OperationMaterializer,
  type OperationMaterializerContext,
  type OperationRow,
  OperationsError,
} from "../operations";
import {
  authorizeExclaveAccess,
  authorizePolicyAccess,
  authorizePolicyField,
  getSecretRow,
  getSecretRowByKey,
  type SecretRow,
} from "../secrets";
import {
  type ExternalFailure,
  type PendingFailure,
  revealFieldsFromVault,
  revealFromVault,
  type VaultFailure,
} from "./read-model";

/**
 * The secrets approval adapter (0.10.0 PR 2): the request-time preflight the
 * `secrets.get`/`secrets.inject` approval gate runs before creating an
 * operation, the sanitized operation summary/details builders, and
 * `createSecretMaterializers` — the two-phase (beforeConsume / materialize)
 * `OperationMaterializer` implementations for the `secret.plain` and
 * `secret.inject` kinds.
 *
 * Two invariants hold everywhere in this module:
 *
 * - ZERO plaintext/ciphertext in anything persisted or emitted: the operation
 *   `details_json` carries metadata only (secretId, key, mode, field, bin,
 *   envKeys — names, never values), and every error message is generic.
 * - The preflight runs the SAME checks at request time and again pre-consume
 *   at claim time (TOCTOU): one implementation, so the two cannot drift.
 */

/** The validated request the approval gate and the builders work from. */
export interface SecretOperationRequest {
  kind: "secret.plain" | "secret.inject";
  key: string;
  /** `secrets.get` only: the explicit field (absent means the type default). */
  field?: string;
  /** `secrets.inject` only: the command the hub gates on. */
  command?: string;
  /** `secrets.inject` only: the env-var → field name map (names, never values). */
  env?: Record<string, string>;
}

export type SecretPreflightResult =
  | { ok: true; row: SecretRow; binding: BindingView | undefined; targets: string[] }
  | { ok: false; failure: VaultFailure };

/**
 * The request-time / pre-consume policy gate for one secret reveal: the row
 * exists, the mode and binary allow-list pass (`authorizePolicyAccess`), the
 * binding/source state is servable, and every requested field resolves
 * (`authorizePolicyField` against the type vocabulary and the binding's own
 * presence map). ZERO provider I/O — the external value store is never
 * touched here; the real reveal (and its value-presence checks) happens only
 * in the materializer's post-consume phase.
 *
 * The check order mirrors the vault read-model reveal path (policy access
 * first, then cheap binding state, then field resolution) so the approval
 * gate answers the same errors the sync fast-path would.
 *
 * `existingRow` lets a caller that already read the row (the ops gate, the
 * materializer's by-id re-read) skip the second SELECT and pin one snapshot.
 *
 * `exclaveId` (0.10.8 T22) is the CALLER exclave: the per-exclave ACL gate
 * runs immediately after the row lookup, before any policy or binding work.
 */
export function preflightSecretAccess(
  db: Database,
  key: string,
  mode: "plain" | "inject",
  command: string | undefined,
  fields: readonly (string | undefined)[],
  exclaveId: string,
  existingRow?: SecretRow,
): SecretPreflightResult {
  const row = existingRow ?? getSecretRowByKey(db, key);
  if (!row) return { ok: false, failure: { error: "not_found" } };

  // 0.10.8 T22: the per-exclave ACL gate — fail-closed, before any policy,
  // binding or provider work.
  const acl = authorizeExclaveAccess(db, row, exclaveId);
  if ("error" in acl) return { ok: false, failure: acl };

  const binding = getBindingView(db, row.id);

  // 1. Policy access gate FIRST — pure, local, zero subprocesses.
  const access = authorizePolicyAccess(row, mode, command);
  if ("error" in access) return { ok: false, failure: access };

  // 2. Cheap binding/source state checks — still zero provider calls.
  if (binding) {
    const sourceId = binding.sourceId;
    const fail = (code: ProviderError, detail?: string): ExternalFailure => ({
      error: "external_error",
      code,
      ...(detail ? { detail } : {}),
      sourceId,
    });
    if (!binding.sourceEnabled)
      return { ok: false, failure: fail("disabled", "source is disabled") };
    if (binding.deletedAt) {
      return { ok: false, failure: fail("deleted", "item is in the upstream trash") };
    }
    if (binding.missing) {
      return { ok: false, failure: fail("missing", "item is no longer reported by source") };
    }
    if (!binding.decryptable) {
      return { ok: false, failure: fail("not_decryptable", "source cannot decrypt items") };
    }
    if (binding.pendingReason && binding.pendingReason !== "not_decryptable") {
      const pending: PendingFailure = {
        error: "secret_pending",
        reason: binding.pendingReason,
        sourceId,
        ...(binding.itemType === "custom" && binding.providerItemType
          ? { providerType: binding.providerItemType }
          : {}),
      };
      return { ok: false, failure: pending };
    }
  }

  // 3. Field resolution for EVERY requested field, against the same snapshot:
  // the first failure aborts before any value store is touched.
  const targets: string[] = [];
  for (const field of fields) {
    const resolved = authorizePolicyField(row, field, binding?.presence);
    if ("error" in resolved) return { ok: false, failure: resolved };
    if (binding && binding.presence[resolved.target] !== true) {
      return { ok: false, failure: { error: "field_not_found", field: resolved.target } };
    }
    targets.push(resolved.target);
  }
  return { ok: true, row, binding, targets };
}

/** The requested fields of one request, deduplicated (two env names may map to one field). */
export function requestedFields(req: SecretOperationRequest): Array<string | undefined> {
  if (req.kind === "secret.plain") return [req.field];
  return [...new Set(Object.values(req.env ?? {}))];
}

/**
 * The human summary stored with the operation and echoed in the
 * waiting_human answer. Metadata only (key/field/command names, never
 * values), clamped to the operations summary bound so a long command can
 * never make creation fail validation.
 */
export function buildSecretOperationSummary(req: SecretOperationRequest): string {
  const raw =
    req.kind === "secret.plain"
      ? req.field !== undefined
        ? `Plain read of secret "${req.key}" (field "${req.field}") requires approval.`
        : `Plain read of secret "${req.key}" requires approval.`
      : `Inject of secret "${req.key}" into ${Object.keys(req.env ?? {}).length} environment variable(s) for command "${req.command ?? ""}" requires approval.`;
  return raw.slice(0, OPERATION_LIMITS.maxSummaryLength);
}

/**
 * The sanitized `details_json` of the created operation: metadata ONLY
 * (secretId, key, mode, field, bin, envKeys) — zero plaintext/ciphertext.
 * `envKeys` carries the env-var → field name mapping (names only): the claim
 * materializer needs the field set to reveal, and the admin projection shows
 * which variables the approval covers. The client never reconstructs spawn
 * params from this blob (its continuation map owns those).
 */
export function buildSecretOperationDetails(
  row: SecretRow,
  req: SecretOperationRequest,
): Record<string, unknown> {
  const base = {
    secretId: row.id,
    key: row.key,
    mode: req.kind === "secret.plain" ? "plain" : "inject",
  };
  if (req.kind === "secret.plain") {
    return { ...base, ...(req.field !== undefined ? { field: req.field } : {}) };
  }
  return {
    ...base,
    bin: req.command ?? "",
    envKeys: { ...(req.env ?? {}) },
  };
}

// --- the claim materializers (two-phase contract) --------------------------------------------

export interface SecretMaterializerDeps {
  db: Database;
  registry?: ProviderRegistry;
  flight?: SingleFlight;
}

/** The parsed `details_json` of a secret operation; `null` means unreadable. */
interface ParsedSecretDetails {
  secretId: string;
  key: string;
  mode: "plain" | "inject";
  field?: string;
  bin?: string;
  envKeys?: Record<string, string>;
}

/**
 * Parses the operation's stored `details_json`. Documented exception to the
 * AGENTS.md validator rule: this is an internal blob the Hub itself wrote at
 * creation time (not wire input), so a lenient parse that fails closed on
 * anything unexpected is the correct shape — the same pattern
 * `rowToSnapshot` uses.
 */
function parseSecretDetails(operation: OperationRow): ParsedSecretDetails | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(operation.details_json);
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;
  const { secretId, key, mode, field, bin, envKeys } = parsed;
  if (typeof secretId !== "string" || secretId === "") return null;
  if (typeof key !== "string" || key === "") return null;
  if (mode !== "plain" && mode !== "inject") return null;
  if (field !== undefined && typeof field !== "string") return null;
  if (bin !== undefined && typeof bin !== "string") return null;
  if (mode === "inject") {
    if (!isRecord(envKeys)) return null;
    const entries = Object.entries(envKeys);
    if (entries.length === 0) return null;
    for (const [, fieldName] of entries) {
      if (typeof fieldName !== "string" || fieldName === "") return null;
    }
  }
  return {
    secretId,
    key,
    mode,
    ...(typeof field === "string" ? { field } : {}),
    ...(typeof bin === "string" ? { bin } : {}),
    ...(isRecord(envKeys) ? { envKeys: envKeys as Record<string, string> } : {}),
  };
}

/** The stable machine reason of a preflight failure (no values, ever). */
function preflightReason(failure: VaultFailure): string {
  switch (failure.error) {
    case "not_found":
      return "secret_missing";
    case "mode_forbidden":
      return "mode_forbidden";
    case "bin_not_allowed":
      return "bin_not_allowed";
    case "exclave_not_granted":
      return "exclave_not_granted";
    case "scope_corrupt":
      return "scope_corrupt";
    case "field_required":
      return "field_required";
    case "field_not_found":
      return "field_not_found";
    case "data_corrupt":
      return "data_corrupt";
    case "secret_pending":
      return "secret_pending";
    case "external_error":
      return failure.code;
  }
}

/** The generic human message of a preflight failure (no values, ever). */
function preflightMessage(failure: VaultFailure): string {
  switch (failure.error) {
    case "not_found":
      return "Secret no longer exists.";
    case "mode_forbidden":
      return "Secret mode is disabled for this key.";
    case "bin_not_allowed":
      return "Command is not allowed for this secret.";
    case "exclave_not_granted":
      return "This exclave is not granted access to this secret.";
    case "scope_corrupt":
      return "Secret scope policy is unreadable.";
    case "field_required":
      return "Secret field is required for this type.";
    case "field_not_found":
      return "Secret field is not available.";
    case "data_corrupt":
      return "Secret data is unreadable.";
    case "secret_pending":
      return "Secret is pending metadata from its external source.";
    case "external_error":
      return "External secret source cannot serve this item.";
  }
}

/** The generic message of a post-consume reveal failure (no values, ever). */
function revealFailureMessage(failure: VaultFailure): string {
  return preflightMessage(failure);
}

interface CheckedSecretRequest extends ParsedSecretDetails {
  row: SecretRow;
}

/**
 * The shared pre-consume TOCTOU re-check both materializers run: the
 * operation details are readable, the secret still exists under the same id
 * AND key (a rename or a delete+recreate invalidates the approval), and the
 * full request-time preflight still passes (mode, binary allow-list, binding
 * state, field resolution). Any failure throws `OperationsError` with code
 * `operation_failed` — the operations service transitions the row
 * `ready → failed` atomically and answers `operation_failed`.
 */
function recheckSecretRequest(
  deps: SecretMaterializerDeps,
  ctx: OperationMaterializerContext,
): CheckedSecretRequest {
  const details = parseSecretDetails(ctx.operation);
  if (details === null) {
    throw new OperationsError("operation_failed", "Operation details are unreadable.", {
      reason: "details_corrupt",
      operationId: ctx.operation.id,
    });
  }

  const row = getSecretRow(deps.db, details.secretId);
  if (row === undefined) {
    throw new OperationsError("operation_failed", "Secret no longer exists.", {
      reason: "secret_missing",
      operationId: ctx.operation.id,
    });
  }
  if (row.key !== details.key) {
    throw new OperationsError("operation_failed", "Secret key changed since the request.", {
      reason: "secret_key_changed",
      operationId: ctx.operation.id,
    });
  }

  const command = details.mode === "inject" ? details.bin : undefined;
  const fields = details.mode === "plain" ? [details.field] : Object.values(details.envKeys ?? {});
  const preflight = preflightSecretAccess(
    deps.db,
    row.key,
    details.mode,
    command,
    fields,
    ctx.exclaveId,
    row,
  );
  if (!preflight.ok) {
    throw new OperationsError("operation_failed", preflightMessage(preflight.failure), {
      reason: preflightReason(preflight.failure),
      operationId: ctx.operation.id,
    });
  }

  return { ...details, row };
}

/**
 * Re-reads the secret by id and re-verifies the key before the post-consume
 * reveal. A post-consume failure NEVER reverts `consumed` — the operations
 * service stamps the error onto the row and answers `operation_failed`; this
 * function just throws a generic, value-free message.
 */
function rereadForReveal(deps: SecretMaterializerDeps, details: ParsedSecretDetails): SecretRow {
  const row = getSecretRow(deps.db, details.secretId);
  if (row === undefined || row.key !== details.key) {
    throw new Error("Secret changed before the reveal.");
  }
  return row;
}

/**
 * The `secret.plain` / `secret.inject` claim materializers (0.10.0 PR 2).
 *
 * - `beforeConsume` (pre-consume): the TOCTOU re-check above; a failure
 *   transitions the operation `ready → failed` via the service.
 * - `materialize` (post-consume): reveals from the vault on the fly and
 *   returns `{kind, operationId, value}` / `{kind, operationId, values,
 *   sensitiveFields}`. A reveal failure here never reverts `consumed` — the
 *   service stamps `error_code`/`error_message` and answers
 *   `operation_failed`.
 *
 * Register both on the hub's `OperationMaterializerRegistry` (app.ts wiring).
 */
export function createSecretMaterializers(deps: SecretMaterializerDeps): OperationMaterializer[] {
  const plain: OperationMaterializer = {
    kind: "secret.plain",
    async beforeConsume(ctx) {
      recheckSecretRequest(deps, ctx);
    },
    async materialize(ctx) {
      // T16: the post-await revalidation gate, opened before the reveal
      // await — a policy mutation that landed while the reveal was in flight
      // refuses the materialization fail-closed (post-consume: the row keeps
      // its consumed status and the service stamps the error onto it).
      const gate = openRevalidateGate();
      const details = parseSecretDetails(ctx.operation);
      if (details === null || details.mode !== "plain") {
        throw new Error("Operation details are unreadable.");
      }
      const row = rereadForReveal(deps, details);
      const revealed = await revealFromVault(
        deps.db,
        deps.registry,
        row.key,
        ctx.exclaveId,
        "plain",
        undefined,
        details.field,
        deps.flight,
        // T21: the Hub claim-deadline signal rides the materializer context.
        ctx.signal,
      );
      // T16: re-check the policy epoch after the await, before any revealed
      // value is used.
      try {
        gate.check();
      } catch (error) {
        if (error instanceof PolicyChangedError) {
          throw new Error("Policy changed while the operation was in flight.");
        }
        throw error;
      }
      if ("error" in revealed) throw new Error(revealFailureMessage(revealed));
      return { kind: "secret.plain", operationId: ctx.operation.id, value: revealed.value };
    },
  };

  const inject: OperationMaterializer = {
    kind: "secret.inject",
    async beforeConsume(ctx) {
      recheckSecretRequest(deps, ctx);
    },
    async materialize(ctx) {
      // T16: the post-await revalidation gate (see the plain materializer).
      const gate = openRevalidateGate();
      const details = parseSecretDetails(ctx.operation);
      if (details === null || details.mode !== "inject") {
        throw new Error("Operation details are unreadable.");
      }
      const row = rereadForReveal(deps, details);
      const fields = [...new Set(Object.values(details.envKeys ?? {}))];
      const revealed = await revealFieldsFromVault(
        deps.db,
        deps.registry,
        row.key,
        ctx.exclaveId,
        "inject",
        details.bin,
        fields,
        deps.flight,
        // T21: the Hub claim-deadline signal rides the materializer context.
        ctx.signal,
      );
      // T16: re-check the policy epoch after the await, before any revealed
      // value is used.
      try {
        gate.check();
      } catch (error) {
        if (error instanceof PolicyChangedError) {
          throw new Error("Policy changed while the operation was in flight.");
        }
        throw error;
      }
      if ("error" in revealed) throw new Error(revealFailureMessage(revealed));
      return {
        kind: "secret.inject",
        operationId: ctx.operation.id,
        values: revealed.values,
        sensitiveFields: revealed.sensitiveFields,
      };
    },
  };

  return [plain, inject];
}
