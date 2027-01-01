/**
 * The secret.browser approval adapter (0.10.0 PR 3): the two-phase
 * `OperationMaterializer` that executes an approved browser fill ON THE HUB
 * at `operations.claim` time, plus the parsing of the operation's sanitized
 * `details_json`.
 *
 * Two invariants hold everywhere in this module:
 *
 * - ZERO plaintext/ciphertext in anything persisted or emitted: the operation
 *   `details_json` carries metadata only (secretId, secretKey, sessionId,
 *   expectedHost, ref, field — names and hosts, never values), and every
 *   error message is generic.
 * - External provider I/O and the navigator fill happen ONLY post-consume.
 *   The pre-consume phase re-verifies everything cheap (session ownership and
 *   grant expiry, the STRICT live host against the approved one, the browser
 *   mode flag, allowed_domains, login type, no TOTP, binding/source state)
 *   through the same `preflightBrowserFill` gate the request path ran, so the
 *   two cannot drift. A pre-consume failure throws `OperationsError` with
 *   code `operation_failed` — the operations service transitions the row
 *   `ready → failed` atomically and answers `operation_failed` with the
 *   stable machine reason in `details.reason` (host_changed, session_expired,
 *   …). A post-consume failure NEVER reverts `consumed`: it throws a plain
 *   error, the service stamps `error_code`/`error_message` onto the consumed
 *   row, and answers `operation_failed`.
 *
 * The claim result is value-free: `{kind: "secret.browser", operationId,
 * filled, status, challenge?}` — field names and fill status only, never
 * values. The secret material travels Hub -> navigator inside the fill
 * request and nowhere else.
 */
import type { Database } from "bun:sqlite";
import { isRecord } from "@muzzle/protocol/guards";
import { openRevalidateGate, PolicyChangedError } from "../../core/policy-epoch";
import type { ProviderRegistry } from "../../core/providers/port";
import type { SingleFlight } from "../../core/providers/singleflight";
import {
  type OperationMaterializer,
  type OperationMaterializerContext,
  type OperationRow,
  OperationsError,
} from "../operations";
import { getSecretRow } from "../secrets";
import { preflightBrowserFill, resolveBrowserFill } from "./fill-policy";
import { NavigatorError, type NavigatorFillSecret } from "./navigator-client";
import { urlHost } from "./ops";
import { asBrowserServiceError, type BrowserService, type BrowserSession } from "./service";

/** The parsed `details_json` of a secret.browser operation; `null` means unreadable. */
interface BrowserFillDetails {
  secretId: string;
  secretKey: string;
  sessionId: string;
  expectedHost: string;
  ref?: string;
  field?: "username" | "password";
}

/**
 * Parses the operation's stored `details_json`. Documented exception to the
 * AGENTS.md validator rule: this is an internal blob the Hub itself wrote at
 * creation time (not wire input), so a lenient parse that fails closed on
 * anything unexpected is the correct shape — the same pattern
 * `rowToSnapshot` and the vault's `parseSecretDetails` use.
 */
function parseBrowserFillDetails(operation: OperationRow): BrowserFillDetails | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(operation.details_json);
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;
  const { secretId, secretKey, sessionId, expectedHost, ref, field } = parsed;
  if (typeof secretId !== "string" || secretId === "") return null;
  if (typeof secretKey !== "string" || secretKey === "") return null;
  if (typeof sessionId !== "string" || sessionId === "") return null;
  if (typeof expectedHost !== "string" || expectedHost === "") return null;
  if (ref !== undefined && typeof ref !== "string") return null;
  if (field !== undefined && field !== "username" && field !== "password") return null;
  // The guards above already narrowed ref/field, so the optionals ride
  // through on presence alone — no second type re-check here.
  return {
    secretId,
    secretKey,
    sessionId,
    expectedHost,
    ...(ref !== undefined ? { ref } : {}),
    ...(field !== undefined ? { field } : {}),
  };
}

/** A pre-consume TOCTOU failure: ready → failed, answered operation_failed. */
function operationFailed(
  message: string,
  reason: string,
  ctx: OperationMaterializerContext,
): OperationsError {
  return new OperationsError("operation_failed", message, {
    reason,
    operationId: ctx.operation.id,
  });
}

export interface BrowserFillMaterializerDeps {
  db: Database;
  service: BrowserService;
  registry?: ProviderRegistry;
  flight?: SingleFlight;
}

/**
 * The session gate of the claim: the browser session must still exist, belong
 * to the claiming exclave AND the Hub tunnel session the operation was
 * created on, be active, and hold an unexpired grant. The approval wait does
 * NOT extend `grantExpiresAt` — a fill approved after the session grant
 * expired fails here, pre-consume, instead of injecting into a dead session.
 */
function claimSession(
  deps: BrowserFillMaterializerDeps,
  details: BrowserFillDetails,
  ctx: OperationMaterializerContext,
): BrowserSession {
  const session = deps.service.getForCaller(
    details.sessionId,
    ctx.exclaveId,
    ctx.operation.session_id ?? "",
  );
  if (!session) {
    throw operationFailed("Browser session not found.", "session_not_found", ctx);
  }
  if (session.grantExpiresAt <= Date.now()) {
    // Parity with the ops layer's requireSession: an expired grant terminates
    // the session on first touch (best-effort async close; the idle sweep
    // catches it otherwise).
    void deps.service.close(details.sessionId, "grant_expired").catch(() => {});
    throw operationFailed("Browser session grant expired.", "session_expired", ctx);
  }
  if (session.status !== "active") {
    throw operationFailed("Browser session is not active.", "session_terminated", ctx);
  }
  return session;
}

/**
 * The `secret.browser` claim materializer (0.10.0 PR 3), registered on the
 * Hub's `OperationMaterializerRegistry` (app.ts wiring).
 *
 * - `beforeConsume` (pre-consume TOCTOU): the operation details are readable;
 *   the session gate above passes; the LIVE page URL is re-fetched from the
 *   navigator (Hub claim deadline signal threaded) and must be a well-formed
 *   HTTPS URL whose host STRICTLY equals `details.expectedHost` — the host
 *   the human approved, even when `allowed_domains` would allow another one;
 *   the secret row still exists under the same id AND key; and the full
 *   request-time preflight still passes (browser mode, allowed_domains vs the
 *   live host, login type, no TOTP, binding/source state). Any failure throws
 *   `operation_failed` with a stable reason — the row transitions
 *   `ready → failed` and the approval is not burned into a fill.
 * - `materialize` (post-consume): resolves the fill values through
 *   `resolveBrowserFill` (ProviderRegistry + SingleFlight — the ONLY provider
 *   I/O of the whole flow, and it happens only here, after the atomic
 *   consume), re-checks the session gate AFTER the resolve (the resolve can
 *   await provider network I/O), then drives `navigator.fillSecret` with
 *   `expectedHost` (the navigator re-checks the live host against it
 *   immediately before injecting — a page that navigated during the resolve
 *   refuses the fill) and `recordFillSecret`. A failure here never reverts
 *   `consumed`. A stale `ref` after the approval wait fails closed
 *   navigator-side (`stale_ref`/`no_form`) with the status staying
 *   `consumed`; the agent re-snapshots and re-requests.
 *
 * `ctx.signal` (the Hub `OP_DEADLINE_OPERATIONS_CLAIM` deadline) is threaded
 * through all three I/O hops: the pre-consume `getCurrentUrl`, the
 * post-consume `resolveBrowserFill`, and the post-consume `fillSecret`.
 */
export function createBrowserFillMaterializer(
  deps: BrowserFillMaterializerDeps,
): OperationMaterializer {
  return {
    kind: "secret.browser",
    async beforeConsume(ctx) {
      // T16: the post-await revalidation gate, opened before the first await
      // of the claim.
      const gate = openRevalidateGate();
      const details = parseBrowserFillDetails(ctx.operation);
      if (details === null) {
        throw operationFailed("Operation details are unreadable.", "details_corrupt", ctx);
      }

      // 1. Session ownership + active + grant expiry (pre-consume).
      claimSession(deps, details, ctx);

      // 2. The live host, strictly matched against the approved host.
      let liveHost: string;
      try {
        const liveUrlResult = await deps.service.navigator.getCurrentUrl(
          details.sessionId,
          ...(ctx.signal !== undefined ? [{ signal: ctx.signal }] : []),
        );
        const host = urlHost(liveUrlResult.url);
        if (host === null) {
          throw operationFailed(
            "Browser page is not on a well-formed HTTPS URL.",
            "live_url_not_https",
            ctx,
          );
        }
        liveHost = host;
      } catch (error) {
        if (error instanceof OperationsError) throw error;
        // A navigator failure (unreachable, or the Hub claim deadline
        // aborting the fetch) fails the claim pre-consume, fail-closed.
        throw operationFailed(
          "Browser session could not be re-verified.",
          "session_unverified",
          ctx,
        );
      }
      if (liveHost !== details.expectedHost) {
        throw operationFailed("Browser page host changed since the approval.", "host_changed", ctx);
      }

      // T16 post-await revalidation: the navigator round-trip above can span
      // a policy mutation — refuse the claim fail-closed (ready → failed,
      // the approval is not burned into a fill).
      try {
        gate.check();
      } catch (error) {
        if (error instanceof PolicyChangedError) {
          throw operationFailed(
            "Policy changed while the claim was in flight.",
            "policy_changed",
            ctx,
          );
        }
        throw error;
      }

      // 3. The secret row identity and the full cheap preflight re-check.
      const row = getSecretRow(deps.db, details.secretId);
      if (row === undefined) {
        throw operationFailed("Secret no longer exists.", "secret_missing", ctx);
      }
      if (row.key !== details.secretKey) {
        throw operationFailed("Secret key changed since the request.", "secret_key_changed", ctx);
      }
      const preflight = preflightBrowserFill(
        deps.db,
        details.secretKey,
        liveHost,
        ctx.exclaveId,
        details.field,
      );
      if (!preflight.ok) {
        throw operationFailed(preflight.error.message, preflight.error.code, ctx);
      }
    },

    async materialize(ctx) {
      // T16: the post-await revalidation gate, opened before the first await
      // of the post-consume phase.
      const gate = openRevalidateGate();
      const details = parseBrowserFillDetails(ctx.operation);
      if (details === null) {
        throw new Error("Operation details are unreadable.");
      }

      // Post-consume: the ONLY provider I/O of the flow happens here, after
      // the atomic consume. The host policy check inside the resolver runs
      // against the approved host (strictly verified pre-consume); the
      // navigator re-checks the live host at injection time.
      const resolution = await resolveBrowserFill(
        deps.db,
        details.secretKey,
        details.expectedHost,
        ctx.exclaveId,
        { registry: deps.registry, flight: deps.flight },
        details.field,
        ctx.signal,
      );
      if (!resolution.ok) {
        // Generic, value-free message; the consumed row keeps its status and
        // the service stamps the error onto it.
        throw new Error(resolution.error.message);
      }

      // T16 post-await revalidation: the resolve can await provider network
      // I/O, so a policy mutation may have landed in the meantime. Refuse
      // fail-closed — including the secretId mismatch case: the row must
      // still be the exact secret identity the human approved (a delete +
      // recreate under the same key invalidates the approval even when the
      // epoch check somehow missed it). Post-consume, so this throws a plain
      // error: `consumed` is never reverted.
      try {
        gate.check();
      } catch (error) {
        if (error instanceof PolicyChangedError) {
          throw new Error("Policy changed while the fill was in flight.");
        }
        throw error;
      }
      const currentRow = getSecretRow(deps.db, details.secretId);
      if (currentRow === undefined || currentRow.key !== details.secretKey) {
        throw new Error("Secret changed while the fill was in flight.");
      }

      // TOCTOU: the resolve can await provider network I/O; a policy or
      // credential change may have terminated the session in the meantime.
      // Re-check the session gate BEFORE any secret material goes to the
      // navigator — never inject into a session terminated while resolving.
      // Post-consume, so this throws a plain error: `consumed` is never
      // reverted.
      let session: BrowserSession;
      try {
        session = claimSession(deps, details, ctx);
      } catch {
        throw new Error("Browser session was terminated during the fill.");
      }

      // Field minimization, identical to the sync path: when ref+field (or
      // just field) targets a single field, send ONLY that field's value.
      const fillRequest: NavigatorFillSecret = {
        ...(details.ref !== undefined ? { ref: details.ref } : {}),
        ...(details.field !== undefined ? { field: details.field } : {}),
        expectedHost: details.expectedHost,
      };
      if (details.field === "username") {
        if (resolution.values.username === undefined) {
          throw new Error("Secret has no username to fill.");
        }
        fillRequest.username = resolution.values.username;
      } else if (details.field === "password") {
        if (resolution.values.password === undefined) {
          throw new Error("Secret has no password to fill.");
        }
        fillRequest.password = resolution.values.password;
      } else {
        if (resolution.values.username !== undefined) {
          fillRequest.username = resolution.values.username;
        }
        if (resolution.values.password !== undefined) {
          fillRequest.password = resolution.values.password;
        }
      }

      // The navigator call is the last I/O hop. A NavigatorError is mapped
      // through the single owned catalog (asBrowserServiceError) so raw
      // transport/navigator strings are NEVER stamped into
      // operations.error_message or returned to the agent; an unreachable
      // navigator additionally terminates the session fail-closed, mirroring
      // the ops layer's failOp.
      const result = await deps.service.navigator
        .fillSecret(
          details.sessionId,
          fillRequest,
          ...(ctx.signal !== undefined ? [{ signal: ctx.signal }] : []),
        )
        .catch((error: unknown): never => {
          if (error instanceof NavigatorError) {
            if (error.code === "unreachable") {
              deps.service.markTerminated(session.sessionId, "navigator unreachable");
            }
            throw new Error(asBrowserServiceError(error).message);
          }
          throw error;
        });
      // T16 post-await revalidation: the navigator fill round-trip can span a
      // policy mutation — refuse to report success (or record the secret
      // link) for a fill that completed under a stale policy. The injection
      // itself already happened navigator-side; fail-closed here means the
      // operation answers operation_failed and the agent re-requests under
      // the current policy.
      try {
        gate.check();
      } catch (error) {
        if (error instanceof PolicyChangedError) {
          throw new Error("Policy changed while the fill was in flight.");
        }
        throw error;
      }
      const recorded = deps.service.recordFillSecret(session, details.secretKey, result.filled);
      if (!recorded.ok) {
        throw new Error(
          recorded.code === "session_terminated"
            ? "Session was terminated during the fill."
            : "Profile secret link could not be recorded; the profile was revoked.",
        );
      }

      // Value-free result: field names and fill status only, never values.
      return {
        filled: result.filled,
        status: result.status,
        ...(result.challenge !== undefined ? { challenge: result.challenge } : {}),
      };
    },
  };
}
