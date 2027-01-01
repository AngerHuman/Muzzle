/**
 * The class-free browser-takeover vocabulary (HITP Phase 1): the takeover
 * status list and the shared deadline limits.
 *
 * This module is deliberately DEPENDENCY-FREE — no @muzzle/validator import,
 * no DTO classes — so any consumer (including the web console, whose tsconfig
 * keeps full strictPropertyInitialization) can import it without pulling
 * Validator subclasses into its program. The structured-input DTOs that use
 * this vocabulary live in ./browser-dto (which re-exports these bindings so
 * existing @muzzle/protocol/browser-dto consumers stay unchanged); the admin
 * event contract in ./admin imports the status type from HERE.
 *
 * SSOT: these bindings are declared exactly once, in this module.
 */

/**
 * The takeover states of one browser session (HITP Phase 1). The state lives
 * in the Hub's in-memory `BrowserSession.takeover` — the sole owner; the
 * `operations` row keeps the generic lifecycle only. `none` is the default;
 * `requested` waits for an operator claim; `active` means an operator holds
 * the exclusive input lease.
 */
export const BROWSER_TAKEOVER_STATUSES = ["none", "requested", "active"] as const;
export type BrowserTakeoverStatus = (typeof BROWSER_TAKEOVER_STATUSES)[number];

/**
 * Every takeover deadline, in one place (shared by the Hub state machine and
 * the later PRs): how long a takeover REQUEST waits for an operator claim,
 * how long an ACTIVE takeover may idle without operator input, the hard cap
 * on one active takeover, and the grace window after the controller
 * disconnects before the lease expires. All are clamped by the session's
 * `grantExpiresAt` at runtime (Hub domain logic, not wire shape).
 */
export const BROWSER_TAKEOVER_LIMITS = {
  /** How long a `requested` takeover waits for an operator claim (5 min). */
  requestTtlMs: 300_000,
  /** Idle timeout of an `active` takeover without operator input (5 min). */
  activeIdleMs: 300_000,
  /** Hard cap of one `active` takeover (15 min). */
  activeMaxMs: 900_000,
  /** Grace after the controller WS disconnects before the lease expires (30 s). */
  disconnectGraceMs: 30_000,
} as const;
