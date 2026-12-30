/**
 * Challenge / interstitial recognition for browser pages.
 *
 * Anti-bot interstitials (Cloudflare "Just a moment..." / Turnstile
 * "Verify you are human", Anubis "Making sure you're not a bot" and its
 * localized variants, generic "checking your browser" walls, hCaptcha /
 * reCAPTCHA / DataDome walls) previously surfaced to the agent as a blind
 * timeout, a refused snapshot, or an empty `{filled: []}` — indistinguishable
 * from a broken session. This module detects them so navigate / snapshot /
 * fill_secret can return an explicit challenge state and the agent can act
 * on it (e.g. click the Turnstile checkbox through its snapshot ref) instead
 * of retrying blindly.
 *
 * Detection runs IN THE PAGE (one self-contained evaluate per frame, like
 * editable-content.ts): only the matched kind crosses into the navigator
 * process — page text itself never leaves the browser, so it can never
 * reach logs or responses.
 *
 * Detection heuristics (0.7.14 test finding: bare prose markers false-
 * positived on ordinary articles/docs whose title or text quotes phrases
 * like "verify you are human"; 0.9.5 finding: vendor scripts false-
 * positived on normal full-content pages such as the Reddit homepage,
 * which loads reCAPTCHA/hCaptcha for its login/signup modals):
 * - STRONG title markers ("just a moment", "attention required") match the
 *   title only — classic interstitial titles, unconditional;
 * - VENDOR signals: challenge-vendor scripts actually loaded by the page
 *   (script src / link href) — prose can never trigger these, but normal
 *   pages routinely load them for their own forms, so they only count on
 *   WALL-SHAPED pages (same shape as text markers). hCaptcha, reCAPTCHA
 *   and DataDome walls are covered here and report as "generic" (the wire
 *   enum is fixed: cloudflare | anubis | generic);
 * - TEXT markers ("verify you are human", "are you a robot", ...) only count
 *   on WALL-SHAPED pages: little visible text (interstitials are sparse;
 *   articles are long) AND at least one interactive element (input, button,
 *   form, checkbox/button role). A short docs page quoting the phrase next
 *   to a search form can still false-positive — accepted residual, the fail
 *   direction is an advisory "challenge" state, never a leak.
 *
 * States:
 * - `{ detected: false, kind: null }` — no challenge markers matched;
 * - `{ detected: true, kind: "cloudflare" | "anubis" | "generic" }` — matched;
 * - `{ detected: true, kind: null }` — UNVERIFIABLE (the scan could not run:
 *   evaluation error, detached frame, timeout). Fail-closed: the caller must
 *   not treat this as a clean page.
 *
 * Localized markers: the repository is English-only (AGENTS.md — no
 * non-Latin script characters anywhere in the source), so the Anubis
 * Russian-locale markers are written as \u escapes. They match the same
 * strings the task ticket names; the escapes are verified by round-trip in
 * challenge.test.ts.
 *
 * 0.10.9 T19b (ticket 29) — native-intrinsics vault: Juggler exposes no
 * isolated world, so this scan runs in the page MAIN world and page JS can
 * redefine what it reads after load (String.prototype methods,
 * Document.prototype.querySelector(All), the title/body/innerText/src/href
 * getters). installNativeIntrinsics (native-intrinsics.ts, context.addInitScript
 * at document-start) captures the native references into a frozen,
 * non-configurable vault, and detectChallengeInPage reads through the
 * captured natives whenever the vault entry is present, falling back to the
 * direct access — the previous baseline — when it is absent. Full
 * out-of-realm evaluation is NOT achievable over Juggler; see
 * native-intrinsics.ts for the honest threat model.
 *
 * 0.10.14 T43 (DRY-19, DRY-20): the vault prelude and the challenge
 * detector (title markers, wall-shape heuristic, vendor signals, marker
 * table) are no longer copied inline — they are spliced into this op from
 * their single sources in serialized-ops.ts by withSerializedParts, so the
 * fused copy inside snapshotPrepOp (editable-content.ts) cannot drift.
 * The parity matrix in editable-content.test.ts keeps proving both ops
 * agree behaviorally.
 */

import type { BrowserChallengeKind } from "@muzzle/protocol/browser-dto";
import type { Page } from "playwright-core";
import { CHALLENGE_DETECTOR_SOURCE, withSerializedParts } from "./serialized-ops";

/**
 * The known interstitial kinds — an alias of the shared protocol vocabulary
 * (SSOT-09), never a redeclared union: a kind added to
 * `@muzzle/protocol/browser-dto` BROWSER_CHALLENGE_KINDS is accepted here.
 */
export type ChallengeKind = BrowserChallengeKind;

export interface ChallengeState {
  detected: boolean;
  /** null when not detected, or when the scan was unverifiable. */
  kind: ChallengeKind | null;
}

/** The clean state — no markers matched. */
export const CHALLENGE_CLEAN: ChallengeState = { detected: false, kind: null };

/** The unverifiable state — the scan could not run (fail-closed). */
export const CHALLENGE_UNVERIFIABLE: ChallengeState = { detected: true, kind: null };

/** Kind priority when several frames match different kinds. */
export const KIND_PRIORITY: ChallengeKind[] = ["cloudflare", "anubis", "generic"];

/**
 * The in-page half of challenge detection, executed via frame.evaluate in
 * every frame of the page.
 *
 * SELF-CONTAINED BY CONTRACT: Playwright serializes this function's source
 * and runs it inside the page, so it may reference ONLY globalThis — no
 * module-scope runtime values, no imports, no closures, no parameters.
 * (Type-only references are erased at runtime and are safe.) The vault
 * prelude and the detector below are spliced in from their single sources
 * in serialized-ops.ts (0.10.14 T43) — this body only wraps the shared
 * detectChallengeKind() result, so the marker table, wall-shape heuristic
 * and vendor signals have exactly one definition shared with the fused
 * snapshotPrepOp copy.
 *
 * Returns the matched kind for THIS frame (title + bounded body text), or
 * null. The navigator aggregates across frames.
 *
 * The ambient declare is erased at runtime: the generated function carries
 * the detector inline (withSerializedParts), and the raw body is never
 * called — only the generated export below is.
 */
declare function detectChallengeKind(): string | null;

const detectChallengeInPageBody = (): { kind: string | null } => {
  return { kind: detectChallengeKind() };
};

export const detectChallengeInPage = withSerializedParts(
  detectChallengeInPageBody,
  "detectChallengeInPage",
  [CHALLENGE_DETECTOR_SOURCE],
) as () => { kind: string | null };

/**
 * Detect a challenge/interstitial on the session's page. Best-effort per
 * frame: a frame that cannot be scanned does not fail the operation, but if
 * NO frame could be scanned at all the state is UNVERIFIABLE (fail-closed)
 * rather than a false "clean".
 *
 * The scan is bounded by `timeoutMs` per frame and never taints the session
 * — it is advisory state layered on top of operations that have their own
 * bounded timeouts.
 */
export async function detectChallenge(page: Page, timeoutMs: number): Promise<ChallengeState> {
  let frames: ReturnType<Page["frames"]>;
  try {
    frames = page.frames();
  } catch {
    return CHALLENGE_UNVERIFIABLE;
  }
  if (frames.length === 0) return CHALLENGE_UNVERIFIABLE;

  let anyScanned = false;
  const matched = new Set<ChallengeKind>();
  // SpeedUp Phase 1: the per-frame scans are independent and read-only, so
  // they run CONCURRENTLY. The aggregation is order-independent (a set of
  // matched kinds resolved by KIND_PRIORITY), and a frame that fails is
  // skipped exactly as in the sequential loop — best-effort per frame,
  // UNVERIFIABLE only when NO frame could be scanned.
  const settled = await Promise.allSettled(
    frames.map((frame) => withDeadline(frame.evaluate(detectChallengeInPage), timeoutMs)),
  );
  for (const entry of settled) {
    if (entry.status === "rejected") continue; // detached/wedged frame — others may answer
    anyScanned = true;
    const kind = entry.value.kind;
    if (kind === "cloudflare" || kind === "anubis" || kind === "generic") {
      matched.add(kind);
    }
  }

  if (!anyScanned) return CHALLENGE_UNVERIFIABLE;
  for (const kind of KIND_PRIORITY) {
    if (matched.has(kind)) return { detected: true, kind };
  }
  return CHALLENGE_CLEAN;
}

/** Race a promise against a deadline without tainting anything. */
function withDeadline<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error("challenge scan timed out"));
    }, timeoutMs);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err instanceof Error ? err : new Error(String(err)));
      },
    );
  });
}
