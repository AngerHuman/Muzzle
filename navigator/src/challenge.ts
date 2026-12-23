/**
 * Challenge / interstitial recognition for browser pages.
 *
 * Anti-bot interstitials (Cloudflare "Just a moment..." / Turnstile
 * "Verify you are human", Anubis "Making sure you're not a bot" and its
 * localized variants, generic "checking your browser" walls) previously
 * surfaced to the agent as a blind timeout, a refused snapshot, or an empty
 * `{filled: []}` — indistinguishable from a broken session. This module
 * detects them so navigate / snapshot / fill_secret can return an explicit
 * challenge state and the agent can act on it (e.g. click the Turnstile
 * checkbox through its snapshot ref) instead of retrying blindly.
 *
 * Detection runs IN THE PAGE (one self-contained evaluate per frame, like
 * editable-content.ts): only the matched kind crosses into the navigator
 * process — page text itself never leaves the browser, so it can never
 * reach logs or responses.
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
 */

import type { Page } from "playwright-core";

export type ChallengeKind = "cloudflare" | "anubis" | "generic";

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
const KIND_PRIORITY: ChallengeKind[] = ["cloudflare", "anubis", "generic"];

/**
 * The in-page half of challenge detection, executed via frame.evaluate in
 * every frame of the page.
 *
 * SELF-CONTAINED BY CONTRACT: Playwright serializes this function's source
 * and runs it inside the page, so it may reference ONLY globalThis — no
 * module-scope runtime values, no imports, no closures, no parameters.
 * (Type-only references are erased at runtime and are safe.) The marker
 * table is duplicated here deliberately: it must ship inside the
 * serialized function. Keep it in sync with the comment above and the
 * tests in challenge.test.ts.
 *
 * Returns the matched kind for THIS frame (title + bounded body text), or
 * null. The navigator aggregates across frames.
 */
export function detectChallengeInPage(): { kind: string | null } {
  const g = globalThis as unknown as {
    document?: {
      title?: string;
      body?: { innerText?: string } | null;
    };
  };
  const doc = g.document;
  if (doc === undefined) return { kind: null };

  const title = (doc.title ?? "").toLowerCase();
  let text = "";
  try {
    // innerText (rendered, visible text) is deliberate here: challenge
    // markers must match what the user sees, not hidden DOM text — and the
    // read is bounded to the first 4096 chars.
    // biome-ignore lint/performance/useDomNodeTextContent: visible rendered text is the detection signal, not raw DOM text
    text = (doc.body?.innerText ?? "").slice(0, 4096).toLowerCase();
  } catch {
    text = "";
  }

  // Marker table: [kind, needle, where]. First match wins within a frame;
  // the navigator applies KIND_PRIORITY across frames. All needles are
  // lowercase; the haystacks are lowercased above. "title"-only markers
  // avoid body-text false positives ("just a moment" appears in ordinary
  // prose); the rest match title OR body text.
  const markers: Array<[string, string, "title" | "text" | "both"]> = [
    // Cloudflare interstitial / block page (title-driven).
    ["cloudflare", "just a moment", "title"],
    ["cloudflare", "attention required", "title"],
    // Cloudflare Turnstile widget (lives inside a cross-origin iframe, so
    // the per-frame scan is what reaches it).
    ["cloudflare", "verify you are human", "both"],
    ["cloudflare", "verify that you are human", "both"],
    // Anubis (English default title).
    ["anubis", "making sure you're not a bot", "both"],
    // Anubis Russian-locale challenge / denial pages, as \u escapes (the
    // repository stays Latin-script-only; see the module header). These are
    // the lowercased forms of the strings the ticket names; challenge.test.ts
    // verifies the escapes round-trip to the intended text.
    [
      "anubis",
      "\u043f\u0440\u043e\u0432\u0435\u0440\u044f\u0435\u043c, \u0447\u0442\u043e \u0432\u044b \u043d\u0435 \u0431\u043e\u0442",
      "both",
    ],
    [
      "anubis",
      "\u0434\u043e\u0441\u0442\u0443\u043f \u0437\u0430\u043f\u0440\u0435\u0449\u0451\u043d",
      "both",
    ],
    // Generic anti-bot walls.
    ["generic", "checking your browser", "both"],
    ["generic", "confirm you are human", "both"],
    ["generic", "are you a robot", "both"],
    ["generic", "complete the security check", "both"],
  ];

  for (const [kind, needle, where] of markers) {
    const hit =
      where === "title"
        ? title.includes(needle)
        : where === "text"
          ? text.includes(needle)
          : title.includes(needle) || text.includes(needle);
    if (hit) {
      return { kind };
    }
  }
  return { kind: null };
}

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
  for (const frame of frames) {
    let result: { kind: string | null };
    try {
      result = await withDeadline(frame.evaluate(detectChallengeInPage), timeoutMs);
      anyScanned = true;
    } catch {
      continue; // detached/wedged frame — other frames may still answer
    }
    const kind = result.kind;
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
