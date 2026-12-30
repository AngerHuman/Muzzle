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
 * native-intrinsics.ts for the honest threat model. The fused copy of this
 * logic inside snapshotPrepOp (editable-content.ts) uses the same vault
 * prelude; the parity test in editable-content.test.ts keeps the two in
 * sync.
 */

import type { BrowserChallengeKind } from "@muzzle/protocol/browser-dto";
import type { Page } from "playwright-core";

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
      querySelector?: (selector: string) => unknown;
      querySelectorAll?: (selector: string) => ArrayLike<unknown>;
    };
    getComputedStyle?: unknown;
  };
  const gr = g as unknown as Record<string, unknown>;

  // --- 0.10.9 T19b: native-intrinsics vault prelude (inline — serialized-
  // function contract; keep in sync with native-intrinsics.ts and the
  // snapshotPrepOp copy in editable-content.ts, drift-guarded by
  // native-intrinsics.test.ts). Captured document-start natives via the
  // captured Reflect.apply; direct-access fallback when an entry is absent
  // or the receiver is not a genuine instance of the captured interface.
  const vault = (() => {
    const v = gr.__muzzle_native_intrinsics__;
    return v !== null && typeof v === "object" ? (v as Record<string, unknown>) : undefined;
  })();
  const vaultApply = vault?.reflectApply as
    | ((fn: unknown, thisArg: unknown, args: unknown[]) => unknown)
    | undefined;
  const vget = (key: string, obj: unknown, prop: string): unknown => {
    const fn = vault?.[key];
    if (typeof fn === "function" && typeof vaultApply === "function") {
      try {
        return vaultApply(fn, obj, []);
      } catch {
        // Not a genuine instance of the captured interface — baseline read.
      }
    }
    return (obj as Record<string, unknown> | null | undefined)?.[prop];
  };
  const vcall = (
    key: string,
    thisArg: unknown,
    args: unknown[],
    fallback: () => unknown,
  ): unknown => {
    const fn = vault?.[key];
    if (typeof fn === "function" && typeof vaultApply === "function") {
      try {
        return vaultApply(fn, thisArg, args);
      } catch {
        // Not a genuine instance of the captured interface — baseline call.
      }
    }
    return fallback();
  };
  const strOf = (v: unknown): string => (typeof v === "string" ? v : "");
  const lower = (s: string): string =>
    vcall("strToLowerCase", s, [], () => s.toLowerCase()) as string;
  const includesStr = (haystack: string, needle: string): boolean =>
    vcall("strIncludes", haystack, [needle], () => haystack.includes(needle)) as boolean;
  const sliceStr = (s: string, start: number, end: number): string =>
    vcall("strSlice", s, [start, end], () => s.slice(start, end)) as string;

  const doc = g.document;
  if (doc === undefined) return { kind: null };

  const title = lower(strOf(vget("titleGet", doc, "title")));
  let fullText = "";
  try {
    // innerText (rendered, visible text) is deliberate here: challenge
    // markers must match what the user sees, not hidden DOM text. The full
    // length drives the wall-shape heuristic; the matched text is bounded
    // to the first 4096 chars. (The innerText read goes through the vault
    // prelude below, so the useDomNodeTextContent suppression is no longer
    // needed on this line.)
    const body = vget("bodyGet", doc, "body") as { innerText?: string } | null | undefined;
    fullText = body != null ? strOf(vget("innerTextGet", body, "innerText")) : "";
  } catch {
    fullText = "";
  }
  const text = lower(sliceStr(fullText, 0, 4096));

  // Strong title markers — classic interstitial titles, title-only so
  // ordinary prose can never trigger them.
  if (includesStr(title, "just a moment") || includesStr(title, "attention required")) {
    return { kind: "cloudflare" };
  }

  // Wall shape: interstitials carry little visible text AND at least one
  // interactive element (input, button, form, checkbox/button role).
  // Ordinary full-content pages (articles, application homepages) are long,
  // so they fail this shape even when they load challenge-vendor scripts
  // for their own forms (reCAPTCHA/hCaptcha on login/signup modals,
  // DataDome tags on protected sites) — the 0.9.5 Reddit false positive.
  // Both vendor and text markers below require this shape.
  const WALL_TEXT_MAX_CHARS = 2000;
  let interactive = false;
  try {
    const found = vcall(
      "docQuerySelector",
      doc,
      ["input, button, select, textarea, form, [role=checkbox], [role=button]"],
      () =>
        typeof doc.querySelector === "function"
          ? doc.querySelector(
              "input, button, select, textarea, form, [role=checkbox], [role=button]",
            )
          : null,
    );
    interactive = found != null;
  } catch {
    interactive = false;
  }
  const wallShaped = fullText.length <= WALL_TEXT_MAX_CHARS && interactive;

  // Vendor signals: challenge-vendor scripts the page actually loads,
  // but only on WALL-SHAPED pages — normal full-content pages routinely
  // load these scripts for their own forms without being challenge walls.
  // [kind, needle] — hCaptcha/reCAPTCHA/DataDome report as "generic" (the
  // wire enum is fixed).
  if (wallShaped) {
    const vendorNeedles: Array<[string, string]> = [
      ["cloudflare", "challenges.cloudflare.com"],
      ["cloudflare", "turnstile/v0"],
      ["generic", "hcaptcha.com"],
      ["generic", "recaptcha/api.js"],
      ["generic", "google.com/recaptcha"],
      ["generic", "captcha-delivery.com"],
      ["generic", "datadome"],
    ];
    let nodes: ArrayLike<unknown>;
    try {
      nodes = vcall("docQuerySelectorAll", doc, ["script[src], link[href]"], () =>
        typeof doc.querySelectorAll === "function"
          ? doc.querySelectorAll("script[src], link[href]")
          : [],
      ) as ArrayLike<unknown>;
    } catch {
      nodes = [];
    }
    // Indexed loops only — for..of and array destructuring use the Array
    // iterator protocol, which page JS can override after load.
    for (let i = 0; i < nodes.length; i++) {
      const node = nodes[i] as { src?: unknown; href?: unknown };
      // Captured IDL getters; a captured getter throws for the wrong
      // interface (a link has no script src), which vget maps to the
      // direct-read baseline for that node.
      const url = lower(
        `${strOf(vget("scriptSrcGet", node, "src"))} ${strOf(vget("linkHrefGet", node, "href"))}`,
      );
      for (let n = 0; n < vendorNeedles.length; n++) {
        const pair = vendorNeedles[n] as [string, string];
        if (includesStr(url, pair[1])) return { kind: pair[0] };
      }
    }
  }

  // Text markers only count on WALL-SHAPED pages (same shape as vendor
  // matches): interstitials carry little visible text and at least one
  // interactive element. Ordinary articles/docs quoting the phrases are
  // long (or carry no controls), so they no longer false-positive.
  if (!wallShaped) return { kind: null };

  // Marker table: [kind, needle]. All needles are lowercase; the haystacks
  // are lowercased above. First match wins within a frame; the navigator
  // applies KIND_PRIORITY across frames.
  const markers: Array<[string, string]> = [
    // Cloudflare Turnstile widget (lives inside a cross-origin iframe, so
    // the per-frame scan is what reaches it).
    ["cloudflare", "verify you are human"],
    ["cloudflare", "verify that you are human"],
    // Anubis (English default title).
    ["anubis", "making sure you're not a bot"],
    // Anubis Russian-locale challenge / denial pages, as \u escapes (the
    // repository stays Latin-script-only; see the module header). These are
    // the lowercased forms of the strings the ticket names; challenge.test.ts
    // verifies the escapes round-trip to the intended text.
    [
      "anubis",
      "\u043f\u0440\u043e\u0432\u0435\u0440\u044f\u0435\u043c, \u0447\u0442\u043e \u0432\u044b \u043d\u0435 \u0431\u043e\u0442",
    ],
    [
      "anubis",
      "\u0434\u043e\u0441\u0442\u0443\u043f \u0437\u0430\u043f\u0440\u0435\u0449\u0451\u043d",
    ],
    // Generic anti-bot walls.
    ["generic", "checking your browser"],
    ["generic", "confirm you are human"],
    ["generic", "are you a robot"],
    ["generic", "complete the security check"],
  ];

  for (let m = 0; m < markers.length; m++) {
    const pair = markers[m] as [string, string];
    if (includesStr(title, pair[1]) || includesStr(text, pair[1])) {
      return { kind: pair[0] };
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
