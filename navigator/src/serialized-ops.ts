/**
 * Serialized-op source generation — 0.10.14 T43 (DRY-19, DRY-20).
 *
 * Playwright serializes every in-page op with `Function.prototype.toString`
 * and runs that source inside the page MAIN world (Juggler exposes no
 * isolated world — see native-intrinsics.ts for the threat model). A
 * serialized op therefore may reference ONLY its parameter and globalThis:
 * no module-scope bindings, no imports, no closures. That contract is why
 * the native-intrinsics vault read/call prelude and the challenge detector
 * used to be copied inline into five ops (challenge.ts,
 * editable-content.ts ×2, reveal-scan.ts, sessions.ts) — and why the copies
 * could drift.
 *
 * This module is the ONE source for both shared pieces:
 *
 * - VAULT_PRELUDE_SOURCE — the vault read/call/write prelude (vault,
 *   vaultApply, vget, vcall, vset) plus the captured-String helpers
 *   (strOf, lower, includesStr, sliceStr, trimStr). The vault entries
 *   themselves are captured by installNativeIntrinsics
 *   (native-intrinsics.ts) at document-start; this prelude only READS them.
 * - CHALLENGE_DETECTOR_SOURCE — the challenge detector (strong title
 *   markers, the wall-shape heuristic, vendor script signals, the marker
 *   table) as one `detectChallengeKind()` function source.
 *
 * withSerializedParts() splices those sources into an op body's own
 * serialized source (right after the function head) and re-creates the
 * function with the Function constructor. The generated function's
 * toString() therefore carries the shared sources INLINE — exactly what
 * Playwright ships to the page — while the op bodies stay ordinary,
 * typechecked TypeScript that references the helpers through ambient
 * `declare` bindings (erased at runtime; the raw body is never called,
 * only the generated function is exported).
 *
 * Two properties make this serialization-safe rather than a new risk:
 *
 * 1. Functions created through the Function constructor resolve identifiers
 *    against the GLOBAL scope only — they cannot see this module's imports
 *    at all. A body that accidentally referenced a module-scope value would
 *    throw ReferenceError when called, in tests exactly as in the page, so
 *    the self-containment contract is now enforced by the engine instead of
 *    by convention.
 * 2. The generated source is assembled exclusively from this module's
 *    constant strings and the body's own toString() output — no user input,
 *    no eval of anything dynamic. The drift tests in serialized-ops.test.ts
 *    and native-intrinsics.test.ts pin that every exported op carries the
 *    vault key literal and the shared sources inline.
 *
 * The Anubis Russian-locale markers stay \u escapes in the source text
 * (the repository is Latin-script-only per AGENTS.md); the Function
 * constructor decodes them when the generated op is created, exactly like
 * the page would.
 */

/**
 * The shared native-intrinsics vault prelude, as serialized source text.
 * Spliced into every in-page op by withSerializedParts. References only
 * globalThis; the vault key is an inline literal that must match
 * NATIVE_INTRINSICS_KEY in native-intrinsics.ts (drift-guarded by
 * native-intrinsics.test.ts, which checks every generated op source
 * carries the key literal).
 *
 * Semantics (unchanged from the former per-op copies): when the vault
 * entry is present, the read/call/write invokes the captured native via
 * the captured Reflect.apply — a direct call that Function.prototype.call
 * tampering cannot intercept; when the entry is absent, or the captured
 * native throws because the receiver is not a genuine instance of the
 * captured interface, the helper falls back to the direct access (the
 * 0.10.4 T19a baseline).
 */
export const VAULT_PRELUDE_SOURCE = `
const g = globalThis;
const vault = (() => {
  const v = g.__muzzle_native_intrinsics__;
  return v !== null && typeof v === "object" ? v : undefined;
})();
const vaultApply = vault === undefined ? undefined : vault.reflectApply;
const vget = (key, obj, prop) => {
  const fn = vault === undefined ? undefined : vault[key];
  if (typeof fn === "function" && typeof vaultApply === "function") {
    try {
      return vaultApply(fn, obj, []);
    } catch {
      // Not a genuine instance of the captured interface — baseline read.
    }
  }
  return obj === null || obj === undefined ? undefined : obj[prop];
};
const vcall = (key, thisArg, args, fallback) => {
  const fn = vault === undefined ? undefined : vault[key];
  if (typeof fn === "function" && typeof vaultApply === "function") {
    try {
      return vaultApply(fn, thisArg, args);
    } catch {
      // Not a genuine instance of the captured interface — baseline call.
    }
  }
  return fallback();
};
const vset = (key, obj, value, fallback) => {
  const fn = vault === undefined ? undefined : vault[key];
  if (typeof fn === "function" && typeof vaultApply === "function") {
    try {
      vaultApply(fn, obj, [value]);
      return;
    } catch {
      // Not a genuine instance of the captured interface — baseline write.
    }
  }
  fallback();
};
const strOf = (v) => (typeof v === "string" ? v : "");
const lower = (s) => vcall("strToLowerCase", s, [], () => s.toLowerCase());
const includesStr = (haystack, needle) =>
  vcall("strIncludes", haystack, [needle], () => haystack.includes(needle));
const sliceStr = (s, start, end) => vcall("strSlice", s, [start, end], () => s.slice(start, end));
const trimStr = (s) => vcall("strTrim", s, [], () => s.trim());
`;

/**
 * The shared challenge detector, as serialized source text: one
 * `detectChallengeKind()` function returning the matched kind
 * ("cloudflare" | "anubis" | "generic") or null. Spliced into
 * detectChallengeInPage (challenge.ts) and snapshotPrepOp
 * (editable-content.ts) by withSerializedParts, so the title markers,
 * wall-shape heuristic, vendor signals and marker table have exactly one
 * definition; the parity matrix in editable-content.test.ts keeps proving
 * the two ops agree behaviorally.
 *
 * Detection heuristics (0.7.14 / 0.9.5 findings, unchanged):
 * - STRONG title markers ("just a moment", "attention required") match the
 *   title only — classic interstitial titles, unconditional;
 * - VENDOR signals (challenge-vendor scripts actually loaded) and TEXT
 *   markers only count on WALL-SHAPED pages: little visible text (<= 2000
 *   chars) AND at least one interactive element. Ordinary full-content
 *   pages that load reCAPTCHA/hCaptcha for their own forms (the 0.9.5
 *   Reddit false positive) or quote marker phrases in long articles fail
 *   the shape and report no challenge.
 * - Only the matched kind crosses into the navigator process — page text
 *   never leaves the browser.
 *
 * Reads go through the vault prelude helpers (vget/vcall/lower/…), which
 * withSerializedParts always splices in ahead of this source.
 */
export const CHALLENGE_DETECTOR_SOURCE = `
function detectChallengeKind() {
  const doc = g.document;
  if (doc === undefined || doc === null) return null;
  const title = lower(strOf(vget("titleGet", doc, "title")));
  let fullText = "";
  try {
    // innerText (rendered, visible text) is deliberate: challenge markers
    // must match what the user sees, not hidden DOM text.
    const body = vget("bodyGet", doc, "body");
    fullText = body != null ? strOf(vget("innerTextGet", body, "innerText")) : "";
  } catch {
    fullText = "";
  }
  const text = lower(sliceStr(fullText, 0, 4096));
  // Strong title markers — classic interstitial titles, title-only so
  // ordinary prose can never trigger them.
  if (includesStr(title, "just a moment") || includesStr(title, "attention required")) {
    return "cloudflare";
  }
  // Wall shape: interstitials carry little visible text AND at least one
  // interactive element (input, button, form, checkbox/button role).
  const WALL_TEXT_MAX_CHARS = 2000;
  let interactive = false;
  try {
    const found = vcall(
      "docQuerySelector",
      doc,
      ["input, button, select, textarea, form, [role=checkbox], [role=button]"],
      () =>
        typeof doc.querySelector === "function"
          ? doc.querySelector("input, button, select, textarea, form, [role=checkbox], [role=button]")
          : null,
    );
    interactive = found != null;
  } catch {
    interactive = false;
  }
  const wallShaped = fullText.length <= WALL_TEXT_MAX_CHARS && interactive;
  // Vendor signals: challenge-vendor scripts the page actually loads, but
  // only on WALL-SHAPED pages. [kind, needle] — hCaptcha/reCAPTCHA/DataDome
  // report as "generic" (the wire enum is fixed).
  if (wallShaped) {
    const vendorNeedles = [
      ["cloudflare", "challenges.cloudflare.com"],
      ["cloudflare", "turnstile/v0"],
      ["generic", "hcaptcha.com"],
      ["generic", "recaptcha/api.js"],
      ["generic", "google.com/recaptcha"],
      ["generic", "captcha-delivery.com"],
      ["generic", "datadome"],
    ];
    let nodes = [];
    try {
      nodes = vcall("docQuerySelectorAll", doc, ["script[src], link[href]"], () =>
        typeof doc.querySelectorAll === "function"
          ? doc.querySelectorAll("script[src], link[href]")
          : [],
      );
    } catch {
      nodes = [];
    }
    // Indexed loops only — for..of and array destructuring use the Array
    // iterator protocol, which page JS can override after load.
    for (let i = 0; i < nodes.length; i++) {
      const node = nodes[i];
      // Captured IDL getters; a captured getter throws for the wrong
      // interface (a link has no script src), which vget maps to the
      // direct-read baseline for that node.
      const url = lower(
        strOf(vget("scriptSrcGet", node, "src")) + " " + strOf(vget("linkHrefGet", node, "href")),
      );
      for (let n = 0; n < vendorNeedles.length; n++) {
        const pair = vendorNeedles[n];
        if (includesStr(url, pair[1])) return pair[0];
      }
    }
  }
  // Text markers only count on WALL-SHAPED pages (same shape as vendor
  // matches).
  if (!wallShaped) return null;
  // Marker table: [kind, needle]. All needles are lowercase; the haystacks
  // are lowercased above. First match wins within a frame; the navigator
  // applies KIND_PRIORITY across frames. The Anubis Russian-locale markers
  // stay \\u escapes in this source text (Latin-only repo); the Function
  // constructor decodes them when the op is generated.
  const markers = [
    ["cloudflare", "verify you are human"],
    ["cloudflare", "verify that you are human"],
    ["anubis", "making sure you're not a bot"],
    [
      "anubis",
      "\\u043f\\u0440\\u043e\\u0432\\u0435\\u0440\\u044f\\u0435\\u043c, \\u0447\\u0442\\u043e \\u0432\\u044b \\u043d\\u0435 \\u0431\\u043e\\u0442",
    ],
    ["anubis", "\\u0434\\u043e\\u0441\\u0442\\u0443\\u043f \\u0437\\u0430\\u043f\\u0440\\u0435\\u0449\\u0451\\u043d"],
    ["generic", "checking your browser"],
    ["generic", "confirm you are human"],
    ["generic", "are you a robot"],
    ["generic", "complete the security check"],
  ];
  for (let m = 0; m < markers.length; m++) {
    const pair = markers[m];
    if (includesStr(title, pair[1]) || includesStr(text, pair[1])) {
      return pair[0];
    }
  }
  return null;
}
`;

/**
 * Matches the head of a serialized function — a function declaration or an
 * arrow function with a plain parameter list — up to and including the
 * body-opening brace, which is where the shared sources are spliced in.
 * Capture groups: 1 = `async ` prefix, 2 = declaration parameter list,
 * 3 = parenthesized arrow parameter list, 4 = single-identifier arrow
 * parameter. Anything more exotic (destructured/default parameters,
 * methods) fails the match and withSerializedParts throws at module load,
 * so a shape the generator cannot handle can never ship silently.
 */
const SERIALIZED_HEAD_RE =
  /^\s*(async\s+)?(?:function\s*[A-Za-z_$][\w$]*\s*(\([^)]*\))|(\([^)]*\))\s*=>|([A-Za-z_$][\w$]*)\s*=>)\s*\{/;

/** The generated op names are compile-time constants, validated before use. */
const OP_NAME_RE = /^[A-Za-z_$][\w$]*$/;

/**
 * Generates the exported in-page op from a typechecked body plus the
 * shared sources. The body is an ordinary arrow/function whose source is
 * spliced open right after the head; VAULT_PRELUDE_SOURCE and any extra
 * sources (e.g. CHALLENGE_DETECTOR_SOURCE) are inserted there, and the
 * Function constructor re-creates the function as a NAMED function
 * declaration (`name` — so page-side stack traces and node-side test
 * doubles see the op's real name). The result's toString() carries
 * everything inline — the exact source Playwright ships to the page — and
 * the function resolves identifiers against the global scope only, so the
 * self-containment contract holds in tests exactly as in the browser.
 *
 * The body references the spliced helpers through ambient `declare`
 * bindings in its own module (erased at runtime). The raw body is never
 * called — only the generated function is exported.
 */
export function withSerializedParts<Fn extends (...args: never[]) => unknown>(
  body: Fn,
  name: string,
  extraSources: readonly string[] = [],
): Fn {
  if (!OP_NAME_RE.test(name)) {
    throw new Error(`serialized op: invalid op name ${JSON.stringify(name)}`);
  }
  const source = Function.prototype.toString.call(body);
  const head = SERIALIZED_HEAD_RE.exec(source);
  if (head === null) {
    throw new Error(
      `serialized op "${name}": unrecognized function shape (expected a plain function/arrow head): ${source.slice(0, 80)}`,
    );
  }
  const cut = head[0].length;
  const asyncPrefix = head[1] ?? "";
  const params = head[2] ?? head[3] ?? (head[4] !== undefined ? `(${head[4]})` : "()");
  const headText = `${asyncPrefix}function ${name}${params} {`;
  const shared = [VAULT_PRELUDE_SOURCE, ...extraSources].join("\n");
  const injected = `${headText}\n${shared}\n${source.slice(cut)}`;
  // The Function constructor compiles only this module's constant strings
  // plus the body's own source — no dynamic or user-controlled input.
  return new Function(`return (${injected}\n);`)() as Fn;
}
