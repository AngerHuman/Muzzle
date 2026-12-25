/**
 * Unit tests for challenge/interstitial recognition (navigator/src/challenge.ts).
 *
 * The in-page scan is self-contained by contract, so it is tested by calling
 * it directly in Bun against a fake globalThis.document — the same code path
 * the browser runs. The aggregator (detectChallenge) is tested with a fake
 * Page whose frames run the real in-page function.
 *
 * Coverage includes the 0.7.14 false-positive findings (ordinary
 * articles/docs whose title or text quotes marker phrases must NOT report a
 * challenge) and the 0.9.5 false-positive finding (normal full-content pages
 * such as the Reddit homepage that merely LOAD challenge-vendor scripts for
 * their own forms must NOT report a challenge either): both text markers and
 * vendor script matches only count on wall-shaped pages (little visible text
 * AND an interactive element), while strong title markers remain
 * unconditional signals.
 */
import { afterEach, describe, expect, test } from "bun:test";
import type { Page } from "playwright-core";
import {
  CHALLENGE_CLEAN,
  CHALLENGE_UNVERIFIABLE,
  detectChallenge,
  detectChallengeInPage,
} from "./challenge";

// ---------------------------------------------------------------------------
// Fake document / page
// ---------------------------------------------------------------------------

interface FakeDoc {
  title?: string;
  body?: { innerText?: string } | null;
  /** Whether an interactive element exists (default: true). */
  interactive?: boolean;
  /** Script srcs the page loads (default: none) — vendor signal input. */
  scriptSrcs?: string[];
}

/** Materialize a FakeDoc into the shape the in-page scan reads. */
function materializeDoc(doc: FakeDoc): unknown {
  const interactive = doc.interactive !== false;
  const scriptSrcs = doc.scriptSrcs ?? [];
  return {
    // Getters, so a throwing title/body getter stays lazy (the scan must
    // not crash on it — see the throwing-getter test below).
    get title() {
      return doc.title;
    },
    get body() {
      return doc.body;
    },
    querySelector: () => (interactive ? {} : null),
    querySelectorAll: () => scriptSrcs.map((src) => ({ src })),
  };
}

function withDocument(doc: FakeDoc | undefined, fn: () => void): void {
  const g = globalThis as unknown as Record<string, unknown>;
  const previous = g.document;
  if (doc === undefined) delete g.document;
  else g.document = materializeDoc(doc);
  try {
    fn();
  } finally {
    if (previous === undefined) delete g.document;
    else g.document = previous;
  }
}

/** A fake Page whose frames each run the real in-page scan against `docs`. */
function fakePage(docs: Array<FakeDoc | undefined>, options: { throwOn?: number } = {}): Page {
  const frames = docs.map((doc, index) => ({
    evaluate: async (fn: () => unknown) => {
      if (options.throwOn === index) throw new Error("frame detached");
      const g = globalThis as unknown as Record<string, unknown>;
      const previous = g.document;
      if (doc === undefined) delete g.document;
      else g.document = materializeDoc(doc);
      try {
        return fn();
      } finally {
        if (previous === undefined) delete g.document;
        else g.document = previous;
      }
    },
  }));
  return {
    frames: () => frames,
  } as unknown as Page;
}

// The repo's test preload (web/test/setup.ts) registers a happy-dom
// globalThis.document for the whole `bun test` process — these tests must
// restore whatever document was there before, never delete it.
const ORIGINAL_DOCUMENT = (globalThis as unknown as Record<string, unknown>).document;

afterEach(() => {
  const g = globalThis as unknown as Record<string, unknown>;
  if (ORIGINAL_DOCUMENT === undefined) delete g.document;
  else g.document = ORIGINAL_DOCUMENT;
});

// ---------------------------------------------------------------------------
// The in-page scan
// ---------------------------------------------------------------------------

describe("detectChallengeInPage", () => {
  test("no markers → no kind", () => {
    withDocument({ title: "Welcome", body: { innerText: "ordinary page content" } }, () => {
      expect(detectChallengeInPage()).toEqual({ kind: null });
    });
  });

  test("Cloudflare interstitial title", () => {
    withDocument({ title: "Just a moment...", body: { innerText: "" } }, () => {
      expect(detectChallengeInPage()).toEqual({ kind: "cloudflare" });
    });
  });

  test("Cloudflare block page title", () => {
    withDocument({ title: "Attention Required! | Cloudflare", body: { innerText: "" } }, () => {
      expect(detectChallengeInPage()).toEqual({ kind: "cloudflare" });
    });
  });

  test("Turnstile widget text (the string inside the cross-origin iframe)", () => {
    withDocument({ title: "", body: { innerText: "Verify you are human" } }, () => {
      expect(detectChallengeInPage()).toEqual({ kind: "cloudflare" });
    });
  });

  test("matching is case-insensitive", () => {
    withDocument({ title: "JUST A MOMENT...", body: { innerText: "VERIFY YOU ARE HUMAN" } }, () => {
      expect(detectChallengeInPage()).toEqual({ kind: "cloudflare" });
    });
  });

  test("Anubis English challenge", () => {
    withDocument(
      { title: "Making sure you're not a bot!", body: { innerText: "Why am I seeing this?" } },
      () => {
        expect(detectChallengeInPage()).toEqual({ kind: "anubis" });
      },
    );
  });

  test("Anubis Russian-locale markers (written as unicode escapes in the source)", () => {
    // The escapes in challenge.ts must round-trip to exactly these strings —
    // built here from code points so this test file also stays Latin-only.
    const ruChallenge = String.fromCodePoint(
      0x043f,
      0x0440,
      0x043e,
      0x0432,
      0x0435,
      0x0440,
      0x044f,
      0x0435,
      0x043c,
      0x002c,
      0x0020,
      0x0447,
      0x0442,
      0x043e,
      0x0020,
      0x0432,
      0x044b,
      0x0020,
      0x043d,
      0x0435,
      0x0020,
      0x0431,
      0x043e,
      0x0442,
    );
    const ruDenied = String.fromCodePoint(
      0x0434,
      0x043e,
      0x0441,
      0x0442,
      0x0443,
      0x043f,
      0x0020,
      0x0437,
      0x0430,
      0x043f,
      0x0440,
      0x0435,
      0x0449,
      0x0451,
      0x043d,
    );
    withDocument({ title: "", body: { innerText: ruChallenge } }, () => {
      expect(detectChallengeInPage()).toEqual({ kind: "anubis" });
    });
    withDocument({ title: "", body: { innerText: ruDenied } }, () => {
      expect(detectChallengeInPage()).toEqual({ kind: "anubis" });
    });
  });

  test("generic anti-bot walls", () => {
    for (const text of [
      "Checking your browser before accessing the site",
      "Please confirm you are human",
      "Are you a robot?",
      "Complete the security check to continue",
    ]) {
      withDocument({ title: "", body: { innerText: text } }, () => {
        expect(detectChallengeInPage()).toEqual({ kind: "generic" });
      });
    }
  });

  test("body text is bounded (a huge page does not blow the scan)", () => {
    const huge = `${"x".repeat(100_000)}verify you are human`;
    withDocument({ title: "", body: { innerText: huge } }, () => {
      // The marker sits past the 4096-char scan window → not matched.
      expect(detectChallengeInPage()).toEqual({ kind: null });
    });
  });

  test("no document → no kind (the aggregator treats this as unverifiable)", () => {
    withDocument(undefined, () => {
      expect(detectChallengeInPage()).toEqual({ kind: null });
    });
  });

  test("a throwing innerText getter does not crash the scan", () => {
    const doc = {
      title: "",
      get body() {
        throw new Error("layout exploded");
      },
    };
    withDocument(doc as unknown as FakeDoc, () => {
      expect(detectChallengeInPage()).toEqual({ kind: null });
    });
  });
});

// ---------------------------------------------------------------------------
// 0.7.14 false-positive findings and vendor coverage
// ---------------------------------------------------------------------------

describe("detectChallengeInPage: wall-shape heuristics (0.7.14 findings)", () => {
  test("an ordinary article whose TITLE quotes a marker phrase is NOT a challenge", () => {
    // The live scrapenews.com false positive: an explainer article titled
    // 'Cloudflare Turnstile: the "verify you are human" box' with ~45 KB of
    // ordinary article text.
    const longArticle = `Skip to content search header body ${"lorem ipsum ".repeat(600)}`;
    withDocument(
      {
        title: 'Cloudflare Turnstile: the "verify you are human" box',
        body: { innerText: longArticle },
      },
      () => {
        expect(detectChallengeInPage()).toEqual({ kind: null });
      },
    );
  });

  test("long body prose containing a marker is NOT a challenge", () => {
    const prose = `Learn how to add verify you are human to your login form. ${"more text ".repeat(300)}`;
    withDocument({ title: "Docs", body: { innerText: prose } }, () => {
      expect(detectChallengeInPage()).toEqual({ kind: null });
    });
  });

  test("short prose with a marker but NO interactive element is NOT a challenge", () => {
    withDocument({ title: "", body: { innerText: "are you a robot" }, interactive: false }, () => {
      expect(detectChallengeInPage()).toEqual({ kind: null });
    });
  });

  test("documented residual: short prose with a marker AND a control still reports", () => {
    // Accepted residual (fail direction is an advisory challenge state, never
    // a leak): a sparse page that both quotes the phrase and carries a form.
    withDocument(
      { title: "", body: { innerText: "verify you are human" }, interactive: true },
      () => {
        expect(detectChallengeInPage()).toEqual({ kind: "cloudflare" });
      },
    );
  });

  test("strong title markers stay unconditional even on long pages", () => {
    withDocument({ title: "Just a moment...", body: { innerText: "x".repeat(10_000) } }, () => {
      expect(detectChallengeInPage()).toEqual({ kind: "cloudflare" });
    });
  });
});

describe("detectChallengeInPage: vendor script signals (0.7.14 misses, 0.9.5 false positive)", () => {
  test("a loaded Cloudflare challenge script on a WALL-SHAPED page reports cloudflare", () => {
    withDocument(
      {
        title: "Welcome",
        body: { innerText: "Please verify to continue" },
        scriptSrcs: ["https://challenges.cloudflare.com/turnstile/v0/api.js"],
      },
      () => {
        expect(detectChallengeInPage()).toEqual({ kind: "cloudflare" });
      },
    );
  });

  test("a loaded Cloudflare challenge script on a LONG page is NOT a challenge (0.9.5)", () => {
    // Normal full-content pages can load challenge-vendor scripts for their
    // own embedded widgets; the wall-shape requirement (0.9.5) means the
    // vendor match no longer fires on long pages.
    withDocument(
      {
        title: "Welcome",
        body: { innerText: "x".repeat(10_000) },
        scriptSrcs: ["https://challenges.cloudflare.com/turnstile/v0/api.js"],
      },
      () => {
        expect(detectChallengeInPage()).toEqual({ kind: null });
      },
    );
  });

  test("hCaptcha / reCAPTCHA / DataDome walls (sparse + interactive) report generic", () => {
    for (const src of [
      "https://js.hcaptcha.com/1/api.js",
      "https://www.google.com/recaptcha/api.js",
      "https://www.recaptcha.net/recaptcha/api.js",
      "https://cdn.captcha-delivery.com/captcha.js",
      "https://tags.datadome.co/tags.js",
    ]) {
      withDocument({ title: "", body: { innerText: "" }, scriptSrcs: [src] }, () => {
        expect(detectChallengeInPage()).toEqual({ kind: "generic" });
      });
    }
  });

  test("vendor scripts on a LONG normal page are NOT a challenge (0.9.5 Reddit false positive)", () => {
    // The production 0.9.3/0.9.4 false positive: a normal application
    // homepage with ~74K chars of rendered text that loads reCAPTCHA /
    // hCaptcha for its login/signup modals must not report a challenge.
    for (const src of [
      "https://www.google.com/recaptcha/api.js",
      "https://js.hcaptcha.com/1/api.js",
      "https://tags.datadome.co/tags.js",
    ]) {
      withDocument(
        {
          title: "Welcome",
          body: { innerText: "x".repeat(74_000) },
          scriptSrcs: [src, "https://example.com/app.js"],
        },
        () => {
          expect(detectChallengeInPage()).toEqual({ kind: null });
        },
      );
    }
  });

  test("vendor script on a sparse page with NO interactive element is NOT a challenge", () => {
    // Wall shape requires BOTH little text AND an interactive element.
    withDocument(
      {
        title: "",
        body: { innerText: "short page" },
        interactive: false,
        scriptSrcs: ["https://www.google.com/recaptcha/api.js"],
      },
      () => {
        expect(detectChallengeInPage()).toEqual({ kind: null });
      },
    );
  });

  test("ordinary scripts do not trigger the vendor signal", () => {
    withDocument(
      {
        title: "Welcome",
        body: { innerText: "ordinary page" },
        scriptSrcs: ["https://example.com/app.js", "https://cdn.example.com/lib.js"],
      },
      () => {
        expect(detectChallengeInPage()).toEqual({ kind: null });
      },
    );
  });
});

describe("detectChallengeInPage: Reddit-shaped homepage fixture (0.9.5 regression)", () => {
  test("normal Reddit homepage DOM shape returns {detected:false, kind:null}", () => {
    // Mirrors the production false-positive evidence: httpStatus 200, title
    // "Reddit - The heart of the internet", ~74.6K chars of rendered text
    // (skip link, navigation, search textbox, Log In link, main feed/sort
    // controls), and reCAPTCHA loaded for the login/signup modals.
    const redditHomeText = [
      "Skip to main content",
      "Reddit - The heart of the internet",
      "Home Popular Explore All",
      "Search Reddit",
      "Log In Sign Up",
      "Sort by: Best Hot New Top Rising",
      "r/aww: 1.2M members. Posted by u/catlover 3 hours ago.",
      "The cutest cat pictures on the internet today. Upvote Downvote Share Save.",
      ...Array.from({ length: 200 }, (_, i) => `Post ${i} comment thread with replies and awards.`),
    ].join("\n");
    // Pad past the 2000-char wall-shape threshold to match the real ~74K snapshot.
    const fullText = `${redditHomeText}\n${"feed content ".repeat(5000)}`;

    withDocument(
      {
        title: "Reddit - The heart of the internet",
        body: { innerText: fullText },
        interactive: true,
        scriptSrcs: [
          "https://www.redditstatic.com/shreddit-assets/home.js",
          "https://www.google.com/recaptcha/api.js",
          "https://www.redditstatic.com/desktop2x/css/reddit.css",
        ],
      },
      () => {
        expect(detectChallengeInPage()).toEqual({ kind: null });
      },
    );
  });

  test("Reddit-shaped page via the aggregator returns CHALLENGE_CLEAN", async () => {
    const longText = "feed content ".repeat(5000);
    const page = fakePage([
      {
        title: "Reddit - The heart of the internet",
        body: { innerText: longText },
        interactive: true,
        scriptSrcs: ["https://www.google.com/recaptcha/api.js"],
      },
    ]);
    await expect(detectChallenge(page, 1000)).resolves.toEqual(CHALLENGE_CLEAN);
  });
});

// ---------------------------------------------------------------------------
// The aggregator
// ---------------------------------------------------------------------------

describe("detectChallenge", () => {
  test("clean page → not detected", async () => {
    const page = fakePage([{ title: "Welcome", body: { innerText: "hello" } }]);
    await expect(detectChallenge(page, 1000)).resolves.toEqual(CHALLENGE_CLEAN);
  });

  test("a marker in any frame → detected with that kind", async () => {
    // Main frame clean, iframe carries the Turnstile text.
    const page = fakePage([
      { title: "RuTracker", body: { innerText: "login form" } },
      { title: "", body: { innerText: "Verify you are human" } },
    ]);
    await expect(detectChallenge(page, 1000)).resolves.toEqual({
      detected: true,
      kind: "cloudflare",
    });
  });

  test("kind priority across frames: cloudflare beats generic", async () => {
    const page = fakePage([
      { title: "", body: { innerText: "checking your browser" } },
      { title: "Just a moment...", body: { innerText: "" } },
    ]);
    await expect(detectChallenge(page, 1000)).resolves.toEqual({
      detected: true,
      kind: "cloudflare",
    });
  });

  test("one wedged frame does not fail the scan while another answers", async () => {
    const page = fakePage(
      [
        { title: "Just a moment...", body: { innerText: "" } },
        { title: "", body: { innerText: "" } },
      ],
      { throwOn: 1 },
    );
    await expect(detectChallenge(page, 1000)).resolves.toEqual({
      detected: true,
      kind: "cloudflare",
    });
  });

  test("ALL frames wedged → unverifiable (fail-closed, not a false clean)", async () => {
    const page = fakePage([{ title: "", body: { innerText: "" } }], { throwOn: 0 });
    await expect(detectChallenge(page, 1000)).resolves.toEqual(CHALLENGE_UNVERIFIABLE);
  });

  test("no frames at all → unverifiable", async () => {
    const page = { frames: () => [] } as unknown as Page;
    await expect(detectChallenge(page, 1000)).resolves.toEqual(CHALLENGE_UNVERIFIABLE);
  });

  test("frames() throwing → unverifiable", async () => {
    const page = {
      frames: () => {
        throw new Error("target closed");
      },
    } as unknown as Page;
    await expect(detectChallenge(page, 1000)).resolves.toEqual(CHALLENGE_UNVERIFIABLE);
  });
});
