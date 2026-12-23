/**
 * Unit tests for challenge/interstitial recognition (navigator/src/challenge.ts).
 *
 * The in-page scan is self-contained by contract, so it is tested by calling
 * it directly in Bun against a fake globalThis.document — the same code path
 * the browser runs. The aggregator (detectChallenge) is tested with a fake
 * Page whose frames run the real in-page function.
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
}

function withDocument(doc: FakeDoc | undefined, fn: () => void): void {
  const g = globalThis as unknown as Record<string, unknown>;
  const previous = g.document;
  if (doc === undefined) delete g.document;
  else g.document = doc;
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
      else g.document = doc;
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
