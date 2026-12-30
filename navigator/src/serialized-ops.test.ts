/**
 * Tests for the serialized-op source generator (navigator/src/serialized-ops.ts,
 * 0.10.14 T43 — DRY-19, DRY-20).
 *
 * The generator splices the shared vault prelude and challenge detector into
 * each in-page op's serialized source, so the copies that used to live inline
 * in five ops have exactly one definition. These tests prove:
 * - the generated function is a NAMED function whose toString() carries the
 *   shared sources inline (what Playwright ships to the page);
 * - the generated function runs standalone in a fresh node:vm context (no
 *   module scope — the same contract Playwright enforces) and when called
 *   directly;
 * - the generated function resolves identifiers against the GLOBAL scope
 *   only, so a body that referenced a module-scope value fails loudly in
 *   tests exactly as it would in the page;
 * - unrecognized body shapes and invalid op names throw at generation time;
 * - drift guard: every exported op carries the vault key literal and the
 *   shared prelude inline, the two challenge ops carry the shared detector,
 *   and the detector's \u-escape markers round-trip to the intended text.
 */
import { describe, expect, test } from "bun:test";
import vm from "node:vm";
import { detectChallengeInPage } from "./challenge";
import { editableContentOp, snapshotPrepOp } from "./editable-content";
import { NATIVE_INTRINSICS_KEY } from "./native-intrinsics";
import { revealScanOp } from "./reveal-scan";
import {
  CHALLENGE_DETECTOR_SOURCE,
  VAULT_PRELUDE_SOURCE,
  withSerializedParts,
} from "./serialized-ops";
import { fillTargetProbeOp } from "./sessions";

const ALL_OPS: Array<[string, (...args: never[]) => unknown]> = [
  ["detectChallengeInPage", detectChallengeInPage as never],
  ["snapshotPrepOp", snapshotPrepOp as never],
  ["editableContentOp", editableContentOp as never],
  ["revealScanOp", revealScanOp as never],
  ["fillTargetProbeOp", fillTargetProbeOp as never],
];

const CHALLENGE_OPS: Array<[string, (...args: never[]) => unknown]> = [
  ["detectChallengeInPage", detectChallengeInPage as never],
  ["snapshotPrepOp", snapshotPrepOp as never],
];

describe("withSerializedParts — generation", () => {
  test("generates a named function whose source carries the shared prelude inline", () => {
    const body = (request: { a: number }): number => {
      return request.a + 1;
    };
    const op = withSerializedParts(body as never, "demoOp") as (request: { a: number }) => number;
    expect(op.name).toBe("demoOp");
    expect(op({ a: 1 })).toBe(2);
    const src = op.toString();
    expect(src).toContain("function demoOp(");
    expect(src).toContain(VAULT_PRELUDE_SOURCE);
    expect(src).toContain(NATIVE_INTRINSICS_KEY);
  });

  test("runs standalone in a fresh vm context (no module scope)", () => {
    const body = (): string => {
      const doc = (globalThis as unknown as Record<string, unknown>).document as
        | { title?: string }
        | undefined;
      return doc === undefined ? "none" : (doc.title ?? "");
    };
    // The body references only globalThis — but written with a cast, which
    // the transpiler erases; the generated source must still run bare.
    const op = withSerializedParts(body as never, "vmDemoOp") as () => string;
    const ctx = vm.createContext({ document: { title: "page-title" } });
    expect(vm.runInContext(`(${op.toString()})()`, ctx)).toBe("page-title");
  });

  test("a body that references module scope fails loudly (global-scope-only resolution)", () => {
    const moduleScopeValue = { v: "secret" };
    const badBody = (): string => {
      return moduleScopeValue.v;
    };
    const op = withSerializedParts(badBody as never, "badOp") as () => string;
    // In the page this would be a ReferenceError too — the engine enforces
    // the self-containment contract, not just convention.
    expect(() => op()).toThrow(ReferenceError);
  });

  test("throws on an unrecognized function shape", () => {
    const holder = {
      method(): number {
        return 1;
      },
    };
    expect(() => withSerializedParts(holder.method as never, "methodOp")).toThrow(
      /unrecognized function shape/u,
    );
  });

  test("throws on an invalid op name", () => {
    const body = (): number => {
      return 1;
    };
    expect(() => withSerializedParts(body as never, "not a name")).toThrow(/invalid op name/u);
  });
});

describe("drift guard — every op carries the shared sources inline", () => {
  test("every op source carries the vault key literal and the shared prelude", () => {
    for (const [name, op] of ALL_OPS) {
      const src = op.toString();
      expect(src, name).toContain(NATIVE_INTRINSICS_KEY);
      expect(src, name).toContain(VAULT_PRELUDE_SOURCE);
    }
  });

  test("the two challenge ops carry the shared detector; the others do not", () => {
    for (const [name, op] of CHALLENGE_OPS) {
      expect(op.toString(), name).toContain(CHALLENGE_DETECTOR_SOURCE);
    }
    for (const [name, op] of ALL_OPS) {
      if (name === "detectChallengeInPage" || name === "snapshotPrepOp") continue;
      expect(op.toString(), name).not.toContain("detectChallengeKind");
    }
  });

  test("every op keeps its real name for page-side diagnostics", () => {
    for (const [name, op] of ALL_OPS) {
      expect(op.name, name).toBe(name);
    }
  });
});

describe("the shared detector — escape round-trip and standalone run", () => {
  test("the marker source keeps the Anubis markers as \\u escapes (Latin-only repo text)", () => {
    // The source text carries the escape sequences, not the decoded script.
    expect(CHALLENGE_DETECTOR_SOURCE).toContain("\\u043f\\u0440\\u043e\\u0432\\u0435\\u0440");
    expect(CHALLENGE_DETECTOR_SOURCE).toContain("\\u0434\\u043e\\u0441\\u0442\\u0443\\u043f");
  });

  test("a generated op decodes the escapes and matches the intended text", () => {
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
    const ctx = vm.createContext({
      document: {
        title: ruChallenge,
        body: { innerText: "" },
        querySelector: () => ({}),
        querySelectorAll: () => [],
      },
    });
    const result = vm.runInContext(`(${detectChallengeInPage.toString()})()`, ctx) as {
      kind: string | null;
    };
    expect(result.kind).toBe("anubis");
  });

  test("a strong title marker matches in a bare vm context with no vault", () => {
    const ctx = vm.createContext({
      document: {
        title: "Just a moment...",
        body: { innerText: "" },
        querySelector: () => ({}),
        querySelectorAll: () => [],
      },
    });
    const result = vm.runInContext(`(${detectChallengeInPage.toString()})()`, ctx) as {
      kind: string | null;
    };
    expect(result.kind).toBe("cloudflare");
  });
});
