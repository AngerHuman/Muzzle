/**
 * Unit tests for the pure line-oriented snapshot diff engine
 * (navigator/src/snapshot-diff.ts, 0.9.21). The engine runs navigator-side
 * on the ALREADY-REDACTED aria snapshot text - these tests pin the diff
 * contract: the identical short-circuit, unchanged-run collapsing (3+
 * lines collapse, 1-2 stay verbatim), ref-less removal markers (a removed
 * baseline ref must never leak into the output), ref-shift remove+add
 * pairs, the Myers work cap ("too_different"), the empty-text edge cases
 * and a ~256 KiB performance sanity case.
 */
import { describe, expect, test } from "bun:test";
import { diffSnapshotLines } from "./snapshot-diff";

const HEADER = "# snapshot diff (vs previous; unchanged sections collapsed)";
const NO_CHANGES = "# snapshot diff: no changes since previous snapshot";

describe("identical inputs", () => {
  test("byte-identical texts return the exact no-changes header", () => {
    const text = '- heading "Title" [ref=e1]\n- button "Save" [ref=e2]';
    const result = diffSnapshotLines(text, text);
    expect(result.kind).toBe("identical");
    expect(result.text).toBe(NO_CHANGES);
  });
});

describe("changed diffs", () => {
  test("small edit inside >= 3-line unchanged context collapses the context runs", () => {
    const baseline = [
      "- main:",
      '  - heading "Dashboard" [ref=e1]',
      '  - text "Welcome back" [ref=e2]',
      '  - text "You have 3 alerts" [ref=e3]',
      '  - button "Save" [ref=e4]',
      '  - button "Cancel" [ref=e5]',
      '  - text "Footer note" [ref=e6]',
    ].join("\n");
    const current = [
      "- main:",
      '  - heading "Dashboard" [ref=e1]',
      '  - text "Welcome back" [ref=e2]',
      '  - text "You have 5 alerts" [ref=e3]',
      '  - button "Save" [ref=e4]',
      '  - button "Cancel" [ref=e5]',
      '  - text "Footer note" [ref=e6]',
    ].join("\n");
    const result = diffSnapshotLines(baseline, current);
    expect(result.kind).toBe("changed");
    expect(result.text).toBe(
      [
        HEADER,
        "- ... [3 unchanged lines]",
        "- ... [1 line removed]",
        '  - text "You have 5 alerts" [ref=e3]',
        "- ... [3 unchanged lines]",
      ].join("\n"),
    );
    // The changed line is verbatim with its current ref; no trailing newline.
    expect(result.text).toContain('  - text "You have 5 alerts" [ref=e3]');
    expect(result.text?.endsWith("\n")).toBe(false);
  });

  test("an unchanged run of exactly 2 lines stays verbatim", () => {
    const baseline = [
      '- heading "T" [ref=e1]',
      '- text "a" [ref=e2]',
      '- text "b" [ref=e3]',
      '- text "c" [ref=e4]',
      '- text "d" [ref=e5]',
      '- text "e" [ref=e6]',
    ].join("\n");
    const current = [
      '- heading "T" [ref=e1]',
      '- text "a" [ref=e2]',
      '- text "b" [ref=e3]',
      '- text "c edited" [ref=e4]',
      '- text "d" [ref=e5]',
      '- text "e" [ref=e6]',
    ].join("\n");
    const result = diffSnapshotLines(baseline, current);
    expect(result.kind).toBe("changed");
    expect(result.text).toBe(
      [
        HEADER,
        "- ... [3 unchanged lines]",
        "- ... [1 line removed]",
        '- text "c edited" [ref=e4]',
        '- text "d" [ref=e5]',
        '- text "e" [ref=e6]',
      ].join("\n"),
    );
    // The 2-line tail run is local context, emitted verbatim.
    expect(result.text).toContain('- text "d" [ref=e5]');
    expect(result.text).toContain('- text "e" [ref=e6]');
  });

  test("an unchanged run of exactly 3 lines collapses to one marker", () => {
    const baseline = [
      '- heading "T" [ref=e1]',
      '- text "a" [ref=e2]',
      '- text "b" [ref=e3]',
      '- text "c" [ref=e4]',
      '- text "d" [ref=e5]',
    ].join("\n");
    const current = [
      '- heading "T" [ref=e1]',
      '- text "a edited" [ref=e2]',
      '- text "b" [ref=e3]',
      '- text "c" [ref=e4]',
      '- text "d" [ref=e5]',
    ].join("\n");
    const result = diffSnapshotLines(baseline, current);
    expect(result.kind).toBe("changed");
    expect(result.text).toBe(
      [
        HEADER,
        '- heading "T" [ref=e1]',
        "- ... [1 line removed]",
        '- text "a edited" [ref=e2]',
        "- ... [3 unchanged lines]",
      ].join("\n"),
    );
    expect(result.text).toContain("- ... [3 unchanged lines]");
  });

  test("removed lines never appear verbatim and never leak a baseline ref", () => {
    const baseline = [
      '- heading "T" [ref=e1]',
      '- button "Delete" [ref=e77]',
      '- button "Save" [ref=e3]',
      '- text "tail one" [ref=e4]',
      '- text "tail two" [ref=e5]',
      '- text "tail three" [ref=e6]',
    ].join("\n");
    const current = [
      '- heading "T" [ref=e1]',
      '- button "Save" [ref=e3]',
      '- text "tail one" [ref=e4]',
      '- text "tail two" [ref=e5]',
      '- text "tail three" [ref=e6]',
    ].join("\n");
    const result = diffSnapshotLines(baseline, current);
    expect(result.kind).toBe("changed");
    expect(result.text).toBe(
      [
        HEADER,
        '- heading "T" [ref=e1]',
        "- ... [1 line removed]",
        "- ... [4 unchanged lines]",
      ].join("\n"),
    );
    // Singular removal marker, and the removed line/ref are nowhere in the output.
    expect(result.text).toContain("- ... [1 line removed]");
    expect(result.text).not.toContain("e77");
    expect(result.text).not.toContain("Delete");
    expect(result.text).not.toContain('- button "Delete"');
  });

  test("a multi-line removal uses the plural marker with the correct count", () => {
    const baseline = [
      '- heading "T" [ref=e1]',
      '- text "x1" [ref=e91]',
      '- text "x2" [ref=e92]',
      '- text "x3" [ref=e93]',
      '- button "Save" [ref=e5]',
    ].join("\n");
    const current = ['- heading "T" [ref=e1]', '- button "Save" [ref=e5]'].join("\n");
    const result = diffSnapshotLines(baseline, current);
    expect(result.kind).toBe("changed");
    expect(result.text).toBe(
      [
        HEADER,
        '- heading "T" [ref=e1]',
        "- ... [3 lines removed]",
        '- button "Save" [ref=e5]',
      ].join("\n"),
    );
    expect(result.text).toContain("- ... [3 lines removed]");
    expect(result.text).not.toContain("e91");
    expect(result.text).not.toContain("e92");
    expect(result.text).not.toContain("e93");
  });

  test("a ref shift on the same role/name line emits the new ref verbatim", () => {
    const baseline = [
      '- form "Login":',
      '  - heading "Login" [ref=e1]',
      '  - textbox "Email" [ref=e12]',
      '  - button "Sign in" [ref=e14]',
    ].join("\n");
    const current = [
      '- form "Login":',
      '  - heading "Login" [ref=e1]',
      '  - textbox "Email" [ref=e13]',
      '  - button "Sign in" [ref=e14]',
    ].join("\n");
    const result = diffSnapshotLines(baseline, current);
    expect(result.kind).toBe("changed");
    expect(result.text).toBe(
      [
        HEADER,
        '- form "Login":',
        '  - heading "Login" [ref=e1]',
        "- ... [1 line removed]",
        '  - textbox "Email" [ref=e13]',
        '  - button "Sign in" [ref=e14]',
      ].join("\n"),
    );
    // The current ref is emitted verbatim; the stale baseline ref never appears.
    expect(result.text).toContain('  - textbox "Email" [ref=e13]');
    expect(result.text).not.toContain("e12");
  });
});

describe("work cap", () => {
  test("completely different texts over the budget return too_different with no text", () => {
    const baseline = Array.from(
      { length: 3000 },
      (_, i) => `- text "baseline row ${i}" [ref=b${i}]`,
    ).join("\n");
    const current = Array.from(
      { length: 3000 },
      (_, i) => `- text "current row ${i}" [ref=c${i}]`,
    ).join("\n");
    const result = diffSnapshotLines(baseline, current);
    expect(result.kind).toBe("too_different");
    expect(result.text).toBeUndefined();
    expect(result).toStrictEqual({ kind: "too_different" });
  });
});

describe("empty text edge cases", () => {
  test("empty baseline: every current line is an added run, verbatim", () => {
    const current = '- button "Hi" [ref=e1]\n- text "there" [ref=e2]';
    const result = diffSnapshotLines("", current);
    expect(result.kind).toBe("changed");
    expect(result.text).toBe(
      [HEADER, '- button "Hi" [ref=e1]', '- text "there" [ref=e2]'].join("\n"),
    );
  });

  test("empty current: the whole baseline collapses to one removed marker", () => {
    const baseline = '- button "Hi" [ref=e1]\n- text "there" [ref=e2]';
    const result = diffSnapshotLines(baseline, "");
    expect(result.kind).toBe("changed");
    expect(result.text).toBe([HEADER, "- ... [2 lines removed]"].join("\n"));
    expect(result.text).not.toContain("e1");
  });

  test("both empty is the identical case", () => {
    const result = diffSnapshotLines("", "");
    expect(result.kind).toBe("identical");
    expect(result.text).toBe(NO_CHANGES);
  });
});

describe("performance sanity", () => {
  test("diffs two ~256 KiB snapshots that differ in a few lines", () => {
    // Deterministic fixture: 3600 rows x 72 chars + newlines ~= 256 KiB per side.
    const line = (i: number, variant: string, ref: number): string =>
      `- text "row ${String(i).padStart(4, "0")} ${variant}" [ref=e${ref}]`.padEnd(72, ".");
    const ROWS = 3600;
    const edited = new Set([100, 1800, 3500]);
    const baselineLines: string[] = [];
    const currentLines: string[] = [];
    for (let i = 0; i < ROWS; i++) {
      baselineLines.push(line(i, "stable", i));
      currentLines.push(edited.has(i) ? line(i, "EDITED", 90000 + i) : line(i, "stable", i));
    }
    const baseline = baselineLines.join("\n");
    const current = currentLines.join("\n");
    expect(baseline.length).toBeGreaterThan(250_000);
    expect(baseline.length).toBeLessThan(270_000);

    const result = diffSnapshotLines(baseline, current);
    expect(result.kind).toBe("changed");
    // The edited lines are emitted verbatim with their current refs.
    expect(result.text).toContain('EDITED" [ref=e90100]');
    expect(result.text).toContain('EDITED" [ref=e91800]');
    expect(result.text).toContain('EDITED" [ref=e93500]');
    // The long unchanged stretches collapse, so the diff text stays small.
    expect(result.text?.length).toBeLessThan(2000);
  });
});
