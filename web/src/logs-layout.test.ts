import { describe, expect, test } from "bun:test";
import { loadStylesheet } from "../test/styles";

/**
 * Layout contract for the unified feed table. These invariants are what keep
 * the Outcome and Actions columns visible at every viewport (the blocker was
 * a min-content table ~1100px wide clipped by the panel): the table must use
 * fixed layout with explicit column widths, long content must ellipsize
 * instead of contributing min-content width, and the mobile card layout must
 * carry the semantic rail on the row rather than the first cell.
 *
 * Real-engine verification (scrollWidth === clientWidth at 768–1600px, docked
 * inspector open) lives in the Chromium harness used during development; this
 * test guards the CSS invariants it depends on.
 */
const { css } = await loadStylesheet();

function blockOf(selector: string): string {
  const start = css.indexOf(selector);
  expect(start, `selector ${selector}`).toBeGreaterThanOrEqual(0);
  const open = css.indexOf("{", start);
  const close = css.indexOf("}", open);
  return css.slice(open, close);
}

describe("logs feed layout contract", () => {
  test("the table uses fixed layout at full container width", () => {
    const block = blockOf(".data-table.logs-table {");
    expect(block).toContain("table-layout: fixed");
    expect(block).toContain("width: 100%");
  });

  test("every column has an explicit header width", () => {
    for (const column of ["time", "exclave", "outcome", "actions"]) {
      expect(blockOf(`.logs-table .log-col--${column} {`)).toContain("width:");
    }
  });

  test("long content ellipsizes instead of setting a min-content floor", () => {
    for (const selector of [
      ".log-activity__subject {",
      ".log-activity__subtitle {",
      ".log-telemetry {",
    ]) {
      const block = blockOf(selector);
      expect(block, selector).toContain("text-overflow: ellipsis");
      expect(block, selector).not.toContain("max-width:");
    }
    // The outcome pill label ellipsizes inside the fixed column.
    expect(blockOf(".status-pill__label {")).toContain("text-overflow: ellipsis");
  });

  test("the exclave filter button overlays instead of reserving name width", () => {
    // Regression: an always-reserved hidden button squeezed exclave names to
    // "demo-..."; the button must only take layout space on coarse pointers.
    const block = blockOf(".log-exclave__filter {");
    expect(block).toContain("position: absolute");
    expect(block).toContain("pointer-events: none");
    const coarseStart = css.indexOf("@media (hover: none), (pointer: coarse)");
    expect(coarseStart).toBeGreaterThanOrEqual(0);
    const coarse = css.slice(coarseStart);
    // The standalone coarse rule (not the shared inspect/filter size rule).
    expect(coarse).toContain(".log-exclave__filter {\n    position: static;");
  });

  test("split wrappers can shrink below content size", () => {
    expect(blockOf(".logs-split__feed {")).toContain("min-width: 0");
    expect(blockOf(".logs-feed-wrap {")).toContain("min-width: 0");
  });

  test("the mobile card layout carries the rail on the row, not the first cell", () => {
    const mobileStart = css.indexOf("@media (max-width: 767px)");
    expect(mobileStart).toBeGreaterThanOrEqual(0);
    const mobile = css.slice(mobileStart);
    expect(mobile).toContain("tbody tr.log-row--secrets");
    expect(mobile).toContain("tbody tr.log-row--err");
    expect(mobile).toContain("tbody tr td:first-child");
    // The first-cell rail is neutralized there.
    const neutralizer = mobile.slice(mobile.indexOf("tbody tr td:first-child"));
    expect(neutralizer.slice(0, neutralizer.indexOf("}"))).toContain("box-shadow: none");
  });
});
