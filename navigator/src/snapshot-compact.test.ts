/**
 * Unit tests for the pure snapshot compaction engine
 * (navigator/src/snapshot-compact.ts, 0.9.2). The engine runs navigator-side
 * on the ALREADY-REDACTED aria snapshot, after every security gate - these
 * tests pin the tree-transform rules: all modes, empty wrapper pruning,
 * chain collapsing, [cursor=pointer] preservation, combobox/option
 * preservation, duplicate-control disambiguation via row/listitem/form
 * context, modal vs non-modal dialogs, iframe fNeN preservation, maxDepth
 * truncation and the zero-interactive-elements "" result.
 */
import { describe, expect, test } from "bun:test";
import { compactSnapshot } from "./snapshot-compact";

describe("full mode", () => {
  test("returns the input byte-identical when maxDepth is absent", () => {
    const input = '- heading "Title" [level=1]\n- button "Save" [ref=e5]\n\n- text "trailing"';
    expect(compactSnapshot(input, { mode: "full" })).toBe(input);
    expect(compactSnapshot(input)).toBe(input);
    expect(compactSnapshot(input, {})).toBe(input);
  });

  test("applies only depth pruning when maxDepth is set", () => {
    const input = [
      "- main:",
      '  - heading "Title" [level=1]',
      "  - generic:",
      '    - button "Save" [ref=e5]',
      '    - button "Cancel" [ref=e6]',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "full", maxDepth: 2 });
    expect(out).toBe(
      ["- main:", '  - heading "Title" [level=1]', "  - generic:", "    - ... [truncated]"].join(
        "\n",
      ),
    );
    // Untouched lines stay verbatim, refs included.
    expect(out).toContain('- heading "Title" [level=1]');
  });

  test("maxDepth 1 keeps only top-level nodes with markers", () => {
    const input = '- main:\n  - button "Save" [ref=e5]\n- contentinfo:';
    expect(compactSnapshot(input, { maxDepth: 1 })).toBe(
      ["- main:", "  - ... [truncated]", "- contentinfo:"].join("\n"),
    );
  });
});

describe("compact mode", () => {
  test("prunes empty structural wrappers", () => {
    const input = [
      "- generic:",
      "  - generic:",
      '- button "Save" [ref=e5]',
      "- group:",
      "  - generic:",
      '    - text "kept"',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "compact" });
    expect(out).toBe('- button "Save" [ref=e5]\n- text "kept"');
  });

  test("keeps a named empty section (the name is content)", () => {
    const input = '- section "Summary":\n- button "Save" [ref=e5]';
    expect(compactSnapshot(input, { mode: "compact" })).toBe(input);
  });

  test("collapses single-child unnamed structural chains", () => {
    const input = [
      "- generic:",
      "  - generic:",
      "    - generic:",
      '      - button "Save" [ref=e5]',
    ].join("\n");
    expect(compactSnapshot(input, { mode: "compact" })).toBe('- button "Save" [ref=e5]');
  });

  test("does not collapse a wrapper that carries markers or a name", () => {
    const input = [
      "- generic [expanded]:",
      '  - button "Save" [ref=e5]',
      '- generic "Named":',
      '  - button "Cancel" [ref=e6]',
    ].join("\n");
    expect(compactSnapshot(input, { mode: "compact" })).toBe(input);
  });

  test("preserves [cursor=pointer] custom controls and their refs verbatim", () => {
    const input = [
      "- generic:",
      '  - generic "Click target" [ref=e7] [cursor=pointer]',
      '    - text "inner label"',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "compact" });
    expect(out).toContain('- generic "Click target" [ref=e7] [cursor=pointer]');
  });

  test("preserves combobox/listbox option children", () => {
    const input = [
      '- combobox "Country" [ref=e3]:',
      '  - option "Germany"',
      '  - option "France" [selected]',
      '- listbox "Tags" [ref=e4]:',
      '  - option "a"',
      '  - option "b"',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "compact" });
    expect(out).toBe(input);
  });

  test("truncates long static text but keeps headings and short text", () => {
    const longText = "x".repeat(300);
    const input = [
      '- heading "A heading" [level=1]',
      `- text "${longText}"`,
      '- text "short"',
      '- button "Save" [ref=e5]',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "compact" });
    const lines = out.split("\n");
    expect(lines[0]).toBe('- heading "A heading" [level=1]');
    expect(lines[1]?.length).toBeLessThanOrEqual(200);
    expect(lines[1]).toContain("...");
    expect(lines[1]).toStartWith('- text "');
    expect(lines[2]).toBe('- text "short"');
    expect(lines[3]).toBe('- button "Save" [ref=e5]');
  });

  test("never truncates text inside alert/status subtrees", () => {
    const longText = "y".repeat(300);
    const input = ["- alert:", `  - text "${longText}"`].join("\n");
    expect(compactSnapshot(input, { mode: "compact" })).toBe(input);
  });

  test("never truncates a non-static-text role, even a long ref-carrying one", () => {
    const longName = "z".repeat(300);
    const input = `- button "${longName}" [ref=e9]`;
    expect(compactSnapshot(input, { mode: "compact" })).toBe(input);
  });

  test("truncates long ref-carrying static text but keeps the ref verbatim", () => {
    // Real captures mark every node with a ref - truncation must still fire
    // on live pages and re-emit the [ref=eN] marker byte-identically.
    const longText = "y".repeat(300);
    const input = `- text "${longText}" [ref=e11]`;
    const out = compactSnapshot(input, { mode: "compact" });
    expect(out.length).toBeLessThanOrEqual(200);
    expect(out).toContain("...");
    expect(out).toContain("[ref=e11]");
    expect(out).toStartWith('- text "');
  });

  test("collapses a single-child chain whose wrapper carries only a ref marker", () => {
    const input = ["- generic [ref=e1]:", '  - button "Save" [ref=e5]'].join("\n");
    expect(compactSnapshot(input, { mode: "compact" })).toBe('- button "Save" [ref=e5]');
  });

  test("does not collapse a wrapper carrying a state marker beside its ref", () => {
    const input = [
      "- generic [ref=e1] [expanded]:",
      '  - button "Save" [ref=e5]',
      "- generic [ref=e2] [cursor=pointer]:",
      '  - button "Cancel" [ref=e6]',
    ].join("\n");
    expect(compactSnapshot(input, { mode: "compact" })).toBe(input);
  });

  test("scopes to the topmost [modal] dialog only", () => {
    const input = [
      "- main:",
      '  - button "Page action" [ref=e1]',
      '- dialog "Cookie banner":',
      '  - button "Accept" [ref=e2]',
      '- dialog "Confirm" [modal]:',
      '  - text "Are you sure?"',
      '  - button "Yes" [ref=e3]',
      '  - button "No" [ref=e4]',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "compact" });
    expect(out).toBe(
      [
        '- dialog "Confirm" [modal]:',
        '  - text "Are you sure?"',
        '  - button "Yes" [ref=e3]',
        '  - button "No" [ref=e4]',
      ].join("\n"),
    );
    expect(out).not.toContain("Page action");
    expect(out).not.toContain("Cookie banner");
  });

  test("keeps a non-modal dialog in-tree without hiding the page", () => {
    const input = [
      "- main:",
      '  - button "Page action" [ref=e1]',
      '- dialog "Cookie banner":',
      '  - button "Accept" [ref=e2]',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "compact" });
    expect(out).toContain('- button "Page action" [ref=e1]');
    expect(out).toContain('- dialog "Cookie banner":');
    expect(out).toContain('- button "Accept" [ref=e2]');
  });

  test("preserves iframe subtrees carrying fNeN refs verbatim", () => {
    const input = [
      "- main:",
      '  - button "Page action" [ref=e1]',
      '- iframe "Turnstile":',
      "  - generic:",
      '    - checkbox "Verify you are human" [ref=f1e2]',
      '    - text "widget static text that stays"',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "compact" });
    expect(out).toContain('- iframe "Turnstile":');
    expect(out).toContain('    - checkbox "Verify you are human" [ref=f1e2]');
    expect(out).toContain('    - text "widget static text that stays"');
    expect(out).toContain('- button "Page action" [ref=e1]');
  });

  test("applies maxDepth after compaction with a truncation marker", () => {
    const input = [
      '- form "Login":',
      '  - generic "Section":',
      '    - textbox "User" [ref=e1]',
      '    - textbox "Password" [ref=e2]',
    ].join("\n");
    // The named generic survives compaction (names are content), so depth
    // pruning clips ITS children at maxDepth 2.
    const out = compactSnapshot(input, { mode: "compact", maxDepth: 2 });
    expect(out).toBe(
      ['- form "Login":', '  - generic "Section":', "    - ... [truncated]"].join("\n"),
    );
  });

  test("preserves [REDACTED] marker lines fail-safe", () => {
    const input = ['- textbox "Notes" [ref=e2]:', "  - [REDACTED]", "  - [REDACTED]"].join("\n");
    const out = compactSnapshot(input, { mode: "compact" });
    expect(out).toContain("- [REDACTED]");
  });

  test("preserves malformed lines verbatim (fail-safe, never echoed)", () => {
    const input = '- button "Unterminated [ref=e5]\n- text "ok"';
    const out = compactSnapshot(input, { mode: "compact" });
    expect(out).toContain('- button "Unterminated [ref=e5]');
    expect(out).toContain('- text "ok"');
  });
});

describe("interactive mode", () => {
  test("keeps interactive controls with refs verbatim and drops static text", () => {
    const input = [
      '- heading "Welcome" [level=1]',
      '- text "Some paragraph text that is dropped"',
      '- button "Save" [ref=e5]',
      '- link "Docs" [ref=e6]',
      '- img "decorative"',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "interactive" });
    expect(out).toBe(['- button "Save" [ref=e5]', '- link "Docs" [ref=e6]'].join("\n"));
  });

  test("keeps named row context to disambiguate duplicate controls", () => {
    const input = [
      '- table "Users":',
      '  - row "Alice":',
      '    - button "Delete" [ref=e10]',
      '  - row "Bob":',
      '    - button "Delete" [ref=e11]',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "interactive" });
    expect(out).toBe(
      [
        '- row "Alice":',
        '  - button "Delete" [ref=e10]',
        '- row "Bob":',
        '  - button "Delete" [ref=e11]',
      ].join("\n"),
    );
  });

  test("keeps named listitem and form context", () => {
    const input = [
      '- form "Login":',
      '  - textbox "User" [ref=e1]',
      '  - textbox "Password" [ref=e2]',
      '- list "Actions":',
      '  - listitem "Primary":',
      '    - button "Save" [ref=e3]',
      "  - listitem:",
      '    - button "Cancel" [ref=e4]',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "interactive" });
    expect(out).toBe(
      [
        '- form "Login":',
        '  - textbox "User" [ref=e1]',
        '  - textbox "Password" [ref=e2]',
        '- listitem "Primary":',
        '  - button "Save" [ref=e3]',
        '- button "Cancel" [ref=e4]',
      ].join("\n"),
    );
  });

  test("flattens unnamed structural wrappers, keeping actionable children", () => {
    const input = [
      "- generic:",
      "  - generic:",
      '    - button "Save" [ref=e5]',
      "- group:",
      '  - text "dropped"',
      '  - link "Keep" [ref=e6]',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "interactive" });
    expect(out).toBe(['- button "Save" [ref=e5]', '- link "Keep" [ref=e6]'].join("\n"));
  });

  test("preserves [cursor=pointer] custom controls", () => {
    const input = '- generic "Click target" [ref=e7] [cursor=pointer]';
    expect(compactSnapshot(input, { mode: "interactive" })).toBe(input);
  });

  test("preserves combobox options for value selection", () => {
    const input = [
      '- combobox "Country" [ref=e3]:',
      '  - option "Germany"',
      '  - option "France"',
      '- text "dropped static"',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "interactive" });
    expect(out).toBe(
      ['- combobox "Country" [ref=e3]:', '  - option "Germany"', '  - option "France"'].join("\n"),
    );
  });

  test("scopes to the topmost [modal] dialog only", () => {
    const input = [
      "- main:",
      '  - button "Page action" [ref=e1]',
      '- dialog "Confirm" [modal]:',
      '  - text "Are you sure?"',
      '  - button "Yes" [ref=e3]',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "interactive" });
    expect(out).toBe(['- dialog "Confirm" [modal]:', '  - button "Yes" [ref=e3]'].join("\n"));
  });

  test("modal scoping still preserves ref-carrying iframes outside the dialog (challenge safety)", () => {
    const input = [
      '- button "Page action" [ref=e1]',
      '- dialog "Confirm" [modal]:',
      '  - button "Yes" [ref=e2]',
      '- iframe "Turnstile":',
      '  - checkbox "Verify you are human" [ref=f1e2]',
      '  - text "widget text stays verbatim"',
    ].join("\n");
    for (const mode of ["compact", "interactive"] as const) {
      const out = compactSnapshot(input, { mode });
      // The modal subtree is kept; the page button outside it is scoped away.
      expect(out).toContain("[ref=e2]");
      expect(out).not.toContain("[ref=e1]");
      // Plan section 3.5: ref-carrying iframe subtrees are NEVER pruned,
      // even under modal scoping - the challenge widget stays addressable.
      expect(out).toContain("[ref=f1e2]");
      expect(out).toContain("widget text stays verbatim");
    }
  });

  test("keeps a non-modal dialog's controls without hiding the page", () => {
    const input = [
      "- main:",
      '  - button "Page action" [ref=e1]',
      '- dialog "Cookie banner":',
      '  - button "Accept" [ref=e2]',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "interactive" });
    expect(out).toContain('- button "Page action" [ref=e1]');
    expect(out).toContain('- button "Accept" [ref=e2]');
  });

  test("preserves iframe subtrees carrying fNeN refs verbatim", () => {
    const input = [
      '- iframe "Turnstile":',
      '  - checkbox "Verify you are human" [ref=f1e2]',
      '  - text "widget static text that stays"',
      '- button "Page action" [ref=e1]',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "interactive" });
    expect(out).toContain('  - checkbox "Verify you are human" [ref=f1e2]');
    expect(out).toContain('  - text "widget static text that stays"');
    expect(out).toContain('- button "Page action" [ref=e1]');
  });

  test("keeps [REDACTED] markers under kept controls, fail-safe", () => {
    const input = ['- textbox "Notes" [ref=e2]:', "  - [REDACTED]", '- text "dropped"'].join("\n");
    const out = compactSnapshot(input, { mode: "interactive" });
    expect(out).toBe(['- textbox "Notes" [ref=e2]:', "  - [REDACTED]"].join("\n"));
  });

  test("returns an empty string when the page has zero interactive elements", () => {
    const input = [
      '- heading "Static page" [level=1]',
      '- text "nothing to click here"',
      "- generic:",
      '  - text "more static"',
    ].join("\n");
    expect(compactSnapshot(input, { mode: "interactive" })).toBe("");
  });

  test("drops ref-carrying static nodes when every node carries a ref (real capture shape)", () => {
    // Real captures mark EVERY node with a ref - a bare [ref] must not make
    // a node actionable, or "interactive" would keep the whole page.
    const input = [
      "- generic [active] [ref=e1]:",
      '  - heading "POC login" [level=1] [ref=e2]',
      "  - generic [ref=e3]:",
      "    - textbox [ref=e4]",
      "    - textbox [ref=e5]",
      '    - button "Log in" [ref=e6]',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "interactive" });
    expect(out).toBe(
      ["- textbox [ref=e4]", "- textbox [ref=e5]", '- button "Log in" [ref=e6]'].join("\n"),
    );
    // "compact" preserves the ref-carrying structure and static content.
    expect(compactSnapshot(input, { mode: "compact" })).toBe(input);
  });

  test("returns empty when every ref-carrying node is non-interactive", () => {
    const input = [
      "- generic [ref=e1]:",
      '  - heading "Static" [level=1] [ref=e2]',
      '  - text "body copy" [ref=e3]',
    ].join("\n");
    expect(compactSnapshot(input, { mode: "interactive" })).toBe("");
  });

  test("returns an empty string for an empty snapshot in interactive mode", () => {
    expect(compactSnapshot("", { mode: "interactive" })).toBe("");
  });

  test("applies maxDepth with a truncation marker", () => {
    const input = [
      '- form "Login":',
      '  - row "Credentials":',
      '    - textbox "User" [ref=e1]',
      '    - textbox "Password" [ref=e2]',
    ].join("\n");
    const out = compactSnapshot(input, { mode: "interactive", maxDepth: 2 });
    expect(out).toBe(
      ['- form "Login":', '  - row "Credentials":', "    - ... [truncated]"].join("\n"),
    );
  });

  test("every kept ref appears verbatim in the output", () => {
    const input = [
      '- navigation "Main":',
      '  - link "Home" [ref=e1]',
      '  - link "About" [ref=f2e7]',
      "- main:",
      '  - button "Act" [ref=e3] [disabled]',
    ].join("\n");
    for (const mode of ["compact", "interactive"] as const) {
      const out = compactSnapshot(input, { mode });
      expect(out).toContain("[ref=e1]");
      expect(out).toContain("[ref=f2e7]");
      expect(out).toContain("[ref=e3]");
    }
  });
});

describe("fail-safe totality", () => {
  test("arbitrary malformed input never throws and never loses raw lines", () => {
    const weird = [
      "not a snapshot line at all",
      "-",
      "-  double space role",
      "- button",
      "  - indented under a non-node",
      '- textbox "a\\"b" [ref=e1]: value',
    ].join("\n");
    for (const mode of ["full", "compact", "interactive"] as const) {
      const out = compactSnapshot(weird, { mode });
      expect(typeof out).toBe("string");
    }
    // Raw lines are preserved verbatim in compact mode.
    const compactOut = compactSnapshot(weird, { mode: "compact" });
    expect(compactOut).toContain("not a snapshot line at all");
    expect(compactOut).toContain("-  double space role");
  });

  test("blank lines are dropped by any transform but kept in full passthrough", () => {
    const input = '- button "Save" [ref=e5]\n\n- text "after blank"';
    expect(compactSnapshot(input)).toBe(input);
    expect(compactSnapshot(input, { mode: "compact" })).toBe(
      '- button "Save" [ref=e5]\n- text "after blank"',
    );
  });
});

describe("budget-aware fitting (maxBytes, 0.9.15)", () => {
  // Multi-byte text is built from code points to keep the repository
  // Latin-script-only (AGENTS.md) while exercising the UTF-8 byte
  // measurement: a Cyrillic-range code point is 1 UTF-16 code unit but 2
  // UTF-8 bytes — the same slope the wire codec measures.
  const CYR = String.fromCodePoint(0x0410);

  const utf8 = (s: string): number => Buffer.byteLength(s, "utf8");
  const jsonBytes = (s: string): number => utf8(JSON.stringify(s));

  /**
   * A rutracker-like tracker page: 60 multi-byte rows, a 300-option
   * combobox and a ref-carrying Turnstile-like iframe at the very BOTTOM.
   * No [modal] dialog — modal scoping would hide the rows by design (that
   * scenario has its own fixture below).
   */
  function trackerFixture(): string {
    const lines: string[] = ['- heading "Tracker search" [level=1]'];
    lines.push("- main:");
    for (let i = 1; i <= 60; i++) {
      lines.push(`  - row "Topic ${i}":`);
      lines.push(`    - link "${CYR.repeat(40)} topic ${i}" [ref=e${10 + i}]`);
      lines.push(`    - text "${CYR.repeat(120)} seeds ${i}"`);
    }
    lines.push('  - combobox "Forum" [ref=e100]:');
    for (let i = 1; i <= 300; i++) {
      lines.push(`    - option "${CYR.repeat(10)} forum ${i}" [ref=e${200 + i}]`);
    }
    lines.push('- iframe "Turnstile widget":');
    lines.push("  - generic:");
    lines.push('    - checkbox "Verify you are human" [ref=f1e2]');
    return lines.join("\n");
  }

  /** A [modal] dialog holding a huge option list, plus outside content and
   *  a bottom challenge iframe (modal scoping keeps only the dialog and the
   *  ref-carrying iframe). */
  function modalFixture(): string {
    const lines: string[] = ['- heading "Account" [level=1]'];
    lines.push('- button "Open settings" [ref=e1]');
    lines.push('- dialog "Confirm deletion" [modal]:');
    lines.push('  - text "This action cannot be undone."');
    lines.push('  - listbox "Reason" [ref=e2]:');
    for (let i = 1; i <= 300; i++) {
      lines.push(`    - option "${CYR.repeat(10)} reason ${i}" [ref=e${300 + i}]`);
    }
    lines.push('  - button "Delete" [ref=e3]');
    lines.push('  - button "Cancel" [ref=e4]');
    lines.push('- iframe "Turnstile widget":');
    lines.push("  - generic:");
    lines.push('    - checkbox "Verify you are human" [ref=f1e2]');
    return lines.join("\n");
  }

  test("pass 1 is returned unchanged when it already fits the budget", () => {
    const input = trackerFixture();
    const plain = compactSnapshot(input, { mode: "compact" });
    const report = { compactBytes: 0, finalBytes: 0, omittedLines: 0, fitted: false };
    const out = compactSnapshot(input, {
      mode: "compact",
      maxBytes: jsonBytes(plain),
      report,
    });
    expect(out).toBe(plain);
    expect(report.fitted).toBe(false);
    expect(report.omittedLines).toBe(0);
    expect(report.compactBytes).toBe(jsonBytes(plain));
    expect(report.finalBytes).toBe(jsonBytes(plain));
  });

  test("pass 2 collapses the 300-option list and tightens text, keeping refs and the bottom iframe", () => {
    const input = trackerFixture();
    const plain = compactSnapshot(input, { mode: "compact" });
    const pass1Bytes = jsonBytes(plain);
    // One byte under the pass-1 size forces the fitting ladder; the pass-2
    // output (options collapsed 300 -> 20, static text 200 -> 80 chars) is
    // far smaller, so it fits without line truncation.
    const budget = pass1Bytes - 1;
    const report = { compactBytes: 0, finalBytes: 0, omittedLines: 0, fitted: false };
    const out = compactSnapshot(input, { mode: "compact", maxBytes: budget, report });
    expect(jsonBytes(out)).toBeLessThanOrEqual(budget);
    expect(report.fitted).toBe(true);
    expect(report.compactBytes).toBe(pass1Bytes);
    expect(report.omittedLines).toBe(0);
    // Pass 2 ran: the option list collapsed with an explicit marker...
    expect(out).toContain("[280 options omitted to fit budget]");
    // ...and no pass-3 footer marker was needed.
    expect(out).not.toContain("[truncated:");
    // Refs are preserved: the combobox, the first kept options, the row
    // links, and the bottom Turnstile iframe all survive.
    expect(out).toContain('- combobox "Forum" [ref=e100]:');
    expect(out).toContain("[ref=e201]");
    expect(out).not.toContain("[ref=e221]");
    expect(out).toContain("[ref=e11]");
    expect(out).toContain("[ref=f1e2]");
    expect(out).toContain('checkbox "Verify you are human"');
    // Static text tightened to the 80-char pass-2 limit: every static-text
    // line is now short, where the pass-1 output had ~145-char lines.
    const textLines = out.split("\n").filter((l) => l.includes("- text "));
    expect(textLines.length).toBeGreaterThan(0);
    for (const line of textLines) expect(line.length).toBeLessThanOrEqual(100);
    const plainTextLines = plain.split("\n").filter((l) => l.includes("- text "));
    expect(Math.max(...plainTextLines.map((l) => l.length))).toBeGreaterThan(100);
  });

  test("pass 3 truncates top-down with a footer marker and still keeps the bottom iframe", () => {
    const input = trackerFixture();
    const budget = 4000;
    const report = { compactBytes: 0, finalBytes: 0, omittedLines: 0, fitted: false };
    const out = compactSnapshot(input, { mode: "compact", maxBytes: budget, report });
    expect(jsonBytes(out)).toBeLessThanOrEqual(budget);
    expect(report.fitted).toBe(true);
    expect(report.omittedLines).toBeGreaterThan(0);
    expect(report.finalBytes).toBe(jsonBytes(out));
    // The footer marker names the omitted line count and carries the 0.9.16
    // actionable hint.
    const marker = out.split("\n").find((l) => l.includes("lines omitted to fit budget"));
    expect(marker).toMatch(
      /^- \.\.\. \[truncated: \d+ lines omitted to fit budget; use browser_snapshot\(mode="interactive"\) or maxDepth to narrow\]$/,
    );
    expect(report.omittedLines).toBe(Number(/truncated: (\d+) lines/.exec(marker ?? "")?.[1]));
    // The ref-carrying iframe at the very bottom survives the truncation.
    expect(out).toContain("[ref=f1e2]");
    expect(out).toContain('checkbox "Verify you are human"');
    // No ref token is ever cut in half: every "[ref=" opens a well-formed
    // token that closes on the same line.
    for (const line of out.split("\n")) {
      const opens = line.split("[ref=").length - 1;
      const wellFormed = (line.match(/\[ref=(?:f\d+)?e\d+\]/g) ?? []).length;
      expect(wellFormed).toBe(opens);
    }
  });

  test("the 0.9.16 footer hint is reserved inside the byte budget (exact marker, exact accounting)", () => {
    // Ten short static-text lines: pass 2 has nothing to tighten (no long
    // text, no option lists), so a budget one byte under the pass-1 size
    // reaches pass 3 directly and the longer 0.9.16 marker (with its
    // actionable hint) must still fit the budget it was reserved for.
    const lines: string[] = [];
    for (let i = 1; i <= 10; i++) lines.push(`- text "row ${i}"`);
    const input = lines.join("\n");
    const pass1Bytes = jsonBytes(compactSnapshot(input, { mode: "compact" }));
    const budget = pass1Bytes - 1;
    const report = { compactBytes: 0, finalBytes: 0, omittedLines: 0, fitted: false };
    const out = compactSnapshot(input, { mode: "compact", maxBytes: budget, report });
    expect(jsonBytes(out)).toBeLessThanOrEqual(budget);
    expect(report.fitted).toBe(true);
    expect(report.omittedLines).toBeGreaterThan(0);
    expect(report.finalBytes).toBe(jsonBytes(out));
    // The exact 0.9.16 marker, with the omitted count matching the report.
    const outLines = out.split("\n");
    expect(outLines[outLines.length - 1]).toBe(
      `- ... [truncated: ${report.omittedLines} lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]`,
    );
    // Exact accounting: kept content lines + omitted lines = the input lines.
    expect(outLines.length - 1 + report.omittedLines).toBe(10);
  });

  test("the [modal] dialog and its refs survive budget fitting", () => {
    const input = modalFixture();
    const plain = compactSnapshot(input, { mode: "compact" });
    const budget = jsonBytes(plain) - 1;
    const out = compactSnapshot(input, { mode: "compact", maxBytes: budget });
    expect(jsonBytes(out)).toBeLessThanOrEqual(budget);
    // Modal scoping still applies (outside content hidden by design)...
    expect(out).not.toContain("[ref=e1]");
    // ...the dialog, its buttons and the collapsed option list survive...
    expect(out).toContain('- dialog "Confirm deletion" [modal]:');
    expect(out).toContain("[ref=e3]");
    expect(out).toContain("[ref=e4]");
    expect(out).toContain("[280 options omitted to fit budget]");
    // ...and the outside ref-carrying iframe is still emitted verbatim.
    expect(out).toContain("[ref=f1e2]");
  });

  test("full mode ignores maxBytes and stays verbatim (the caller stays strict)", () => {
    const input = trackerFixture();
    const out = compactSnapshot(input, { mode: "full", maxBytes: 100 });
    expect(out).toBe(input);
  });

  test("the budget is measured in UTF-8 BYTES of JSON.stringify, not code units", () => {
    // 100 short static-text lines of 40 two-byte code points each: the JSON
    // is ~5100 UTF-16 code units but ~9200 UTF-8 bytes. Each line is under
    // the 80-char pass-2 limit, so pass 2 cannot shrink them — a budget
    // between the two measures must reach pass 3 and truncate. A code-unit
    // measure would have passed the whole input through.
    const lines: string[] = [];
    for (let i = 1; i <= 100; i++) lines.push(`- text "${CYR.repeat(40)} row ${i}"`);
    const input = lines.join("\n");
    const budget = 7000;
    expect(jsonBytes(input)).toBeGreaterThan(budget);
    expect(JSON.stringify(input).length).toBeLessThan(budget);
    const out = compactSnapshot(input, { mode: "compact", maxBytes: budget });
    expect(jsonBytes(out)).toBeLessThanOrEqual(budget);
    expect(out).toContain("lines omitted to fit budget");
  });

  test("interactive mode fits to the budget too", () => {
    const input = trackerFixture();
    const plain = compactSnapshot(input, { mode: "interactive" });
    const budget = jsonBytes(plain) - 1;
    const report = { compactBytes: 0, finalBytes: 0, omittedLines: 0, fitted: false };
    const out = compactSnapshot(input, { mode: "interactive", maxBytes: budget, report });
    expect(jsonBytes(out)).toBeLessThanOrEqual(budget);
    expect(report.fitted).toBe(true);
    // Interactive keeps actionable nodes; the option list collapsed.
    expect(out).toContain("[280 options omitted to fit budget]");
    expect(out).toContain("[ref=f1e2]");
  });

  test("a budget too small for anything still fails safe (marker only, caller refuses)", () => {
    const input = trackerFixture();
    const out = compactSnapshot(input, { mode: "compact", maxBytes: 10 });
    // No crash, no hang: the output is the marker (or protected lines plus
    // the marker) and the caller's hard byte guard refuses it.
    expect(typeof out).toBe("string");
    expect(out.length).toBeGreaterThan(0);
  });
});
