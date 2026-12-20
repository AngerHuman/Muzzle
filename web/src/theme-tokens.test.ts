import { describe, expect, test } from "bun:test";
import { loadStylesheet } from "../test/styles";
import { THEME_COLORS } from "./hooks/useTheme";

/**
 * Static contract for the theme system in styles/ + index.css / index.html:
 *
 * 1. No raw color literals (hex, rgb()/hsl()/oklch() functions, named colors)
 *    in component rules outside the token blocks (:root,
 *    :root[data-theme="light"], @media print) — reported with real file line
 *    numbers. Every component rule must consume Tier 1/Tier 2 tokens.
 * 2. No per-component theme overrides (`[data-theme="light"] .foo`) and no
 *    `filter: invert()` hacks — one set of component rules for both themes.
 * 3. Tier 2 tokens are derived with color-mix() from Tier 1 base tokens, so
 *    they re-resolve when the palette swaps; the light palette never
 *    redefines them.
 * 4. Foreground `color:` declarations never use base status hues — only the
 *    matching `--*-text` tokens (base hues are for dots/fills/borders).
 * 5. WCAG contrast holds in BOTH palettes for the critical token pairs, for
 *    the rendered focus-ring composite over panel and canvas, for status text
 *    composited over its soft background, and for text on the selected row.
 * 6. The print block wins in both themes (specificity-matched selector) and
 *    forces light surfaces.
 * 7. index.html carries the flash-free boot script early in <head>; the script
 *    is executed against stubbed window/document/localStorage to verify its
 *    resolution matrix and its parity with useTheme's THEME_COLORS and the
 *    CSS --bg tokens.
 */

const { css, locate } = await loadStylesheet();
const html = await Bun.file(new URL("./index.html", import.meta.url)).text();

/** Returns the brace-matched block that starts at `marker` (a selector line). */
function blockStartingAt(marker: string): string {
  const start = css.indexOf(marker);
  expect(start, `block marker ${marker}`).toBeGreaterThanOrEqual(0);
  const open = css.indexOf("{", start);
  let depth = 0;
  for (let i = open; i < css.length; i++) {
    if (css[i] === "{") depth += 1;
    else if (css[i] === "}") {
      depth -= 1;
      if (depth === 0) return css.slice(start, i + 1);
    }
  }
  throw new Error(`unclosed block: ${marker}`);
}

const darkBlock = blockStartingAt(":root {");
const lightBlock = blockStartingAt(':root[data-theme="light"] {');
const printBlock = blockStartingAt("@media print {");

/** The stylesheet with the three token blocks and all comments removed. */
const componentCss = css
  .replace(darkBlock, "")
  .replace(lightBlock, "")
  .replace(printBlock, "")
  .replace(/\/\*[\s\S]*?\*\//g, "");

/* --- Raw-color scanner (real file line numbers) ----------------------------- */

const BLOCK_OPENERS = [/^:root \{/, /^:root\[data-theme="light"\] \{/, /^@media print \{/];

/** Comments blanked out (newlines preserved) so line numbers stay real. */
const cssNoComments = css.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));

const COLOR_FUNCTION = /\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\(/i;
const HEX_COLOR = /#[0-9a-fA-F]{3,8}\b/;
const NAMED_COLOR =
  /(?<![\w-])(black|white|red|green|blue|yellow|orange|purple|pink|brown|gr[ae]y|cyan|magenta|lime|navy|teal|olive|maroon|silver|aqua|fuchsia)(?![\w-])/i;

interface Offender {
  line: number;
  source: string;
  text: string;
  kind: string;
}

/** Scans component rules (outside token blocks) for raw color literals. */
function scanRawColors(): Offender[] {
  const offenders: Offender[] = [];
  let depth = 0;
  let inBlock = false;
  const lines = cssNoComments.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    if (!inBlock && BLOCK_OPENERS.some((opener) => opener.test(line))) {
      inBlock = true;
      depth = (line.match(/\{/g) ?? []).length - (line.match(/\}/g) ?? []).length;
      continue;
    }
    if (inBlock) {
      depth += (line.match(/\{/g) ?? []).length - (line.match(/\}/g) ?? []).length;
      if (depth <= 0) inBlock = false;
      continue;
    }
    // var(...) references are token consumption, not raw literals.
    const scanned = line.replace(/var\([^)]*\)/g, "");
    const kind = HEX_COLOR.test(scanned)
      ? "hex"
      : COLOR_FUNCTION.test(scanned)
        ? "color-function"
        : NAMED_COLOR.test(scanned)
          ? "named-color"
          : null;
    if (kind) offenders.push({ line: i + 1, source: locate(i + 1), text: line.trim(), kind });
  }
  return offenders;
}

describe("CSS token contract", () => {
  test("no raw color literals in component rules (real line numbers)", () => {
    const offenders = scanRawColors();
    expect(
      offenders,
      `raw color literals outside token blocks:\n${offenders
        .map((o) => `${o.source} [${o.kind}] ${o.text}`)
        .join("\n")}`,
    ).toEqual([]);
  });

  test("no per-component theme overrides and no invert hacks", () => {
    expect(componentCss).not.toContain("[data-theme=");
    expect(componentCss).not.toContain("filter: invert");
    expect(componentCss).not.toContain('-theme="light"] .');
  });

  test("foreground colors never use base status hues", () => {
    const offenders: string[] = [];
    for (const [index, line] of componentCss.split("\n").entries()) {
      if (/(?<![-\w])color:\s*var\(--(green|warn|danger|blue|violet)\)/.test(line)) {
        offenders.push(`${index + 1}: ${line.trim()}`);
      }
    }
    expect(
      offenders,
      `foreground color: must use --*-text tokens:\n${offenders.join("\n")}`,
    ).toEqual([]);
  });

  test("both palettes declare their color-scheme", () => {
    expect(darkBlock).toContain("color-scheme: dark");
    expect(lightBlock).toContain("color-scheme: light");
  });

  test("--surface-tint is a real panel base in both palettes", () => {
    // Dark keeps a transparent base (pixel-identical to the historical
    // gradient-over-canvas look); light paints white so panels render white
    // on the near-white canvas instead of darkening below it.
    expect(darkBlock).toMatch(/--surface-tint:\s*transparent/);
    expect(lightBlock).toMatch(/--surface-tint:\s*#ffffff\b/);
    expect(blockStartingAt(".panel {")).toContain(
      "background: var(--panel-sheen) var(--surface-tint)",
    );
    expect(blockStartingAt(".stat-card {")).toContain(
      "background: var(--card-sheen) var(--surface-tint)",
    );
    // The dark sheen keeps the historical gradients, token-driven.
    expect(darkBlock).toContain(
      "--panel-sheen: linear-gradient(180deg, var(--ghost), var(--hairline))",
    );
    expect(darkBlock).toContain(
      "--card-sheen: linear-gradient(180deg, var(--wash), var(--hairline))",
    );
  });

  test("focus indicators never use fill/border accent tokens", () => {
    // Every rule whose selector contains :focus must route its outline /
    // border-color / box-shadow through the focus tokens (--focus-ring,
    // --accent-ring, --focus-glow) or neutral tokens — never the fill accent
    // or accent borders, which are ~1.3-1.5:1 on light surfaces.
    const FORBIDDEN =
      /var\(--accent(?:\)|-(?:bright|deep|border|border-strong|border-faint|strong|mid|soft|glow|faint)\))/;
    const offenders: string[] = [];
    for (const match of componentCss.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
      const selector = match[1] ?? "";
      const body = match[2] ?? "";
      if (!/:focus/.test(selector)) continue;
      for (const decl of body.split(";")) {
        const property = decl.split(":")[0]?.trim() ?? "";
        if (!/^(outline|outline-color|border|border-color|box-shadow)$/.test(property)) continue;
        if (FORBIDDEN.test(decl)) offenders.push(`${selector.trim()} { ${decl.trim()} }`);
      }
    }
    expect(
      offenders,
      `focus indicators must use --focus-ring/--accent-ring:\n${offenders.join("\n")}`,
    ).toEqual([]);
  });

  test(":focus-visible outlines all use the unified focus ring", () => {
    const offenders: string[] = [];
    for (const match of componentCss.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
      const selector = match[1] ?? "";
      const body = match[2] ?? "";
      if (!/:focus-visible/.test(selector)) continue;
      const outline = body.match(/outline:\s*([^;]+);/);
      if (outline && !/var\(--focus-ring\)|var\(--accent-ring\)/.test(outline[1] ?? "")) {
        offenders.push(`${selector.trim()} { outline: ${outline[1]} }`);
      }
    }
    expect(offenders, `non-token focus outlines:\n${offenders.join("\n")}`).toEqual([]);
  });

  test("editable controls show a strong focus border", () => {
    for (const selector of [
      ".input:focus {",
      ".select:focus {",
      ".search:focus-within {",
      ".logs-search:focus-within {",
    ]) {
      expect(blockStartingAt(selector), selector).toContain("border-color: var(--accent-ring)");
    }
    // And their resting boundary is the semantic control-border token.
    for (const selector of [".input {", ".select {", ".search {", ".logs-search {"]) {
      expect(blockStartingAt(selector), selector).toContain("var(--control-border)");
    }
  });

  test("Tier 2 tokens derive from Tier 1 with color-mix, computed once", () => {
    const mixes = darkBlock.match(/color-mix\(in oklch, var\(--[a-z-]+\) [0-9.]+%, transparent\)/g);
    expect(mixes?.length ?? 0).toBeGreaterThanOrEqual(40);
    // The light palette only swaps Tier 1 base values; derived tokens
    // re-resolve from the swapped bases automatically. The documented
    // exceptions are theme-scoped derived values whose mix percentage itself
    // is theme data: scrollbar thumbs (invisible at the dark default on
    // white), row hover (2% ink is ~1.04:1 on white) and text selection.
    const lightMixes = [...lightBlock.matchAll(/--([a-z-]+):\s*color-mix/g)].map((m) => m[1]);
    expect(lightMixes.sort()).toEqual([
      "row-hover",
      "scrollbar-thumb",
      "scrollbar-thumb-hover",
      "selection-bg",
    ]);
  });

  test("the selected log row uses a derived accent wash plus a strong ring", () => {
    for (const token of ["--row-selected", "--row-selected-hover"]) {
      expect(darkBlock).toContain(`${token}: color-mix(in oklch, var(--accent-text)`);
      expect(lightBlock).not.toContain(token);
    }
    const selected = blockStartingAt(".data-table tbody tr.log-row--selected {");
    expect(selected).toContain("background: var(--row-selected)");
    // Strong indicator: an inset 2px ring in the opaque accent-text hue, drawn
    // as a tr box-shadow so the first cell's family/error rail paints on top.
    expect(selected).toContain("box-shadow: inset 0 0 0 2px var(--accent-text)");
    expect(selected).not.toContain("var(--accent-border)");
    const hover = blockStartingAt(".data-table tbody tr.log-row--selected:hover {");
    expect(hover).toContain("background: var(--row-selected-hover)");
    // The hover mix must be stronger than the resting mix so hovering never
    // erases the selection.
    const pct = (token: string) =>
      Number(
        darkBlock.match(
          new RegExp(`${token}: color-mix\\(in oklch, var\\(--accent-text\\) ([0-9.]+)%`),
        )?.[1],
      );
    expect(pct("--row-selected-hover")).toBeGreaterThan(pct("--row-selected"));
  });

  test("the selected-row ring clears 3:1 against the panel in both palettes", () => {
    for (const [themeName, block] of PALETTES) {
      const tokens = parseHexTokens(block);
      const ring = tokens["accent-text"];
      const panel = tokens.panel;
      if (!ring || !panel) throw new Error(`missing tokens in ${themeName}`);
      const ratio = contrast(ring, panel);
      expect(
        ratio,
        `${themeName} selected ring ${ring} on panel ${panel} = ${ratio.toFixed(2)}:1`,
      ).toBeGreaterThanOrEqual(3);
    }
  });

  test("the print block wins in both themes and forces light surfaces", () => {
    // Specificity-matched selector: plain :root loses to
    // :root[data-theme="light"], so the print block must list both.
    expect(printBlock).toMatch(/:root,\s*:root\[data-theme="light"\]\s*\{/);
    expect(printBlock).toContain("color-scheme: light");
    expect(printBlock).toContain("--bg: #ffffff");
    expect(printBlock).toContain("--text: #000000");
    // Print-dark must equal print-light: every base hue is forced to its
    // light value and the panel base/sheen tokens are neutralized.
    for (const token of [
      "--accent: #bef24b",
      "--accent-deep: #6a9a1e",
      "--accent-ring: #2b4a05",
      "--green: #0f8a5f",
      "--danger: #dc2626",
      "--warn: #b45309",
      "--blue: #2563eb",
      "--violet: #6d28d9",
      "--control-border: #7d8694",
      "--surface-tint: #ffffff",
      "--panel-sheen: none",
      "--card-sheen: none",
    ]) {
      expect(printBlock).toContain(token);
    }
    // Even a never-mounted boot script's inline styles cannot darken print.
    expect(printBlock).toContain("background: #ffffff !important");
    expect(printBlock).toContain("color-scheme: light !important");
    // Interactive chrome stays out of printouts, log content stays in.
    for (const selector of [
      ".sidebar",
      ".topbar",
      ".logs-head__actions",
      ".logs-toolbar",
      ".logs-paused-banner",
      ".log-row__inspect",
      ".log-exclave__filter",
    ]) {
      expect(printBlock).toContain(selector);
    }
    // The whole ledger prints: scroll containers and sticky headers released.
    expect(printBlock).toContain("max-height: none");
    expect(printBlock).toContain("overflow: visible");
    expect(printBlock).toContain("position: static");
    expect(printBlock).toContain("break-inside: avoid");
  });
});

/* --- WCAG contrast --------------------------------------------------------- */

function parseHexTokens(block: string): Record<string, string> {
  const tokens: Record<string, string> = {};
  for (const match of block.matchAll(/--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\b/g)) {
    const name = match[1];
    const hex = match[2];
    if (name && hex) tokens[name] = hex;
  }
  return tokens;
}

function channelLength(value: number): number {
  const c = value / 255;
  return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
}

function luminance(hex: string): number {
  const value = Number.parseInt(hex.slice(1), 16);
  const r = channelLength((value >> 16) & 0xff);
  const g = channelLength((value >> 8) & 0xff);
  const b = channelLength(value & 0xff);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string): number {
  const first = luminance(a);
  const second = luminance(b);
  const [hi, lo] = first >= second ? [first, second] : [second, first];
  return (hi + 0.05) / (lo + 0.05);
}

/** sRGB alpha compositing of `fg` at `pct`% over `bg` (what a color-mix with
 *  transparent produces when painted over a surface). */
function blend(fgHex: string, bgHex: string, pct: number): string {
  const channel = (hex: string, shift: number) =>
    (Number.parseInt(hex.slice(1), 16) >> shift) & 0xff;
  const p = pct / 100;
  const mix = (shift: number) =>
    Math.round(channel(fgHex, shift) * p + channel(bgHex, shift) * (1 - p));
  const toHex = (n: number) => n.toString(16).padStart(2, "0");
  return `#${toHex(mix(16))}${toHex(mix(8))}${toHex(mix(0))}`;
}

/** Parses `--token: color-mix(in oklch, var(--base) N%, transparent)`. */
function mixSpec(token: string): { base: string; pct: number } {
  const match = darkBlock.match(
    new RegExp(
      `${token}:\\s*color-mix\\(in oklch, var\\(--([a-z-]+)\\) ([0-9.]+)%, transparent\\)`,
    ),
  );
  const base = match?.[1];
  const pct = match?.[2];
  if (!base || !pct) throw new Error(`mix spec not found for ${token}`);
  return { base, pct: Number(pct) };
}

/** [foreground token, background token, minimum ratio, what it guards] */
const CRITICAL_PAIRS: Array<[string, string, number, string]> = [
  ["text", "bg", 7, "primary text on canvas (AAA)"],
  ["text", "panel", 7, "primary text on panel (AAA)"],
  ["text-soft", "panel", 7, "secondary text (AAA)"],
  ["muted", "panel", 4.5, "muted metadata (AA)"],
  ["faint", "panel", 4.5, "faint hints (AA — small text)"],
  ["code-text", "panel", 7, "code text (AAA)"],
  ["accent-text", "panel", 7, "accent text on panel (AAA)"],
  ["accent-ink", "accent", 7, "text on accent fill (AAA)"],
  ["accent-ink", "accent-deep", 4.5, "avatar text on the accent-deep gradient end (AA)"],
  ["green-text", "panel", 4.5, "success text (AA)"],
  ["danger-text", "panel", 4.5, "danger text (AA)"],
  ["danger-text-strong", "panel", 4.5, "strong danger text (AA)"],
  ["warn-text", "panel", 4.5, "warning text (AA)"],
  ["blue-text", "panel", 4.5, "info text (AA)"],
  ["violet-text", "panel", 4.5, "violet text (AA)"],
  ["accent-ring", "panel", 3, "focus ring hue, opaque (AA UI)"],
];

const PALETTES = [
  ["dark", darkBlock],
  ["light", lightBlock],
] as const;

for (const [themeName, block] of PALETTES) {
  describe(`WCAG contrast — ${themeName} palette`, () => {
    const tokens = parseHexTokens(block);

    test("all critical tokens are defined as hex values", () => {
      for (const [fg, bg] of CRITICAL_PAIRS) {
        expect(tokens[fg], `${themeName} --${fg}`).toBeDefined();
        expect(tokens[bg], `${themeName} --${bg}`).toBeDefined();
      }
    });

    for (const [fg, bg, min, label] of CRITICAL_PAIRS) {
      test(`${label}: --${fg} on --${bg} >= ${min}:1`, () => {
        const fgHex = tokens[fg];
        const bgHex = tokens[bg];
        if (!fgHex || !bgHex) throw new Error(`missing token --${fg} or --${bg} in ${themeName}`);
        const ratio = contrast(fgHex, bgHex);
        expect(
          ratio,
          `${themeName} --${fg} (${fgHex}) on --${bg} (${bgHex}) = ${ratio.toFixed(2)}:1, need ${min}:1`,
        ).toBeGreaterThanOrEqual(min);
      });
    }

    test("the rendered focus-ring composite clears 3:1 over panel AND canvas", () => {
      const ring = tokens["accent-ring"];
      const panel = tokens.panel;
      const bg = tokens.bg;
      if (!ring || !panel || !bg) throw new Error("missing tokens");
      const { pct } = mixSpec("--focus-ring");
      for (const [surfaceName, surface] of [
        ["panel", panel],
        ["bg", bg],
      ] as const) {
        const composite = blend(ring, surface, pct);
        expect(
          contrast(composite, surface),
          `${themeName} focus ring ${ring} at ${pct}% over ${surfaceName} (${surface}) composites to ${composite}`,
        ).toBeGreaterThanOrEqual(3);
      }
    });

    test("status text clears 4.5:1 on its composited soft background", () => {
      const families: Array<[string, string]> = [
        ["green-text", "--green-soft"],
        ["danger-text", "--danger-soft"],
        ["warn-text", "--warn-soft"],
        ["blue-text", "--blue-soft"],
        ["violet-text", "--violet-soft"],
        ["accent-text", "--accent-soft"],
      ];
      const panel = tokens.panel;
      if (!panel) throw new Error("missing --panel");
      for (const [textToken, softToken] of families) {
        const textHex = tokens[textToken];
        if (!textHex) throw new Error(`missing --${textToken}`);
        const { base, pct } = mixSpec(softToken);
        const hueHex = tokens[base];
        if (!hueHex) throw new Error(`missing --${base}`);
        const softBg = blend(hueHex, panel, pct);
        expect(
          contrast(textHex, softBg),
          `${themeName} --${textToken} (${textHex}) on ${softToken} over panel (${softBg})`,
        ).toBeGreaterThanOrEqual(4.5);
      }
    });

    test("faint text clears 4.5:1 on every small-text surface (incl. mode-state--off)", () => {
      const faint = tokens.faint;
      const ink = tokens.ink;
      const panel = tokens.panel;
      const bg = tokens.bg;
      const inset = tokens["panel-inset"];
      if (!faint || !ink || !panel || !bg || !inset) throw new Error("missing tokens");
      const { pct: ghostPct } = mixSpec("--ghost");
      const surfaces: Array<[string, string]> = [
        ["panel", panel],
        ["canvas", bg],
        ["panel-inset", inset],
        ["ghost over panel (mode-state--off)", blend(ink, panel, ghostPct)],
        ["ghost over canvas", blend(ink, bg, ghostPct)],
        ["ghost over inset", blend(ink, inset, ghostPct)],
      ];
      for (const [name, surface] of surfaces) {
        const ratio = contrast(faint, surface);
        expect(
          ratio,
          `${themeName} --faint (${faint}) on ${name} (${surface}) = ${ratio.toFixed(2)}:1`,
        ).toBeGreaterThanOrEqual(4.5);
      }
    });

    test("the opaque focus hue (--accent-ring) clears 3:1 on control surfaces", () => {
      const ring = tokens["accent-ring"];
      const panel = tokens.panel;
      const bg = tokens.bg;
      const inset = tokens["panel-inset"];
      if (!ring || !panel || !bg || !inset) throw new Error("missing tokens");
      for (const [name, surface] of [
        ["panel", panel],
        ["canvas", bg],
        ["panel-inset", inset],
      ] as const) {
        const ratio = contrast(ring, surface);
        expect(
          ratio,
          `${themeName} --accent-ring (${ring}) on ${name} (${surface}) = ${ratio.toFixed(2)}:1`,
        ).toBeGreaterThanOrEqual(3);
      }
    });
  });
}

test("light muted and faint keep a clear hierarchy step, both >= AA", () => {
  const tokens = parseHexTokens(lightBlock);
  const muted = tokens.muted;
  const faint = tokens.faint;
  const panel = tokens.panel;
  if (!muted || !faint || !panel) throw new Error("missing light tokens");
  expect(contrast(muted, panel)).toBeGreaterThanOrEqual(4.5);
  expect(contrast(faint, panel)).toBeGreaterThanOrEqual(4.5);
  // Muted sits above faint in the hierarchy: darker ink, higher contrast,
  // with a visible step between the two.
  expect(luminance(muted)).toBeLessThan(luminance(faint));
  expect(contrast(muted, panel) - contrast(faint, panel)).toBeGreaterThanOrEqual(1);
});

test("disabled buttons keep readable label contrast in both palettes", () => {
  // .button:disabled paints --muted on the --ghost-active wash (7% ink)
  // instead of fading the whole element with opacity.
  const disabled = blockStartingAt(".button:disabled {");
  expect(disabled).toContain("color: var(--muted)");
  expect(disabled).toContain("background: var(--ghost-active)");
  expect(disabled).not.toMatch(/^\s*opacity\s*:/m);
  for (const [themeName, block] of PALETTES) {
    const tokens = parseHexTokens(block);
    const muted = tokens.muted;
    const ink = tokens.ink;
    const panel = tokens.panel;
    if (!muted || !ink || !panel) throw new Error(`missing ${themeName} tokens`);
    const fill = blend(ink, panel, 7);
    const ratio = contrast(muted, fill);
    expect(
      ratio,
      `${themeName} disabled label ${muted} on wash ${fill} = ${ratio.toFixed(2)}:1`,
    ).toBeGreaterThanOrEqual(4.5);
  }
});

/* --- Control boundaries & scrollbars (WCAG 1.4.11) -------------------------- */

/** Resolves --control-border for a palette: a hex (light) or an ink mix (dark). */
function controlBorder(block: string, tokens: Record<string, string>, surface: string): string {
  const hex = block.match(/--control-border:\s*(#[0-9a-fA-F]{6})/)?.[1];
  if (hex) return hex;
  const mix = block.match(
    /--control-border:\s*color-mix\(in oklch, var\(--([a-z-]+)\) ([0-9.]+)%, transparent\)/,
  );
  const base = mix?.[1];
  const pct = mix?.[2];
  const baseHex = base ? tokens[base] : undefined;
  if (!baseHex || !pct) throw new Error("unresolvable --control-border");
  return blend(baseHex, surface, Number(pct));
}

for (const [themeName, block] of PALETTES) {
  test(`${themeName} control borders clear 3:1 on every control surface`, () => {
    const tokens = parseHexTokens(block);
    const ink = tokens.ink;
    const panel = tokens.panel;
    const bg = tokens.bg;
    const inset = tokens["panel-inset"];
    if (!ink || !panel || !bg || !inset) throw new Error(`missing ${themeName} tokens`);
    const surfaces: Array<[string, string]> = [
      ["panel", panel],
      ["canvas", bg],
      ["panel-inset (select fill)", inset],
      ["ghost-raised input fill", blend(ink, panel, 2.5)],
    ];
    for (const [name, surface] of surfaces) {
      const border = controlBorder(block, tokens, surface);
      const ratio = contrast(border, surface);
      expect(
        ratio,
        `${themeName} --control-border (${border}) on ${name} (${surface}) = ${ratio.toFixed(2)}:1`,
      ).toBeGreaterThanOrEqual(3);
    }
  });
}

test("scrollbar thumbs clear 3:1 on light surfaces; dark keeps Tier 2 defaults", () => {
  expect(darkBlock).toMatch(
    /--scrollbar-thumb:\s*color-mix\(in oklch, var\(--ink\) 10%, transparent\)/,
  );
  expect(lightBlock).toMatch(
    /--scrollbar-thumb:\s*color-mix\(in oklch, var\(--ink\) 50%, transparent\)/,
  );
  expect(lightBlock).toMatch(
    /--scrollbar-thumb-hover:\s*color-mix\(in oklch, var\(--ink\) 70%, transparent\)/,
  );
  const tokens = parseHexTokens(lightBlock);
  const ink = tokens.ink;
  const panel = tokens.panel;
  if (!ink || !panel) throw new Error("missing light tokens");
  const thumb = blend(ink, panel, 50);
  expect(
    contrast(thumb, panel),
    `light scrollbar thumb ${thumb} on panel ${panel}`,
  ).toBeGreaterThanOrEqual(3);
});

test("light row hover is clearly distinct from the panel; dark keeps the 2% ghost", () => {
  expect(darkBlock).toMatch(/--row-hover:\s*color-mix\(in oklch, var\(--ink\) 2%, transparent\)/);
  expect(lightBlock).toMatch(/--row-hover:\s*color-mix\(in oklch, var\(--ink\) 6%, transparent\)/);
  const tokens = parseHexTokens(lightBlock);
  const ink = tokens.ink;
  const panel = tokens.panel;
  if (!ink || !panel) throw new Error("missing light tokens");
  const hover = blend(ink, panel, 6);
  const delta = Math.max(
    ...[16, 8, 0].map((shift) =>
      Math.abs(
        ((Number.parseInt(hover.slice(1), 16) >> shift) & 0xff) -
          ((Number.parseInt(panel.slice(1), 16) >> shift) & 0xff),
      ),
    ),
  );
  expect(delta, `light row hover ${hover} vs panel ${panel}`).toBeGreaterThanOrEqual(10);
  // Clickable rows consume the token.
  expect(blockStartingAt(".data-table tbody tr:hover {")).toContain("background: var(--row-hover)");
});

test("light text selection is clearly visible and keeps text contrast", () => {
  expect(darkBlock).toMatch(
    /--selection-bg:\s*color-mix\(in oklch, var\(--accent\) 25%, transparent\)/,
  );
  expect(lightBlock).toMatch(
    /--selection-bg:\s*color-mix\(in oklch, var\(--accent\) 45%, transparent\)/,
  );
  const tokens = parseHexTokens(lightBlock);
  const accent = tokens.accent;
  const panel = tokens.panel;
  const text = tokens.text;
  if (!accent || !panel || !text) throw new Error("missing light tokens");
  const selection = blend(accent, panel, 45);
  const delta = Math.max(
    ...[16, 8, 0].map((shift) =>
      Math.abs(
        ((Number.parseInt(selection.slice(1), 16) >> shift) & 0xff) -
          ((Number.parseInt(panel.slice(1), 16) >> shift) & 0xff),
      ),
    ),
  );
  expect(delta, `light selection ${selection} vs panel ${panel}`).toBeGreaterThanOrEqual(20);
  expect(contrast(text, selection), `light text on selection ${selection}`).toBeGreaterThanOrEqual(
    7,
  );
});

test("forced-colors mode marks the active theme option and menu row", () => {
  expect(css).toContain("@media (forced-colors: active)");
  const forced = css.slice(css.indexOf("@media (forced-colors: active)"));
  expect(forced).toContain("Highlight");
  expect(forced).toContain('.theme-toggle__option[aria-pressed="true"]');
  expect(forced).toContain('.theme-toggle__menu-item[aria-checked="true"]');
});

test("inputs and selects use a single focus indicator (no double ring)", () => {
  // The global :focus-visible outline is suppressed on .input/.select; the
  // strong --accent-ring border + glow is the one indicator.
  expect(blockStartingAt(".input {")).toContain("outline: none");
  expect(blockStartingAt(".select {")).toContain("outline: none");
  // Row action buttons in overflow:hidden cells use an inset ring instead.
  const inset = blockStartingAt(".log-row__inspect:focus-visible,");
  expect(inset).toContain("outline-offset: -2px");
});

/* --- Selected log row contrast ---------------------------------------------- */

for (const [themeName, block] of PALETTES) {
  describe(`selected log row — ${themeName} palette`, () => {
    const tokens = parseHexTokens(block);
    const { pct } = mixSpec("--row-selected");

    test("primary and muted text stay readable on the accent-washed row", () => {
      const accentText = tokens["accent-text"];
      const panel = tokens.panel;
      const text = tokens.text;
      const muted = tokens.muted;
      if (!accentText || !panel || !text || !muted) throw new Error("missing tokens");
      const rowBg = blend(accentText, panel, pct);
      expect(
        contrast(text, rowBg),
        `${themeName} --text on selected row (${rowBg})`,
      ).toBeGreaterThanOrEqual(7);
      expect(
        contrast(muted, rowBg),
        `${themeName} --muted on selected row (${rowBg})`,
      ).toBeGreaterThanOrEqual(4.5);
    });

    test("the wash is visibly distinct from the panel it sits on", () => {
      const accentText = tokens["accent-text"];
      const panel = tokens.panel;
      if (!accentText || !panel) throw new Error("missing tokens");
      const rowBg = blend(accentText, panel, pct);
      const delta = (hex: string, shift: number) =>
        Math.abs(
          ((Number.parseInt(hex.slice(1), 16) >> shift) & 0xff) -
            ((Number.parseInt(panel.slice(1), 16) >> shift) & 0xff),
        );
      const maxDelta = Math.max(delta(rowBg, 16), delta(rowBg, 8), delta(rowBg, 0));
      expect(
        maxDelta,
        `${themeName} selected row (${rowBg}) vs panel (${panel}) max channel delta`,
      ).toBeGreaterThanOrEqual(8);
    });
  });
}

/* --- Flash-free boot script ------------------------------------------------- */

describe("index.html theme boot", () => {
  test("declares both color schemes and runs the boot script in <head>", () => {
    expect(html).toContain('<meta name="color-scheme" content="dark light" />');
    const headEnd = html.indexOf("</head>");
    const scriptStart = html.indexOf("muzzle.theme");
    expect(scriptStart).toBeGreaterThanOrEqual(0);
    expect(scriptStart).toBeLessThan(headEnd);
    // The boot script must run before the module bundle and the body paint.
    expect(html.indexOf('type="module"')).toBeGreaterThan(scriptStart);
  });

  test("the boot script validates, resolves and applies the theme safely", () => {
    expect(html).toContain("localStorage.getItem");
    expect(html).toContain("try {");
    expect(html).toContain("matchMedia");
    expect(html).toContain("prefers-color-scheme: light");
    expect(html).toContain("dataset.theme");
    expect(html).toContain("dataset.themePref");
    expect(html).toContain("colorScheme");
    expect(html).toContain('meta[name="theme-color"]');
  });

  test("no hardcoded dark background style remains in the HTML", () => {
    expect(html).not.toContain("color-scheme: dark;");
    expect(html).not.toContain("background: #08090b");
  });

  test("THEME_COLORS matches the CSS --bg tokens and the inline script", () => {
    const darkTokens = parseHexTokens(darkBlock);
    const lightTokens = parseHexTokens(lightBlock);
    const darkBg = darkTokens.bg;
    const lightBg = lightTokens.bg;
    if (darkBg === undefined || lightBg === undefined) {
      throw new Error("expected --bg in both palette blocks");
    }
    expect(THEME_COLORS.dark).toBe(darkBg);
    expect(THEME_COLORS.light).toBe(lightBg);
    expect(html).toContain(`"${THEME_COLORS.dark}"`);
    expect(html).toContain(`"${THEME_COLORS.light}"`);
  });
});

/* --- Boot script execution --------------------------------------------------- */

interface BootResult {
  dataset: Record<string, string>;
  style: Record<string, string>;
  metaContent: string | null;
}

/**
 * Executes the inline boot script against stubbed window/document/localStorage
 * and returns what it applied. The script stays standalone (no imports); the
 * sandbox only provides the globals it reads.
 */
function runBootScript(env: {
  stored: string | null;
  storageThrows?: boolean;
  matchMedia?: "light" | "dark" | "throw" | "missing";
}): BootResult {
  const match = html.match(/<script>([\s\S]*?)<\/script>/);
  const body = match?.[1];
  if (!body) throw new Error("inline boot script not found");
  const dataset: Record<string, string> = {};
  const style: Record<string, string> = {};
  const meta = {
    content: null as string | null,
    setAttribute(name: string, value: string) {
      if (name === "content") this.content = value;
    },
  };
  const fakeDocument = {
    documentElement: { dataset, style },
    querySelector: (selector: string) => (selector.includes("theme-color") ? meta : null),
  };
  const fakeWindow =
    env.matchMedia === "missing" || env.matchMedia === undefined
      ? {}
      : {
          matchMedia:
            env.matchMedia === "throw"
              ? () => {
                  throw new Error("denied");
                }
              : (_query: string) => ({ matches: env.matchMedia === "light" }),
        };
  const fakeStorage = {
    getItem: (_key: string) => {
      if (env.storageThrows) throw new Error("denied");
      return env.stored;
    },
  };
  const run = new Function("window", "document", "localStorage", body) as (
    w: unknown,
    d: unknown,
    s: unknown,
  ) => void;
  run(fakeWindow, fakeDocument, fakeStorage);
  return { dataset, style, metaContent: meta.content };
}

describe("boot script execution", () => {
  test("stored light applies light everywhere", () => {
    const result = runBootScript({ stored: "light", matchMedia: "dark" });
    expect(result.dataset.theme).toBe("light");
    expect(result.dataset.themePref).toBe("light");
    expect(result.style.colorScheme).toBe("light");
    expect(result.style.background).toBe(THEME_COLORS.light);
    expect(result.metaContent).toBe(THEME_COLORS.light);
  });

  test("stored dark applies dark everywhere", () => {
    const result = runBootScript({ stored: "dark", matchMedia: "light" });
    expect(result.dataset.theme).toBe("dark");
    expect(result.dataset.themePref).toBe("dark");
    expect(result.style.colorScheme).toBe("dark");
    expect(result.style.background).toBe(THEME_COLORS.dark);
    expect(result.metaContent).toBe(THEME_COLORS.dark);
  });

  test("stored system resolves light when the OS is light", () => {
    const result = runBootScript({ stored: "system", matchMedia: "light" });
    expect(result.dataset.theme).toBe("light");
    expect(result.dataset.themePref).toBe("system");
    expect(result.style.background).toBe(THEME_COLORS.light);
  });

  test("stored system resolves dark when the OS is dark", () => {
    const result = runBootScript({ stored: "system", matchMedia: "dark" });
    expect(result.dataset.theme).toBe("dark");
    expect(result.dataset.themePref).toBe("system");
    expect(result.style.background).toBe(THEME_COLORS.dark);
  });

  test("a throwing matchMedia falls back to dark", () => {
    const result = runBootScript({ stored: "system", matchMedia: "throw" });
    expect(result.dataset.theme).toBe("dark");
    expect(result.dataset.themePref).toBe("system");
  });

  test("an unavailable matchMedia falls back to dark", () => {
    const result = runBootScript({ stored: "system", matchMedia: "missing" });
    expect(result.dataset.theme).toBe("dark");
  });

  test("an invalid stored value falls back to system resolution", () => {
    const result = runBootScript({ stored: "blue", matchMedia: "dark" });
    expect(result.dataset.theme).toBe("dark");
    expect(result.dataset.themePref).toBe("system");
  });

  test("no stored value defaults to system resolution", () => {
    const result = runBootScript({ stored: null, matchMedia: "light" });
    expect(result.dataset.theme).toBe("light");
    expect(result.dataset.themePref).toBe("system");
  });

  test("throwing storage access falls back to system resolution", () => {
    const result = runBootScript({ stored: "light", storageThrows: true, matchMedia: "dark" });
    expect(result.dataset.theme).toBe("dark");
    expect(result.dataset.themePref).toBe("system");
  });
});
