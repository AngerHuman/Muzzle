import { describe, expect, test } from "bun:test";
import { readdirSync } from "node:fs";
import { loadStylesheet } from "../test/styles";

/**
 * Cascade contract for the split stylesheet. `src/index.css` is an import-only
 * entry point; the order below is the order the bundler emits. Later modules
 * deliberately override earlier ones (e.g. responsive rules before the Logs
 * mobile card layout, print last), so reordering is a behavior change.
 */
const EXPECTED_ORDER = [
  "styles/tokens.css",
  "styles/primitives.css",
  "styles/shell.css",
  "styles/data.css",
  "styles/controls.css",
  "styles/dialog-forms.css",
  "styles/login.css",
  "styles/feedback.css",
  "styles/responsive.css",
  "styles/form-extras.css",
  "styles/exclaves.css",
  "styles/logs.css",
  "styles/browser.css",
  "styles/theme.css",
  "styles/print.css",
];

describe("stylesheet entry point", () => {
  test("index.css is import-only and lists modules in cascade order", async () => {
    const source = await Bun.file(new URL("./index.css", import.meta.url)).text();
    const imports: string[] = [];
    for (const match of source.matchAll(/@import\s+"([^"]+)";/g)) {
      const specifier = match[1];
      if (specifier) imports.push(specifier.replace(/^\.\//, ""));
    }
    expect(imports).toEqual(EXPECTED_ORDER);
    const leftovers = source
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/@import\s+"[^"]+";/g, "")
      .trim();
    expect(leftovers, "index.css must contain only comments and @import statements").toBe("");
  });

  test("every module under styles/ is imported exactly once", async () => {
    const files = readdirSync(new URL("./styles", import.meta.url))
      .filter((name) => name.endsWith(".css"))
      .map((name) => `styles/${name}`)
      .sort();
    expect(files).toEqual([...EXPECTED_ORDER].sort());
  });

  test("modules resolve to non-empty concatenated CSS without nested imports", async () => {
    const { css, chunks } = await loadStylesheet();
    expect(chunks.length).toBe(EXPECTED_ORDER.length);
    for (const chunk of chunks) {
      expect(chunk.css.trim().length, chunk.path).toBeGreaterThan(0);
      expect(chunk.css, `${chunk.path} should not contain @import`).not.toMatch(/@import\b/);
    }
    expect(css).toContain(":root {");
    expect(css).toContain("@media print {");
  });

  test("table scroll wrappers anchor visually-hidden descendants", async () => {
    const { css } = await loadStylesheet();
    const start = css.indexOf(".table-wrap {");
    expect(start).toBeGreaterThanOrEqual(0);
    const open = css.indexOf("{", start);
    const close = css.indexOf("}", open);
    const block = css.slice(open, close);
    expect(block).toMatch(/(?<!\w)position:\s*relative;/);
    expect(block).toMatch(/(?<!\w)overflow-x:\s*auto;/);
  });

  test("locate maps concatenated lines back to the source module", async () => {
    const { chunks, locate } = await loadStylesheet();
    for (const [index, chunk] of chunks.entries()) {
      const raw = await Bun.file(new URL(`./${chunk.path}`, import.meta.url)).text();
      expect(chunk.css).toBe(raw.endsWith("\n") ? raw : `${raw}\n`);
      const moduleLines = chunk.css.split("\n").length - 1;
      expect(chunk.endLine - chunk.startLine + 1).toBe(moduleLines);
      if (index > 0) {
        const previous = chunks[index - 1];
        expect(previous).toBeDefined();
        expect(chunk.startLine).toBe((previous?.endLine ?? 0) + 1);
      }
      expect(locate(chunk.startLine)).toBe(`${chunk.path}:1`);
      expect(locate(chunk.endLine)).toBe(`${chunk.path}:${moduleLines}`);
    }
  });
});
