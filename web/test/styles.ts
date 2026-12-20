/**
 * Loads the Hub stylesheet entry point (`src/index.css`) and concatenates the
 * imported modules in cascade order, mirroring what the bundler produces.
 * Tests parse one string without hard-coding individual module paths, while
 * diagnostics can still point at the real module and line.
 */
export interface StyleChunk {
  /** Path relative to `web/src`, e.g. `styles/tokens.css`. */
  path: string;
  css: string;
  /** First 1-based line in the concatenated stylesheet. */
  startLine: number;
  /** Last 1-based line in the concatenated stylesheet. */
  endLine: number;
}

export interface HubStylesheet {
  css: string;
  chunks: StyleChunk[];
  /** Formats a concatenated line number as `styles/<module>.css:<line>`. */
  locate(line: number): string;
}

const ENTRY = new URL("../src/index.css", import.meta.url);
const IMPORT_RE = /@import\s+"([^"]+)";/g;

export async function loadStylesheet(): Promise<HubStylesheet> {
  const entryCss = await Bun.file(ENTRY).text();
  const imports: string[] = [];
  for (const match of entryCss.matchAll(IMPORT_RE)) {
    const specifier = match[1];
    if (specifier) imports.push(specifier);
  }
  if (imports.length === 0) throw new Error("src/index.css has no @import statements");

  const chunks: StyleChunk[] = [];
  let css = "";
  let line = 1;
  for (const specifier of imports) {
    const file = new URL(specifier, ENTRY);
    const raw = await Bun.file(file).text();
    const text = raw.endsWith("\n") ? raw : `${raw}\n`;
    const lineCount = text.split("\n").length - 1;
    const path = specifier.replace(/^\.\//, "");
    chunks.push({ path, css: text, startLine: line, endLine: line + lineCount - 1 });
    css += text;
    line += lineCount;
  }

  return {
    css,
    chunks,
    locate(lineNumber: number): string {
      const chunk = chunks.find(
        (item) => lineNumber >= item.startLine && lineNumber <= item.endLine,
      );
      if (!chunk) return `line ${lineNumber}`;
      return `${chunk.path}:${lineNumber - chunk.startLine + 1}`;
    },
  };
}
