import { afterEach, describe, expect, test } from "bun:test";
import { cleanup, render } from "../test/render";
import { Icon, type IconName, LogoMark } from "./icons";

afterEach(cleanup);

// `satisfies Record<IconName, true>` keeps this list exhaustive: typecheck
// fails when an IconName is added without an entry here.
const ALL_NAMES = Object.keys({
  alert: true,
  check: true,
  "check-circle": true,
  "chevron-down": true,
  clock: true,
  download: true,
  edit: true,
  exclaves: true,
  eye: true,
  filter: true,
  globe: true,
  info: true,
  key: true,
  lock: true,
  logout: true,
  menu: true,
  monitor: true,
  moon: true,
  pause: true,
  play: true,
  plus: true,
  refresh: true,
  search: true,
  server: true,
  shield: true,
  sun: true,
  terminal: true,
  trash: true,
  x: true,
} satisfies Record<IconName, true>) as IconName[];

// Glyph visual integrity (shape counts, coordinates) is deliberately NOT
// asserted here: raw SVG shape counts are test theatre that breaks on any
// harmless glyph refactor. If pixel-level glyph integrity is ever required,
// it belongs in a separate page-level visual regression test, not in unit
// tests of the icon module.
describe("Icon", () => {
  test("every IconName renders a non-empty decorative svg", () => {
    for (const name of ALL_NAMES) {
      const { container } = render(<Icon name={name} size={20} />);
      const svg = container.querySelector("svg");
      expect(svg, name).not.toBeNull();
      expect(svg?.getAttribute("width"), name).toBe("20");
      expect(svg?.getAttribute("height"), name).toBe("20");
      expect(svg?.getAttribute("aria-hidden"), name).toBe("true");
      expect(svg?.getAttribute("focusable"), name).toBe("false");
      // Non-empty: at least one glyph shape is rendered.
      expect(svg?.querySelector("circle, rect, path"), name).not.toBeNull();
    }
  });

  test("forwards className to the svg", () => {
    const { container } = render(<Icon name="check" className="icon-inline" />);
    expect(container.querySelector("svg")?.getAttribute("class")).toBe("icon-inline");
  });
});

describe("LogoMark", () => {
  test("renders a decorative non-empty svg", () => {
    const { container } = render(<LogoMark />);
    const svg = container.querySelector("svg");
    expect(svg).not.toBeNull();
    expect(svg?.getAttribute("aria-hidden")).toBe("true");
    expect(svg?.getAttribute("focusable")).toBe("false");
    expect(svg?.querySelector("circle, rect, path")).not.toBeNull();
  });
});
