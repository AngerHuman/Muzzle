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

// Glyph visual integrity (shape counts, coordinates, path data) is
// deliberately NOT asserted here: raw SVG geometry assertions are test
// theatre that breaks on any harmless glyph refactor. If pixel-level glyph
// integrity is ever required, it belongs in a separate page-level visual
// regression test, not in unit tests of the icon module. What IS asserted is
// the decorative contract every consumer relies on.
describe("Icon", () => {
  test("every IconName renders a decorative svg that stays out of the a11y tree", () => {
    for (const name of ALL_NAMES) {
      const { container } = render(<Icon name={name} size={20} />);
      const svg = container.querySelector("svg");
      expect(svg, name).not.toBeNull();
      // Sized by the size prop, scaled through a stable viewBox.
      expect(svg?.getAttribute("width"), name).toBe("20");
      expect(svg?.getAttribute("height"), name).toBe("20");
      expect(svg?.getAttribute("viewBox"), name).toBe("0 0 24 24");
      // Decorative: hidden from assistive technology, unreachable by keyboard.
      expect(svg?.getAttribute("aria-hidden"), name).toBe("true");
      expect(svg?.getAttribute("focusable"), name).toBe("false");
      // ...and it must STAY decorative: no role (role="img" would put the
      // glyph back into the a11y tree) and no accessible name (aria-label or
      // a <title> child would give it one).
      expect(svg?.getAttribute("role"), name).toBeNull();
      expect(svg?.getAttribute("aria-label"), name).toBeNull();
      expect(svg?.querySelector("title"), name).toBeNull();
      // The named glyph renders content — an emptied glyph entry is a real
      // regression — but which shapes it is made of is not asserted.
      expect(svg?.childElementCount, name).toBeGreaterThan(0);
    }
  });

  test("forwards className to the svg", () => {
    const { container } = render(<Icon name="check" className="icon-inline" />);
    expect(container.querySelector("svg")?.getAttribute("class")).toBe("icon-inline");
  });
});

describe("LogoMark", () => {
  test("renders a decorative svg with its own viewBox and no accessible name", () => {
    const { container } = render(<LogoMark />);
    const svg = container.querySelector("svg");
    expect(svg).not.toBeNull();
    expect(svg?.getAttribute("viewBox")).toBe("0 0 32 32");
    expect(svg?.getAttribute("aria-hidden")).toBe("true");
    expect(svg?.getAttribute("focusable")).toBe("false");
    expect(svg?.getAttribute("role")).toBeNull();
    expect(svg?.getAttribute("aria-label")).toBeNull();
    expect(svg?.querySelector("title")).toBeNull();
    expect(svg?.childElementCount).toBeGreaterThan(0);
  });
});
