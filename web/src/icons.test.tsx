import { afterEach, describe, expect, test } from "bun:test";
import { cleanup, render } from "../test/render";

afterEach(cleanup);

import { Icon, type IconName } from "./icons";

const ALL_NAMES: IconName[] = [
  "alert",
  "check",
  "check-circle",
  "chevron-down",
  "clock",
  "download",
  "edit",
  "exclaves",
  "eye",
  "filter",
  "globe",
  "info",
  "key",
  "lock",
  "logout",
  "menu",
  "monitor",
  "moon",
  "pause",
  "play",
  "plus",
  "refresh",
  "search",
  "server",
  "shield",
  "sun",
  "terminal",
  "trash",
  "x",
];

/**
 * Shape counts per glyph. Pinning them makes the test fail when a refactor
 * silently drops part of an icon (the `lock`/`server`/`terminal` frames were
 * lost exactly this way).
 */
const EXPECTED_SHAPES: Record<IconName, { circles: number; rects: number; paths: number }> = {
  alert: { circles: 1, rects: 0, paths: 2 },
  check: { circles: 0, rects: 0, paths: 1 },
  "check-circle": { circles: 1, rects: 0, paths: 1 },
  "chevron-down": { circles: 0, rects: 0, paths: 1 },
  clock: { circles: 1, rects: 0, paths: 1 },
  download: { circles: 0, rects: 0, paths: 3 },
  edit: { circles: 0, rects: 0, paths: 2 },
  exclaves: { circles: 0, rects: 0, paths: 3 },
  eye: { circles: 1, rects: 0, paths: 1 },
  filter: { circles: 0, rects: 0, paths: 1 },
  globe: { circles: 1, rects: 0, paths: 2 },
  info: { circles: 1, rects: 0, paths: 2 },
  key: { circles: 1, rects: 0, paths: 3 },
  lock: { circles: 0, rects: 1, paths: 2 },
  logout: { circles: 0, rects: 0, paths: 3 },
  menu: { circles: 0, rects: 0, paths: 3 },
  monitor: { circles: 0, rects: 1, paths: 2 },
  moon: { circles: 0, rects: 0, paths: 1 },
  pause: { circles: 0, rects: 2, paths: 0 },
  play: { circles: 0, rects: 0, paths: 1 },
  plus: { circles: 0, rects: 0, paths: 2 },
  refresh: { circles: 0, rects: 0, paths: 4 },
  search: { circles: 1, rects: 0, paths: 1 },
  server: { circles: 0, rects: 2, paths: 4 },
  shield: { circles: 0, rects: 0, paths: 2 },
  sun: { circles: 1, rects: 0, paths: 8 },
  terminal: { circles: 0, rects: 1, paths: 2 },
  trash: { circles: 0, rects: 0, paths: 5 },
  x: { circles: 0, rects: 0, paths: 2 },
};

describe("Icon", () => {
  test("every icon renders its complete shape set", () => {
    for (const name of ALL_NAMES) {
      const { container } = render(<Icon name={name} size={20} />);
      const svg = container.querySelector("svg");
      expect(svg, name).not.toBeNull();
      expect(svg?.getAttribute("width"), name).toBe("20");

      const expected = EXPECTED_SHAPES[name];
      expect(svg?.querySelectorAll("circle").length, `${name} circles`).toBe(expected.circles);
      expect(svg?.querySelectorAll("rect").length, `${name} rects`).toBe(expected.rects);
      expect(svg?.querySelectorAll("path").length, `${name} paths`).toBe(expected.paths);
    }
  });

  test("check icon renders a single-path glyph", () => {
    const { container } = render(<Icon name="check" />);
    expect(container.querySelectorAll("path").length).toBe(1);
  });

  test("lock keeps its rounded body", () => {
    const { container } = render(<Icon name="lock" />);
    const rect = container.querySelector("rect");
    expect(rect?.getAttribute("x")).toBe("4.5");
    expect(rect?.getAttribute("width")).toBe("15");
    expect(rect?.getAttribute("height")).toBe("10");
  });
});
