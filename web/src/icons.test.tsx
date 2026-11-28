import { afterEach, describe, expect, test } from "bun:test";
import { cleanup, render } from "../test/render";

afterEach(cleanup);

import { Icon, type IconName } from "./icons";

const ALL_NAMES: IconName[] = [
  "alert",
  "arrow-right",
  "check",
  "check-circle",
  "chevron-down",
  "clock",
  "download",
  "edit",
  "exclaves",
  "eye",
  "eye-off",
  "globe",
  "info",
  "key",
  "lock",
  "logout",
  "menu",
  "plus",
  "refresh",
  "search",
  "server",
  "shield",
  "terminal",
  "trash",
  "x",
];

describe("Icon", () => {
  test("every icon renders an svg with its shapes", () => {
    for (const name of ALL_NAMES) {
      const { container } = render(<Icon name={name} size={20} />);
      const svg = container.querySelector("svg");
      expect(svg, name).not.toBeNull();
      expect(svg?.getAttribute("width"), name).toBe("20");
      // at least one drawable child (path or circle)
      expect(svg?.querySelectorAll("path, circle").length, name).toBeGreaterThan(0);
    }
  });

  test("check icon renders a single-path glyph", () => {
    const { container } = render(<Icon name="check" />);
    expect(container.querySelectorAll("path").length).toBe(1);
  });
});
