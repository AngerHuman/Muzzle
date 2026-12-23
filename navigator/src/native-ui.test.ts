/**
 * Unit tests for the native browser-UI guard (round-3 findings E02/E04/E23):
 * the browser-chrome shortcut denylist and the native-picker input types.
 * Pure functions — no browser harness needed.
 */
import { describe, expect, test } from "bun:test";
import { isBrowserChromeShortcut, isNativePickerInputType } from "./native-ui";

describe("isBrowserChromeShortcut — denied combos (round-3 E02/E04)", () => {
  test("the observed wedge keys are denied", () => {
    for (const key of [
      "Control+t",
      "Control+w",
      "Control+n",
      "Control+plus",
      "Control+minus",
      "Control+0",
    ]) {
      expect(isBrowserChromeShortcut(key)).toBe(true);
    }
  });

  test("tab/window management siblings are denied", () => {
    for (const key of [
      "Control+Shift+t",
      "Control+Shift+w",
      "Control+Shift+n",
      "Control+F4",
      "Alt+F4",
      "Control+Tab",
      "Control+Shift+Tab",
      "Control+PageUp",
      "Control+PageDown",
    ]) {
      expect(isBrowserChromeShortcut(key)).toBe(true);
    }
  });

  test("jump-to-tab digits are denied", () => {
    for (let digit = 1; digit <= 9; digit++) {
      expect(isBrowserChromeShortcut(`Control+${digit}`)).toBe(true);
    }
  });

  test("zoom aliases are denied (plus/equal/minus/digit codes)", () => {
    for (const key of [
      "Control+Plus",
      "Control+Equal",
      "Control+=",
      "Control+Minus",
      "Control+-",
      "Control+Digit0",
      "Control+NumpadAdd",
      "Control+NumpadSubtract",
    ]) {
      expect(isBrowserChromeShortcut(key)).toBe(true);
    }
  });

  test("chrome focus and chrome windows are denied", () => {
    for (const key of [
      "Control+l",
      "Control+k",
      "Control+j",
      "Control+h",
      "Control+Shift+o",
      "Control+Shift+Delete",
      "F6",
      "Alt+Home",
    ]) {
      expect(isBrowserChromeShortcut(key)).toBe(true);
    }
  });

  test("normalization: case, whitespace and modifier aliases", () => {
    expect(isBrowserChromeShortcut("control+t")).toBe(true);
    expect(isBrowserChromeShortcut("CONTROL+T")).toBe(true);
    expect(isBrowserChromeShortcut("Ctrl+t")).toBe(true);
    expect(isBrowserChromeShortcut(" Control + t ")).toBe(true);
    expect(isBrowserChromeShortcut("Control++")).toBe(true); // base key is "+"
  });
});

describe("isBrowserChromeShortcut — allowed combos (page-confined)", () => {
  test("observed fast no-op shortcuts stay allowed (E01)", () => {
    for (const key of ["Control+p", "Control+s", "Control+f"]) {
      expect(isBrowserChromeShortcut(key)).toBe(false);
    }
  });

  test("ordinary page keys stay allowed", () => {
    for (const key of [
      "Enter",
      "Escape",
      "Tab",
      "Space",
      "ArrowRight",
      "ArrowLeft",
      "Home",
      "End",
      "Shift+F10",
      "a",
      "Control+a",
      "Control+c",
      "Control+v",
      "Meta+t",
      "F11",
      "Alt+ArrowLeft",
    ]) {
      expect(isBrowserChromeShortcut(key)).toBe(false);
    }
  });

  test("malformed or unparseable keys are not denied here", () => {
    for (const key of ["", "+", "Control+", "Control+UnknownMod+t", "e1"]) {
      expect(isBrowserChromeShortcut(key)).toBe(false);
    }
  });
});

describe("isNativePickerInputType (round-3 E23)", () => {
  test("native picker and file dialog types are refused", () => {
    for (const type of [
      "date",
      "time",
      "datetime-local",
      "month",
      "week",
      "color",
      "file",
      "DATE",
      " Date ",
    ]) {
      expect(isNativePickerInputType(type)).toBe(true);
    }
  });

  test("ordinary input types stay clickable", () => {
    for (const type of [
      "text",
      "password",
      "email",
      "number",
      "search",
      "tel",
      "url",
      "checkbox",
      "radio",
      "submit",
      "button",
      "hidden",
      "",
    ]) {
      expect(isNativePickerInputType(type)).toBe(false);
    }
  });
});
