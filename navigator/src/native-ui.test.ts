/**
 * Unit tests for the native browser-UI guard (round-3 findings E02/E04/E23):
 * the browser-chrome shortcut denylist and the native-picker input types.
 * Pure functions — no browser harness needed.
 */
import { describe, expect, test } from "bun:test";
import {
  composeCombo,
  isBrowserChromeShortcut,
  isDeniedChromeCombo,
  isNativePickerInputType,
  normalizeModifierKey,
} from "./native-ui";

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

describe("composeCombo — stateful held-modifier composition (HITP Phase 1)", () => {
  test("key_down(Control) then key_down(w) composes the denied control|w combo", () => {
    // The stateful bypass the atomic press check cannot see.
    expect(composeCombo(["Control"], "w")).toBe("control|w");
    expect(isDeniedChromeCombo(composeCombo(["Control"], "w") as string)).toBe(true);
    expect(composeCombo(["Control"], "t")).toBe("control|t");
    expect(composeCombo(["Control"], "n")).toBe("control|n");
  });

  test("held modifiers union with modifiers spelled inside the key string", () => {
    expect(composeCombo(["Control"], "Shift+w")).toBe("control+shift|w");
    expect(composeCombo(["Shift"], "Control+w")).toBe("control+shift|w");
    expect(isDeniedChromeCombo(composeCombo(["Control"], "Shift+w") as string)).toBe(true);
  });

  test("Shift combos compose but stay allowed unless the denylist lists them", () => {
    expect(composeCombo(["Shift"], "w")).toBe("shift|w");
    expect(isDeniedChromeCombo(composeCombo(["Shift"], "w") as string)).toBe(false);
    expect(composeCombo(["Control", "Shift"], "w")).toBe("control+shift|w");
    expect(isDeniedChromeCombo(composeCombo(["Control", "Shift"], "w") as string)).toBe(true);
    expect(composeCombo(["Control", "Shift"], "t")).toBe("control+shift|t");
    expect(isDeniedChromeCombo(composeCombo(["Control", "Shift"], "t") as string)).toBe(true);
  });

  test("a modifier key itself composes to a non-denied combo", () => {
    expect(composeCombo([], "Control")).toBe("|control");
    expect(isDeniedChromeCombo(composeCombo([], "Control") as string)).toBe(false);
    expect(composeCombo(["Shift"], "Control")).toBe("shift|control");
    expect(isDeniedChromeCombo(composeCombo(["Shift"], "Control") as string)).toBe(false);
  });

  test("held modifier aliases normalize (Ctrl/Cmd/win) and unknown held keys are ignored", () => {
    expect(composeCombo(["Ctrl"], "w")).toBe("control|w");
    expect(composeCombo(["cmd"], "w")).toBe("meta|w");
    expect(composeCombo(["not-a-modifier"], "w")).toBe("|w");
    expect(isDeniedChromeCombo(composeCombo(["not-a-modifier"], "w") as string)).toBe(false);
  });

  test("unparseable keys return null (not denied here)", () => {
    expect(composeCombo([], "")).toBeNull();
    expect(composeCombo([], "   ")).toBeNull();
    expect(composeCombo([], "Control+UnknownMod+w")).toBeNull();
    expect(composeCombo(["Control"], "")).toBeNull();
  });

  test("normalizeModifierKey recognizes the modifier aliases only", () => {
    expect(normalizeModifierKey("Control")).toBe("control");
    expect(normalizeModifierKey("ctrl")).toBe("control");
    expect(normalizeModifierKey(" Shift ")).toBe("shift");
    expect(normalizeModifierKey("Alt")).toBe("alt");
    expect(normalizeModifierKey("Meta")).toBe("meta");
    expect(normalizeModifierKey("Cmd")).toBe("meta");
    expect(normalizeModifierKey("w")).toBeNull();
    expect(normalizeModifierKey("F12")).toBeNull();
    expect(normalizeModifierKey("")).toBeNull();
  });

  test("with no held modifiers composeCombo matches the atomic press check", () => {
    for (const key of [
      "Control+t",
      "Control+w",
      "Control+Shift+w",
      "Alt+F4",
      "Control+plus",
      "Control++",
      "F6",
      "Alt+Home",
      "w",
      "Shift+w",
    ]) {
      const combo = composeCombo([], key);
      expect(combo !== null && isDeniedChromeCombo(combo)).toBe(isBrowserChromeShortcut(key));
    }
  });
});
