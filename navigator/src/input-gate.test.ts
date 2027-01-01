/**
 * Tests for the shared low-level input gate (HITP Phase 1 PR 1):
 * navigator/src/input-gate.ts.
 *
 * Part 1 drives the gate directly against a fake page/keyboard/mouse — all
 * ten operator actions, the stateful held-modifier composition (the
 * key_down("Control") + key_down("w") bypass the atomic press check cannot
 * see), held mouse-button tracking and the stuck-input release.
 *
 * Part 2 runs the real session stack (fake browser launcher + real egress
 * ingress, the sessions-tickets.test.ts pattern) and pins that the
 * browser_act press refusal still answers act_native_shortcut through the
 * shared gate — behavior and error code unchanged.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import type { Page } from "playwright-core";
import { makeHarness } from "../test/fake-browser";
import { createSessionFixture, type SessionFixture } from "../test/harness";
import {
  createInputGateState,
  dispatchOperatorInput,
  gateMouseClick,
  gateMouseDown,
  gateMouseMove,
  gateMouseUp,
  heldModifierSpellings,
  InputGateError,
  type InputGateHost,
  isShortcutDenied,
  releaseHeldInput,
} from "./input-gate";
import { SessionService } from "./session-service";
import { NavigatorError } from "./sessions";

// ---------------------------------------------------------------------------
// Part 1: the gate against a fake page
// ---------------------------------------------------------------------------

interface FakeCall {
  channel: "mouse" | "keyboard";
  method: string;
  args: unknown[];
}

function makeFakePage(hooks: { failOn?: (call: FakeCall) => boolean } = {}) {
  const calls: FakeCall[] = [];
  const record = (channel: "mouse" | "keyboard", method: string, args: unknown[]) => {
    const call: FakeCall = { channel, method, args };
    calls.push(call);
    if (hooks.failOn?.(call) === true) throw new Error(`fake driver failure on ${method}`);
  };
  const page = {
    mouse: {
      move: async (x: number, y: number, options?: unknown) =>
        record("mouse", "move", [x, y, options]),
      down: async (options?: unknown) => record("mouse", "down", [options]),
      up: async (options?: unknown) => record("mouse", "up", [options]),
      click: async (x: number, y: number, options?: unknown) =>
        record("mouse", "click", [x, y, options]),
      dblclick: async (x: number, y: number, options?: unknown) =>
        record("mouse", "dblclick", [x, y, options]),
      wheel: async (deltaX: number, deltaY: number) => record("mouse", "wheel", [deltaX, deltaY]),
    },
    keyboard: {
      down: async (key: string) => record("keyboard", "down", [key]),
      up: async (key: string) => record("keyboard", "up", [key]),
      press: async (key: string) => record("keyboard", "press", [key]),
      insertText: async (text: string) => record("keyboard", "insertText", [text]),
    },
  } as unknown as Page;
  const host: InputGateHost = { page, inputGate: createInputGateState() };
  return { host, calls };
}

const methods = (calls: FakeCall[]): string[] => calls.map((c) => `${c.channel}.${c.method}`);

describe("input-gate dispatch — all ten operator actions", () => {
  test("mouse_move dispatches a raw move", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "mouse_move", x: 10, y: 20 });
    expect(methods(calls)).toEqual(["mouse.move"]);
    expect(calls[0]?.args).toEqual([10, 20, undefined]);
  });

  test("mouse_down moves to x/y first, then presses the button (default left)", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "mouse_down", x: 10, y: 20 });
    expect(methods(calls)).toEqual(["mouse.move", "mouse.down"]);
    expect(calls[1]?.args).toEqual([undefined]);
    expect([...host.inputGate.heldMouseButtons]).toEqual(["left"]);
    await dispatchOperatorInput(host, { action: "mouse_down", x: 1, y: 2, button: "right" });
    expect(calls[3]?.args).toEqual([{ button: "right" }]);
    expect([...host.inputGate.heldMouseButtons].sort()).toEqual(["left", "right"]);
  });

  test("mouse_up moves to x/y first, then releases and untracks the button", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "mouse_down", x: 10, y: 20, button: "middle" });
    await dispatchOperatorInput(host, { action: "mouse_up", x: 10, y: 20, button: "middle" });
    expect(methods(calls)).toEqual(["mouse.move", "mouse.down", "mouse.move", "mouse.up"]);
    expect(calls[3]?.args).toEqual([{ button: "middle" }]);
    expect(host.inputGate.heldMouseButtons.size).toBe(0);
  });

  test("click dispatches an atomic click (no held-state change)", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "click", x: 10, y: 20 });
    await dispatchOperatorInput(host, { action: "click", x: 1, y: 2, button: "right" });
    expect(methods(calls)).toEqual(["mouse.click", "mouse.click"]);
    expect(calls[0]?.args).toEqual([10, 20, undefined]);
    expect(calls[1]?.args).toEqual([1, 2, { button: "right" }]);
    expect(host.inputGate.heldMouseButtons.size).toBe(0);
  });

  test("dblclick dispatches an atomic dblclick", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "dblclick", x: 10, y: 20 });
    await dispatchOperatorInput(host, { action: "dblclick", x: 1, y: 2, button: "left" });
    expect(methods(calls)).toEqual(["mouse.dblclick", "mouse.dblclick"]);
    expect(calls[0]?.args).toEqual([10, 20, undefined]);
    expect(calls[1]?.args).toEqual([1, 2, { button: "left" }]);
  });

  test("wheel moves to x/y first, then dispatches the deltas there", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "wheel", x: 10, y: 20, deltaX: 1.5, deltaY: -100 });
    expect(methods(calls)).toEqual(["mouse.move", "mouse.wheel"]);
    expect(calls[1]?.args).toEqual([1.5, -100]);
  });

  test("key_down/key_up/key_press dispatch raw keyboard calls", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "key_down", key: "a" });
    await dispatchOperatorInput(host, { action: "key_press", key: "b" });
    await dispatchOperatorInput(host, { action: "key_up", key: "a" });
    expect(methods(calls)).toEqual(["keyboard.down", "keyboard.press", "keyboard.up"]);
    expect(calls.map((c) => c.args[0])).toEqual(["a", "b", "a"]);
  });

  test("insert_text dispatches keyboard.insertText (no key events, not shortcut-gated)", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "key_down", key: "Control" });
    await dispatchOperatorInput(host, { action: "insert_text", text: "Control+w is just text" });
    expect(methods(calls)).toEqual(["keyboard.down", "keyboard.insertText"]);
    expect(calls[1]?.args).toEqual(["Control+w is just text"]);
  });
});

describe("input-gate — stateful held-modifier composition", () => {
  test("key_down(Control) then key_down(w) is refused before anything is dispatched", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "key_down", key: "Control" });
    expect([...host.inputGate.heldKeys.values()]).toEqual(["Control"]);
    const err = await dispatchOperatorInput(host, { action: "key_down", key: "w" }).catch(
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(InputGateError);
    expect((err as InputGateError).reason).toBe("native_shortcut");
    // Only the Control down was ever dispatched — the refused combo dispatches nothing.
    expect(methods(calls)).toEqual(["keyboard.down"]);
    // The refused key is not tracked as held.
    expect([...host.inputGate.heldKeys.values()]).toEqual(["Control"]);
  });

  test("key_press(w) while Control is held is refused too", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "key_down", key: "Control" });
    const err = await dispatchOperatorInput(host, { action: "key_press", key: "w" }).catch(
      (e: unknown) => e,
    );
    expect((err as InputGateError).reason).toBe("native_shortcut");
    expect(methods(calls)).toEqual(["keyboard.down"]);
  });

  test("key_up(Control) releases the modifier — a later w is allowed", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "key_down", key: "Control" });
    await dispatchOperatorInput(host, { action: "key_up", key: "Control" });
    expect(host.inputGate.heldKeys.size).toBe(0);
    await dispatchOperatorInput(host, { action: "key_down", key: "w" });
    expect(methods(calls)).toEqual(["keyboard.down", "keyboard.up", "keyboard.down"]);
  });

  test("key_down(Control) then key_up(ctrl) releases the real held key (alias regression)", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "key_down", key: "Control" });
    await dispatchOperatorInput(host, { action: "key_up", key: "ctrl" });
    // The up is dispatched with the spelling that was actually held down.
    expect(methods(calls)).toEqual(["keyboard.down", "keyboard.up"]);
    expect(calls[1]?.args).toEqual(["Control"]);
    // The canonical identity matched, so nothing is stuck — a later w is allowed.
    expect(host.inputGate.heldKeys.size).toBe(0);
    await dispatchOperatorInput(host, { action: "key_down", key: "w" });
    expect(methods(calls)).toEqual(["keyboard.down", "keyboard.up", "keyboard.down"]);
  });

  test("a repeat key_down under an alias keeps the first spelling for the release", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "key_down", key: "Control" });
    await dispatchOperatorInput(host, { action: "key_down", key: "ctrl" });
    // Both downs are dispatched, but the tracked spelling stays the first one.
    expect(methods(calls)).toEqual(["keyboard.down", "keyboard.down"]);
    expect([...host.inputGate.heldKeys.values()]).toEqual(["Control"]);
    await releaseHeldInput(host);
    expect(calls[2]?.args).toEqual(["Control"]);
    expect(host.inputGate.heldKeys.size).toBe(0);
  });

  test("Shift combos: shift|w stays allowed, control+shift|w is refused", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "key_down", key: "Shift" });
    await dispatchOperatorInput(host, { action: "key_press", key: "w" });
    expect(methods(calls)).toEqual(["keyboard.down", "keyboard.press"]);
    await dispatchOperatorInput(host, { action: "key_down", key: "Control" });
    const err = await dispatchOperatorInput(host, { action: "key_press", key: "w" }).catch(
      (e: unknown) => e,
    );
    expect((err as InputGateError).reason).toBe("native_shortcut");
    expect(methods(calls)).toEqual(["keyboard.down", "keyboard.press", "keyboard.down"]);
  });

  test("an atomic combo string is refused even with nothing held", async () => {
    const { host, calls } = makeFakePage();
    const err = await dispatchOperatorInput(host, { action: "key_press", key: "Control+w" }).catch(
      (e: unknown) => e,
    );
    expect((err as InputGateError).reason).toBe("native_shortcut");
    expect(calls).toEqual([]);
  });

  test("a modifier key itself is never refused and is tracked in its original spelling", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "key_down", key: "Ctrl" });
    expect([...host.inputGate.heldKeys.values()]).toEqual(["Ctrl"]);
    // The held alias composes through the same normalization.
    expect(isShortcutDenied(heldModifierSpellings(host.inputGate), "t")).toBe(true);
    expect(methods(calls)).toEqual(["keyboard.down"]);
  });

  test("a non-modifier key_down is tracked too, so releaseHeldInput can lift it", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "key_down", key: "a" });
    expect([...host.inputGate.heldKeys.entries()]).toEqual([["a", "a"]]);
    // Non-modifier held keys do not participate in combo composition.
    expect(heldModifierSpellings(host.inputGate)).toEqual([]);
    expect(isShortcutDenied(heldModifierSpellings(host.inputGate), "w")).toBe(false);
    await releaseHeldInput(host);
    expect(methods(calls)).toEqual(["keyboard.down", "keyboard.up"]);
    expect(calls[1]?.args).toEqual(["a"]);
    expect(host.inputGate.heldKeys.size).toBe(0);
  });

  test("a failed key_up keeps the key tracked for a later best-effort release", async () => {
    const { host } = makeFakePage({
      failOn: (call) => call.channel === "keyboard" && call.method === "up",
    });
    await dispatchOperatorInput(host, { action: "key_down", key: "a" });
    await expect(dispatchOperatorInput(host, { action: "key_up", key: "a" })).rejects.toThrow(
      "fake driver failure",
    );
    expect([...host.inputGate.heldKeys.values()]).toEqual(["a"]);
  });

  test("isShortcutDenied with no held modifiers matches the atomic press check", () => {
    expect(isShortcutDenied([], "Control+w")).toBe(true);
    expect(isShortcutDenied([], "w")).toBe(false);
    expect(isShortcutDenied([], "F12")).toBe(false); // not on the denylist (unverified)
    expect(isShortcutDenied(["Control"], "w")).toBe(true);
    expect(isShortcutDenied(["Shift"], "w")).toBe(false);
  });
});

describe("input-gate — held mouse buttons and the raw helpers", () => {
  test("gateMouseDown/gateMouseUp track and untrack the button", async () => {
    const { host, calls } = makeFakePage();
    await gateMouseDown(host);
    await gateMouseDown(host, "right");
    expect([...host.inputGate.heldMouseButtons].sort()).toEqual(["left", "right"]);
    await gateMouseUp(host);
    expect([...host.inputGate.heldMouseButtons]).toEqual(["right"]);
    await gateMouseUp(host, "right");
    expect(host.inputGate.heldMouseButtons.size).toBe(0);
    // Byte-identical dispatch shapes for the browser_act drag path.
    expect(calls.map((c) => c.args)).toEqual([
      [undefined],
      [{ button: "right" }],
      [undefined],
      [{ button: "right" }],
    ]);
  });

  test("gateMouseClick with no button dispatches click(x, y) exactly", async () => {
    const { host, calls } = makeFakePage();
    await gateMouseClick(host, 5, 6);
    expect(calls[0]?.args).toEqual([5, 6, undefined]);
    expect(host.inputGate.heldMouseButtons.size).toBe(0);
  });

  test("gateMouseMove passes the steps option through unchanged", async () => {
    const { host, calls } = makeFakePage();
    await gateMouseMove(host, 1, 2);
    await gateMouseMove(host, 3, 4, { steps: 8 });
    expect(calls[0]?.args).toEqual([1, 2, undefined]);
    expect(calls[1]?.args).toEqual([3, 4, { steps: 8 }]);
  });

  test("a failed mouse up keeps the button tracked (releaseHeldInput retries)", async () => {
    const { host } = makeFakePage({
      failOn: (call) => call.channel === "mouse" && call.method === "up",
    });
    await gateMouseDown(host);
    await expect(gateMouseUp(host)).rejects.toThrow("fake driver failure");
    expect([...host.inputGate.heldMouseButtons]).toEqual(["left"]);
  });
});

describe("input-gate — releaseHeldInput (stuck-input release)", () => {
  test("lifts every held key (modifiers and plain keys) and mouse button, then clears state", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "key_down", key: "Control" });
    await dispatchOperatorInput(host, { action: "key_down", key: "Shift" });
    await dispatchOperatorInput(host, { action: "key_down", key: "a" });
    await dispatchOperatorInput(host, { action: "mouse_down", x: 1, y: 2 });
    await dispatchOperatorInput(host, { action: "mouse_down", x: 1, y: 2, button: "right" });
    await releaseHeldInput(host);
    expect(methods(calls)).toEqual([
      "keyboard.down",
      "keyboard.down",
      "keyboard.down",
      "mouse.move",
      "mouse.down",
      "mouse.move",
      "mouse.down",
      "keyboard.up",
      "keyboard.up",
      "keyboard.up",
      "mouse.up",
      "mouse.up",
    ]);
    // Released in tracking order, each with its original down spelling.
    expect(calls.slice(7).map((c) => c.args)).toEqual([
      ["Control"],
      ["Shift"],
      ["a"],
      [{ button: "left" }],
      [{ button: "right" }],
    ]);
    expect(host.inputGate.heldKeys.size).toBe(0);
    expect(host.inputGate.heldMouseButtons.size).toBe(0);
  });

  test("lifts alias-spelled modifiers with their original down spelling", async () => {
    const { host, calls } = makeFakePage();
    await dispatchOperatorInput(host, { action: "key_down", key: "ctrl" });
    await dispatchOperatorInput(host, { action: "key_down", key: "CMD" });
    await releaseHeldInput(host);
    expect(methods(calls)).toEqual([
      "keyboard.down",
      "keyboard.down",
      "keyboard.up",
      "keyboard.up",
    ]);
    expect(calls.slice(2).map((c) => c.args)).toEqual([["ctrl"], ["CMD"]]);
    expect(host.inputGate.heldKeys.size).toBe(0);
  });

  test("is best-effort: one failing release does not mask the others", async () => {
    const { host, calls } = makeFakePage({
      failOn: (call) => call.channel === "keyboard" && call.method === "up",
    });
    await dispatchOperatorInput(host, { action: "key_down", key: "Control" });
    await dispatchOperatorInput(host, { action: "key_down", key: "a" });
    await dispatchOperatorInput(host, { action: "mouse_down", x: 1, y: 2 });
    await releaseHeldInput(host);
    // Both keyboard ups threw (swallowed), the mouse up still ran, state cleared.
    expect(methods(calls)).toContain("mouse.up");
    expect(methods(calls).filter((m) => m === "keyboard.up")).toHaveLength(2);
    expect(host.inputGate.heldKeys.size).toBe(0);
    expect(host.inputGate.heldMouseButtons.size).toBe(0);
  });

  test("releasing an empty gate dispatches nothing", async () => {
    const { host, calls } = makeFakePage();
    await releaseHeldInput(host);
    expect(calls).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Part 2: browser_act press still refuses with act_native_shortcut
// ---------------------------------------------------------------------------

let act: SessionService["act"];
let closeSession: SessionService["closeSession"];
let configureBrowserLaunch: SessionService["configureBrowserLaunch"];
let killAll: SessionService["killAll"];
let openSession: SessionService["openSession"];

const TOKEN = "a".repeat(64);
const BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";
const SESSION = "bs_input-gate-test";

let fixture: SessionFixture;
let openInput: SessionFixture["openInput"];

beforeAll(async () => {
  fixture = await createSessionFixture({
    openInputDefaults: {
      sessionId: SESSION,
      exclaveId: "ex_input-gate-test",
      token: TOKEN,
      hubBootId: BOOT_ID,
      maxResultBytes: 100_000,
    },
  });
  openInput = fixture.openInput;
  ({ act, closeSession, configureBrowserLaunch, killAll, openSession } = fixture.service);
});

afterEach(async () => {
  await killAll().catch(() => {});
  configureBrowserLaunch({});
});

afterAll(async () => {
  await fixture.dispose();
});

describe("browser_act press through the shared gate (behavior unchanged)", () => {
  const makeSession = async () => {
    const harness = makeHarness({
      url: "https://example.com/",
      frames: [
        {
          url: "https://example.com/",
          fields: [{ id: "target", matches: [], ref: "e1" }],
        },
      ],
    });
    configureBrowserLaunch({ launcher: async () => harness.browser });
    await openSession(openInput());
    return harness;
  };

  test("a browser-chrome shortcut is still refused with act_native_shortcut", async () => {
    const harness = await makeSession();
    try {
      for (const key of ["Control+w", "Control+t", "Alt+F4"]) {
        const err = await act(SESSION, { action: "press", ref: "e1", key }).catch(
          (e: unknown) => e,
        );
        expect(err).toBeInstanceOf(NavigatorError);
        expect((err as NavigatorError).code).toBe("act_native_shortcut");
      }
      // Nothing was ever dispatched to the page; the session is not tainted.
      expect(harness.state.actions).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an ordinary key press still dispatches through the locator path", async () => {
    const harness = await makeSession();
    try {
      await act(SESSION, { action: "press", ref: "e1", key: "Enter" });
      expect(harness.state.actions).toEqual(["press"]);
    } finally {
      await closeSession(SESSION);
    }
  });
});
