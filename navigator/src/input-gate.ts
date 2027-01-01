/**
 * The shared low-level input gate (HITP Phase 1, PR 1 foundation).
 *
 * One confinement layer for every low-level input path — the browser_act raw
 * mouse ops (click_at/drag) and, from PR 2, the operator-input endpoint:
 *
 * - per-session state tracking of every currently-held key and mouse button
 *   (heldKeys / heldMouseButtons), so a STATEFUL combo — key_down("Control")
 *   followed by key_down("w") / key_press("w") — is refused exactly like the
 *   atomic press("Control+w") combo (the atomic check in native-ui.ts cannot
 *   see held state), and releaseHeldInput() can lift EVERY held key (not only
 *   modifiers) plus every held button on takeover end / teardown;
 * - shortcut refusal through the shared native-ui.ts composeCombo helper
 *   (fail-closed: a refused combo is never dispatched);
 * - releaseHeldInput() lifts every held key/button (stuck-input release on
 *   takeover end / session teardown);
 * - raw page.mouse.* / page.keyboard.* dispatch with NO humanization for
 *   operator input (a human is at the controls; the browser_act humanized
 *   locator clicks are a separate, unchanged path).
 *
 * This module is deliberately downward-only: it imports native-ui.ts and
 * type-only externals, never sessions.ts (the navigator architecture gate
 * bans import cycles), so sessions.ts and session-service.ts depend on it,
 * not the other way round. The host is structural (InputGateHost) — the
 * Session interface satisfies it.
 *
 * Error vocabulary: the gate's own refusal (InputGateError, reason
 * "native_shortcut") is an internal seam — PR 2's operator-input endpoint
 * maps it to the `shortcut_blocked` wire code, which joins the protocol
 * NavigatorErrorCode vocabulary in that PR, not here.
 */
import type { OperatorInputAction, OperatorMouseButton } from "@muzzle/protocol/browser-dto";
import type { Page } from "playwright-core";
import { composeCombo, isDeniedChromeCombo, normalizeModifierKey } from "./native-ui";

/** The per-session held-input state the gate tracks. */
export interface InputGateState {
  /**
   * Every currently-held key: canonical identity -> the original spelling
   * dispatched to page.keyboard.down. Modifier identities are the canonical
   * modifier names ("control", "shift", ...), so an alias-spelled release
   * (key_down("Control") then key_up("ctrl")) still finds and lifts the real
   * held key — the up() is dispatched with the ORIGINAL down spelling.
   * Non-modifier keys are keyed by their exact spelling (Playwright key names
   * are case-sensitive: "a" and "A" are different keys). ALL held keys are
   * tracked, not only modifiers, so releaseHeldInput can lift a stuck "a".
   */
  heldKeys: Map<string, string>;
  /** Currently-held mouse buttons ("left" when a down carried no button). */
  heldMouseButtons: Set<OperatorMouseButton>;
}

/** A fresh, empty gate state — initialized once per session at open. */
export function createInputGateState(): InputGateState {
  return { heldKeys: new Map<string, string>(), heldMouseButtons: new Set<OperatorMouseButton>() };
}

/**
 * The canonical tracking identity of a key: the canonical modifier name for
 * modifier aliases ("Control"/"ctrl"/"Ctrl" all -> "control"), the exact
 * spelling for every other key.
 */
function canonicalKeyIdentity(key: string): string {
  return normalizeModifierKey(key) ?? key;
}

/**
 * The original spellings of the currently-held MODIFIER keys — the input
 * combo composition needs (composeCombo normalizes each entry and ignores
 * non-modifiers, but filtering here keeps the intent explicit). Used by the
 * gate dispatch and the browser_act press refusal (sessions.ts).
 */
export function heldModifierSpellings(state: InputGateState): string[] {
  const spellings: string[] = [];
  for (const [identity, spelling] of state.heldKeys) {
    if (normalizeModifierKey(identity) !== null) spellings.push(spelling);
  }
  return spellings;
}

/** The structural host shape the gate needs — Session satisfies it. */
export interface InputGateHost {
  page: Page;
  inputGate: InputGateState;
}

/**
 * The gate's refusal error. `reason` is the internal discriminant; PR 2's
 * control-api maps "native_shortcut" to the `shortcut_blocked` wire code.
 */
export class InputGateError extends Error {
  constructor(
    message: string,
    readonly reason: "native_shortcut",
  ) {
    super(message);
    this.name = "InputGateError";
  }
}

/**
 * The refusal message — same wording family as the browser_act
 * act_native_shortcut refusal, which keeps its own NavigatorError throw in
 * sessions.ts (error codes and messages there are unchanged).
 */
export const INPUT_GATE_SHORTCUT_MESSAGE =
  "key combo targets native browser UI (tab/window management, tab switching, zoom or chrome focus); browser-chrome shortcuts are unsupported";

/**
 * Whether a new key/action — composed with the currently-held modifiers — is
 * a denied browser-chrome shortcut. Shared by the gate dispatch and the
 * browser_act press refusal (sessions.ts), so both paths refuse identically.
 * With no held modifiers this reduces exactly to the atomic
 * isBrowserChromeShortcut check.
 */
export function isShortcutDenied(heldModifiers: Iterable<string>, key: string): boolean {
  const combo = composeCombo(heldModifiers, key);
  return combo !== null && isDeniedChromeCombo(combo);
}

function refuseShortcut(): never {
  throw new InputGateError(INPUT_GATE_SHORTCUT_MESSAGE, "native_shortcut");
}

// --- raw mouse helpers (shared with the browser_act click_at/drag paths) -------

/**
 * Raw mouse move. The options pass through unchanged so the browser_act drag
 * steps hint keeps its exact dispatch shape.
 */
export async function gateMouseMove(
  host: InputGateHost,
  x: number,
  y: number,
  options?: { steps?: number },
): Promise<void> {
  await host.page.mouse.move(x, y, options);
}

/**
 * Raw mouse down at the current position; tracks the button as held (default
 * "left") after a successful dispatch, so releaseHeldInput can lift a stuck
 * button. With no button argument the dispatch is byte-identical to the
 * pre-gate page.mouse.down() call.
 */
export async function gateMouseDown(
  host: InputGateHost,
  button?: OperatorMouseButton,
): Promise<void> {
  if (button === undefined) {
    await host.page.mouse.down();
  } else {
    await host.page.mouse.down({ button });
  }
  host.inputGate.heldMouseButtons.add(button ?? "left");
}

/**
 * Raw mouse up; stops tracking the button after a successful dispatch. On a
 * failed dispatch the button stays tracked — releaseHeldInput retries the
 * release best-effort (fail-closed for the stuck-input invariant).
 */
export async function gateMouseUp(
  host: InputGateHost,
  button?: OperatorMouseButton,
): Promise<void> {
  if (button === undefined) {
    await host.page.mouse.up();
  } else {
    await host.page.mouse.up({ button });
  }
  host.inputGate.heldMouseButtons.delete(button ?? "left");
}

/**
 * Atomic raw click (down+up at x/y) — no net held-state change. With no
 * button argument the dispatch is byte-identical to the pre-gate
 * page.mouse.click(x, y) call the browser_act click_at path made.
 */
export async function gateMouseClick(
  host: InputGateHost,
  x: number,
  y: number,
  button?: OperatorMouseButton,
): Promise<void> {
  if (button === undefined) {
    await host.page.mouse.click(x, y);
  } else {
    await host.page.mouse.click(x, y, { button });
  }
}

// --- raw keyboard helpers --------------------------------------------------------

/**
 * Raw key down with the stateful shortcut refusal: the combo of the held
 * modifiers with this key is checked BEFORE anything is dispatched
 * (fail-closed). EVERY successfully dispatched key is tracked as held (not
 * only modifiers), keyed by canonical identity, so releaseHeldInput can lift
 * it and an alias-spelled key_up still finds it. A repeat down of an already
 * held canonical key keeps the FIRST spelling (the one a matching up must
 * use), so alias re-presses cannot strand the original key.
 */
export async function gateKeyDown(host: InputGateHost, key: string): Promise<void> {
  if (isShortcutDenied(heldModifierSpellings(host.inputGate), key)) refuseShortcut();
  await host.page.keyboard.down(key);
  const identity = canonicalKeyIdentity(key);
  if (!host.inputGate.heldKeys.has(identity)) host.inputGate.heldKeys.set(identity, key);
}

/**
 * Raw key up — never shortcut-gated (releasing a key cannot trigger browser
 * chrome). The up is dispatched with the spelling that was actually held down
 * (alias-safe: key_down("Control") + key_up("ctrl") releases the real
 * "Control" key; an untracked key uses the caller's spelling). The entry stops
 * being tracked after a successful dispatch; on a failed dispatch it stays
 * tracked so releaseHeldInput retries the release best-effort.
 */
export async function gateKeyUp(host: InputGateHost, key: string): Promise<void> {
  const identity = canonicalKeyIdentity(key);
  const held = host.inputGate.heldKeys.get(identity);
  await host.page.keyboard.up(held ?? key);
  host.inputGate.heldKeys.delete(identity);
}

/**
 * Atomic key press (down+up) with the same stateful shortcut refusal as
 * gateKeyDown — key_press("w") while Control is held is refused exactly like
 * key_down("w") would be. No held-state change (the press is atomic).
 */
export async function gateKeyPress(host: InputGateHost, key: string): Promise<void> {
  if (isShortcutDenied(heldModifierSpellings(host.inputGate), key)) refuseShortcut();
  await host.page.keyboard.press(key);
}

// --- the operator-input dispatch (PR 2 endpoint wires this) -----------------------

/**
 * The validated operator-input shape the gate dispatches. Field presence per
 * action is guaranteed by the OperatorInputDto companion rule upstream —
 * this interface restates that contract structurally; the gate never
 * re-validates wire input (AGENTS.md: structured input is the DTO's job).
 */
export interface OperatorInput {
  action: OperatorInputAction;
  x?: number;
  y?: number;
  button?: OperatorMouseButton;
  deltaX?: number;
  deltaY?: number;
  key?: string;
  text?: string;
}

/**
 * Gate and dispatch one validated operator input directly to
 * page.mouse.* / page.keyboard.* — raw, no humanization. Mouse actions honor
 * their x/y by moving the virtual mouse there first (Playwright's down/up/
 * wheel act at the current position); wheel then dispatches its deltas at
 * that position. Blocked shortcut combos throw InputGateError before any
 * dispatch. PR 2's operator-input endpoint calls this under the session lock.
 */
export async function dispatchOperatorInput(
  host: InputGateHost,
  input: OperatorInput,
): Promise<void> {
  switch (input.action) {
    case "mouse_move":
      await gateMouseMove(host, input.x as number, input.y as number);
      return;
    case "mouse_down":
      await gateMouseMove(host, input.x as number, input.y as number);
      await gateMouseDown(host, input.button);
      return;
    case "mouse_up":
      await gateMouseMove(host, input.x as number, input.y as number);
      await gateMouseUp(host, input.button);
      return;
    case "click":
      await gateMouseClick(host, input.x as number, input.y as number, input.button);
      return;
    case "dblclick":
      if (input.button === undefined) {
        await host.page.mouse.dblclick(input.x as number, input.y as number);
      } else {
        await host.page.mouse.dblclick(input.x as number, input.y as number, {
          button: input.button,
        });
      }
      return;
    case "wheel":
      await gateMouseMove(host, input.x as number, input.y as number);
      await host.page.mouse.wheel(input.deltaX as number, input.deltaY as number);
      return;
    case "key_down":
      await gateKeyDown(host, input.key as string);
      return;
    case "key_up":
      await gateKeyUp(host, input.key as string);
      return;
    case "key_press":
      await gateKeyPress(host, input.key as string);
      return;
    case "insert_text":
      // Text insertion dispatches no key events, so no chrome shortcut can
      // ride it — deliberately not shortcut-gated.
      await host.page.keyboard.insertText(input.text as string);
      return;
    default:
      // Unreachable by contract: OperatorInputDto whitelists the action.
      throw new Error(`unsupported operator input action: ${input.action}`);
  }
}

// --- stuck-input release -----------------------------------------------------------

/**
 * Lift every held key (each with the original down spelling) and mouse button
 * best-effort (a dead driver must not mask the release of the others) and
 * clear the tracked state — the stuck-input release on takeover end (PR 2's
 * takeover-state { active: false }) and available to session teardown. Held
 * entries are released in tracking order.
 */
export async function releaseHeldInput(host: InputGateHost): Promise<void> {
  const { page, inputGate } = host;
  for (const spelling of [...inputGate.heldKeys.values()]) {
    await page.keyboard.up(spelling).catch(() => {});
  }
  inputGate.heldKeys.clear();
  for (const button of [...inputGate.heldMouseButtons]) {
    await page.mouse.up({ button }).catch(() => {});
    inputGate.heldMouseButtons.delete(button);
  }
}
