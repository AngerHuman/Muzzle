import { Window } from "happy-dom";

/**
 * Registers a DOM for `bun test` (web component tests). Defensive: only sets
 * globals that are missing, so server/client tests in the same run are
 * unaffected (none of them branch on `typeof window`/`document`).
 */
if (typeof globalThis.document === "undefined") {
  // A real URL, not `about:blank`: the shell reads `location.pathname` to pick
  // a page and writes it back on navigation, and an opaque origin refuses both.
  const window = new Window({ url: "http://localhost/" });
  const g = globalThis as Record<string, unknown>;
  g.window = window;
  g.document = window.document;
  g.navigator = window.navigator;
  // `shared/admin-events.ts` derives the WS URL from `location.origin`;
  // without this the effect throws before `new WebSocket` and tests silently
  // exercise zero of the live path.
  g.location = window.location;
  g.HTMLElement = window.HTMLElement;
  g.HTMLInputElement = window.HTMLInputElement;
  g.HTMLTextAreaElement = window.HTMLTextAreaElement;
  g.HTMLSelectElement = window.HTMLSelectElement;
  g.Element = window.Element;
  g.Node = window.Node;
  g.Event = window.Event;
  g.CustomEvent = window.CustomEvent;
  g.KeyboardEvent = window.KeyboardEvent;
  g.MouseEvent = window.MouseEvent;
  g.getComputedStyle = window.getComputedStyle.bind(window);
  g.requestAnimationFrame = ((cb: FrameRequestCallback) =>
    setTimeout(cb, 0)) as unknown as typeof requestAnimationFrame;
  g.cancelAnimationFrame = ((id: number) => clearTimeout(id)) as typeof cancelAnimationFrame;
  // React 19: enable act() in tests.
  g.IS_REACT_ACT_ENVIRONMENT = true;
}
