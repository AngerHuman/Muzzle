import { act, type ReactElement } from "react";
import { createRoot, type Root } from "react-dom/client";

const mounted: Array<{ root: Root; container: HTMLElement }> = [];

/**
 * Unmounts every rendered tree. Test files must register it themselves:
 * `afterEach(cleanup)` — a hook in this shared module does not apply to the
 * importing test file.
 */
export function cleanup(): void {
  while (mounted.length > 0) {
    const { root, container } = mounted.pop() as { root: Root; container: HTMLElement };
    act(() => root.unmount());
    container.remove();
  }
}

/** Renders a component into a happy-dom container, wrapped in act(). */
export function render(element: ReactElement): { container: HTMLElement } {
  const container = document.createElement("div");
  document.body.appendChild(container);
  const root: Root = createRoot(container);
  act(() => {
    root.render(element);
  });
  mounted.push({ root, container });
  return { container };
}

/** act() wrapper for events (clicks, input, keydown). */
export function interact(fn: () => void): void {
  act(fn);
}

/** Fires a submit event on the first form inside the container. */
export function submitForm(container: HTMLElement): void {
  const form = container.querySelector("form") ?? document.querySelector("form");
  if (!form) throw new Error("no form found");
  interact(() => {
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
  });
}

/**
 * Fires submit and waits for the async submit handler (build → download) to
 * settle. Use this whenever the handler awaits; the sync helper leaves React
 * updates outside act() and triggers warnings.
 */
export async function submitFormAsync(container: HTMLElement): Promise<void> {
  const form = container.querySelector("form") ?? document.querySelector("form");
  if (!form) throw new Error("no form found");
  await act(async () => {
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    // Let the handler's promise chain and the resulting state updates flush.
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

/** Fires a click on the first element matching the selector. */
export function click(selector: string, scope: ParentNode = document): void {
  const el = scope.querySelector(selector);
  if (!el) throw new Error(`no element matches ${selector}`);
  interact(() => {
    el.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
  });
}

/** Types into a controlled input/textarea (native setter + input event). */
export function type(selector: string, value: string): void {
  const el = document.querySelector(selector) as HTMLInputElement | HTMLTextAreaElement | null;
  if (!el) throw new Error(`no element matches ${selector}`);
  const proto =
    el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
  if (!setter) throw new Error("no value setter");
  interact(() => {
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
  });
}
