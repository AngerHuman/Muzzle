import { afterEach, describe, expect, test } from "bun:test";
import { cleanup, click, render } from "../../test/render";
import { type ToastItem, ToastViewport } from "./Toast";

afterEach(cleanup);

const TOASTS: ToastItem[] = [
  { id: 1, title: "Delete failed", message: "Try again in a moment.", tone: "error" },
  { id: 2, title: "Exclave deleted", tone: "success" },
  { id: 3, title: "Reconnecting", tone: "info" },
];

function renderToasts(onDismiss: (id: number) => void = () => {}) {
  render(<ToastViewport toasts={TOASTS} onDismiss={onDismiss} />);
}

describe("ToastViewport", () => {
  test("a failure interrupts the screen reader, the rest wait their turn", () => {
    renderToasts();

    expect(document.querySelector(".toast--error")?.getAttribute("role")).toBe("alert");
    expect(document.querySelector(".toast--success")?.getAttribute("role")).toBe("status");
    expect(document.querySelector(".toast--info")?.getAttribute("role")).toBe("status");
  });

  test("politeness is declared once, on the toast, not on the container", () => {
    renderToasts();

    expect(document.querySelector(".toast-viewport")?.hasAttribute("aria-live")).toBe(false);
    // One live region per toast: an outer one plus an assertive child announces
    // every error twice.
    expect(document.querySelectorAll("[aria-live]").length).toBe(0);
  });

  test("dismiss reports the id of the toast that was closed", () => {
    const dismissed: number[] = [];
    renderToasts((id) => dismissed.push(id));

    click(".toast--success .toast__close");

    expect(dismissed).toEqual([2]);
  });
});
