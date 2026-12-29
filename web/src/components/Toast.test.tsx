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

  test("an action toast renders its button, runs it and dismisses itself", () => {
    const dismissed: number[] = [];
    let acted = 0;
    render(
      <ToastViewport
        toasts={[
          {
            id: 7,
            title: "Approval requested",
            message: "sudo systemctl restart nginx",
            tone: "info",
            action: {
              label: "Review",
              onClick: () => {
                acted += 1;
              },
            },
          },
        ]}
        onDismiss={(id) => dismissed.push(id)}
      />,
    );

    const action = document.querySelector<HTMLButtonElement>(".toast__action");
    expect(action?.textContent).toBe("Review");
    click(".toast__action");
    expect(acted).toBe(1);
    expect(dismissed).toEqual([7]);
  });

  test("a toast without an action renders no action button", () => {
    renderToasts();
    expect(document.querySelector(".toast__action")).toBeNull();
  });
});
