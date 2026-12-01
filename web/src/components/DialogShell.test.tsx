import { afterEach, describe, expect, test } from "bun:test";
import { act, useRef, useState } from "react";
import { cleanup, click, render } from "../../test/render";
import { Button } from "./Button";
import { DialogShell } from "./Ui";

afterEach(cleanup);

async function tick(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

function active(): HTMLElement | null {
  return document.activeElement as HTMLElement | null;
}

function label(): string {
  return active()?.getAttribute("aria-label") ?? active()?.textContent ?? "";
}

/** A page whose button opens the dialog, the way every caller does it. */
function Page({ useInitialFocus = false }: { useInitialFocus?: boolean }) {
  const [open, setOpen] = useState(false);
  const fieldRef = useRef<HTMLInputElement>(null);

  return (
    <>
      <button type="button" data-action="open" onClick={() => setOpen(true)}>
        Open
      </button>
      <DialogShell
        open={open}
        eyebrow="Testing"
        title="A dialog"
        titleId="probe-title"
        onClose={() => setOpen(false)}
        onSubmit={(event) => event.preventDefault()}
        submitLabel="Save"
        initialFocusRef={useInitialFocus ? fieldRef : undefined}
      >
        <label className="field">
          <span className="field__label">First</span>
          <input ref={fieldRef} aria-label="First field" />
        </label>
        <label className="field">
          <span className="field__label">Second</span>
          <input aria-label="Second field" />
        </label>
      </DialogShell>
    </>
  );
}

/** A dialog that cannot be dismissed: the saving/building state. */
function Blocked() {
  const [open, setOpen] = useState(true);

  return (
    <DialogShell
      open={open}
      eyebrow="Testing"
      title="Blocked"
      titleId="blocked-title"
      blocked
      onClose={() => setOpen(false)}
    >
      <Button>Inside</Button>
    </DialogShell>
  );
}

async function openDialog(): Promise<void> {
  click("[data-action='open']");
  await tick();
}

function pressEscape(): void {
  act(() => {
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  });
}

function pressTab(shiftKey = false): void {
  act(() => {
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "Tab", shiftKey, bubbles: true }));
  });
}

/**
 * The delete flow: a detail dialog with a confirm on top of it. Both are open
 * at once — that is what the pages render (the confirm stays in the tree and
 * only its `open` flips).
 */
function Stacked() {
  const [detail, setDetail] = useState(true);
  const [confirm, setConfirm] = useState(true);

  return (
    <>
      <DialogShell
        open={detail}
        eyebrow="Detail"
        title="Detail"
        titleId="stack-detail"
        onClose={() => setDetail(false)}
      >
        <input aria-label="Detail field" />
        <Button>Detail action</Button>
      </DialogShell>
      <DialogShell
        open={confirm}
        eyebrow="Confirmation"
        title="Confirm"
        titleId="stack-confirm"
        role="alertdialog"
        compact
        onClose={() => setConfirm(false)}
      >
        <Button>Confirm action</Button>
      </DialogShell>
    </>
  );
}

/**
 * A dialog whose preferred focus target changes while it is open — the shape
 * `AddSourceDialog` has (`kindsError ? retryRef : kindsLoading ? cancelRef :
 * nameRef`).
 */
function ChangingTarget() {
  const [retrying, setRetrying] = useState(false);
  const firstRef = useRef<HTMLInputElement>(null);
  const retryRef = useRef<HTMLInputElement>(null);

  return (
    <>
      <button type="button" data-action="fail" onClick={() => setRetrying(true)}>
        fail
      </button>
      <DialogShell
        open
        eyebrow="Testing"
        title="Changing"
        titleId="changing-title"
        onClose={() => {}}
        initialFocusRef={retrying ? retryRef : firstRef}
      >
        <input ref={firstRef} aria-label="First field" />
        <input ref={retryRef} aria-label="Retry field" />
      </DialogShell>
    </>
  );
}

/** A dialog whose first candidates cannot take (or should not get) a focus. */
function Unfocusable() {
  const [open, setOpen] = useState(true);

  return (
    <DialogShell
      open={open}
      eyebrow="Testing"
      title="Guarded"
      titleId="guarded-title"
      onClose={() => setOpen(false)}
    >
      <input type="hidden" name="csrf" defaultValue="token" />
      <input aria-label="Taken out of the tab order" tabIndex={-1} />
      <input aria-label="Real field" />
    </DialogShell>
  );
}

function dialogOf(titleId: string): HTMLElement | null {
  return document.getElementById(titleId)?.closest(".dialog") ?? null;
}

describe("DialogShell focus", () => {
  test("opening focuses the first control in the body, not the close button", async () => {
    render(<Page />);
    await openDialog();
    expect(label()).toBe("First field");
  });

  test("initialFocusRef picks the control to start on", async () => {
    render(<Page useInitialFocus />);
    await openDialog();
    expect(label()).toBe("First field");
  });

  test("Tab wraps from the last control to the first, Shift+Tab back", async () => {
    render(<Page />);
    await openDialog();

    // The footer pair is the end of the dialog in DOM order.
    const submit = Array.from(document.querySelectorAll(".dialog__actions button")).at(-1);
    act(() => (submit as HTMLButtonElement).focus());

    act(() => {
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "Tab", bubbles: true }));
    });
    // Wrapped past the end: the dialog's first control takes it back.
    expect(label()).toBe("Close dialog");

    act(() => {
      window.dispatchEvent(
        new KeyboardEvent("keydown", { key: "Tab", shiftKey: true, bubbles: true }),
      );
    });
    expect(active()).toBe(submit as HTMLElement);
  });

  test("Tab never leaves the dialog", async () => {
    render(<Page />);
    await openDialog();

    const outside = document.querySelector("[data-action='open']") as HTMLButtonElement;
    act(() => outside.focus());
    expect(active()).toBe(outside);

    act(() => {
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "Tab", bubbles: true }));
    });
    expect(document.querySelector(".dialog")?.contains(active())).toBe(true);
  });

  test("closing returns focus to the trigger", async () => {
    render(<Page />);
    await openDialog();
    expect(document.querySelector(".dialog")).not.toBeNull();

    click(".dialog__actions button");
    await tick();

    expect(document.querySelector(".dialog")).toBeNull();
    expect(label()).toBe("Open");
  });

  test("the backdrop and the close button are announced differently", async () => {
    render(<Page />);
    await openDialog();

    const backdrop = document.querySelector(".dialog-backdrop__dismiss");
    const close = document.querySelector(".dialog__head .icon-button");
    expect(backdrop?.getAttribute("aria-label")).toBe("Dismiss dialog");
    expect(close?.getAttribute("aria-label")).toBe("Close dialog");
  });

  test("the page behind does not scroll while the dialog is open", async () => {
    render(<Page />);
    expect(document.body.style.overflow).toBe("");
    await openDialog();
    expect(document.body.style.overflow).toBe("hidden");

    click(".dialog__actions button");
    await tick();
    expect(document.body.style.overflow).toBe("");
  });

  test("a new focus target mid-form does not pull the caret back", async () => {
    render(<ChangingTarget />);
    await tick();
    expect(label()).toBe("First field");

    // The caller switched its preferred target (the read failed, the retry
    // button appeared). The effect must not restart: its cleanup would hand
    // the focus back under the modal and then take it again.
    click("[data-action='fail']");
    await tick();
    expect(label()).toBe("First field");
  });

  test("the initial focus lands on the first control that can take it", async () => {
    render(<Unfocusable />);
    await tick();

    // Not the hidden input (a focus on it is a no-op, so the caret would stay
    // on <body>) and not the one the author removed from the tab order.
    expect(label()).toBe("Real field");
  });

  test("a blocked dialog ignores Escape but keeps the trap", async () => {
    render(<Blocked />);
    await tick();

    act(() => {
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    });
    expect(document.querySelector(".dialog")).not.toBeNull();

    act(() => {
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "Tab", bubbles: true }));
    });
    expect(document.querySelector(".dialog")?.contains(active())).toBe(true);
  });
});

describe("DialogShell stack", () => {
  test("Escape closes the top dialog only, not both", async () => {
    render(<Stacked />);
    await tick();
    expect(dialogOf("stack-detail")).not.toBeNull();
    expect(dialogOf("stack-confirm")).not.toBeNull();

    pressEscape();
    await tick();

    expect(dialogOf("stack-confirm")).toBeNull();
    expect(dialogOf("stack-detail")).not.toBeNull();
  });

  test("the body stays locked while a dialog is still open", async () => {
    render(<Stacked />);
    await tick();
    expect(document.body.style.overflow).toBe("hidden");

    pressEscape();
    await tick();
    // One modal is left on screen: the page behind it must not scroll.
    expect(document.body.style.overflow).toBe("hidden");

    pressEscape();
    await tick();
    expect(dialogOf("stack-detail")).toBeNull();
    expect(document.body.style.overflow).toBe("");
  });

  test("the focus goes to the dialog underneath, not to the body", async () => {
    render(<Stacked />);
    await tick();

    pressEscape();
    await tick();

    expect(active()).not.toBe(document.body);
    expect(dialogOf("stack-detail")?.contains(active())).toBe(true);
  });

  test("the tab trap belongs to the top dialog", async () => {
    render(<Stacked />);
    await tick();
    act(() => dialogOf("stack-confirm")?.querySelector("button")?.focus());

    pressTab();

    expect(dialogOf("stack-confirm")?.contains(active())).toBe(true);
    expect(dialogOf("stack-detail")?.contains(active())).toBe(false);
  });
});
