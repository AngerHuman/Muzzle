import { afterEach, describe, expect, test } from "bun:test";
import { cleanup, click, interact, render } from "../../test/render";
import { ConfirmDialog } from "./ConfirmDialog";

afterEach(cleanup);

function renderDialog(props: Partial<Parameters<typeof ConfirmDialog>[0]> = {}) {
  const calls = { close: 0, confirm: 0 };
  render(
    <ConfirmDialog
      open
      title="Delete exclave"
      description="This cannot be undone."
      confirmLabel="Delete"
      onClose={() => {
        calls.close += 1;
      }}
      onConfirm={() => {
        calls.confirm += 1;
      }}
      {...props}
    />,
  );
  return calls;
}

describe("ConfirmDialog", () => {
  test("open=false renders nothing", () => {
    render(
      <ConfirmDialog
        open={false}
        title="t"
        description="d"
        confirmLabel="c"
        onClose={() => {}}
        onConfirm={() => {}}
      />,
    );
    expect(document.querySelector(".dialog")).toBeNull();
  });

  test("renders into a portal on document.body with alertdialog role", () => {
    renderDialog();
    const dialog = document.body.querySelector('[role="alertdialog"]');
    expect(dialog).not.toBeNull();
    expect(dialog?.textContent).toContain("Delete exclave");
    expect(dialog?.textContent).toContain("This cannot be undone.");
  });

  test("Escape calls onClose when not pending", () => {
    const calls = renderDialog();
    interact(() => {
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
    });
    expect(calls.close).toBe(1);
  });

  test("Escape and backdrop are blocked while pending", () => {
    const calls = renderDialog({ pending: true });
    interact(() => {
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
    });
    click(".dialog-backdrop__dismiss");
    expect(calls.close).toBe(0);
    // buttons are disabled
    const buttons = document.querySelectorAll(".dialog__actions button");
    for (const button of buttons) {
      expect((button as HTMLButtonElement).disabled).toBe(true);
    }
  });

  test("confirm button calls onConfirm, cancel calls onClose", () => {
    const calls = renderDialog();
    click(".button--danger");
    expect(calls.confirm).toBe(1);
    click(".button--ghost");
    expect(calls.close).toBe(1);
  });

  test("shows error with role=alert", () => {
    renderDialog({ error: "boom" });
    const alert = document.querySelector('.form-error[role="alert"]');
    expect(alert?.textContent).toContain("boom");
  });
});
