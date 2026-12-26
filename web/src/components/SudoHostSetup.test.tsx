import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { posture, settle } from "../../test/fixtures";
import { cleanup, click, render } from "../../test/render";
import { SudoHostSetup } from "./SudoHostSetup";

afterEach(() => {
  cleanup();
  Reflect.deleteProperty(globalThis.navigator, "clipboard");
  Reflect.deleteProperty(document, "execCommand");
});

function copyButton(container: HTMLElement): HTMLButtonElement | null {
  return container.querySelector<HTMLButtonElement>(".sudo-snippet button");
}

function mockClipboard(writeText: (text: string) => Promise<void>): void {
  Object.defineProperty(globalThis.navigator, "clipboard", {
    value: { writeText },
    configurable: true,
  });
}

describe("SudoHostSetup", () => {
  test("starts closed unless defaultOpen, and the toggle flips aria-expanded", () => {
    const closed = render(<SudoHostSetup posture={posture()} defaultOpen={false} />);
    const toggle = closed.container.querySelector(".sudo-setup-toggle");
    expect(toggle?.getAttribute("aria-expanded")).toBe("false");
    expect(toggle?.getAttribute("aria-controls")).toBe("sudo-host-setup");
    expect(closed.container.querySelector("#sudo-host-setup")).toBeNull();

    click(".sudo-setup-toggle", closed.container);
    expect(toggle?.getAttribute("aria-expanded")).toBe("true");
    expect(closed.container.querySelector("#sudo-host-setup")).not.toBeNull();

    click(".sudo-setup-toggle", closed.container);
    expect(toggle?.getAttribute("aria-expanded")).toBe("false");
    expect(closed.container.querySelector("#sudo-host-setup")).toBeNull();
  });

  test("starts open when defaultOpen", () => {
    const { container } = render(<SudoHostSetup posture={posture()} defaultOpen />);
    expect(container.querySelector(".sudo-setup-toggle")?.getAttribute("aria-expanded")).toBe(
      "true",
    );
    expect(container.querySelector("#sudo-host-setup")).not.toBeNull();
  });

  test("prefills the secret-free command with the posture agent uid", () => {
    const { container } = render(<SudoHostSetup posture={posture()} defaultOpen />);
    expect(container.querySelector("#sudo-host-setup pre")?.textContent).toBe(
      "sudo ./muzzle-mcp --sudo-gate --allow-uid 1000",
    );
    expect(container.querySelector("#sudo-host-setup")?.textContent ?? "").not.toContain("--token");
  });

  test("prefills <uid> when the posture carries no agent uid", () => {
    const { container } = render(
      <SudoHostSetup posture={posture({ agentUid: null })} defaultOpen />,
    );
    expect(container.querySelector("#sudo-host-setup pre")?.textContent).toBe(
      "sudo ./muzzle-mcp --sudo-gate --allow-uid <uid>",
    );
  });

  test("prefills <uid> without a posture at all", () => {
    const { container } = render(<SudoHostSetup posture={null} defaultOpen />);
    expect(container.querySelector("#sudo-host-setup pre")?.textContent).toBe(
      "sudo ./muzzle-mcp --sudo-gate --allow-uid <uid>",
    );
  });

  test("copying writes the command and confirms on the button", async () => {
    const written: string[] = [];
    mockClipboard(async (text) => {
      written.push(text);
    });
    const { container } = render(<SudoHostSetup posture={posture()} defaultOpen />);

    click(".sudo-snippet button", container);
    await settle();

    expect(written).toEqual(["sudo ./muzzle-mcp --sudo-gate --allow-uid 1000"]);
    expect(copyButton(container)?.textContent).toBe("Copied");
  });

  test("a rejected clipboard falls back to execCommand and still succeeds", async () => {
    mockClipboard(() => Promise.reject(new Error("denied")));
    Object.defineProperty(document, "execCommand", { value: () => true, configurable: true });
    const { container } = render(<SudoHostSetup posture={posture()} defaultOpen />);

    click(".sudo-snippet button", container);
    await settle();

    expect(copyButton(container)?.textContent).toBe("Copied");
  });

  test("when both clipboard paths fail the button offers the manual escape", async () => {
    mockClipboard(() => Promise.reject(new Error("denied")));
    Object.defineProperty(document, "execCommand", { value: () => false, configurable: true });
    const { container } = render(<SudoHostSetup posture={posture()} defaultOpen />);

    click(".sudo-snippet button", container);
    await settle();

    expect(copyButton(container)?.textContent).toBe("Copy failed — select manually");
  });

  test("the copy confirmation returns to idle after the timer", async () => {
    mockClipboard(async () => {});
    const { container } = render(<SudoHostSetup posture={posture()} defaultOpen />);

    click(".sudo-snippet button", container);
    await settle();
    expect(copyButton(container)?.textContent).toBe("Copied");

    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 2_100));
    });
    expect(copyButton(container)?.textContent).toBe("Copy");
  });
});
