import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { cleanup, render } from "../../test/render";
import type { SessionUser } from "../shared/types";
import { Sidebar } from "./Sidebar";

afterEach(cleanup);

const USER: SessionUser = { name: "Ops", role: "owner" };

interface Probe {
  navigated: string[];
  /** How many times the shell was asked to close the menu. */
  closed: () => number;
}

function mount(): Probe {
  const navigated: string[] = [];
  let closed = 0;

  render(
    <Sidebar
      path="/exclaves"
      user={USER}
      mockApi={false}
      menuOpen={false}
      onNavigate={(path) => navigated.push(path)}
      onLogout={() => {}}
      onCloseMenu={() => {
        closed += 1;
      }}
    />,
  );

  return { navigated, closed: () => closed };
}

function navLink(path: string): HTMLAnchorElement {
  const link = document.querySelector<HTMLAnchorElement>(`a[href='${path}']`);
  if (!link) throw new Error(`no link for ${path}`);
  return link;
}

/** True when the browser's own handling was left alone. */
function clickLink(link: HTMLAnchorElement, init: MouseEventInit = {}): boolean {
  let notPrevented = true;
  act(() => {
    const event = new MouseEvent("click", { bubbles: true, cancelable: true, ...init });
    notPrevented = link.dispatchEvent(event);
  });
  return notPrevented;
}

describe("Sidebar navigation", () => {
  test("a plain click is handled by the shell, without a page load", () => {
    const { navigated, closed } = mount();

    const notPrevented = clickLink(navLink("/secrets"));

    expect(notPrevented).toBe(false);
    expect(navigated).toEqual(["/secrets"]);
    expect(closed()).toBe(1);
  });

  test("a modified click belongs to the browser: new tab, not a route change", () => {
    for (const modifier of ["metaKey", "ctrlKey", "shiftKey", "altKey"] as const) {
      const { navigated, closed } = mount();

      const notPrevented = clickLink(navLink("/logs"), { [modifier]: true });

      expect(notPrevented).toBe(true);
      expect(navigated).toEqual([]);
      expect(closed()).toBe(0);

      cleanup();
    }
  });

  test("the brand link obeys the same rule", () => {
    const { navigated } = mount();

    const notPrevented = clickLink(navLink("/exclaves"), { metaKey: true });
    expect(notPrevented).toBe(true);
    expect(navigated).toEqual([]);
  });
});
