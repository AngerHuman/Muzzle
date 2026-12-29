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

function mount(
  options: {
    mockApi?: boolean;
    version?: string | null;
    commit?: string | null;
    pendingCount?: number;
    path?: string;
  } = {},
): Probe {
  const navigated: string[] = [];
  let closed = 0;
  const {
    mockApi = false,
    version = "0.2.0",
    commit = "abc1234",
    pendingCount,
    path = "/exclaves",
  } = options;

  render(
    <Sidebar
      path={path}
      user={USER}
      mockApi={mockApi}
      version={version}
      commit={commit}
      menuOpen={false}
      pendingCount={pendingCount}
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

  test("the footer shows the version health reported, not a constant", () => {
    mount({ version: "0.2.0", commit: "abc1234" });

    const footer = document.querySelector(".sidebar__version");
    expect(footer?.textContent).toContain("Muzzle v0.2.0");
    expect(footer?.querySelector("span")?.getAttribute("title")).toBe("commit abc1234");
  });

  test("with no health answer the footer keeps the brand and no version", () => {
    mount({ version: null, commit: null });

    const footer = document.querySelector(".sidebar__version");
    expect(footer?.textContent).toContain("Muzzle");
    expect(footer?.textContent).not.toContain("v0.");
    expect(footer?.querySelector("span")?.getAttribute("title")).toBeNull();
  });

  test("the brand link obeys the same rule", () => {
    const { navigated } = mount();

    const notPrevented = clickLink(navLink("/exclaves"), { metaKey: true });
    expect(notPrevented).toBe(true);
    expect(navigated).toEqual([]);
  });

  test("the Approvals item carries the live pending badge only when count > 0", () => {
    mount({ pendingCount: 3 });
    const badge = document.querySelector(".nav-item__badge");
    expect(badge?.textContent).toBe("3");
    expect(badge?.closest("a")?.getAttribute("href")).toBe("/approvals");
    expect(badge?.getAttribute("title")).toBe("3 pending approvals");

    cleanup();
    mount({ pendingCount: 0 });
    expect(document.querySelector(".nav-item__badge")).toBeNull();

    cleanup();
    mount({ pendingCount: 1 });
    expect(document.querySelector(".nav-item__badge")?.getAttribute("title")).toBe(
      "1 pending approval",
    );
  });

  test("the badge carries a hidden text alternative and replaces the active pip", () => {
    mount({ pendingCount: 2, path: "/approvals" });
    const link = navLink("/approvals");
    const badge = link.querySelector(".nav-item__badge");
    expect(badge?.getAttribute("aria-hidden")).toBe("true");
    // The meaningful text is announced, the numeral is not read raw.
    expect(link.querySelector(".visually-hidden")?.textContent).toBe("2 pending approvals");
    // Badge and active pip share margin-left:auto; only one may render.
    expect(link.querySelector(".nav-item__pip")).toBeNull();
    expect(link.getAttribute("aria-current")).toBe("page");

    cleanup();
    mount({ pendingCount: 0, path: "/approvals" });
    expect(navLink("/approvals").querySelector(".nav-item__pip")).not.toBeNull();
    expect(navLink("/approvals").querySelector(".visually-hidden")).toBeNull();
  });

  test("the Approvals nav item routes like every other item", () => {
    const { navigated, closed } = mount();

    const notPrevented = clickLink(navLink("/approvals"));
    expect(notPrevented).toBe(false);
    expect(navigated).toEqual(["/approvals"]);
    expect(closed()).toBe(1);
  });
});
