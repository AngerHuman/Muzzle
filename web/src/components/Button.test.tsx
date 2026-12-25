import { afterEach, describe, expect, test } from "bun:test";
import { createRef } from "react";
import { cleanup, click, render } from "../../test/render";
import { Button, IconButton } from "./Button";

afterEach(cleanup);

function button(selector = "button"): HTMLButtonElement {
  const found = document.querySelector<HTMLButtonElement>(selector);
  if (!found) throw new Error(`no button matched ${selector}`);
  return found;
}

describe("Button", () => {
  test("primary is the default variant and type=button the default type", () => {
    render(<Button>Save</Button>);
    const element = button();
    expect(element.className).toBe("button button--primary");
    expect(element.type).toBe("button");
    expect(element.textContent).toBe("Save");
  });

  test("variant and size map onto the existing classes", () => {
    render(
      <Button variant="quiet" size="small">
        Refresh
      </Button>,
    );
    expect(button().className).toBe("button button--quiet button--small");
  });

  test("className is appended after the base classes", () => {
    render(
      <Button className="login-form__submit" type="submit">
        Sign in
      </Button>,
    );
    const element = button();
    expect(element.className).toBe("button button--primary login-form__submit");
    expect(element.type).toBe("submit");
  });

  test("the leading icon renders before the label and stays decorative", () => {
    render(<Button icon="plus">Add</Button>);
    const element = button();
    const svg = element.querySelector("svg");
    expect(svg).not.toBeNull();
    expect(svg?.getAttribute("aria-hidden")).toBe("true");
    expect(svg?.getAttribute("focusable")).toBe("false");
    // Document order: the icon precedes the label text.
    expect(element.firstElementChild).toBe(svg);
    expect(element.textContent).toBe("Add");
  });

  test("size=small applies button--small while the icon stays decorative", () => {
    render(
      <Button icon="plus" size="small">
        Add
      </Button>,
    );
    const element = button();
    expect(element.className).toContain("button--small");
    expect(element.querySelector("svg")?.getAttribute("aria-hidden")).toBe("true");
  });

  test("loading swaps the icon for the spinner, disables and flags aria-busy", () => {
    let clicks = 0;
    render(
      <Button icon="plus" loading onClick={() => (clicks += 1)}>
        Add
      </Button>,
    );
    const element = button();
    expect(element.querySelector(".spinner")).not.toBeNull();
    expect(element.querySelector("svg")).toBeNull();
    expect(element.disabled).toBe(true);
    expect(element.getAttribute("aria-busy")).toBe("true");
    click("button");
    expect(clicks).toBe(0);
  });

  test("not loading leaves aria-busy off", () => {
    render(<Button>Add</Button>);
    expect(button().getAttribute("aria-busy")).toBeNull();
  });

  test("forwards the ref to the native button and fires clicks", () => {
    const ref = createRef<HTMLButtonElement>();
    let clicks = 0;
    render(
      <Button ref={ref} onClick={() => (clicks += 1)}>
        Run
      </Button>,
    );
    expect(ref.current).toBe(button());
    click("button");
    expect(clicks).toBe(1);
  });
});

describe("IconButton", () => {
  test("is an accessible icon-only button", () => {
    render(<IconButton icon="x" label="Close dialog" />);
    const element = button();
    expect(element.className).toBe("icon-button");
    expect(element.getAttribute("aria-label")).toBe("Close dialog");
    expect(element.querySelector("svg")).not.toBeNull();
  });

  test("modifier classes merge onto the base class", () => {
    render(<IconButton className="icon-button--bordered" icon="edit" label="Edit" />);
    expect(button().className).toBe("icon-button icon-button--bordered");
  });

  test("loading replaces the icon with the tiny spinner and disables", () => {
    render(<IconButton icon="download" label="Download" loading />);
    const element = button();
    expect(element.querySelector(".spinner--tiny")).not.toBeNull();
    expect(element.disabled).toBe(true);
    expect(element.getAttribute("aria-busy")).toBe("true");
  });
});
