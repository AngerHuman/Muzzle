import { afterEach, describe, expect, test } from "bun:test";
import { json } from "../../test/fixtures";
import { cleanup, render, submitFormAsync, type } from "../../test/render";
import type { Theme } from "../hooks/useTheme";
import type { SessionUser } from "../shared/types";
import { LoginPage } from "./LoginPage";

const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

const USER: SessionUser = { name: "Ops", role: "owner" };

/** Inert theme state: these tests exercise the form, not the switcher. */
const THEME: Theme = {
  pref: "system",
  resolved: "dark",
  revision: 0,
  setPref: () => {},
  cycle: () => {},
};

/** Records the redeem call and answers with whatever `reply` returns. */
function stubRedeem(reply: () => Response | Promise<Response>): { codes: string[] } {
  const codes: string[] = [];

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    if (!String(input).endsWith("/api/auth/pair/redeem")) return json({ error: "nope" }, 404);
    const body = JSON.parse(String(init?.body ?? "{}")) as { code?: string };
    codes.push(body.code ?? "");
    return reply();
  }) as typeof fetch;

  return { codes };
}

const CODE_INPUT = "input[aria-label='Six-digit pairing code']";

function codeField(): HTMLInputElement {
  const field = document.querySelector<HTMLInputElement>(CODE_INPUT);
  if (!field) throw new Error("no code field");
  return field;
}

function errorText(): string {
  return document.querySelector(".form-error")?.textContent ?? "";
}

function submitDisabled(): boolean {
  const button = Array.from(document.querySelectorAll("button")).find(
    (el) => el.textContent === "Sign in",
  );
  if (!button) throw new Error("no submit button");
  return (button as HTMLButtonElement).disabled;
}

describe("LoginPage version", () => {
  test("the footer shows the version health reported", () => {
    const { container } = render(
      <LoginPage theme={THEME} version="0.2.0" onAuthenticated={() => {}} />,
    );
    const footer = container.querySelector(".login__story-foot");
    expect(footer?.textContent).toContain("Muzzle · v0.2.0");
  });

  test("with no health answer the footer keeps the brand alone", () => {
    const { container } = render(
      <LoginPage theme={THEME} version={null} onAuthenticated={() => {}} />,
    );
    const footer = container.querySelector(".login__story-foot");
    expect(footer?.textContent).toContain("Muzzle");
    expect(footer?.textContent).not.toContain("v0.");
  });
});

describe("LoginPage", () => {
  test("only digits are kept, grouped as 123 456", async () => {
    stubRedeem(() => json({ ok: true, user: USER, expiresAt: "2027-01-01T00:00:00.000Z" }));
    render(<LoginPage theme={THEME} version="0.2.0" onAuthenticated={() => {}} />);

    type(CODE_INPUT, "12ab34");
    expect(codeField().value).toBe("123 4");
    expect(submitDisabled()).toBe(true);

    type(CODE_INPUT, "123456789");
    expect(codeField().value).toBe("123 456");
    expect(submitDisabled()).toBe(false);
  });

  test("a correct code hands the identity to the shell", async () => {
    const stub = stubRedeem(() =>
      json({ ok: true, user: USER, expiresAt: "2027-01-01T00:00:00.000Z" }),
    );
    const seen: SessionUser[] = [];
    const { container } = render(
      <LoginPage theme={THEME} version="0.2.0" onAuthenticated={(user) => seen.push(user)} />,
    );

    type(CODE_INPUT, "123456");
    await submitFormAsync(container);

    // The server gets the bare digits; the space is presentation only.
    expect(stub.codes).toEqual(["123456"]);
    expect(seen).toEqual([USER]);
    expect(errorText()).toBe("");
  });

  test("a wrong code is a typo: the digits stay and the field can be fixed", async () => {
    stubRedeem(() => json({ error: "Invalid or expired code." }, 401));
    const { container } = render(
      <LoginPage theme={THEME} version="0.2.0" onAuthenticated={() => {}} />,
    );

    type(CODE_INPUT, "123456");
    await submitFormAsync(container);

    expect(errorText()).toContain("Wrong code, or it expired.");
    expect(codeField().value).toBe("123 456");
  });

  test("a wrong code marks the field invalid, describes the error and refocuses it", async () => {
    stubRedeem(() => json({ error: "Invalid or expired code." }, 401));
    const { container } = render(
      <LoginPage theme={THEME} version="0.2.0" onAuthenticated={() => {}} />,
    );

    const field = codeField();
    expect(field.getAttribute("aria-invalid")).toBeNull();
    expect(field.getAttribute("aria-describedby")).toBeNull();

    type(CODE_INPUT, "123456");
    await submitFormAsync(container);

    expect(field.getAttribute("aria-invalid")).toBe("true");
    expect(field.getAttribute("aria-describedby")).toBe("login-form-error");
    const error = document.getElementById("login-form-error");
    expect(error?.getAttribute("role")).toBe("alert");
    expect(error?.textContent).toContain("Wrong code");
    // Focus returns to the field with the digits selected for correction.
    expect(document.activeElement).toBe(field);
    expect(field.selectionStart).toBe(0);
    expect(field.selectionEnd).toBe(field.value.length);
    // The digits themselves are preserved.
    expect(field.value).toBe("123 456");
  });

  test("a throttled attempt says to wait and clears the field", async () => {
    stubRedeem(() => json({ error: "Too many attempts." }, 429));
    const { container } = render(
      <LoginPage theme={THEME} version="0.2.0" onAuthenticated={() => {}} />,
    );

    type(CODE_INPUT, "123456");
    await submitFormAsync(container);

    expect(errorText()).toContain("Too many attempts.");
    expect(codeField().value).toBe("");
  });

  test("an unreachable server reads as a sign-in failure, not a wrong code", async () => {
    stubRedeem(() => Promise.reject(new TypeError("Failed to fetch")));
    const { container } = render(
      <LoginPage theme={THEME} version="0.2.0" onAuthenticated={() => {}} />,
    );

    type(CODE_INPUT, "123456");
    await submitFormAsync(container);

    expect(errorText()).toContain("Sign-in failed. Is the server reachable?");
    expect(errorText()).not.toContain("Wrong code");
  });

  test("an unfinished code never reaches the server", async () => {
    const stub = stubRedeem(() => json({ error: "unexpected" }, 500));
    const { container } = render(
      <LoginPage theme={THEME} version="0.2.0" onAuthenticated={() => {}} />,
    );

    type(CODE_INPUT, "12345");
    await submitFormAsync(container);

    expect(stub.codes).toEqual([]);
  });
});
