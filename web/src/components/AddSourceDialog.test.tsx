import { afterEach, describe, expect, mock, test } from "bun:test";
import { act, useState } from "react";
import { json, settle } from "../../test/fixtures";
import { cleanup, render, submitFormAsync, type } from "../../test/render";
import type { SourceKindDescriptor } from "../shared/types";
import { AddSourceDialog } from "./AddSourceDialog";

const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

const KIND: SourceKindDescriptor = {
  kind: "vaultwarden",
  requiresBaseUrl: true,
  config: {
    fields: [
      { name: "email", type: "email", required: true, label: "Account email" },
      { name: "masterPassword", type: "secret", required: true, label: "Master password" },
      { name: "clientId", type: "string", required: false, label: "API client ID" },
      { name: "clientSecret", type: "secret", required: false, label: "API client secret" },
      {
        name: "timeoutMs",
        type: "int",
        required: false,
        min: 100,
        max: 120_000,
        label: "Timeout (ms)",
      },
    ],
    together: [["clientId", "clientSecret"]],
    atLeastOneOf: [],
  },
};

const AT_LEAST_ONE: SourceKindDescriptor = {
  kind: "either",
  requiresBaseUrl: false,
  config: {
    fields: [
      { name: "a", type: "string", required: false, label: "A" },
      { name: "b", type: "secret", required: false, label: "B" },
    ],
    together: [],
    atLeastOneOf: ["a", "b"],
  },
};

interface Call {
  url: string;
  method: string;
  body?: unknown;
}

function stubFetch(
  options: { createStatus?: number; createBody?: unknown; syncStatus?: number } = {},
): Call[] {
  const calls: Call[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ url, method, body });
    if (method === "POST" && url.endsWith("/api/sources")) {
      return json(options.createBody ?? { id: "src_1" }, options.createStatus ?? 201);
    }
    if (method === "POST" && url.endsWith("/sync")) {
      return json(
        { report: { sourceId: "src_1", created: 0, updated: 0, missing: [] } },
        options.syncStatus ?? 200,
      );
    }
    return json({});
  }) as typeof fetch;
  return calls;
}

type Overrides = Partial<{
  open: boolean;
  kinds: SourceKindDescriptor[];
  kindsError: string | null;
  kindsLoading: boolean;
  onClose: () => void;
  onCreated: () => void;
  onRetryKinds: () => void;
}>;

function renderDialog(overrides: Overrides = {}) {
  const onClose = overrides.onClose ?? mock(() => {});
  const onCreated = overrides.onCreated ?? mock(() => {});
  const onRetryKinds = overrides.onRetryKinds ?? mock(() => {});
  const { container } = render(
    <AddSourceDialog
      open
      kinds={[KIND]}
      kindsError={null}
      kindsLoading={false}
      {...overrides}
      onClose={onClose}
      onCreated={onCreated}
      onRetryKinds={onRetryKinds}
    />,
  );
  return { container, onClose, onCreated, onRetryKinds };
}

async function submit(): Promise<void> {
  await submitFormAsync(document.body);
}

function errorText(): string {
  return document.body.querySelector('[role="dialog"] .form-error')?.textContent ?? "";
}

/** Fills the minimum valid set for KIND. */
function fillValid(): void {
  type("#source-name", "home-vault");
  type("#source-base-url", "https://vault.example.com");
  type("#source-config-email", "ops@example.com");
  type("#source-config-masterPassword", "pw");
}

function modeButton(label: string): HTMLButtonElement {
  const button = Array.from(
    document.querySelectorAll<HTMLButtonElement>(".mode-picker__option"),
  ).find((entry) => entry.textContent?.includes(label));
  if (!button) throw new Error(`no mode button "${label}"`);
  return button;
}

async function clickMode(label: string): Promise<void> {
  await act(async () => {
    modeButton(label).dispatchEvent(new MouseEvent("click", { bubbles: true }));
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

function postCalls(calls: Call[]): Call[] {
  return calls.filter((call) => call.method === "POST");
}

function Harness() {
  const [open, setOpen] = useState(true);
  return (
    <>
      <button id="toggle" type="button" onClick={() => setOpen((value) => !value)}>
        toggle
      </button>
      <AddSourceDialog
        open={open}
        kinds={[KIND]}
        kindsError={null}
        kindsLoading={false}
        onClose={() => setOpen(false)}
        onCreated={() => {}}
        onRetryKinds={() => {}}
      />
    </>
  );
}

describe("AddSourceDialog", () => {
  test("posts the trimmed name, verbatim secret and coerced int", async () => {
    const calls = stubFetch();
    const { onCreated, onClose } = renderDialog();

    fillValid();
    type("#source-config-masterPassword", "  pw  ");
    type("#source-config-timeoutMs", "15000");
    await submit();

    const post = calls.find((call) => call.method === "POST" && call.url.endsWith("/api/sources"));
    expect(post?.body).toEqual({
      name: "home-vault",
      kind: "vaultwarden",
      baseUrl: "https://vault.example.com",
      config: {
        email: "ops@example.com",
        masterPassword: "  pw  ",
        timeoutMs: 15_000,
      },
      // Always sent: the initial import runs right after the create, so the
      // modes must be in place before the first item lands.
      defaultModes: { plain: false, inject: true, rest: false },
    });
    // The create is followed by the initial import, and the list is re-read
    // after it so the imported state shows up.
    expect(calls.some((call) => call.url.endsWith("/api/sources/src_1/sync"))).toBe(true);
    expect(onCreated).toHaveBeenCalled();
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  test("rejects an empty name", async () => {
    stubFetch();
    renderDialog();
    type("#source-base-url", "https://vault.example.com");
    await submit();
    expect(errorText()).toContain("A name is required.");
  });

  test("rejects a name that violates the server's NAME_RE", async () => {
    stubFetch();
    renderDialog();
    type("#source-name", "Home Vault");
    await submit();
    expect(errorText()).toContain("1–32 lowercase letters");
  });

  test("requires a server URL for kinds that need one", async () => {
    stubFetch();
    renderDialog();
    type("#source-name", "home-vault");
    await submit();
    expect(errorText()).toContain("A server URL is required.");
  });

  test("rejects a non-absolute server URL", async () => {
    stubFetch();
    renderDialog();
    type("#source-name", "home-vault");
    type("#source-base-url", "vault.example.com");
    await submit();
    expect(errorText()).toContain("must start with http:// or https://");
  });

  test("requires required config fields", async () => {
    stubFetch();
    renderDialog();
    type("#source-name", "home-vault");
    type("#source-base-url", "https://vault.example.com");
    await submit();
    expect(errorText()).toContain("Account email is required.");
  });

  test("rejects a malformed email", async () => {
    stubFetch();
    renderDialog();
    type("#source-name", "home-vault");
    type("#source-base-url", "https://vault.example.com");
    type("#source-config-email", "not-an-email");
    await submit();
    expect(errorText()).toContain("must be a valid email address");
  });

  test("rejects a partial together group", async () => {
    stubFetch();
    renderDialog();
    fillValid();
    type("#source-config-clientId", "only-id");
    await submit();
    expect(errorText()).toContain(
      "Provide all of API client ID, API client secret or none of them.",
    );
  });

  test("rejects Infinity and out-of-range ints instead of posting null", async () => {
    const calls = stubFetch();
    renderDialog();
    fillValid();
    type("#source-config-timeoutMs", "1e999");
    await submit();
    expect(errorText()).toContain("must be a whole number");
    expect(calls.filter((call) => call.method === "POST")).toEqual([]);
  });

  test("enforces atLeastOneOf from the server schema", async () => {
    stubFetch();
    renderDialog({ kinds: [AT_LEAST_ONE] });
    type("#source-name", "either-source");
    await submit();
    expect(errorText()).toContain("Provide one of: A, B.");
  });

  test("shows a server create error and keeps the dialog open", async () => {
    stubFetch({ createStatus: 409, createBody: { error: "Source already exists." } });
    const { onClose } = renderDialog();
    fillValid();
    await submit();
    expect(errorText()).toContain("Source already exists.");
    expect(onClose).not.toHaveBeenCalled();
  });

  test("closes and reloads even when the best-effort initial sync fails", async () => {
    stubFetch({ syncStatus: 500 });
    const { onCreated, onClose } = renderDialog();
    fillValid();
    await submit();
    await settle();
    // Once on create, once after the sync settles: the failed sync still
    // reloads, so the health error the server recorded becomes visible.
    expect(onCreated).toHaveBeenCalledTimes(2);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  test("custom default modes ride along on the create", async () => {
    const calls = stubFetch();
    renderDialog();

    fillValid();
    const plain = Array.from(
      document.querySelectorAll<HTMLButtonElement>(".mode-picker__option"),
    ).find((button) => button.textContent?.includes("Plain"));
    await act(async () => {
      plain?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    await submit();

    const post = calls.find((call) => call.method === "POST" && call.url.endsWith("/api/sources"));
    expect(post?.body).toMatchObject({
      defaultModes: { plain: true, inject: true, rest: false },
    });
  });

  test("surfaces a 404 with Retry and no submit button", async () => {
    stubFetch();
    const { onRetryKinds } = renderDialog({ kinds: [], kindsError: "kinds 404" });

    expect(errorText()).toContain("kinds 404");
    expect(document.body.querySelector('[role="dialog"] button[type="submit"]')).toBeNull();
    const retry = document.body.querySelector('[role="dialog"] .dialog__actions button');
    expect(retry?.textContent).toContain("Retry");
    await act(async () => {
      retry?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(onRetryKinds).toHaveBeenCalledTimes(1);
  });

  test("shows a loading state with no submit button while kinds load", async () => {
    stubFetch();
    renderDialog({ kinds: [], kindsLoading: true });

    expect(document.body.querySelector('[role="dialog"]')?.textContent).toContain(
      "Reading source kinds…",
    );
    expect(document.body.querySelector('[role="dialog"] button[type="submit"]')).toBeNull();
  });

  test("resets the form on reopen", async () => {
    stubFetch();
    render(<Harness />);
    await settle();

    type("#source-name", "typed-value");
    const toggle = document.body.querySelector("#toggle") as HTMLButtonElement;
    await act(async () => {
      toggle.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(document.body.querySelector("#source-name")).toBeNull();

    await act(async () => {
      toggle.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect((document.body.querySelector("#source-name") as HTMLInputElement).value).toBe("");
  });
});

describe("AddSourceDialog mode picker (shared ModesFieldset)", () => {
  test("toggling each mode flips aria-pressed and rides in the create payload", async () => {
    const calls = stubFetch();
    renderDialog();
    fillValid();

    // Defaults: plain off, inject on, rest off.
    expect(modeButton("Plain").getAttribute("aria-pressed")).toBe("false");
    expect(modeButton("Inject").getAttribute("aria-pressed")).toBe("true");
    expect(modeButton("REST").getAttribute("aria-pressed")).toBe("false");

    await clickMode("Plain");
    await clickMode("Inject");
    await clickMode("REST");

    expect(modeButton("Plain").getAttribute("aria-pressed")).toBe("true");
    expect(modeButton("Inject").getAttribute("aria-pressed")).toBe("false");
    expect(modeButton("REST").getAttribute("aria-pressed")).toBe("true");

    await submit();
    const post = postCalls(calls).find((call) => call.url.endsWith("/api/sources"));
    expect(post?.body).toMatchObject({
      defaultModes: { plain: true, inject: false, rest: true },
    });
  });

  test("toggling a mode clears a shown validation error", async () => {
    stubFetch();
    renderDialog();
    await submit();
    expect(errorText()).toContain("A name is required.");

    await clickMode("REST");
    expect(errorText()).toBe("");
  });

  test("enabling plain shows the warning callout; disabling hides it", async () => {
    stubFetch();
    renderDialog();
    expect(document.querySelector(".callout")).toBeNull();

    await clickMode("Plain");
    expect(document.querySelector(".callout")?.textContent).toContain("Plain access is dangerous");

    await clickMode("Plain");
    expect(document.querySelector(".callout")).toBeNull();
  });

  test("renders the create-flow hint text under the picker", () => {
    stubFetch();
    renderDialog();
    expect(document.querySelector(".field--modes .field__hint")?.textContent).toContain(
      "Applied to the items imported from this source. Set before the first import runs.",
    );
  });
});
