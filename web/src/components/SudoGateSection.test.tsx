import { afterEach, describe, expect, test } from "bun:test";
import { act, type ReactElement } from "react";
import { exclave, json, posture, settle, sudoState } from "../../test/fixtures";
import { renderLive } from "../../test/live";
import { cleanup, click } from "../../test/render";
import { installStubWebSocket, lastSocket, restoreStubs } from "../../test/stub-websocket";
import { useAdminLive } from "../shared/admin-live";
import type { ExclaveRecord } from "../shared/types";
import { SudoGateSection } from "./SudoGateSection";

// Tests the REAL <SudoGateSection> container under AdminLiveProvider: the record
// arrives through a hub snapshot, mutations are real REST calls (stubbed fetch),
// and confirmed fields land back through the provider's narrow patchSudo.
// Badge/formatting matrices and the host-setup snippet live in sudo-format.test.ts
// and SudoHostSetup.test.tsx — not duplicated here.
const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  restoreStubs();
  globalThis.fetch = realFetch;
});

type Call = { method: string; url: string; body: unknown };
type Handler = (body: unknown) => Response | Promise<Response>;
type Handlers = { latest: Handler; patch: Handler; revoke: Handler; list: Handler };

/** Recording fetch router for the four endpoints the real container touches. */
function stubApi(overrides: Partial<Handlers> = {}): { calls: Call[] } {
  const calls: Call[] = [];
  const handlers: Handlers = {
    latest: () => json({ version: "2.0.0", tag: "execd-v2.0.0" }),
    patch: () => json(exclave({ sudo: sudoState() })),
    revoke: () => json({ revoked: true, pushed: true }),
    list: () => json([exclave({ sudo: sudoState() })]),
    ...overrides,
  };
  const routes: Array<[string, string, keyof Handlers]> = [
    ["GET", "/api/execd/latest", "latest"],
    ["PATCH", "/api/exclaves/ex_1/sudo", "patch"],
    ["POST", "/api/exclaves/ex_1/sudo/revoke", "revoke"],
    ["GET", "/api/exclaves", "list"],
  ];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const raw = typeof init?.body === "string" ? init.body : null;
    const body: unknown = raw === null ? null : JSON.parse(raw);
    calls.push({ method, url, body });
    const route = routes.find(([m, suffix]) => m === method && url.endsWith(suffix));
    return route ? await handlers[route[2]](body) : json({ error: "not found" }, 404);
  }) as typeof fetch;
  return { calls };
}

function callsTo(api: { calls: Call[] }, method: string, suffix: string): Call[] {
  return api.calls.filter((call) => call.method === method && call.url.endsWith(suffix));
}

/** Mirrors ExclavesPage: the record is read from the shared hub state, so a
 * confirmed patchSudo or a WS frame re-renders the section — the real production
 * wiring, not a prop drilled by the test. */
function LiveGate(): ReactElement | null {
  const live = useAdminLive();
  const record = live.exclaves?.find((row) => row.id === "ex_1") ?? null;
  return record === null ? null : <SudoGateSection exclave={record} />;
}

function fire(message: unknown): void {
  act(() => lastSocket().fireMessage(message));
}

/** Installs the stub socket + REST router, then paints `record` via a hub snapshot. */
async function mountGate(
  record: ExclaveRecord,
  overrides: Partial<Handlers> = {},
): Promise<{ container: HTMLElement; api: { calls: Call[] } }> {
  installStubWebSocket();
  const api = stubApi(overrides);
  const { container } = renderLive(<LiveGate />);
  act(() => lastSocket().fireOpen());
  fire({ type: "snapshot", stats: {}, exclaves: [record], sessions: [] });
  await settle();
  return { container, api };
}

function switchEl(scope: ParentNode): HTMLButtonElement {
  const el = scope.querySelector<HTMLButtonElement>('.sudo-switch[role="switch"]');
  if (!el) throw new Error("no sudo switch rendered");
  return el;
}

function dialog(): HTMLElement | null {
  return document.querySelector<HTMLElement>('[role="alertdialog"]');
}

function withHost(hostId: string) {
  return posture({ executor: { ...posture().executor, hostId } });
}

describe("SudoGateSection container", () => {
  test("paints the hub snapshot, exposes the switch semantics, reads the latest release", async () => {
    const { container, api } = await mountGate(exclave({ sudo: sudoState({ enabled: false }) }), {
      latest: () => json({ version: "2.1.0", tag: "execd-v2.1.0" }),
    });

    const section = container.querySelector("section.sudo-section");
    expect(section?.getAttribute("aria-labelledby")).toBe("sudo-gate-heading");
    expect(container.querySelector("#sudo-gate-heading")?.textContent).toBe("Sudo gate");
    const toggle = switchEl(container);
    expect(toggle.getAttribute("aria-checked")).toBe("false");
    expect(toggle.getAttribute("aria-labelledby")).toBe("sudo-gate-toggle-label");
    expect(container.querySelector("#sudo-gate-toggle-label")?.textContent).toBe("Allow sudo");
    expect(container.querySelector('.icon-button[aria-label="Refresh posture"]')).not.toBeNull();
    // The badge is driven by the real latest-release REST read on mount.
    expect(callsTo(api, "GET", "/api/execd/latest")).toHaveLength(1);
    expect(container.querySelector(".status-pill")?.textContent).toContain(
      "update available (execd 2.1.0)",
    );
  });

  test("enabling PATCHes {enabled:true} once per settled run and applies only that field", async () => {
    let release: (response: Response) => void = () => {};
    const held = new Promise<Response>((resolve) => {
      release = resolve;
    });
    const { container, api } = await mountGate(exclave({ sudo: sudoState({ enabled: false }) }), {
      patch: () => held,
    });

    // A double click cannot stack two mutations (singleFlight).
    click(".sudo-switch", container);
    click(".sudo-switch", container);
    expect(callsTo(api, "PATCH", "/api/exclaves/ex_1/sudo")).toHaveLength(1);

    release(json(exclave({ sudo: sudoState({ enabled: true }) })));
    await settle();

    // Enabling is one click — no confirmation dialog.
    expect(dialog()).toBeNull();
    const patches = callsTo(api, "PATCH", "/api/exclaves/ex_1/sudo");
    expect(patches).toHaveLength(1);
    expect(patches[0]?.body).toEqual({ enabled: true });
    // The confirmed field landed back through the provider's patchSudo.
    expect(switchEl(container).getAttribute("aria-checked")).toBe("true");
  });

  test("a presence frame that lands mid-PATCH is not rolled back by the response", async () => {
    // The PATCH answer carries a STALE sudo; a fresher posture arrived over
    // the socket while the request was in flight. Only the mutated field may
    // be applied — the frame must survive (H29).
    let release: (response: Response) => void = () => {};
    const held = new Promise<Response>((resolve) => {
      release = resolve;
    });
    const { container } = await mountGate(exclave({ sudo: sudoState({ enabled: false }) }), {
      patch: () => held,
    });

    click(".sudo-switch", container);
    fire({
      type: "exclave.updated",
      exclave: exclave({
        sudo: sudoState({ enabled: false, posture: withHost("host_fresh_0002") }),
      }),
    });
    await settle();
    expect(container.textContent).toContain("host=host_fresh_0002");

    // The server answers with its own stale view of the record.
    release(
      json(exclave({ sudo: sudoState({ enabled: true, posture: withHost("host_stale_0001") }) })),
    );
    await settle();

    expect(switchEl(container).getAttribute("aria-checked")).toBe("true");
    expect(container.textContent).toContain("host=host_fresh_0002");
    expect(container.textContent).not.toContain("host_stale_0001");
  });

  test("mutation errors surface honestly: 409, 404 and a failed close", async () => {
    const busy = await mountGate(exclave({ sudo: sudoState({ enabled: false }) }), {
      patch: () => json({ error: "Sudo gate busy" }, 409),
    });
    click(".sudo-switch", busy.container);
    await settle();
    expect(switchEl(busy.container).getAttribute("aria-checked")).toBe("false");
    expect(busy.container.querySelector('.form-error[role="alert"]')?.textContent).toContain(
      "Sudo gate busy",
    );

    const gone = await mountGate(exclave({ sudo: sudoState({ enabled: false }) }), {
      patch: () => json({ error: "Exclave not found" }, 404),
    });
    click(".sudo-switch", gone.container);
    await settle();
    expect(gone.container.querySelector('.form-error[role="alert"]')?.textContent).toContain(
      "This exclave no longer exists.",
    );
    expect(switchEl(gone.container).disabled).toBe(true);

    const failed = await mountGate(exclave({ sudo: sudoState({ enabled: true }) }), {
      patch: () => json({ error: "Hub unreachable" }, 500),
    });
    click(".sudo-switch", failed.container);
    await settle();
    click('[role="alertdialog"] .button--danger');
    await settle();
    expect(dialog()?.querySelector(".form-error")?.textContent).toContain("Hub unreachable");
    expect(switchEl(failed.container).getAttribute("aria-checked")).toBe("true");
  });

  test("switching off asks first: cancel sends nothing, confirm PATCHes {enabled:false}", async () => {
    const { container, api } = await mountGate(exclave({ sudo: sudoState({ enabled: true }) }));
    const patches = () => callsTo(api, "PATCH", "/api/exclaves/ex_1/sudo");

    click(".sudo-switch", container);
    await settle();
    expect(dialog()?.textContent).toContain("Turn off sudo?");
    expect(patches()).toHaveLength(0);

    click('[role="alertdialog"] .button--ghost');
    await settle();
    expect(dialog()).toBeNull();
    expect(patches()).toHaveLength(0);
    expect(switchEl(container).getAttribute("aria-checked")).toBe("true");

    click(".sudo-switch", container);
    await settle();
    click('[role="alertdialog"] .button--danger');
    await settle();
    expect(patches()).toHaveLength(1);
    expect(patches()[0]?.body).toEqual({ enabled: false });
    expect(dialog()).toBeNull();
    expect(switchEl(container).getAttribute("aria-checked")).toBe("false");
  });

  test("refresh resyncs over the live socket, then falls back to REST when the feed drops", async () => {
    const fresh = exclave({ sudo: sudoState({ posture: withHost("host_rest_0003") }) });
    const { container, api } = await mountGate(exclave({ sudo: sudoState() }), {
      list: () => json([fresh]),
    });
    const socket = lastSocket();
    const refresh = '.icon-button[aria-label="Refresh posture"]';

    // Feed up: the refresh asks the hub for a resync — no REST read.
    click(refresh, container);
    await settle();
    expect(socket.sentTypes()).toContain("resync");
    expect(callsTo(api, "GET", "/api/exclaves")).toHaveLength(0);

    // Feed down: the table keeps the last snapshot and refresh goes REST.
    act(() => socket.fireClose());
    click(refresh, container);
    await settle();
    expect(callsTo(api, "GET", "/api/exclaves")).toHaveLength(1);
    // No second resync frame was sent — the REST answer's sudo was applied.
    expect(socket.sentTypes().filter((type) => type === "resync")).toHaveLength(1);
    expect(container.textContent).toContain("host=host_rest_0003");
  });

  test("revoke & kill confirms over REST, closes the gate and announces the push", async () => {
    const { container, api } = await mountGate(exclave({ sudo: sudoState({ enabled: true }) }));

    click(".sudo-actions button", container);
    await settle();
    expect(dialog()?.textContent).toContain("Revoke sudo for this exclave?");
    click('[role="alertdialog"] .button--danger');
    await settle();

    const revokes = callsTo(api, "POST", "/api/exclaves/ex_1/sudo/revoke");
    expect(revokes).toHaveLength(1);
    expect(revokes[0]?.body).toEqual({ killInFlight: true });
    expect(dialog()).toBeNull();
    expect(switchEl(container).getAttribute("aria-checked")).toBe("false");
    expect(container.querySelector('.sudo-notice[role="status"]')?.textContent).toContain(
      "Sudo revoked and kill signal sent to the exclave.",
    );
  });

  test("an unpushed revocation is reported honestly; an error keeps the dialog open", async () => {
    const offline = await mountGate(exclave({ sudo: sudoState({ enabled: true }) }), {
      revoke: () => json({ revoked: true, pushed: false }),
    });
    click(".sudo-actions button", offline.container);
    await settle();
    click('[role="alertdialog"] .button--danger');
    await settle();
    expect(offline.container.querySelector('.sudo-notice[role="status"]')?.textContent).toContain(
      "Exclave is offline — in-flight kill could not be delivered.",
    );

    const failed = await mountGate(exclave({ sudo: sudoState({ enabled: true }) }), {
      revoke: () => json({ error: "Hub unreachable" }, 500),
    });
    click(".sudo-actions button", failed.container);
    await settle();
    click('[role="alertdialog"] .button--danger');
    await settle();
    expect(dialog()?.querySelector(".form-error")?.textContent).toContain("Hub unreachable");
    expect(switchEl(failed.container).getAttribute("aria-checked")).toBe("true");
  });

  test("a revoked exclave drops the mutation controls", async () => {
    const { container } = await mountGate(exclave({ status: "revoked", sudo: sudoState() }));

    expect(switchEl(container).disabled).toBe(true);
    expect(container.textContent).not.toContain("Revoke & Kill");
    expect(container.querySelector(".sudo-setup-toggle")).toBeNull();
  });
});

describe("SudoGateSection policy selector (PR 4)", () => {
  /** Sets the controlled policy select via the native setter + change event. */
  function setPolicy(container: HTMLElement, value: string): void {
    const el = container.querySelector<HTMLSelectElement>("#sudo-policy");
    if (!el) throw new Error("no policy select rendered");
    const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
    if (!setter) throw new Error("no value setter");
    act(() => {
      setter.call(el, value);
      el.dispatchEvent(new Event("change", { bubbles: true }));
    });
  }

  test("shows the current policy, offers approve, and keeps lease disabled", async () => {
    const { container } = await mountGate(
      exclave({ sudo: sudoState({ enabled: true, policy: "always" }) }),
    );

    const select = container.querySelector<HTMLSelectElement>("#sudo-policy");
    expect(select?.value).toBe("always");
    const options = Array.from(select?.querySelectorAll("option") ?? []);
    expect(options.map((option) => option.value)).toEqual(["always", "approve", "lease"]);
    expect(options.find((option) => option.value === "approve")?.disabled).toBe(false);
    // Lease is admitted by the wire but unsupported server-side: never sent.
    expect(options.find((option) => option.value === "lease")?.disabled).toBe(true);
    expect(container.textContent).toContain("Grants are minted synchronously");
  });

  test("choosing approve PATCHes {policy:'approve'} and patches only that field", async () => {
    const { container, api } = await mountGate(
      exclave({ sudo: sudoState({ enabled: true, policy: "always" }) }),
      {
        patch: (body) =>
          json(
            exclave({
              sudo: sudoState({
                enabled: true,
                policy: (body as { policy?: string }).policy === "approve" ? "approve" : "always",
              }),
            }),
          ),
      },
    );

    setPolicy(container, "approve");
    await settle();

    const patches = callsTo(api, "PATCH", "/api/exclaves/ex_1/sudo");
    expect(patches).toHaveLength(1);
    expect(patches[0]?.body).toEqual({ policy: "approve" });
    // The confirmed policy landed back through the provider's patchSudo.
    expect(container.querySelector<HTMLSelectElement>("#sudo-policy")?.value).toBe("approve");
    expect(container.textContent).toContain("waits for a human decision in the Approvals queue");
  });

  test("a failed policy PATCH surfaces the error and keeps the old policy", async () => {
    const { container } = await mountGate(
      exclave({ sudo: sudoState({ enabled: true, policy: "always" }) }),
      { patch: () => json({ error: "Policy 'lease' is not supported." }, 400) },
    );

    setPolicy(container, "approve");
    await settle();

    expect(container.querySelector('.form-error[role="alert"]')?.textContent).toContain(
      "Policy 'lease' is not supported.",
    );
    expect(container.querySelector<HTMLSelectElement>("#sudo-policy")?.value).toBe("always");
  });

  test("a policy PATCH in flight disables the allow-sudo switch too", async () => {
    let release: (response: Response) => void = () => {};
    const held = new Promise<Response>((resolve) => {
      release = resolve;
    });
    const { container } = await mountGate(
      exclave({ sudo: sudoState({ enabled: true, policy: "always" }) }),
      { patch: () => held },
    );

    setPolicy(container, "approve");
    await settle();
    // Both controls PATCH the same record: neither may overlap the other.
    expect(switchEl(container).disabled).toBe(true);
    expect(container.querySelector<HTMLSelectElement>("#sudo-policy")?.disabled).toBe(true);

    release(json(exclave({ sudo: sudoState({ enabled: true, policy: "approve" }) })));
    await settle();
    expect(switchEl(container).disabled).toBe(false);
    expect(container.querySelector<HTMLSelectElement>("#sudo-policy")?.disabled).toBe(false);
  });

  test("a revoked exclave disables the policy selector", async () => {
    const { container } = await mountGate(
      exclave({ status: "revoked", sudo: sudoState({ enabled: true }) }),
    );
    expect(container.querySelector<HTMLSelectElement>("#sudo-policy")?.disabled).toBe(true);
  });
});
