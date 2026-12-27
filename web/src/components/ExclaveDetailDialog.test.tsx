import { afterEach, describe, expect, test } from "bun:test";
import { act, type ReactElement } from "react";
import { exclave, exclaveSession, json, sudoState } from "../../test/fixtures";
import { renderLive } from "../../test/live";
import { cleanup } from "../../test/render";
import { installStubWebSocket, lastSocket, restoreStubs } from "../../test/stub-websocket";
import { useAdminLive } from "../shared/admin-live";
import type { ExclaveRecord, ExclaveSession } from "../shared/types";
import { ExclaveDetailDialog } from "./ExclaveDetailDialog";

const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  restoreStubs();
  globalThis.fetch = realFetch;
});

const record = (overrides: Partial<ExclaveRecord> = {}): ExclaveRecord =>
  exclave({ downloads: 0, ...overrides });

const session = (overrides: Partial<ExclaveSession> = {}): ExclaveSession =>
  exclaveSession({
    id: "se_1",
    connectedAt: "2026-11-27T08:00:00.000Z",
    lastHeartbeatAt: "2026-11-27T09:00:00.000Z",
    remoteAddr: "10.0.0.4",
    userAgent: null,
    ...overrides,
  });

/** Holds the sessions read so an event can arrive while it is in flight. */
function stubSessions(rows: ExclaveSession[]): { release: () => void } {
  let release: () => void = () => {};
  const held = new Promise<void>((resolve) => {
    release = () => {
      release = () => {};
      resolve();
    };
  });

  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (!url.endsWith("/sessions")) return json({ error: "not found" }, 404);
    await held;
    return json(rows);
  }) as typeof fetch;

  return { release: () => release() };
}

async function tick(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

function mount(): void {
  renderLive(
    <ExclaveDetailDialog
      exclave={record()}
      live
      onClose={() => {}}
      onDownload={() => {}}
      downloading={false}
      onDelete={() => {}}
      onUpdate={async () => {}}
      onRollback={async () => {}}
      updating={false}
    />,
  );
}

function sessionRows(): HTMLTableRowElement[] {
  return Array.from(
    document.querySelectorAll<HTMLTableRowElement>(".detail-sessions__table tbody tr"),
  );
}

function text(): string {
  return document.querySelector(".dialog-session, .dialog, body")?.textContent ?? "";
}

function open(): void {
  act(() => {
    lastSocket().fireOpen();
  });
}

/** Feeds the dialog from the shared hub state, the way ExclavesPage does. */
function LiveDialog(): ReactElement {
  const live = useAdminLive();
  const selected = live.exclaves?.find((row) => row.id === "ex_1") ?? null;
  return (
    <ExclaveDetailDialog
      exclave={selected}
      live={live.isLive()}
      onClose={() => {}}
      onDownload={() => {}}
      downloading={false}
      onDelete={() => {}}
      onUpdate={async () => {}}
      onRollback={async () => {}}
      updating={false}
    />
  );
}

describe("ExclaveDetailDialog session history", () => {
  test("renders the sudo gate section for a legacy exclave", async () => {
    stubSessions([]);
    mount();
    await tick();
    expect(document.body.textContent).toContain("Sudo gate");
    expect(document.body.textContent).toContain("No posture reported (legacy binary)");
    expect(document.body.textContent).toContain("Host setup (Linux)");
    expect(document.body.textContent).toContain("sudo ./muzzle-mcp --sudo-gate --allow-uid <uid>");
    expect(document.body.textContent).not.toContain("--token");
  });
  test("a live session that lands mid-read survives the slower REST answer", async () => {
    installStubWebSocket();
    // The page describes the world before the event: the row it is missing is
    // exactly the one the event carries.
    const read = stubSessions([session({ id: "se_old", connectedAt: "2026-11-27T07:00:00.000Z" })]);

    mount();
    await tick();
    open();
    act(() => {
      lastSocket().fireMessage({ type: "snapshot", stats: {}, exclaves: [record()], sessions: [] });
    });
    expect(sessionRows()).toHaveLength(0);

    act(() => {
      lastSocket().fireMessage({
        type: "exclave.connected",
        exclave: record(),
        session: session({ id: "se_live", remoteAddr: "10.0.0.9" }),
      });
    });
    await tick();

    read.release();
    await tick();

    // Two rows, no duplicate: the fold is keyed by session id.
    expect(sessionRows()).toHaveLength(2);
    expect(text()).toContain("10.0.0.9");
    expect(text()).toContain("10.0.0.4");
  });

  test("a session the page already describes is not duplicated by the fold", async () => {
    installStubWebSocket();
    const read = stubSessions([session({ id: "se_1", remoteAddr: "10.0.0.4" })]);

    mount();
    await tick();
    open();
    act(() => {
      lastSocket().fireMessage({ type: "snapshot", stats: {}, exclaves: [record()], sessions: [] });
    });

    act(() => {
      lastSocket().fireMessage({
        type: "exclave.connected",
        exclave: record(),
        session: session({ id: "se_1", remoteAddr: "10.0.0.4" }),
      });
    });
    await tick();

    read.release();
    await tick();

    expect(sessionRows()).toHaveLength(1);
  });

  test("a socket that never opened still paints the REST history", async () => {
    installStubWebSocket();
    const read = stubSessions([session()]);

    mount();
    await tick();
    expect(text()).toContain("Loading sessions…");

    read.release();
    await tick();

    expect(sessionRows()).toHaveLength(1);
  });
});

describe("ExclaveDetailDialog sudo gate", () => {
  test("a gate toggle drives the real REST mutation and updates the live record", async () => {
    installStubWebSocket();
    const patches: Array<{ url: string; body: unknown }> = [];
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/sessions")) return json([]);
      if (init?.method === "PATCH" && url.endsWith("/api/exclaves/ex_1/sudo")) {
        patches.push({ url, body: JSON.parse(String(init.body)) });
        return json(record({ sudo: sudoState({ enabled: true }) }));
      }
      return json({ error: "not found" }, 404);
    }) as typeof fetch;

    renderLive(<LiveDialog />);
    open();
    act(() => {
      lastSocket().fireMessage({
        type: "snapshot",
        stats: {},
        exclaves: [record({ sudo: sudoState({ enabled: false }) })],
        sessions: [],
      });
    });
    await tick();

    const toggle = () => document.querySelector<HTMLButtonElement>('.sudo-switch[role="switch"]');
    expect(toggle()?.getAttribute("aria-checked")).toBe("false");

    await act(async () => {
      toggle()?.click();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    // The real container sent the mutation over REST…
    expect(patches).toHaveLength(1);
    expect(patches[0]?.body).toEqual({ enabled: true });
    // …and the confirmed field came back through the provider's patchSudo,
    // re-rendering the dialog from the shared hub state.
    expect(toggle()?.getAttribute("aria-checked")).toBe("true");
  });
});

describe("ExclaveDetailDialog release section", () => {
  function mountWith(
    overrides: Partial<ExclaveRecord>,
    handlers: {
      onUpdate?: () => Promise<void>;
      onRollback?: () => Promise<void>;
      updating?: boolean;
    } = {},
  ): void {
    renderLive(
      <ExclaveDetailDialog
        exclave={record(overrides)}
        live
        onClose={() => {}}
        onDownload={() => {}}
        downloading={false}
        onDelete={() => {}}
        onUpdate={handlers.onUpdate ?? (async () => {})}
        onRollback={handlers.onRollback ?? (async () => {})}
        updating={handlers.updating ?? false}
      />,
    );
  }

  function button(label: string): HTMLButtonElement | undefined {
    return Array.from(document.body.querySelectorAll("button")).find((entry) =>
      entry.textContent?.includes(label),
    ) as HTMLButtonElement | undefined;
  }

  test("an available release is stated, and Update asks the page to rebuild", async () => {
    stubSessions([]);
    let updates = 0;
    mountWith(
      { binaryVersion: "0.2.0", availableVersion: "0.3.0" },
      {
        onUpdate: async () => {
          updates += 1;
        },
      },
    );
    await tick();

    expect(document.body.textContent).toContain("Release");
    expect(document.body.textContent).toContain("The Hub has v0.3.0 for this exclave");
    expect(document.querySelector(".update-badge")?.textContent).toBe("update v0.3.0");

    await act(async () => {
      button("Update")?.click();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(updates).toBe(1);
  });

  test("a staged release says it installs itself", async () => {
    stubSessions([]);
    mountWith({
      binaryVersion: "0.2.0",
      availableVersion: "0.3.0",
      stagedVersion: "0.3.0",
      updateStatus: "staged",
    });
    await tick();

    expect(document.body.textContent).toContain("verified and installs in place");
    expect(document.querySelector(".update-badge--staged")?.textContent).toBe("staged v0.3.0");
  });

  test("a failed update shows the reason", async () => {
    stubSessions([]);
    mountWith({
      binaryVersion: "0.2.0",
      availableVersion: "0.3.0",
      updateStatus: "failed",
      updateError: "sha_mismatch: digest differs",
    });
    await tick();

    expect(document.querySelector(".update-error")?.textContent).toContain("sha_mismatch");
  });

  test("rollback asks once more, then calls through with the previous release", async () => {
    stubSessions([]);
    let rollbacks = 0;
    mountWith(
      { binaryVersion: "0.3.0", availableVersion: "0.3.0", rollbackVersion: "0.2.0" },
      {
        onRollback: async () => {
          rollbacks += 1;
        },
      },
    );
    await tick();

    await act(async () => {
      button("Rollback")?.click();
    });
    expect(document.body.textContent).toContain("Confirm rollback to v0.2.0");
    expect(rollbacks).toBe(0);

    await act(async () => {
      button("Confirm rollback")?.click();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(rollbacks).toBe(1);
  });

  test("rollback is disabled when no previous release is kept", async () => {
    stubSessions([]);
    mountWith({ binaryVersion: "0.3.0", availableVersion: "0.3.0" });
    await tick();

    expect(button("Rollback")?.disabled).toBe(true);
  });
});
