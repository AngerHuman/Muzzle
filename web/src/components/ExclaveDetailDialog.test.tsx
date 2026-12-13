import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { exclave, exclaveSession, json } from "../../test/fixtures";
import { renderLive } from "../../test/live";
import { cleanup } from "../../test/render";
import { installStubWebSocket, lastSocket, restoreStubs } from "../../test/stub-websocket";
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
    if (url.endsWith("/api/sudo/signing-keys")) {
      return json({
        active: {
          kid: "a1b2c3d4e5f60708",
          alg: "ed25519",
          pubPem: "-----BEGIN PUBLIC KEY-----\nkey\n-----END PUBLIC KEY-----\n",
          spkiSha256: "a".repeat(64),
        },
        staged: null,
        grantKeysJson: '{ "v": 1, "keys": [] }\n',
      });
    }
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

describe("ExclaveDetailDialog session history", () => {
  test("renders the sudo gate section for a legacy exclave", async () => {
    stubSessions([]);
    mount();
    await tick();
    expect(document.body.textContent).toContain("Sudo gate");
    expect(document.body.textContent).toContain("No posture reported (legacy binary)");
    expect(document.body.textContent).toContain("Host setup (Linux)");
    expect(document.body.textContent).toContain(
      "sudo ./muzzle-mcp --sudo-gate --allow-uid <uid> --token",
    );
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
