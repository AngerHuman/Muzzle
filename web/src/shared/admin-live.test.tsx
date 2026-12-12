import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { act } from "react";
import { exclave, posture, sudoState } from "../../test/fixtures";
import { cleanup, render } from "../../test/render";
import {
  installStubWebSocket,
  lastSocket,
  restoreStubs,
  StubWebSocket,
} from "../../test/stub-websocket";
import { type AdminLive, AdminLiveProvider, useAdminLive } from "./admin-live";
import { type ExclaveRecord, LEGACY_SUDO, type SudoRequestRecord } from "./types";

afterEach(() => {
  cleanup();
  restoreStubs();
});

const record = (overrides: Partial<ExclaveRecord> = {}): ExclaveRecord =>
  exclave({ downloads: 0, connected: false, activeSessions: 0, lastSeenAt: null, ...overrides });

/** One `sudo_requests` row, as the audit nudges carry it. */
function sudoRequest(overrides: Partial<SudoRequestRecord> = {}): SudoRequestRecord {
  return {
    id: "sr_1",
    exclaveId: "ex_1",
    sessionId: null,
    hostId: "host_test_0001",
    callerUid: 1000,
    profile: null,
    command: "uname -a",
    execPath: "/usr/bin/uname",
    binarySha256: "a".repeat(64),
    argsCount: 1,
    argsPreview: "-a",
    args: ["-a"],
    cwd: "/home/agent",
    reason: "kernel info",
    status: "pending",
    timeoutMs: 5_000,
    jti: null,
    grantExpiresAt: null,
    exitCode: null,
    signal: null,
    durationMs: null,
    stdoutBytes: null,
    stderrBytes: null,
    truncated: false,
    outputSha256: null,
    createdAt: "2026-12-01T00:00:00.000Z",
    reportedAt: null,
    ...overrides,
  };
}

function snapshot(exclaves: unknown[]): unknown {
  return { type: "snapshot", stats: {}, exclaves, sessions: [] };
}

async function tick(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

function fire(message: unknown): void {
  act(() => {
    lastSocket().fireMessage(message);
  });
}

/** Test probe: hands the live value to the test on every render. */
function Probe({ tag, onValue }: { tag: string; onValue: (live: AdminLive) => void }) {
  const live = useAdminLive();
  onValue(live);
  return <span className={`probe probe-${tag}`} />;
}

/** Renders the provider with a probe that exposes its value to the test. */
function mountProvider(): { container: HTMLElement; live: () => AdminLive } {
  let current: AdminLive | null = null;
  const capture = (live: AdminLive) => {
    current = live;
  };

  const { container } = render(
    <AdminLiveProvider>
      <Probe tag="a" onValue={capture} />
      <Probe tag="b" onValue={capture} />
    </AdminLiveProvider>,
  );

  return {
    container,
    live: () => {
      if (!current) throw new Error("provider not mounted");
      return current;
    },
  };
}

describe("AdminLiveProvider", () => {
  test("two consumers share one socket", () => {
    installStubWebSocket();
    const { live } = mountProvider();
    expect(StubWebSocket.instances).toHaveLength(1);
    expect(live().phase).toBe("connecting");
  });

  test("a snapshot seeds the fleet and marks the feed live", async () => {
    installStubWebSocket();
    const { container, live } = mountProvider();

    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record(), record({ id: "ex_2", name: "drone" })]));
    await tick();

    expect(live().phase).toBe("live");
    expect(live().exclaves?.map((row) => row.id)).toEqual(["ex_1", "ex_2"]);
    expect(container.querySelectorAll(".probe")).toHaveLength(2); // one socket
  });

  test("live events upsert and remove by id", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record({ connected: false })]));

    fire({ type: "exclave.connected", exclave: record({ connected: true }), session: {} });
    fire({ type: "exclave.created", exclave: record({ id: "ex_2", name: "drone" }) });
    await tick();
    expect(live().exclaves?.find((row) => row.id === "ex_1")?.connected).toBe(true);
    expect(live().exclaves?.map((row) => row.id)).toEqual(["ex_2", "ex_1"]);

    fire({ type: "exclave.deleted", exclaveId: "ex_2" });
    await tick();
    expect(live().exclaves?.map((row) => row.id)).toEqual(["ex_1"]);
  });

  test("an all-malformed snapshot keeps the last paint; an empty one clears it", async () => {
    const warn = spyOn(console, "warn").mockImplementation(() => {});
    installStubWebSocket();
    const { live } = mountProvider();
    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record()]));
    await tick();

    fire(snapshot([{ id: "ex_1" }]));
    await tick();
    expect(live().exclaves).toHaveLength(1);

    // A genuinely empty fleet is an answer, not an anomaly.
    fire(snapshot([]));
    await tick();
    expect(live().exclaves).toEqual([]);
    warn.mockRestore();
  });

  test("seed paints while connecting but never over a snapshot", async () => {
    installStubWebSocket();
    const { live } = mountProvider();

    act(() => {
      live().seed([record({ name: "cold-start" })]);
    });
    await tick();
    expect(live().exclaves?.[0]?.name).toBe("cold-start");

    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record({ name: "from-hub" })]));
    await tick();

    act(() => {
      live().seed([record({ name: "stale-rest" })]);
    });
    await tick();
    expect(live().exclaves?.[0]?.name).toBe("from-hub");
    expect(live().isLive()).toBe(true);
  });

  test("a degraded socket still owns the table: a late seed cannot replace it", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record({ name: "from-hub", downloads: 3 })]));
    await tick();

    act(() => {
      lastSocket().fireClose();
    });
    await tick();
    expect(live().phase).toBe("degraded");

    // A REST read that was in flight when the socket dropped: the fleet it
    // describes is older than the snapshot and its tally would go backwards.
    act(() => {
      live().seed([record({ name: "stale-rest", downloads: 1 })]);
    });
    await tick();

    expect(live().exclaves?.[0]?.name).toBe("from-hub");
    expect(live().exclaves?.[0]?.downloads).toBe(3);
  });

  test("local actions upsert, remove and bump the tally", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record({ downloads: 3 })]));
    await tick();

    act(() => {
      live().bumpDownloads("ex_1");
    });
    await tick();
    expect(live().exclaves?.[0]?.downloads).toBe(4);

    // A record assembled before the download must not roll the tally back.
    act(() => {
      live().upsert(record({ downloads: 2, connected: true }));
    });
    await tick();
    expect(live().exclaves?.[0]?.connected).toBe(true);
    expect(live().exclaves?.[0]?.downloads).toBe(4);

    act(() => {
      live().remove("ex_1");
    });
    await tick();
    expect(live().exclaves).toEqual([]);
  });

  test("resync sends a fresh correlation id each time", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record()]));
    await tick();

    act(() => {
      expect(live().resync()).toBe(true);
      expect(live().resync()).toBe(true);
    });

    const frames = lastSocket()
      .sent.map((raw) => JSON.parse(raw) as Record<string, unknown>)
      .filter((frame) => frame.type === "resync");
    expect(frames).toHaveLength(2);
    expect(frames[0]?.reqId).not.toBe(frames[1]?.reqId);
  });

  test("a socket that never opened stops claiming «connecting»", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    expect(live().phase).toBe("connecting");

    // A refused upgrade or a dead port: the socket closes without ever
    // opening. Nothing claimed `live`, but the feed is not coming either.
    act(() => {
      lastSocket().fireClose();
    });
    await tick();

    expect(live().phase).toBe("degraded");
    expect(live().isLive()).toBe(false);
  });

  test("a closed socket degrades the phase but keeps the fleet", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record()]));
    await tick();

    act(() => {
      lastSocket().fireClose();
    });
    await tick();

    expect(live().phase).toBe("degraded");
    expect(live().isLive()).toBe(false);
    expect(live().exclaves).toHaveLength(1);
  });

  test("subscribers receive every frame, including excluded pre-baseline events", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    const seen: string[] = [];
    const unsubscribe = live().subscribe((event) => seen.push(event.type));

    // Before the snapshot the fleet ignores events, but consumers that
    // validate their own frames still see them.
    fire({ type: "exclave.connected", exclave: record({ connected: true }), session: {} });
    fire(snapshot([record()]));
    await tick();

    expect(seen).toEqual(["exclave.connected", "snapshot"]);
    unsubscribe();
    fire({ type: "exclave.deleted", exclaveId: "ex_1" });
    expect(seen).toHaveLength(2);
  });
});

describe("AdminLiveProvider sudo gate", () => {
  test("exclave.updated merges the sudo gate into the table", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record({ sudo: sudoState({ enabled: false, allowedBins: ["uname"] }) })]));
    await tick();
    expect(live().exclaves?.[0]?.sudo?.enabled).toBe(false);

    fire({
      type: "exclave.updated",
      exclave: record({ sudo: sudoState({ enabled: true, allowedBins: ["uname", "dpkg"] }) }),
    });
    await tick();

    const row = live().exclaves?.find((item) => item.id === "ex_1");
    expect(row?.sudo?.enabled).toBe(true);
    expect(row?.sudo?.allowedBins).toEqual(["uname", "dpkg"]);
    // The row is merged, not replaced: its identity survives the refresh.
    expect(row?.token).toBe("ex_live_abcdef1234567890");
  });

  test("patchSudo merges onto an existing sudo state and never touches presence (H29)", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    act(() => {
      lastSocket().fireOpen();
    });
    fire(
      snapshot([
        record({
          connected: false,
          lastSeenAt: null,
          conflictCount: 0,
          sudo: sudoState({ enabled: false, allowedBins: ["uname"], posture: posture() }),
        }),
      ]),
    );
    await tick();

    // A fresher presence frame lands between the snapshot and the mutation.
    fire({
      type: "exclave.connected",
      exclave: record({
        connected: true,
        lastSeenAt: "2026-12-01T00:00:00.000Z",
        conflictCount: 3,
      }),
      session: {},
    });
    await tick();

    act(() => {
      live().patchSudo("ex_1", { enabled: true, allowedBins: ["uname", "dpkg"] });
    });
    await tick();

    const row = live().exclaves?.find((item) => item.id === "ex_1");
    // The sudo section took the patch; the rest of the gate survived.
    expect(row?.sudo?.enabled).toBe(true);
    expect(row?.sudo?.allowedBins).toEqual(["uname", "dpkg"]);
    expect(row?.sudo?.policy).toBe("always");
    expect(row?.sudo?.posture).toEqual(posture());
    // Presence fields are exactly the fresher frame's — never rolled back.
    expect(row?.connected).toBe(true);
    expect(row?.lastSeenAt).toBe("2026-12-01T00:00:00.000Z");
    expect(row?.conflictCount).toBe(3);
  });

  test("patchSudo on a legacy row builds its sudo from LEGACY_SUDO", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record()])); // the fixture carries no `sudo`: legacy shape
    await tick();
    expect(live().exclaves?.[0]?.sudo).toBeUndefined();

    act(() => {
      live().patchSudo("ex_1", { enabled: true, allowedBins: ["uname"] });
    });
    await tick();

    expect(live().exclaves?.[0]?.sudo).toEqual({
      ...LEGACY_SUDO,
      enabled: true,
      allowedBins: ["uname"],
    });
  });

  test("patchSudo on a missing id is a no-op", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record()]));
    await tick();

    act(() => {
      live().patchSudo("ex_missing", { enabled: true });
    });
    await tick();

    expect(live().exclaves?.map((item) => item.id)).toEqual(["ex_1"]);
    expect(live().exclaves?.[0]?.sudo).toBeUndefined();
  });

  test("sudo.requested and sudo.resolved reach subscribers without touching the fleet", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    const seen: string[] = [];
    live().subscribe((event) => seen.push(event.type));
    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record()]));
    await tick();
    const before = live().exclaves;

    fire({ type: "sudo.requested", request: sudoRequest() });
    fire({ type: "sudo.resolved", id: "sr_1", status: "approved" });
    await tick();

    expect(seen).toEqual(["snapshot", "sudo.requested", "sudo.resolved"]);
    // Audit nudges are Logs material: the fleet table keeps its exact paint.
    expect(live().exclaves).toBe(before);
  });
});
