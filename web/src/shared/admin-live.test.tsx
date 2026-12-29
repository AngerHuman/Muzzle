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
import { type AdminOperationProjection, type ExclaveRecord, LEGACY_SUDO } from "./types";

afterEach(() => {
  cleanup();
  restoreStubs();
});

const record = (overrides: Partial<ExclaveRecord> = {}): ExclaveRecord =>
  exclave({ downloads: 0, connected: false, activeSessions: 0, lastSeenAt: null, ...overrides });

/** A complete approval-gated operation projection; tests override what they assert. */
function operation(overrides: Partial<AdminOperationProjection> = {}): AdminOperationProjection {
  return {
    operationId: "op_0123456789abcdef0123456789abcdef0123456789abcdef",
    exclaveId: "ex_1",
    kind: "sudo.exec",
    status: "waiting_human",
    requiresApproval: true,
    summary: "sudo systemctl restart nginx",
    createdAt: "2026-12-12T09:59:00.000Z",
    updatedAt: "2026-12-12T09:59:00.000Z",
    expiresAt: "2026-12-12T10:04:00.000Z",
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
    fire(snapshot([record({ sudo: sudoState({ enabled: false }) })]));
    await tick();
    expect(live().exclaves?.[0]?.sudo?.enabled).toBe(false);

    fire({
      type: "exclave.updated",
      exclave: record({ sudo: sudoState({ enabled: true }) }),
    });
    await tick();

    const row = live().exclaves?.find((item) => item.id === "ex_1");
    expect(row?.sudo?.enabled).toBe(true);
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
          sudo: sudoState({ enabled: false, posture: posture() }),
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
      live().patchSudo("ex_1", { enabled: true });
    });
    await tick();

    const row = live().exclaves?.find((item) => item.id === "ex_1");
    // The sudo section took the patch; the rest of the gate survived.
    expect(row?.sudo?.enabled).toBe(true);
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
      live().patchSudo("ex_1", { enabled: true });
    });
    await tick();

    expect(live().exclaves?.[0]?.sudo).toEqual({
      ...LEGACY_SUDO,
      enabled: true,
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

  test("operation.updated reaches subscribers without touching the fleet", async () => {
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

    // 0.10.0 PR 2: operation events replace the retired sudo.resolved nudge.
    fire({
      type: "operation.updated",
      operation: {
        operationId: "op_0123456789abcdef0123456789abcdef0123456789abcdef",
        exclaveId: "ex_1",
        kind: "sudo.exec",
        status: "consumed",
        requiresApproval: false,
        summary: "sudo systemctl restart nginx",
        createdAt: "2026-12-12T09:59:00.000Z",
        updatedAt: "2026-12-12T09:59:01.000Z",
        expiresAt: null,
      },
    });
    await tick();

    expect(seen).toEqual(["snapshot", "operation.updated"]);
    // Audit nudges are Logs material: the fleet table keeps its exact paint.
    expect(live().exclaves).toBe(before);
  });
});

describe("AdminLiveProvider pending approvals (PR 4)", () => {
  test("a snapshot seeds the pending queue, filtered to waiting_human + requiresApproval", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    act(() => {
      lastSocket().fireOpen();
    });
    fire({
      type: "snapshot",
      stats: {},
      exclaves: [record()],
      sessions: [],
      pendingApprovals: [
        operation(),
        operation({
          operationId: "op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          status: "consumed",
        }),
        operation({
          operationId: "op_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          requiresApproval: false,
        }),
        { operationId: "op_malformed" },
      ],
    });
    await tick();

    expect(live().pendingApprovals.map((item) => item.operationId)).toEqual([
      "op_0123456789abcdef0123456789abcdef0123456789abcdef",
    ]);
  });

  test("operation.created joins the queue only when it requires approval", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record()]));
    await tick();
    expect(live().pendingApprovals).toEqual([]);

    // A sync `always` sudo mint never enters the queue (no badge spam).
    fire({
      type: "operation.created",
      operation: operation({ requiresApproval: false, status: "consumed" }),
    });
    fire({
      type: "operation.created",
      operation: operation({
        operationId: "op_cccccccccccccccccccccccccccccccccccccccccccc",
        kind: "secret.plain",
      }),
    });
    await tick();

    expect(live().pendingApprovals.map((item) => item.operationId)).toEqual([
      "op_cccccccccccccccccccccccccccccccccccccccccccc",
    ]);
  });

  test("operation.updated upserts a waiting row and drops it once decided", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record()]));
    await tick();

    fire({ type: "operation.created", operation: operation() });
    await tick();
    expect(live().pendingApprovals).toHaveLength(1);

    // A decide (approve → ready) leaves waiting_human: the row leaves the queue.
    fire({
      type: "operation.updated",
      operation: operation({ status: "ready", decisionActor: "Ops" }),
    });
    await tick();
    expect(live().pendingApprovals).toEqual([]);

    // A deny of a different op never resurrects the first one.
    fire({
      type: "operation.updated",
      operation: operation({
        operationId: "op_dddddddddddddddddddddddddddddddddddddddd",
        status: "denied",
      }),
    });
    await tick();
    expect(live().pendingApprovals).toEqual([]);
  });

  test("a malformed operation projection never enters the queue", async () => {
    installStubWebSocket();
    const { live } = mountProvider();
    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshot([record()]));
    await tick();

    fire({ type: "operation.created", operation: { operationId: "op_x" } });
    fire({ type: "operation.updated", operation: null });
    await tick();
    expect(live().pendingApprovals).toEqual([]);
  });
});
