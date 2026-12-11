/**
 * ports-v2 tests: the v2 port factory driven against the real domain objects
 * (in-memory db, Hub, vault ops handler) with a fake `Tunnel` per connection.
 * The kernel is not under test here — the ports are exercised exactly as the
 * `HubServer` drives them.
 */

import type { Database } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import type { AdminEvent } from "@muzzle/protocol";
import { pinsHashOfFingerprints } from "@muzzle/protocol/x509";
import type {
  Attest,
  Hello,
  Op,
  OpResult,
  Ready,
  Tunnel,
  TunnelCloseCode,
  TunnelCloseInfo,
  TunnelState,
  WireMessage,
} from "@muzzle/tunnel";
import { MESSAGE_TYPE } from "@muzzle/tunnel";
import type { PeerIdentity } from "@muzzle/tunnel/hub";
import { loadConfig, type ServerConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { Auth } from "../auth";
import { createVaultOpsHandler } from "../vault";
import type { AdminChannel, ExclaveOpsHandler } from "./ports";
import { createHubPortsV2, type HubPortsV2 } from "./ports-v2";
import { Hub } from "./service";

const FP_A = "a".repeat(64);
const FP_B = "b".repeat(64);
const FP_REVOKED = "c".repeat(64);

// ---------------------------------------------------------------------------
// Fakes
// ---------------------------------------------------------------------------

/** The kernel seam: one in-memory tunnel recording everything the ports send. */
class FakeTunnel implements Tunnel {
  state: TunnelState = "open";
  lastActivityAt = Date.now();
  readonly sent: WireMessage[] = [];

  private resolveClosed!: (info: TunnelCloseInfo) => void;
  readonly closed: Promise<TunnelCloseInfo> = new Promise((resolve) => {
    this.resolveClosed = resolve;
  });

  start(): void {}

  send(message: WireMessage): boolean {
    if (this.state === "closed") return false;
    this.sent.push(message);
    return true;
  }

  listen(): AsyncIterable<WireMessage> {
    return emptyMessages();
  }

  close(code: TunnelCloseCode, reason: string): void {
    if (this.state === "closed") return;
    this.state = "closed";
    this.resolveClosed({ code, reason, initiatedBy: "local" });
  }

  /** The RESULT frames the ports produced, newest last. */
  results(): OpResult[] {
    return this.sent.filter((message): message is OpResult => message.type === MESSAGE_TYPE.RESULT);
  }
}

async function* emptyMessages(): AsyncGenerator<WireMessage> {
  // No inbound messages in these tests; the kernel drives the real ones.
}

class FakeAdminChannel implements AdminChannel {
  readonly frames: AdminEvent[] = [];

  send(payload: unknown): boolean {
    this.frames.push(payload as AdminEvent);
    return true;
  }

  close(): void {}

  ping(): void {}

  ofType(type: AdminEvent["type"]): AdminEvent[] {
    return this.frames.filter((frame) => frame.type === type);
  }
}

// ---------------------------------------------------------------------------
// Rig
// ---------------------------------------------------------------------------

interface Rig {
  config: ServerConfig;
  db: Database;
  auth: Auth;
  hub: Hub;
  ops: ExclaveOpsHandler;
  ports: HubPortsV2;
  cleanup(): void;
}

let rig: Rig | undefined;

function makeRig(overrides: Partial<ServerConfig> = {}): Rig {
  const config = loadConfig(overrides, {});
  const db = openDatabase(":memory:");
  const auth = new Auth(db, config);
  const ops = createVaultOpsHandler(db, config);
  const hub = new Hub(db, config, ops);
  const ports = createHubPortsV2({ auth, db, hub, config, ops });

  rig = {
    config,
    db,
    auth,
    hub,
    ops,
    ports,
    cleanup: () => {
      hub.shutdown();
      db.close();
    },
  };
  return rig;
}

afterEach(() => {
  rig?.cleanup();
  rig = undefined;
});

interface ExclaveRowLite {
  last_seen_at: string | null;
  last_pins_hash: string | null;
  conflict_count: number;
}

/** Feature-boundary rule: tests reach another feature only through its barrel. */
function getExclaveRow(db: Database, id: string): ExclaveRowLite | undefined {
  return (
    (db
      .query("SELECT last_seen_at, last_pins_hash, conflict_count FROM exclaves WHERE id = ?")
      .get(id) as ExclaveRowLite | null) ?? undefined
  );
}

function insertExclave(
  db: Database,
  row: {
    id: string;
    name: string;
    tokenHash: string;
    tokenPrefix: string;
    certFingerprint: string;
    baseUrl: string;
    target: string;
    artifactPath: string;
    artifactSize: number;
    createdAt: string;
  },
): void {
  db.query(
    `INSERT INTO exclaves
      (id, name, token_hash, token_prefix, cert_fingerprint, base_url, target, artifact_path,
       artifact_size, downloads, created_at, revoked_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL)`,
  ).run(
    row.id,
    row.name,
    row.tokenHash,
    row.tokenPrefix,
    row.certFingerprint,
    row.baseUrl,
    row.target,
    row.artifactPath,
    row.artifactSize,
    row.createdAt,
  );
}

function seedExclave(db: Database, id: string, fingerprint: string, revoked = false): void {
  insertExclave(db, {
    id,
    name: `exclave-${id}`,
    tokenHash: `th_${id}`,
    tokenPrefix: id.slice(-4),
    certFingerprint: fingerprint,
    baseUrl: "http://127.0.0.1:8081",
    target: "bun-linux-x64",
    artifactPath: `/tmp/${id}`,
    artifactSize: 0,
    createdAt: new Date().toISOString(),
  });
  if (revoked) {
    db.query("UPDATE exclaves SET revoked_at = ? WHERE id = ?").run(new Date().toISOString(), id);
  }
}

function makeHello(): Hello {
  return {
    type: MESSAGE_TYPE.HELLO,
    min: 1,
    max: 4,
    tenant: "t",
    agentId: "agent",
    instanceId: "instance",
    bootId: "boot",
    nonce: "nonce",
    resume: null,
    capabilities: [],
    clientTime: new Date().toISOString(),
  };
}

function makeAttest(pins: string[]): Attest {
  return { type: MESSAGE_TYPE.ATTEST, pins, posture: {}, binaryVersion: "1.0.0" };
}

/** The `PeerIdentity` the kernel hands the notify port for an accepted socket. */
function makePeer(remoteAddress = "10.0.0.1"): PeerIdentity {
  return { fingerprint: FP_A, remoteAddress };
}

function makeOp(opId: number, method: string, params: unknown): Op {
  return { type: MESSAGE_TYPE.OP, opId, method, params, deadlineMs: 5_000 };
}

function makeReady(): Ready {
  return {
    type: MESSAGE_TYPE.READY,
    capabilities: [],
    sudoEnabled: false,
    expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    trustEpoch: 0,
  };
}

interface OpLogRow {
  exclave_id: string;
  session_id: string | null;
  op_id: number | null;
  method: string | null;
  status: string;
  error_code: string | null;
}

function opLogRows(db: Database): OpLogRow[] {
  return db
    .query("SELECT exclave_id, session_id, op_id, method, status, error_code FROM ops_log")
    .all() as OpLogRow[];
}

// ---------------------------------------------------------------------------
// authPort.resolvePeer
// ---------------------------------------------------------------------------

describe("resolvePeer", () => {
  test("unknown fingerprint: 4401 and a recorded auth failure", async () => {
    const rig = makeRig();
    const peer = { fingerprint: FP_B, remoteAddress: "10.1.2.3" };

    const decision = await rig.ports.authPort.resolvePeer(peer);
    expect(decision).toEqual({ ok: false, code: 4401, reason: "invalid_certificate" });

    // recordFailure feeds the same per-IP budget as the HTTP path: after the
    // full window of failures the rate limiter shuts the IP out.
    for (let attempt = 0; attempt < 7; attempt += 1) {
      await rig.ports.authPort.resolvePeer(peer);
    }
    expect(rig.auth.rateLimit("10.1.2.3")).not.toBeUndefined();
  });

  test("revoked certificate: 4403 and no last_seen_at stamp", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_revoked", FP_REVOKED, true);

    const decision = await rig.ports.authPort.resolvePeer({
      fingerprint: FP_REVOKED,
      remoteAddress: "10.0.0.9",
    });
    expect(decision).toEqual({ ok: false, code: 4403, reason: "revoked" });
    expect(getExclaveRow(rig.db, "ex_revoked")?.last_seen_at).toBeNull();
  });

  test("known certificate: ok with the exclave id and a last_seen_at stamp", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const decision = await rig.ports.authPort.resolvePeer({
      fingerprint: FP_A,
      remoteAddress: "10.0.0.1",
    });
    expect(decision).toEqual({ ok: true, exclaveId: "ex_1" });
    expect(getExclaveRow(rig.db, "ex_1")?.last_seen_at).not.toBeNull();
  });
});

// ---------------------------------------------------------------------------
// authPort.onHello / onAttest
// ---------------------------------------------------------------------------

describe("onHello", () => {
  test("returns a full welcome: config limits, ops capabilities, fresh ids", async () => {
    const rig = makeRig();

    const decision = await rig.ports.authPort.onHello("ex_1", makeHello(), new FakeTunnel());
    expect(decision.ok).toBe(true);
    if (!decision.ok) return;

    const welcome = decision.welcome;
    expect(welcome.type).toBe(MESSAGE_TYPE.WELCOME);
    expect(welcome.version).toBe(rig.ops.describe().protocolVersion);
    expect(welcome.heartbeatMs).toBe(rig.config.heartbeatIntervalMs);
    expect(welcome.ackEvery).toBe(1);
    expect(welcome.trustEpoch).toBe(0);
    expect(welcome.resume).toBe(false);
    expect(welcome.limits).toEqual({
      maxBody: rig.config.opsFrameBytes,
      maxInflight: rig.config.opsMaxConcurrent,
      opsPerWindow: rig.config.opsLimit,
      windowMs: rig.config.opsWindowMs,
      sendWindowBytes: 0,
      eventWindow: 0,
    });
    expect(welcome.capabilities).toEqual(["secrets.list", "secrets.get", "secrets.inject"]);
    expect(Number.isNaN(Date.parse(welcome.serverTime))).toBe(false);
    expect(typeof welcome.sessionId).toBe("string");
    expect(typeof welcome.serverNonce).toBe("string");
    expect(welcome.sessionId.length).toBeGreaterThan(0);
    expect(welcome.serverNonce.length).toBeGreaterThan(0);
  });

  test("every handshake mints unique session and server nonces", async () => {
    const rig = makeRig();
    // One hello per tunnel: the kernel hands the same object to `onAdmitted`,
    // so the ports key the minted session id by the tunnel.
    const first = await rig.ports.authPort.onHello("ex_1", makeHello(), new FakeTunnel());
    const second = await rig.ports.authPort.onHello("ex_1", makeHello(), new FakeTunnel());
    if (!first.ok || !second.ok) throw new Error("welcome expected");

    expect(first.welcome.sessionId).not.toBe(second.welcome.sessionId);
    expect(first.welcome.serverNonce).not.toBe(second.welcome.serverNonce);
  });

  test("a configured maxBody above the wire cap is clamped in the welcome", async () => {
    // 256 KiB of config cannot ride the wire: `Op`'s codec cap is 128 KiB,
    // so the welcome must advertise the cap, not the lie.
    const rig = makeRig({ opsFrameBytes: 256 * 1024 });

    const decision = await rig.ports.authPort.onHello("ex_1", makeHello(), new FakeTunnel());
    expect(decision.ok).toBe(true);
    if (!decision.ok) return;
    expect(decision.welcome.limits.maxBody).toBe(131_072);
  });

  test("a configured maxBody below the wire cap is advertised as-is", async () => {
    const rig = makeRig({ opsFrameBytes: 64 * 1024 });

    const decision = await rig.ports.authPort.onHello("ex_1", makeHello(), new FakeTunnel());
    expect(decision.ok).toBe(true);
    if (!decision.ok) return;
    expect(decision.welcome.limits.maxBody).toBe(65_536);
  });
});

describe("onAttest", () => {
  test("stores the pins hash and answers READY with the ops capabilities", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const decision = await rig.ports.authPort.onAttest("ex_1", makeAttest([FP_A, FP_B]));
    expect(decision.ok).toBe(true);
    if (!decision.ok) return;

    expect(getExclaveRow(rig.db, "ex_1")?.last_pins_hash).toBe(
      pinsHashOfFingerprints([FP_A, FP_B]),
    );
    expect(getExclaveRow(rig.db, "ex_1")?.last_seen_at).not.toBeNull();

    const ready = decision.ready;
    expect(ready.type).toBe(MESSAGE_TYPE.READY);
    expect(ready.capabilities).toEqual(["secrets.list", "secrets.get", "secrets.inject"]);
    expect(ready.sudoEnabled).toBe(false);
    expect(ready.trustEpoch).toBe(0);
    expect(Date.parse(ready.expiresAt)).toBeGreaterThan(Date.now());
  });

  test("a malformed pin set leaves last_pins_hash untouched", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const decision = await rig.ports.authPort.onAttest("ex_1", makeAttest([FP_A, "sha256/xx"]));
    expect(decision.ok).toBe(true);
    expect(getExclaveRow(rig.db, "ex_1")?.last_pins_hash).toBeNull();
    // Liveness is still stamped: only the pin hash is dropped.
    expect(getExclaveRow(rig.db, "ex_1")?.last_seen_at).not.toBeNull();
  });
});

// ---------------------------------------------------------------------------
// opsPort.onOp
// ---------------------------------------------------------------------------

describe("opsPort.onOp", () => {
  /** Admits a tunnel through the notify port so the slot/session exist. */
  function admittedTunnel(rig: Rig, exclaveId: string): FakeTunnel {
    seedExclave(rig.db, exclaveId, FP_A);
    const tunnel = new FakeTunnel();
    rig.ports.notifyPort.onAdmitted?.(exclaveId, tunnel, makeReady(), makePeer());
    return tunnel;
  }

  test("known method: RESULT on the tunnel, an ok ops_log row and a logs.entry event", async () => {
    const rig = makeRig();
    const channel = new FakeAdminChannel();
    rig.hub.subscribe(channel);
    // The live log tail is filter-gated; an unwatched channel gets nothing.
    rig.hub.request(channel, { type: "logs.watch" });
    const tunnel = admittedTunnel(rig, "ex_1");

    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(7, "secrets.list", {}));

    const results = tunnel.results();
    expect(results).toHaveLength(1);
    const result = results[0];
    expect(result?.type).toBe(MESSAGE_TYPE.RESULT);
    if (result?.type !== MESSAGE_TYPE.RESULT) return;
    expect(result.opId).toBe(7);
    expect(typeof result.durationMs).toBe("number");
    expect(result.durationMs).toBeGreaterThanOrEqual(0);

    const rows = opLogRows(rig.db);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      exclave_id: "ex_1",
      op_id: 7,
      method: "secrets.list",
      status: "ok",
      error_code: null,
    });
    expect(rows[0]?.session_id).not.toBeNull();

    const logEvents = channel.ofType("logs.entry");
    expect(logEvents).toHaveLength(1);
    if (logEvents[0]?.type !== "logs.entry") return;
    expect(logEvents[0].entry).toMatchObject({ method: "secrets.list", status: "ok" });
  });

  test("unknown method: ERROR frame and an err ops_log row", async () => {
    const rig = makeRig();
    const tunnel = admittedTunnel(rig, "ex_1");

    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(8, "secrets.bogus", {}));

    const errors = tunnel.sent.filter((message) => message.type === MESSAGE_TYPE.ERROR);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ type: MESSAGE_TYPE.ERROR, opId: 8, code: "unknown_op" });

    const rows = opLogRows(rig.db);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ status: "err", error_code: "unknown_op" });
  });

  test("broken params: ERROR bad_request, nothing else leaks", async () => {
    const rig = makeRig();
    const tunnel = admittedTunnel(rig, "ex_1");

    // secrets.get without its required `key`.
    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(9, "secrets.get", {}));

    const errors = tunnel.sent.filter((message) => message.type === MESSAGE_TYPE.ERROR);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ opId: 9, code: "bad_request", retryable: false });

    const rows = opLogRows(rig.db);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ status: "err", error_code: "bad_request" });
  });
});

// ---------------------------------------------------------------------------
// slotPolicy and the notify port
// ---------------------------------------------------------------------------

describe("slotPolicy", () => {
  test("a fresh slot rejects the newcomer; a stale one is displaced", () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    const tunnel = new FakeTunnel();
    rig.ports.notifyPort.onAdmitted?.("ex_1", tunnel, makeReady(), makePeer());

    const policy = rig.ports.slotPolicy;
    expect(typeof policy).toBe("function");
    if (typeof policy !== "function") return;

    expect(policy("ex_1", tunnel)).toBe("reject-new");

    // Age BOTH liveness sources the policy reads: the domain connection and
    // the kernel's last-inbound frame.
    rig.hub.ageConnectionsForTest(rig.config.sessionStaleMs + 1_000);
    tunnel.lastActivityAt = Date.now() - rig.config.sessionStaleMs - 1_000;

    expect(policy("ex_1", tunnel)).toBe("evict-old");
  });
});

describe("notifyPort", () => {
  test("onAdmitted opens a session row; onClosed closes it and frees the slot", () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    const tunnel = new FakeTunnel();

    rig.ports.notifyPort.onAdmitted?.("ex_1", tunnel, makeReady(), makePeer());
    expect(rig.hub.connectedExclaveCount()).toBe(1);
    const open = rig.db
      .query("SELECT id, disconnected_at, close_reason FROM sessions WHERE exclave_id = 'ex_1'")
      .all() as Array<{ id: string; disconnected_at: string | null; close_reason: string | null }>;
    expect(open).toHaveLength(1);
    expect(open[0]?.disconnected_at).toBeNull();

    rig.ports.notifyPort.onClosed?.("ex_1", tunnel, {
      code: 1000,
      reason: "exclave_closed",
      initiatedBy: "peer",
    });
    expect(rig.hub.connectedExclaveCount()).toBe(0);
    const closed = rig.db
      .query("SELECT disconnected_at, close_reason FROM sessions WHERE exclave_id = 'ex_1'")
      .all() as Array<{ disconnected_at: string | null; close_reason: string | null }>;
    expect(closed[0]?.disconnected_at).not.toBeNull();
    expect(closed[0]?.close_reason).toBe("exclave_closed");

    // The map entry is gone: a duplicate close is a no-op, not a double close.
    rig.ports.notifyPort.onClosed?.("ex_1", tunnel, {
      code: 1000,
      reason: "exclave_closed",
      initiatedBy: "peer",
    });
    expect(rig.hub.connectedExclaveCount()).toBe(0);
  });

  test("the welcome session id becomes the session row id", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    const tunnel = new FakeTunnel();

    // The hello mints the id the client will know (it rides the WELCOME);
    // the admit must reuse it, never generate a second one.
    const hello = await rig.ports.authPort.onHello("ex_1", makeHello(), tunnel);
    if (!hello.ok) throw new Error("welcome expected");
    const welcomeSessionId = hello.welcome.sessionId;

    rig.ports.notifyPort.onAdmitted?.("ex_1", tunnel, makeReady(), makePeer("10.0.0.7"));

    const sessions = rig.db
      .query("SELECT id, remote_addr FROM sessions WHERE exclave_id = 'ex_1'")
      .all() as Array<{ id: string; remote_addr: string | null }>;
    expect(sessions).toHaveLength(1);
    expect(sessions[0]?.id).toBe(welcomeSessionId);
    // The row carries the address of the accepted socket, not a side table's.
    expect(sessions[0]?.remote_addr).toBe("10.0.0.7");

    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(3, "secrets.list", {}));
    expect(opLogRows(rig.db)[0]?.session_id).toBe(welcomeSessionId);
  });

  test("onConflict counts the incident and broadcasts session.conflict", () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    const channel = new FakeAdminChannel();
    rig.hub.subscribe(channel);

    const live = new FakeTunnel();
    rig.ports.notifyPort.onAdmitted?.("ex_1", live, makeReady(), makePeer("10.0.0.1"));
    const challenger = new FakeTunnel();
    rig.ports.notifyPort.onConflict?.("ex_1", live, challenger, makePeer("10.9.0.2"));

    expect(getExclaveRow(rig.db, "ex_1")?.conflict_count).toBe(1);
    const conflicts = channel.ofType("session.conflict");
    expect(conflicts).toHaveLength(1);
    if (conflicts[0]?.type !== "session.conflict") return;
    expect(conflicts[0].exclave.id).toBe("ex_1");
    // The rejected challenger's own address, from the kernel's peer identity.
    expect(conflicts[0].remoteAddr).toBe("10.9.0.2");
    expect(conflicts[0].occurredAt).toBeTruthy();
  });

  test("onAdmitted displaces a stale slot: the old session closes as superseded", () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const oldTunnel = new FakeTunnel();
    rig.ports.notifyPort.onAdmitted?.("ex_1", oldTunnel, makeReady(), makePeer());
    rig.hub.ageConnectionsForTest(rig.config.sessionStaleMs + 1_000);
    oldTunnel.lastActivityAt = Date.now() - rig.config.sessionStaleMs - 1_000;

    const newTunnel = new FakeTunnel();
    rig.ports.notifyPort.onAdmitted?.("ex_1", newTunnel, makeReady(), makePeer("10.0.0.2"));

    expect(rig.hub.connectedExclaveCount()).toBe(1);
    // rowid keeps the insert order: `connected_at` alone can collide on the
    // same millisecond.
    const sessions = rig.db
      .query(
        "SELECT rowid AS n, disconnected_at, close_reason FROM sessions WHERE exclave_id = 'ex_1' ORDER BY rowid",
      )
      .all() as Array<{
      n: number;
      disconnected_at: string | null;
      close_reason: string | null;
    }>;
    expect(sessions).toHaveLength(2);
    expect(sessions[0]?.close_reason).toBe("superseded");
    expect(sessions[0]?.disconnected_at).not.toBeNull();
    expect(sessions[1]?.disconnected_at).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// connection.ping: honest presence
// ---------------------------------------------------------------------------

describe("connection.ping", () => {
  test("presence moves once per new inbound frame, not once per ping", async () => {
    // The domain heartbeat pings the slot every 20 ms; the tunnel's
    // `lastActivityAt` is frozen (the kernel saw no new inbound frame), so
    // after the first ping lands, presence must stop moving. Before the fix
    // every ping rejuvenated the connection, and a tunnel that stopped
    // answering never aged out of the slot policy or the heartbeat sweep.
    const rig = makeRig({ heartbeatIntervalMs: 20 });
    seedExclave(rig.db, "ex_1", FP_A);
    const tunnel = new FakeTunnel();
    rig.ports.notifyPort.onAdmitted?.("ex_1", tunnel, makeReady(), makePeer());

    // Let the first domain ping land (it syncs the frozen inbound state
    // exactly once), then require presence to hold still.
    await Bun.sleep(80);
    const synced = rig.hub.getPresence("ex_1").lastSeenAt;
    expect(synced).not.toBeNull();
    await Bun.sleep(120);
    expect(rig.hub.getPresence("ex_1").lastSeenAt).toBe(synced);
  });
});
