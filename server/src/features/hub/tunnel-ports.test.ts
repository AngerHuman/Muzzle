/**
 * tunnel-ports tests: the tunnel port factory driven against the real domain objects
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
import type { HubAuthPort, PeerIdentity } from "@muzzle/tunnel/hub";
import { OP_REQUEST_MAX_BYTES } from "@muzzle/wire";
import { loadConfig, type ServerConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import type { OpAuditPolicy, OpAuditTeardownContext, OpOutcome } from "../../core/ops";
import { composeExclaveOps } from "../../core/ops";
import { PRODUCT_VERSION } from "../../core/version";
import { Auth } from "../auth";
import { createVaultOpsHandler } from "../vault";
import type { AdminChannel, ExclaveOpsHandler } from "./ports";
import { Hub } from "./service";
import { createTunnelHubPorts, type TunnelHubPorts, type TunnelHubPortsDeps } from "./tunnel-ports";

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

  reconfigureTiming(_timing: { heartbeatMs?: number; deadWindowMs?: number }): void {
    // The fake kernel records sends only; timing reconfiguration is a no-op.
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
  ports: TunnelHubPorts;
  cleanup(): void;
}

let rig: Rig | undefined;

function makeRig(
  overrides: Partial<ServerConfig> = {},
  portDeps: Partial<TunnelHubPortsDeps> = {},
): Rig {
  const config = loadConfig(overrides, {});
  const db = openDatabase(":memory:");
  const auth = new Auth(db, config);
  // Composed exactly like the production wiring (app.ts): the rate gate lives
  // in `composeExclaveOps`, not in the vault handler.
  const ops = composeExclaveOps([createVaultOpsHandler(db, config)], config);
  const hub = new Hub(db, config);
  // `portDeps` layers optional hooks (or an ops override) on top of the
  // vault handler the domain objects use.
  const ports = createTunnelHubPorts({ auth, db, hub, config, ops, ...portDeps });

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
  last_posture_json: string | null;
  last_posture_at: string | null;
  binary_version: string | null;
  conflict_count: number;
}

/** Feature-boundary rule: tests reach another feature only through its barrel. */
function getExclaveRow(db: Database, id: string): ExclaveRowLite | undefined {
  return (
    (db
      .query(
        `SELECT last_seen_at, last_pins_hash, last_posture_json, last_posture_at,
                binary_version, conflict_count
         FROM exclaves WHERE id = ?`,
      )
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
  // The version the Hub would embed: a peer built by this Hub attests its own
  // product version, so a hardcoded one here would age into a false mismatch.
  return { type: MESSAGE_TYPE.ATTEST, pins, posture: {}, binaryVersion: PRODUCT_VERSION };
}

/** The `PeerIdentity` the kernel hands the notify port for an accepted socket. */
function makePeer(remoteAddress = "10.0.0.1", fingerprint: string = FP_A): PeerIdentity {
  return { fingerprint, remoteAddress };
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

/**
 * F01: simulates a full successful admission — `onAttest` stages the DB
 * mutations in per-tunnel memory, `onAdmitted` commits them. Tests that
 * assert persisted exclave state use this instead of calling `onAttest`
 * alone (which now stages without touching the DB).
 */
async function attestAndAdmit(
  rig: Rig,
  exclaveId: string,
  attest: Attest,
): Promise<Awaited<ReturnType<HubAuthPort["onAttest"]>>> {
  const tunnel = new FakeTunnel();
  const decision = await rig.ports.authPort.onAttest(exclaveId, attest, tunnel);
  if (decision.ok) {
    rig.ports.notifyPort.onAdmitted?.(exclaveId, tunnel, decision.ready, makePeer());
  }
  return decision;
}

interface OpLogRow {
  exclave_id: string;
  session_id: string | null;
  op_id: number | null;
  method: string | null;
  status: string;
  error_code: string | null;
  source_id: string | null;
  traffic_tag: string | null;
}

function opLogRows(db: Database): OpLogRow[] {
  return db
    .query(
      "SELECT exclave_id, session_id, op_id, method, status, error_code, source_id, traffic_tag FROM ops_log",
    )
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

    // recordFailure feeds the DEDICATED exclave_mtls_auth domain (0.10.5
    // RC-1): after the full window of failures the mTLS budget shuts the IP
    // out — while the HTTP admin budget of the same IP stays untouched.
    for (let attempt = 0; attempt < 7; attempt += 1) {
      await rig.ports.authPort.resolvePeer(peer);
    }
    expect(rig.auth.rateLimit("10.1.2.3", "exclave_mtls_auth")).not.toBeUndefined();
    expect(rig.auth.rateLimit("10.1.2.3", "admin_api_auth")).toBeUndefined();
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

  test("known certificate: ok with the exclave id, NO DB mutation (F01: read-only)", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const decision = await rig.ports.authPort.resolvePeer({
      fingerprint: FP_A,
      remoteAddress: "10.0.0.1",
    });
    expect(decision).toEqual({ ok: true, exclaveId: "ex_1" });
    // F01: resolvePeer is read-only. The liveness stamp is staged and
    // committed only in onAdmitted after the READY write succeeds.
    expect(getExclaveRow(rig.db, "ex_1")?.last_seen_at).toBeNull();
  });

  test("next-cert match: resolvePeer is truly read-only, no promotion staged (F01)", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    // Simulate a pending rebuild: next_cert_fingerprint is set.
    rig.db.query("UPDATE exclaves SET next_cert_fingerprint = ? WHERE id = ?").run(FP_B, "ex_1");

    const decision = await rig.ports.authPort.resolvePeer({
      fingerprint: FP_B,
      remoteAddress: "10.0.0.1",
    });
    expect(decision).toEqual({ ok: true, exclaveId: "ex_1" });

    // F01: resolvePeer stages nothing. The promotion runs at commit time in
    // commitStaged against the admitted tunnel's own peer.fingerprint.
    const row = rig.db
      .query("SELECT cert_fingerprint, next_cert_fingerprint FROM exclaves WHERE id = ?")
      .get("ex_1") as { cert_fingerprint: string; next_cert_fingerprint: string | null };
    expect(row.cert_fingerprint).toBe(FP_A);
    expect(row.next_cert_fingerprint).toBe(FP_B);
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
    // No protocol version in the frame: HELLO has no `min`/`max` and WELCOME no
    // `version` (0.2.0 breaking wire change; the fleet is rebuilt with the Hub).
    expect(Object.hasOwn(welcome, "version")).toBe(false);
    expect(welcome.heartbeatMs).toBe(rig.config.heartbeatIntervalMs);
    expect(welcome.ackEvery).toBe(1);
    expect(welcome.trustEpoch).toBe(0);
    expect(welcome.resume).toBe(false);
    expect(welcome.limits).toEqual({
      // The welcome advertises the REQUEST clamp of the config knob (the Op
      // wire cap), not the raw knob value — the knob defaults to the larger
      // OpResult cap (256 KiB) and the request direction clamps to 128 KiB.
      maxBody: Math.min(rig.config.opsFrameBytes, OP_REQUEST_MAX_BYTES),
      maxInflight: rig.config.opsMaxConcurrent,
      opsPerWindow: rig.config.opsLimit,
      windowMs: rig.config.opsWindowMs,
      sendWindowBytes: 0,
      eventWindow: 0,
    });
    // T21: the OP_CANCEL capability token rides along the method list.
    expect(welcome.capabilities).toEqual([
      "secrets.list",
      "secrets.get",
      "secrets.inject",
      "op_cancel.v1",
    ]);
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

  test("a configured maxBody above the wire caps is clamped in the welcome", async () => {
    // 512 KiB of config cannot ride the wire: the `Op` REQUEST codec cap is
    // 128 KiB (and the OpResult cap 256 KiB), so the welcome must advertise
    // the request cap, not the lie.
    const rig = makeRig({ opsFrameBytes: 512 * 1024 });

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
  test("answers READY with the ops capabilities; DB untouched until onAdmitted (F01)", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const tunnel = new FakeTunnel();
    const decision = await rig.ports.authPort.onAttest("ex_1", makeAttest([FP_A, FP_B]), tunnel);
    expect(decision.ok).toBe(true);
    if (!decision.ok) return;

    // F01: onAttest only stages — the DB is not mutated yet.
    expect(getExclaveRow(rig.db, "ex_1")?.last_pins_hash).toBeNull();
    expect(getExclaveRow(rig.db, "ex_1")?.last_seen_at).toBeNull();

    const ready = decision.ready;
    expect(ready.type).toBe(MESSAGE_TYPE.READY);
    expect(ready.capabilities).toEqual([
      "secrets.list",
      "secrets.get",
      "secrets.inject",
      "op_cancel.v1",
    ]);
    expect(ready.sudoEnabled).toBe(false);
    expect(ready.trustEpoch).toBe(0);
    expect(Date.parse(ready.expiresAt)).toBeGreaterThan(Date.now());

    // F01: onAdmitted commits the staged mutations.
    rig.ports.notifyPort.onAdmitted?.("ex_1", tunnel, ready, makePeer());
    expect(getExclaveRow(rig.db, "ex_1")?.last_pins_hash).toBe(
      pinsHashOfFingerprints([FP_A, FP_B]),
    );
    expect(getExclaveRow(rig.db, "ex_1")?.last_seen_at).not.toBeNull();
  });

  test("a malformed pin set stages no pins hash; liveness still commits on admission", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const decision = await attestAndAdmit(rig, "ex_1", makeAttest([FP_A, "sha256/xx"]));
    expect(decision.ok).toBe(true);
    expect(getExclaveRow(rig.db, "ex_1")?.last_pins_hash).toBeNull();
    // Liveness is still stamped: only the pin hash is dropped.
    expect(getExclaveRow(rig.db, "ex_1")?.last_seen_at).not.toBeNull();
  });

  test("F01: onAdmissionFailed discards staged mutations — DB untouched", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const tunnel = new FakeTunnel();
    const decision = await rig.ports.authPort.onAttest(
      "ex_1",
      { ...makeAttest([FP_A, FP_B]), posture: { a: 1 }, binaryVersion: "0.1.5" },
      tunnel,
    );
    expect(decision.ok).toBe(true);

    // The tunnel fails admission (e.g. READY write failed, slot rejected).
    rig.ports.notifyPort.onAdmissionFailed?.("ex_1", tunnel, makePeer());

    // Nothing was committed: no pins hash, no liveness, no posture, no version.
    const row = getExclaveRow(rig.db, "ex_1");
    expect(row?.last_pins_hash).toBeNull();
    expect(row?.last_seen_at).toBeNull();
    expect(row?.last_posture_json).toBeNull();
    expect(row?.binary_version).toBeNull();
  });

  // -------------------------------------------------------------------------
  // Step 0.3: Attest.posture persistence
  // -------------------------------------------------------------------------

  test("a non-empty posture is persisted as last_posture_json with a timestamp", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const posture = { execd: { reachable: true }, load: 0.5 };
    const decision = await attestAndAdmit(rig, "ex_1", {
      ...makeAttest([FP_A]),
      posture,
    });
    expect(decision.ok).toBe(true);

    const row = getExclaveRow(rig.db, "ex_1");
    expect(row?.last_posture_json).toBe(JSON.stringify(posture));
    expect(row?.last_posture_at).not.toBeNull();
    expect(Number.isNaN(Date.parse(row?.last_posture_at ?? ""))).toBe(false);
  });

  test("an empty posture {} leaves the stored posture untouched", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    await attestAndAdmit(rig, "ex_1", { ...makeAttest([FP_A]), posture: { a: 1 } });
    const stored = getExclaveRow(rig.db, "ex_1");
    expect(stored?.last_posture_json).toBe(JSON.stringify({ a: 1 }));
    expect(stored?.last_posture_at).not.toBeNull();

    // A second handshake with the current binaries' empty posture must not
    // wipe what the first one recorded.
    await attestAndAdmit(rig, "ex_1", makeAttest([FP_A]));
    const after = getExclaveRow(rig.db, "ex_1");
    expect(after?.last_posture_json).toBe(stored?.last_posture_json);
    expect(after?.last_posture_at).toBe(stored?.last_posture_at);
  });

  test("a posture of exactly the cap is still persisted (<= is inclusive)", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    // `{"blob":"` + fill + `"}` — 11 bytes of JSON overhead around the fill.
    const posture = { blob: "x".repeat(8 * 1024 - 11) };
    expect(Buffer.byteLength(JSON.stringify(posture), "utf8")).toBe(8 * 1024);

    const decision = await attestAndAdmit(rig, "ex_1", { ...makeAttest([FP_A]), posture });
    expect(decision.ok).toBe(true);
    expect(getExclaveRow(rig.db, "ex_1")?.last_posture_json).toBe(JSON.stringify(posture));
  });

  test("an oversize posture warns and is dropped without breaking the handshake", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const warnings: string[] = [];
    const originalWarn = console.warn;
    console.warn = (message?: unknown) => {
      warnings.push(String(message));
    };
    let decision: Awaited<ReturnType<HubAuthPort["onAttest"]>>;
    try {
      decision = await attestAndAdmit(rig, "ex_1", {
        ...makeAttest([FP_A]),
        posture: { blob: "x".repeat(9 * 1024) },
      });
    } finally {
      console.warn = originalWarn;
    }

    // The handshake completes with READY; only the persistence is dropped.
    expect(decision.ok).toBe(true);
    if (!decision.ok) return;
    expect(decision.ready.type).toBe(MESSAGE_TYPE.READY);
    expect(getExclaveRow(rig.db, "ex_1")?.last_posture_json).toBeNull();
    expect(getExclaveRow(rig.db, "ex_1")?.last_posture_at).toBeNull();
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("posture");
  });

  // -------------------------------------------------------------------------
  // Attest.binaryVersion persistence (software telemetry, never a gate)
  // -------------------------------------------------------------------------

  test("persists a valid binaryVersion as binary_version", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const decision = await attestAndAdmit(rig, "ex_1", {
      ...makeAttest([FP_A]),
      binaryVersion: "0.1.5",
    });

    // A version is telemetry: the handshake always completes with READY.
    expect(decision.ok).toBe(true);
    expect(getExclaveRow(rig.db, "ex_1")?.binary_version).toBe("0.1.5");
  });

  test("a padded version is persisted trimmed", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    await attestAndAdmit(rig, "ex_1", {
      ...makeAttest([FP_A]),
      binaryVersion: "  0.1.5  ",
    });

    expect(getExclaveRow(rig.db, "ex_1")?.binary_version).toBe("0.1.5");
  });

  test("a newer or older version is stored, never a reason to refuse", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    for (const version of ["99.0.0", "0.0.1", "1.0.0-rc.1"]) {
      const decision = await attestAndAdmit(rig, "ex_1", {
        ...makeAttest([FP_A]),
        binaryVersion: version,
      });
      expect(decision.ok).toBe(true);
      expect(getExclaveRow(rig.db, "ex_1")?.binary_version).toBe(version);
    }
  });

  test("a malformed binaryVersion warns and leaves the previous value", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    await attestAndAdmit(rig, "ex_1", {
      ...makeAttest([FP_A]),
      binaryVersion: "0.1.5",
    });

    const warnings: string[] = [];
    const originalWarn = console.warn;
    console.warn = (message?: unknown) => {
      warnings.push(String(message));
    };
    let decision: Awaited<ReturnType<HubAuthPort["onAttest"]>>;
    try {
      // F01: onAttest alone (no onAdmitted) — the malformed version is
      // reported and dropped; nothing is staged, so nothing can overwrite
      // the previously committed value.
      decision = await rig.ports.authPort.onAttest(
        "ex_1",
        {
          ...makeAttest([FP_A]),
          binaryVersion: "not-a-version",
        },
        new FakeTunnel(),
      );
    } finally {
      console.warn = originalWarn;
    }

    expect(decision.ok).toBe(true);
    // The previous, valid version survives: a bad frame must not erase telemetry.
    expect(getExclaveRow(rig.db, "ex_1")?.binary_version).toBe("0.1.5");
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("binaryVersion");
  });

  test("an oversized binaryVersion warns and is ignored", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const warnings: string[] = [];
    const originalWarn = console.warn;
    console.warn = (message?: unknown) => {
      warnings.push(String(message));
    };
    let decision: Awaited<ReturnType<HubAuthPort["onAttest"]>>;
    try {
      decision = await attestAndAdmit(rig, "ex_1", {
        ...makeAttest([FP_A]),
        binaryVersion: `1.0.0+${"x".repeat(80)}`,
      });
    } finally {
      console.warn = originalWarn;
    }

    expect(decision.ok).toBe(true);
    expect(getExclaveRow(rig.db, "ex_1")?.binary_version).toBeNull();
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("characters");
  });

  test("an empty binaryVersion is simply not recorded", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const warnings: string[] = [];
    const originalWarn = console.warn;
    console.warn = (message?: unknown) => {
      warnings.push(String(message));
    };
    try {
      await attestAndAdmit(rig, "ex_1", { ...makeAttest([FP_A]), binaryVersion: "   " });
    } finally {
      console.warn = originalWarn;
    }

    expect(getExclaveRow(rig.db, "ex_1")?.binary_version).toBeNull();
    expect(warnings).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Ready.sudoEnabled (Step 0.3)
// ---------------------------------------------------------------------------

describe("Ready.sudoEnabled", () => {
  test("defaults to false when no resolveSudoEnabled hook is wired", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const decision = await rig.ports.authPort.onAttest(
      "ex_1",
      makeAttest([FP_A]),
      new FakeTunnel(),
    );
    expect(decision.ok).toBe(true);
    if (!decision.ok) return;
    expect(decision.ready.sudoEnabled).toBe(false);
  });

  test("resolveSudoEnabled drives sudoEnabled and receives the attested posture", async () => {
    const seen: Array<{ exclaveId: string; posture: Record<string, unknown> }> = [];
    const rig = makeRig(
      {},
      {
        resolveSudoEnabled: (exclaveId, posture) => {
          seen.push({ exclaveId, posture });
          return exclaveId === "ex_1";
        },
      },
    );
    seedExclave(rig.db, "ex_1", FP_A);
    seedExclave(rig.db, "ex_2", FP_B);

    const posture = { sudo: { policy: "gate" } };
    const admitted = await rig.ports.authPort.onAttest(
      "ex_1",
      {
        ...makeAttest([FP_A]),
        posture,
      },
      new FakeTunnel(),
    );
    expect(admitted.ok).toBe(true);
    if (!admitted.ok) return;
    expect(admitted.ready.sudoEnabled).toBe(true);

    // The hook decides per exclave: the other one stays sudo-less.
    const rejected = await rig.ports.authPort.onAttest(
      "ex_2",
      makeAttest([FP_B]),
      new FakeTunnel(),
    );
    expect(rejected.ok).toBe(true);
    if (!rejected.ok) return;
    expect(rejected.ready.sudoEnabled).toBe(false);

    expect(seen).toEqual([
      { exclaveId: "ex_1", posture },
      { exclaveId: "ex_2", posture: {} },
    ]);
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

  test("onOp forwards deadlineMs and idempotencyKey into the handler payload", async () => {
    const seen: Array<Record<string, unknown>> = [];
    const capturing: ExclaveOpsHandler = {
      describe: () => ({
        capabilities: [],
        limits: {
          maxOpFrameBytes: 131_072,
          maxConcurrentOps: 4,
          opsPerWindow: 20,
          windowMs: 10_000,
          sessionStaleMs: 60_000,
        },
      }),
      handle: async (_conn, payload) => {
        seen.push(payload);
        return { status: "ok", errorCode: null };
      },
    };
    const rig = makeRig({}, { ops: capturing });
    const tunnel = admittedTunnel(rig, "ex_1");

    await rig.ports.opsPort.onOp("ex_1", tunnel, {
      ...makeOp(11, "secrets.list", {}),
      idempotencyKey: "idem-11",
    });
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatchObject({ opId: 11, deadlineMs: 5_000, idempotencyKey: "idem-11" });

    // Without an idempotency key the field stays absent — not `undefined`:
    // the payload mirrors the op wire shape plus the present metadata.
    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(12, "secrets.list", {}));
    expect(seen).toHaveLength(2);
    expect(seen[1]).toMatchObject({ opId: 12, deadlineMs: 5_000 });
    expect("idempotencyKey" in (seen[1] ?? {})).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// T20 frame budget: pre-encode budget, structured too_large, honest audit
// ---------------------------------------------------------------------------

describe("T20 frame budget replies", () => {
  const limits = {
    maxOpFrameBytes: 131_072,
    maxConcurrentOps: 4,
    opsPerWindow: 20,
    windowMs: 10_000,
    sessionStaleMs: 60_000,
  };

  /** Admits a tunnel through the notify port so the slot/session exist. */
  function admittedTunnel(rig: Rig, exclaveId: string): FakeTunnel {
    seedExclave(rig.db, exclaveId, FP_A);
    const tunnel = new FakeTunnel();
    rig.ports.notifyPort.onAdmitted?.(exclaveId, tunnel, makeReady(), makePeer());
    return tunnel;
  }

  /** A handler whose ok result is `blobBytes` of payload. */
  function bigResultHandler(blobBytes: number): ExclaveOpsHandler {
    return {
      describe: () => ({ capabilities: ["secrets.list"], limits }),
      handle: async (conn, payload) => {
        // Deliberately ignores the send boolean — the ports layer must still
        // audit the answer the peer actually got.
        conn.send({
          type: "ok",
          opId: payload.opId,
          result: { blob: "x".repeat(blobBytes) },
        });
        return { status: "ok", errorCode: null };
      },
    };
  }

  test("an ok over the operator frame budget is answered too_large; the tunnel stays open", async () => {
    const rig = makeRig({ opsFrameBytes: 64 * 1024 }, { ops: bigResultHandler(100 * 1024) });
    const tunnel = admittedTunnel(rig, "ex_1");

    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(31, "secrets.list", {}));

    // One structured too_large ERROR — never a RESULT, never a tunnel kill.
    expect(tunnel.results()).toHaveLength(0);
    const errors = tunnel.sent.filter((message) => message.type === MESSAGE_TYPE.ERROR);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ opId: 31, code: "too_large", retryable: false });
    expect(tunnel.state).toBe("open");

    // The audit row records the answer the peer got, not a delivered ok.
    const rows = opLogRows(rig.db);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ op_id: 31, status: "err", error_code: "too_large" });
  });

  test("an ok over the OpResult wire cap is answered too_large, not a 1011 kill", async () => {
    // Default budget (256 KiB): a 300 KiB result cannot even encode.
    const rig = makeRig({}, { ops: bigResultHandler(300 * 1024) });
    const tunnel = admittedTunnel(rig, "ex_1");

    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(32, "secrets.list", {}));

    expect(tunnel.results()).toHaveLength(0);
    const errors = tunnel.sent.filter((message) => message.type === MESSAGE_TYPE.ERROR);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ opId: 32, code: "too_large" });
    expect(tunnel.state).toBe("open");

    const rows = opLogRows(rig.db);
    expect(rows[0]).toMatchObject({ op_id: 32, status: "err", error_code: "too_large" });
  });

  test("an error frame with an oversized message is clipped to its wire cap", async () => {
    const loud: ExclaveOpsHandler = {
      describe: () => ({ capabilities: ["secrets.list"], limits }),
      handle: async (conn, payload) => {
        conn.send({
          type: "err",
          opId: payload.opId,
          code: "server_error",
          message: "y".repeat(100 * 1024),
        });
        return { status: "err", errorCode: "server_error" };
      },
    };
    const rig = makeRig({}, { ops: loud });
    const tunnel = admittedTunnel(rig, "ex_1");

    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(33, "secrets.list", {}));

    const errors = tunnel.sent.filter((message) => message.type === MESSAGE_TYPE.ERROR);
    expect(errors).toHaveLength(1);
    const error = errors[0] as unknown as { code: string; opId: number; message: string };
    expect(error.code).toBe("server_error");
    expect(error.opId).toBe(33);
    // Clipped inside the 16 KiB ErrorMessage wire cap; the code survives.
    expect(Buffer.byteLength(JSON.stringify(error), "utf8")).toBeLessThan(16 * 1024);
    expect(tunnel.state).toBe("open");

    // The clipped frame WAS delivered, so the audit keeps the op's own code.
    const rows = opLogRows(rig.db);
    expect(rows[0]).toMatchObject({ op_id: 33, status: "err", error_code: "server_error" });
  });

  test("an answer that never leaves is audited send_failed, never ok", async () => {
    class FailTunnel extends FakeTunnel {
      override send(): boolean {
        return false;
      }
    }
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    const tunnel = new FailTunnel();
    rig.ports.notifyPort.onAdmitted?.("ex_1", tunnel, makeReady(), makePeer());

    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(34, "secrets.list", {}));

    // The vault handler answered ok; the frame never left the tunnel.
    const rows = opLogRows(rig.db);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ op_id: 34, status: "err", error_code: "send_failed" });
  });

  test("a welcome that cannot encode is refused, not a kernel 1011", async () => {
    const huge: ExclaveOpsHandler = {
      describe: () => ({ capabilities: ["cap".repeat(4000)], limits }),
      handle: async () => ({ status: "ok", errorCode: null }),
    };
    const rig = makeRig({}, { ops: huge });

    const decision = await rig.ports.authPort.onHello("ex_1", makeHello(), new FakeTunnel());
    expect(decision.ok).toBe(false);
    if (decision.ok) return;
    expect(decision.code).toBe(1011);
  });
});

// ---------------------------------------------------------------------------
// opsPort traffic tag (0.9.13: HELLO `traffic_tag:<value>` -> ops_log.traffic_tag)
// ---------------------------------------------------------------------------

describe("opsPort traffic tag", () => {
  /** Admits a tunnel whose HELLO carried the given capabilities. */
  async function helloTunnel(
    rig: Rig,
    exclaveId: string,
    capabilities: string[],
    fingerprint: string = FP_A,
  ): Promise<FakeTunnel> {
    seedExclave(rig.db, exclaveId, fingerprint);
    const tunnel = new FakeTunnel();
    await rig.ports.authPort.onHello(exclaveId, { ...makeHello(), capabilities }, tunnel);
    rig.ports.notifyPort.onAdmitted?.(
      exclaveId,
      tunnel,
      makeReady(),
      makePeer("10.0.0.1", fingerprint),
    );
    return tunnel;
  }

  test("a whitelisted HELLO token tags every op row of the connection", async () => {
    const rig = makeRig();
    const tunnel = await helloTunnel(rig, "ex_1", ["traffic_tag:harness"]);

    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(21, "secrets.list", {}));
    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(22, "secrets.bogus", {}));

    const rows = opLogRows(rig.db);
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(row.traffic_tag).toBe("harness");
      expect(row.source_id).toBeNull();
    }
  });

  test("an unknown token value is ignored: the row stays untagged", async () => {
    const rig = makeRig();
    const tunnel = await helloTunnel(rig, "ex_1", ["traffic_tag:bogus"]);

    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(23, "secrets.list", {}));

    const rows = opLogRows(rig.db);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.traffic_tag).toBeNull();
  });

  test("a peer that advertised no token (older client) leaves rows untagged", async () => {
    const rig = makeRig();
    // One tunnel completed onHello with an empty capability list, the other
    // was admitted without any HELLO at all (the test-rig path) — both read
    // as an untagged real agent.
    const withHello = await helloTunnel(rig, "ex_1", []);
    seedExclave(rig.db, "ex_2", FP_B);
    const withoutHello = new FakeTunnel();
    rig.ports.notifyPort.onAdmitted?.(
      "ex_2",
      withoutHello,
      makeReady(),
      makePeer("10.0.0.2", FP_B),
    );

    await rig.ports.opsPort.onOp("ex_1", withHello, makeOp(24, "secrets.list", {}));
    await rig.ports.opsPort.onOp("ex_2", withoutHello, makeOp(25, "secrets.list", {}));

    const rows = opLogRows(rig.db);
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(row.traffic_tag).toBeNull();
    }
  });

  test("source_id provenance stays independent on the browser-ops recorder path", async () => {
    // A fill_secret-style handler: the outcome carries external source
    // provenance (sourceId) and an audit policy replaces the ordinary row —
    // the same recorder insert path the browser ops use. Both source_id and
    // traffic_tag must land on the row, each from its own channel.
    const fillLike: ExclaveOpsHandler = {
      describe: () => ({
        capabilities: ["browser.fill_secret"],
        limits: {
          maxOpFrameBytes: 131_072,
          maxConcurrentOps: 4,
          opsPerWindow: 20,
          windowMs: 10_000,
          sessionStaleMs: 60_000,
        },
        auditPolicies: {
          "browser.fill_secret": {
            onOp: (ctx) => [
              {
                opId: ctx.opId,
                params: { sessionId: "s1" },
                status: ctx.outcome.status,
                errorCode: ctx.outcome.errorCode,
                durationMs: 1,
              },
            ],
          },
        },
      }),
      handle: async () => ({ status: "ok", errorCode: null, sourceId: "src_1" }),
    };
    const rig = makeRig({}, { ops: fillLike });
    const tunnel = await helloTunnel(rig, "ex_1", ["traffic_tag:test"]);

    await rig.ports.opsPort.onOp(
      "ex_1",
      tunnel,
      makeOp(26, "browser.fill_secret", { sessionId: "s1", secretKey: "k" }),
    );

    const rows = opLogRows(rig.db);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ method: "browser.fill_secret", status: "ok" });
    expect(rows[0]?.source_id).toBe("src_1");
    expect(rows[0]?.traffic_tag).toBe("test");
  });
});

// ---------------------------------------------------------------------------
// opsPort deadline enforcement (F05: per-method Hub deadlines + cancellation)
// ---------------------------------------------------------------------------

describe("opsPort deadline enforcement (F05)", () => {
  /** Admits a tunnel through the notify port so the slot/session exist. */
  function admittedTunnel(rig: Rig, exclaveId: string): FakeTunnel {
    seedExclave(rig.db, exclaveId, FP_A);
    const tunnel = new FakeTunnel();
    rig.ports.notifyPort.onAdmitted?.(exclaveId, tunnel, makeReady(), makePeer());
    return tunnel;
  }

  /** A handler that answers ok immediately (early completion). */
  function instantOps(seen: Array<Record<string, unknown>> = []): ExclaveOpsHandler {
    return {
      describe: () => ({
        capabilities: [],
        limits: {
          maxOpFrameBytes: 131_072,
          maxConcurrentOps: 4,
          opsPerWindow: 20,
          windowMs: 10_000,
          sessionStaleMs: 60_000,
        },
      }),
      handle: async (conn, payload) => {
        seen.push(payload);
        conn.send({ type: "ok", opId: payload.opId, result: {} });
        return { status: "ok", errorCode: null };
      },
    };
  }

  /** A handler held on a gate: settles only when the test releases it. */
  function gatedOps(
    gate: Promise<void>,
    seen: Array<Record<string, unknown>> = [],
  ): ExclaveOpsHandler {
    return {
      describe: () => ({
        capabilities: [],
        limits: {
          maxOpFrameBytes: 131_072,
          maxConcurrentOps: 4,
          opsPerWindow: 20,
          windowMs: 10_000,
          sessionStaleMs: 60_000,
        },
      }),
      handle: async (conn, payload) => {
        seen.push(payload);
        await gate;
        // Like the real handler, the frame goes out BEFORE the outcome.
        conn.send({ type: "ok", opId: payload.opId, result: {} });
        return { status: "ok", errorCode: null };
      },
    };
  }

  test("early completion: the handler settles before the deadline — normal RESULT, no op_timeout", async () => {
    const rig = makeRig({}, { ops: instantOps() });
    const tunnel = admittedTunnel(rig, "ex_1");

    await rig.ports.opsPort.onOp("ex_1", tunnel, {
      ...makeOp(21, "secrets.list", {}),
      deadlineMs: 5_000,
    });

    const results = tunnel.results();
    expect(results).toHaveLength(1);
    expect(results[0]?.opId).toBe(21);
    expect(tunnel.sent.filter((m) => m.type === MESSAGE_TYPE.ERROR)).toHaveLength(0);
    expect(opLogRows(rig.db)).toHaveLength(1);
    expect(opLogRows(rig.db)[0]).toMatchObject({ status: "ok", error_code: null });
  });

  test("deadline firing: a slow handler gets one structured op_timeout and an err audit row", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const seen: Array<Record<string, unknown>> = [];
    const rig = makeRig({}, { ops: gatedOps(gate, seen) });
    const tunnel = admittedTunnel(rig, "ex_1");

    // A caller deadline below the Hub cap is honoured as-is (50 ms here).
    await rig.ports.opsPort.onOp("ex_1", tunnel, {
      ...makeOp(22, "secrets.list", {}),
      deadlineMs: 50,
    });

    const errors = tunnel.sent.filter((m) => m.type === MESSAGE_TYPE.ERROR);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ opId: 22, code: "op_timeout", retryable: false });
    // No RESULT ever leaves for the timed-out op.
    expect(tunnel.results()).toHaveLength(0);

    const rows = opLogRows(rig.db);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      op_id: 22,
      method: "secrets.list",
      status: "err",
      error_code: "op_timeout",
    });

    // The in-flight work was cancelled through the signal.
    const signal = seen[0]?.signal;
    expect(signal).toBeInstanceOf(AbortSignal);
    expect((signal as AbortSignal).aborted).toBe(true);
    release();
  });

  test("late handler settlement: the handler's late frame is dropped — exactly one response", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const rig = makeRig({}, { ops: gatedOps(gate) });
    const tunnel = admittedTunnel(rig, "ex_1");

    await rig.ports.opsPort.onOp("ex_1", tunnel, {
      ...makeOp(23, "secrets.list", {}),
      deadlineMs: 50,
    });
    expect(tunnel.sent).toHaveLength(1);

    // The handler settles LATE and tries to send its ok frame.
    release();
    await new Promise((resolve) => setTimeout(resolve, 20));

    // Still exactly one frame on the tunnel: the op_timeout ERROR. The late
    // ok was muted, never a double response.
    expect(tunnel.sent).toHaveLength(1);
    expect(tunnel.sent[0]).toMatchObject({
      type: MESSAGE_TYPE.ERROR,
      opId: 23,
      code: "op_timeout",
    });
    // The audit recorded the timeout, not the late ok.
    expect(opLogRows(rig.db)).toHaveLength(1);
    expect(opLogRows(rig.db)[0]).toMatchObject({ status: "err", error_code: "op_timeout" });
  });

  test("a duplicate in-flight opId is rejected without dispatching (T17)", async () => {
    let releaseFirst!: () => void;
    let calls = 0;
    const handler: ExclaveOpsHandler = {
      describe: () => ({
        capabilities: [],
        limits: {
          maxOpFrameBytes: 131_072,
          maxConcurrentOps: 4,
          opsPerWindow: 20,
          windowMs: 10_000,
          sessionStaleMs: 60_000,
        },
      }),
      handle: (conn, payload) => {
        calls += 1;
        if (calls === 1) {
          return new Promise<OpOutcome>((resolve) => {
            releaseFirst = () => {
              conn.send({ type: "ok", opId: payload.opId, result: { first: true } });
              resolve({ status: "ok", errorCode: null });
            };
          });
        }
        conn.send({ type: "ok", opId: payload.opId, result: { second: true } });
        return Promise.resolve({ status: "ok", errorCode: null });
      },
    };
    const rig = makeRig({}, { ops: handler });
    const tunnel = admittedTunnel(rig, "ex_1");

    const first = rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(40, "secrets.list", {}));
    // Let the first dispatch reach the handler (microtask-deferred).
    await new Promise((resolve) => setTimeout(resolve, 5));
    expect(calls).toBe(1);

    // The same opId while the first invocation is in flight: rejected with
    // one structured error, and the handler is NOT dispatched again.
    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(40, "secrets.list", {}));
    expect(calls).toBe(1);
    const errors = tunnel.sent.filter((m) => m.type === MESSAGE_TYPE.ERROR);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ opId: 40, code: "bad_request" });

    // The first invocation still owns the opId: its answer goes out.
    releaseFirst();
    await first;
    const results = tunnel.results();
    expect(results).toHaveLength(1);
    expect(results[0]).toMatchObject({ opId: 40 });
    expect(calls).toBe(1);
  });

  test("a reused opId after a timeout is rejected while the old handler lingers; the late frame is dropped (T17)", async () => {
    // T17 reverses the old review-nit behavior: the mute is NOT cleared on
    // reuse. The first call with opId 41 hangs until released, so its
    // invocation lingers (muted) past the op_timeout answer; a reuse while
    // it lingers is rejected as a duplicate, and the old handler's late
    // frame is dropped through its own responder.
    let releaseFirst!: () => void;
    let calls = 0;
    const handler: ExclaveOpsHandler = {
      describe: () => ({
        capabilities: [],
        limits: {
          maxOpFrameBytes: 131_072,
          maxConcurrentOps: 4,
          opsPerWindow: 20,
          windowMs: 10_000,
          sessionStaleMs: 60_000,
        },
      }),
      handle: (conn, payload) => {
        calls += 1;
        if (calls === 1) {
          return new Promise<OpOutcome>((resolve) => {
            releaseFirst = () => {
              conn.send({ type: "ok", opId: payload.opId, result: { late: true } });
              resolve({ status: "ok", errorCode: null });
            };
          });
        }
        conn.send({ type: "ok", opId: payload.opId, result: { second: true } });
        return Promise.resolve({ status: "ok", errorCode: null });
      },
    };
    const rig = makeRig({}, { ops: handler });
    const tunnel = admittedTunnel(rig, "ex_1");

    // First op: the deadline fires, one op_timeout error; the handler runs on.
    await rig.ports.opsPort.onOp("ex_1", tunnel, {
      ...makeOp(41, "secrets.list", {}),
      deadlineMs: 50,
    });
    expect(tunnel.sent).toHaveLength(1);
    expect(tunnel.sent[0]).toMatchObject({
      type: MESSAGE_TYPE.ERROR,
      opId: 41,
      code: "op_timeout",
    });

    // Reuse the opId while the old handler still lingers: rejected as a
    // duplicate in-flight opId; the handler is not dispatched again.
    await rig.ports.opsPort.onOp("ex_1", tunnel, {
      ...makeOp(41, "secrets.list", {}),
      deadlineMs: 5_000,
    });
    expect(calls).toBe(1);
    const errors = tunnel.sent.filter((m) => m.type === MESSAGE_TYPE.ERROR);
    expect(errors).toHaveLength(2);
    expect(errors[1]).toMatchObject({ opId: 41, code: "bad_request" });

    // The old handler finally settles: its LATE ok is dropped (muted),
    // never miscorrelated as an answer to the rejected reuse.
    releaseFirst();
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(tunnel.results()).toHaveLength(0);
    expect(tunnel.sent).toHaveLength(2);

    // Once the old handler settled, the opId is free again.
    await rig.ports.opsPort.onOp("ex_1", tunnel, {
      ...makeOp(41, "secrets.list", {}),
      deadlineMs: 5_000,
    });
    expect(calls).toBe(2);
    const results = tunnel.results();
    expect(results).toHaveLength(1);
    expect(results[0]).toMatchObject({ opId: 41 });
  });

  test("the caller deadline is clamped to the method's Hub cap", async () => {
    const seen: Array<Record<string, unknown>> = [];
    const rig = makeRig({}, { ops: instantOps(seen) });
    const tunnel = admittedTunnel(rig, "ex_1");

    // secrets.list: Hub cap 9_000 (default group). A caller asking for
    // 60_000 is clamped to the cap; the handler sees the EFFECTIVE value.
    await rig.ports.opsPort.onOp("ex_1", tunnel, {
      ...makeOp(24, "secrets.list", {}),
      deadlineMs: 60_000,
    });
    expect(seen[0]).toMatchObject({ opId: 24, deadlineMs: 9_000 });

    // browser.open: Hub cap 170_000. A caller deadline below the cap is
    // honoured as-is.
    await rig.ports.opsPort.onOp("ex_1", tunnel, {
      ...makeOp(25, "browser.open", {}),
      deadlineMs: 100_000,
    });
    expect(seen[1]).toMatchObject({ opId: 25, deadlineMs: 100_000 });
  });

  test("ephemeral path: the deadline fires with op_timeout and a null-session err audit row", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const rig = makeRig({}, { ops: gatedOps(gate) });
    const tunnel = new FakeTunnel();
    const onEphemeralOp = rig.ports.opsPort.onEphemeralOp;
    if (onEphemeralOp === undefined) throw new Error("onEphemeralOp is not wired");

    await onEphemeralOp("ex_1", tunnel, {
      ...makeOp(26, "sudo.execdDownloadToken", {}),
      deadlineMs: 50,
    });

    const errors = tunnel.sent.filter((m) => m.type === MESSAGE_TYPE.ERROR);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ opId: 26, code: "op_timeout" });
    const rows = opLogRows(rig.db);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      op_id: 26,
      session_id: null,
      status: "err",
      error_code: "op_timeout",
    });
    release();
  });

  test("ephemeral path: early completion answers normally with no op_timeout", async () => {
    const rig = makeRig({}, { ops: instantOps() });
    const tunnel = new FakeTunnel();
    const onEphemeralOp = rig.ports.opsPort.onEphemeralOp;
    if (onEphemeralOp === undefined) throw new Error("onEphemeralOp is not wired");

    await onEphemeralOp("ex_1", tunnel, {
      ...makeOp(27, "sudo.execdDownloadToken", {}),
      deadlineMs: 5_000,
    });

    expect(tunnel.results()).toHaveLength(1);
    expect(tunnel.sent.filter((m) => m.type === MESSAGE_TYPE.ERROR)).toHaveLength(0);
    expect(opLogRows(rig.db)[0]).toMatchObject({ status: "ok", error_code: null });
  });

  /** A handler that throws synchronously, before returning any promise. */
  function syncThrower(): ExclaveOpsHandler {
    return {
      describe: () => ({
        capabilities: [],
        limits: {
          maxOpFrameBytes: 131_072,
          maxConcurrentOps: 4,
          opsPerWindow: 20,
          windowMs: 10_000,
          sessionStaleMs: 60_000,
        },
      }),
      handle: () => {
        throw new Error("boom");
      },
    };
  }

  test("onOp: a handler that throws SYNCHRONOUSLY answers server_error (T3 crash frame)", async () => {
    const rig = makeRig({}, { ops: syncThrower() });
    const tunnel = admittedTunnel(rig, "ex_1");
    await rig.ports.opsPort.onOp("ex_1", tunnel, {
      ...makeOp(28, "secrets.list", {}),
      deadlineMs: 5_000,
    });
    // T3: the crash records a server_error outcome AND answers the peer
    // with one structured server_error frame — never a silent hang.
    const errors = tunnel.sent.filter((m) => m.type === MESSAGE_TYPE.ERROR);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ opId: 28, code: "server_error" });
    expect(opLogRows(rig.db)[0]).toMatchObject({ status: "err", error_code: "server_error" });
  });

  test("onOp: a handler that answered before crashing gets no second frame (T3)", async () => {
    const answeredThenThrew: ExclaveOpsHandler = {
      describe: () => ({
        capabilities: ["secrets.list"],
        limits: {
          maxOpFrameBytes: 131_072,
          maxConcurrentOps: 4,
          opsPerWindow: 20,
          windowMs: 10_000,
          sessionStaleMs: 60_000,
        },
      }),
      handle: async (conn, payload) => {
        conn.send({ type: "ok", opId: payload.opId, result: { handled: true } });
        throw new Error("boom after answering");
      },
    };
    const rig = makeRig({}, { ops: answeredThenThrew });
    const tunnel = admittedTunnel(rig, "ex_1");
    await rig.ports.opsPort.onOp("ex_1", tunnel, {
      ...makeOp(30, "secrets.list", {}),
      deadlineMs: 5_000,
    });
    // Exactly one answer per op: the ok went out, the crash adds nothing.
    expect(tunnel.results()).toHaveLength(1);
    expect(tunnel.sent.filter((m) => m.type === MESSAGE_TYPE.ERROR)).toHaveLength(0);
  });

  test("ephemeral: a synchronous handler throw still answers a server_error frame", async () => {
    const rig = makeRig({}, { ops: syncThrower() });
    const tunnel = new FakeTunnel();
    const onEphemeralOp = rig.ports.opsPort.onEphemeralOp;
    if (onEphemeralOp === undefined) throw new Error("onEphemeralOp is not wired");
    await onEphemeralOp("ex_1", tunnel, {
      ...makeOp(29, "sudo.execdDownloadToken", {}),
      deadlineMs: 5_000,
    });
    // The peer is blocked on the one answer, so the crash gets a frame.
    const errors = tunnel.sent.filter((m) => m.type === MESSAGE_TYPE.ERROR);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ opId: 29, code: "server_error" });
    expect(opLogRows(rig.db)[0]).toMatchObject({ status: "err", error_code: "server_error" });
  });
});

// ---------------------------------------------------------------------------
// opsPort.onEventAck (Step 0.3)
// ---------------------------------------------------------------------------

describe("opsPort.onEventAck", () => {
  /** Admits a tunnel through the notify port so the slot/session exist. */
  function admittedTunnel(rig: Rig, exclaveId: string): FakeTunnel {
    seedExclave(rig.db, exclaveId, FP_A);
    const tunnel = new FakeTunnel();
    rig.ports.notifyPort.onAdmitted?.(exclaveId, tunnel, makeReady(), makePeer());
    return tunnel;
  }

  test("notifies deps.onEventAck with the exclave id and the acked event id", () => {
    const acks: Array<{ exclaveId: string; eventId: number }> = [];
    const rig = makeRig(
      {},
      { onEventAck: (exclaveId, eventId) => acks.push({ exclaveId, eventId }) },
    );
    admittedTunnel(rig, "ex_1");

    rig.ports.opsPort.onEventAck?.("ex_1", { type: MESSAGE_TYPE.EVENT_ACK, eventId: 7 });
    expect(acks).toEqual([{ exclaveId: "ex_1", eventId: 7 }]);
  });

  test("the ack refreshes the live connection's liveness", () => {
    const rig = makeRig();
    const tunnel = admittedTunnel(rig, "ex_1");

    // Age BOTH liveness sources the connection reads (the domain activity and
    // the kernel's last-inbound frame), so only the ack's heartbeat can move
    // presence back.
    rig.hub.ageConnectionsForTest(rig.config.sessionStaleMs + 1_000);
    tunnel.lastActivityAt = Date.now() - rig.config.sessionStaleMs - 1_000;
    const stale = rig.hub.getPresence("ex_1").lastSeenAt;

    rig.ports.opsPort.onEventAck?.("ex_1", { type: MESSAGE_TYPE.EVENT_ACK, eventId: 1 });

    const fresh = rig.hub.getPresence("ex_1").lastSeenAt;
    expect(Date.parse(fresh ?? "")).toBeGreaterThan(Date.parse(stale ?? ""));
  });

  test("an ack for a disconnected exclave is a safe no-op for the hook", () => {
    const acks: number[] = [];
    const rig = makeRig({}, { onEventAck: (_exclaveId, eventId) => acks.push(eventId) });
    const tunnel = admittedTunnel(rig, "ex_1");

    // The tunnel disconnects: the reverse index drops, the hook still fires.
    rig.ports.notifyPort.onClosed?.("ex_1", tunnel, {
      code: 1000,
      reason: "exclave_closed",
      initiatedBy: "peer",
    });
    rig.ports.opsPort.onEventAck?.("ex_1", { type: MESSAGE_TYPE.EVENT_ACK, eventId: 3 });
    expect(acks).toEqual([3]);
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
// F01: admission is a transaction — staged state commits or is discarded
// ---------------------------------------------------------------------------

describe("F01 admission transaction", () => {
  test("onConflict discards the challenger's staged mutations (rejected duplicate)", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    // The incumbent holds the slot.
    const incumbent = new FakeTunnel();
    rig.ports.notifyPort.onAdmitted?.("ex_1", incumbent, makeReady(), makePeer("10.0.0.1"));

    // The challenger completes the handshake: onHello + onAttest stage state.
    const challenger = new FakeTunnel();
    await rig.ports.authPort.onHello("ex_1", makeHello(), challenger);
    const attest = await rig.ports.authPort.onAttest(
      "ex_1",
      { ...makeAttest([FP_A, FP_B]), posture: { evil: true }, binaryVersion: "9.9.9" },
      challenger,
    );
    expect(attest.ok).toBe(true);

    // The slot policy rejects the challenger (reject-new): onConflict fires.
    rig.ports.notifyPort.onConflict?.("ex_1", incumbent, challenger, makePeer("10.9.0.2"));

    // The challenger's staged state was discarded: no pins hash, no posture,
    // no binary version from the rejected handshake leaked into the DB.
    const row = getExclaveRow(rig.db, "ex_1");
    expect(row?.last_pins_hash).toBeNull();
    expect(row?.last_posture_json).toBeNull();
    expect(row?.binary_version).toBeNull();
    // The conflict itself is still counted.
    expect(row?.conflict_count).toBe(1);
  });

  test("next-cert promotion commits on admission via the admitted peer's own fingerprint (F01)", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    rig.db.query("UPDATE exclaves SET next_cert_fingerprint = ? WHERE id = ?").run(FP_B, "ex_1");

    // resolvePeer is truly read-only: no promotion, no staging.
    const decision = await rig.ports.authPort.resolvePeer({
      fingerprint: FP_B,
      remoteAddress: "10.0.0.1",
    });
    expect(decision).toEqual({ ok: true, exclaveId: "ex_1" });

    const tunnel = new FakeTunnel();
    await rig.ports.authPort.onHello("ex_1", makeHello(), tunnel);
    const attest = await rig.ports.authPort.onAttest("ex_1", makeAttest([FP_B]), tunnel);
    expect(attest.ok).toBe(true);
    if (!attest.ok) return;

    // Still not promoted: the domain has not accepted the session yet.
    let row = rig.db
      .query("SELECT cert_fingerprint, next_cert_fingerprint FROM exclaves WHERE id = ?")
      .get("ex_1") as { cert_fingerprint: string; next_cert_fingerprint: string | null };
    expect(row.cert_fingerprint).toBe(FP_A);
    expect(row.next_cert_fingerprint).toBe(FP_B);

    // onAdmitted commits: the promotion runs against the admitted peer's own
    // fingerprint (FP_B), guarded by next_cert_fingerprint = FP_B in SQL.
    rig.ports.notifyPort.onAdmitted?.("ex_1", tunnel, attest.ready, makePeer("10.0.0.1", FP_B));
    row = rig.db
      .query("SELECT cert_fingerprint, next_cert_fingerprint FROM exclaves WHERE id = ?")
      .get("ex_1") as { cert_fingerprint: string; next_cert_fingerprint: string | null };
    expect(row.cert_fingerprint).toBe(FP_B);
    expect(row.next_cert_fingerprint).toBeNull();
  });

  test("next-cert promotion never happens when admission fails (F01)", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    rig.db.query("UPDATE exclaves SET next_cert_fingerprint = ? WHERE id = ?").run(FP_B, "ex_1");

    await rig.ports.authPort.resolvePeer({ fingerprint: FP_B, remoteAddress: "10.0.0.1" });
    const tunnel = new FakeTunnel();
    await rig.ports.authPort.onHello("ex_1", makeHello(), tunnel);
    await rig.ports.authPort.onAttest("ex_1", makeAttest([FP_B]), tunnel);

    // Admission fails (e.g. READY write failed): onAdmissionFailed discards.
    // commitStaged is never called, so the promotion never runs.
    rig.ports.notifyPort.onAdmissionFailed?.("ex_1", tunnel, makePeer("10.0.0.1", FP_B));

    const row = rig.db
      .query("SELECT cert_fingerprint, next_cert_fingerprint FROM exclaves WHERE id = ?")
      .get("ex_1") as { cert_fingerprint: string; next_cert_fingerprint: string | null };
    expect(row.cert_fingerprint).toBe(FP_A);
    expect(row.next_cert_fingerprint).toBe(FP_B);
  });

  test("ephemeral op path leaves the DB untouched (F01: resolvePeer is read-only)", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    rig.db.query("UPDATE exclaves SET next_cert_fingerprint = ? WHERE id = ?").run(FP_B, "ex_1");

    // resolvePeer stages nothing — it is truly read-only.
    await rig.ports.authPort.resolvePeer({ fingerprint: FP_B, remoteAddress: "10.0.0.1" });

    // The connection takes the ephemeral pre-HELLO op path and closes without
    // ever reaching onHello/onAttest/onAdmitted. The kernel fires
    // onAdmissionFailed from cleanup.
    const tunnel = new FakeTunnel();
    rig.ports.notifyPort.onAdmissionFailed?.("ex_1", tunnel, makePeer("10.0.0.1", FP_B));

    // No cert change, no liveness stamp: nothing was ever staged.
    const row = rig.db
      .query(
        "SELECT cert_fingerprint, next_cert_fingerprint, last_seen_at FROM exclaves WHERE id = ?",
      )
      .get("ex_1") as {
      cert_fingerprint: string;
      next_cert_fingerprint: string | null;
      last_seen_at: string | null;
    };
    expect(row.cert_fingerprint).toBe(FP_A);
    expect(row.next_cert_fingerprint).toBe(FP_B);
    expect(row.last_seen_at).toBeNull();
  });

  test("concurrency: FP_A admission does not promote FP_B's next cert (F01 regression)", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    rig.db.query("UPDATE exclaves SET next_cert_fingerprint = ? WHERE id = ?").run(FP_B, "ex_1");

    // FP_B (the next cert) resolves first — read-only, stages nothing.
    await rig.ports.authPort.resolvePeer({ fingerprint: FP_B, remoteAddress: "10.0.0.2" });

    // FP_A (the current cert) connects and is admitted. Its commit runs
    // promoteNextCertFingerprint with peer.fingerprint = FP_A, which the SQL
    // guard (next_cert_fingerprint = FP_A) rejects: FP_B must NOT be promoted
    // by FP_A's admission.
    const tunnelA = new FakeTunnel();
    await rig.ports.authPort.onHello("ex_1", makeHello(), tunnelA);
    const attestA = await rig.ports.authPort.onAttest("ex_1", makeAttest([FP_A]), tunnelA);
    expect(attestA.ok).toBe(true);
    if (!attestA.ok) return;
    rig.ports.notifyPort.onAdmitted?.("ex_1", tunnelA, attestA.ready, makePeer("10.0.0.1", FP_A));

    let row = rig.db
      .query("SELECT cert_fingerprint, next_cert_fingerprint FROM exclaves WHERE id = ?")
      .get("ex_1") as { cert_fingerprint: string; next_cert_fingerprint: string | null };
    expect(row.cert_fingerprint).toBe(FP_A);
    expect(row.next_cert_fingerprint).toBe(FP_B);

    // FP_A's tunnel closes: also must not promote FP_B.
    rig.ports.notifyPort.onClosed?.("ex_1", tunnelA, {
      code: 1000,
      reason: "exclave_closed",
      initiatedBy: "peer",
    });
    row = rig.db
      .query("SELECT cert_fingerprint, next_cert_fingerprint FROM exclaves WHERE id = ?")
      .get("ex_1") as { cert_fingerprint: string; next_cert_fingerprint: string | null };
    expect(row.cert_fingerprint).toBe(FP_A);
    expect(row.next_cert_fingerprint).toBe(FP_B);

    // FP_B's own tunnel is admitted: NOW the promotion lands, because the
    // commit runs with peer.fingerprint = FP_B matching next_cert_fingerprint.
    const tunnelB = new FakeTunnel();
    await rig.ports.authPort.onHello("ex_1", makeHello(), tunnelB);
    const attestB = await rig.ports.authPort.onAttest("ex_1", makeAttest([FP_B]), tunnelB);
    expect(attestB.ok).toBe(true);
    if (!attestB.ok) return;
    rig.ports.notifyPort.onAdmitted?.("ex_1", tunnelB, attestB.ready, makePeer("10.0.0.2", FP_B));

    row = rig.db
      .query("SELECT cert_fingerprint, next_cert_fingerprint FROM exclaves WHERE id = ?")
      .get("ex_1") as { cert_fingerprint: string; next_cert_fingerprint: string | null };
    expect(row.cert_fingerprint).toBe(FP_B);
    expect(row.next_cert_fingerprint).toBeNull();
  });

  test("onClosed after onAdmitted does not double-commit or leak staged state", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);

    const tunnel = new FakeTunnel();
    await rig.ports.authPort.onHello("ex_1", makeHello(), tunnel);
    const attest = await rig.ports.authPort.onAttest(
      "ex_1",
      { ...makeAttest([FP_A]), binaryVersion: "1.2.3" },
      tunnel,
    );
    expect(attest.ok).toBe(true);
    if (!attest.ok) return;

    rig.ports.notifyPort.onAdmitted?.("ex_1", tunnel, attest.ready, makePeer());
    expect(getExclaveRow(rig.db, "ex_1")?.binary_version).toBe("1.2.3");

    // The tunnel closes later: onClosed fires. The staged state was already
    // committed and cleared — this must be a safe no-op for the exclave row.
    rig.ports.notifyPort.onClosed?.("ex_1", tunnel, {
      code: 1000,
      reason: "exclave_closed",
      initiatedBy: "peer",
    });
    expect(getExclaveRow(rig.db, "ex_1")?.binary_version).toBe("1.2.3");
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

// ---------------------------------------------------------------------------
// OpAuditRecorder: shared recording + feature-owned audit policies
// ---------------------------------------------------------------------------

describe("op audit recorder", () => {
  /** Admits a tunnel through the notify port so the slot/session exist. */
  function admittedTunnel(rig: Rig, exclaveId: string): FakeTunnel {
    seedExclave(rig.db, exclaveId, FP_A);
    const tunnel = new FakeTunnel();
    rig.ports.notifyPort.onAdmitted?.(exclaveId, tunnel, makeReady(), makePeer());
    return tunnel;
  }

  /** An ops handler whose single method carries a caller-supplied audit policy. */
  function policyOps(
    policy: OpAuditPolicy,
    outcome: OpOutcome = { status: "ok", errorCode: null },
  ): ExclaveOpsHandler {
    return {
      describe: () => ({
        capabilities: ["test.op"],
        limits: {
          maxOpFrameBytes: 131_072,
          maxConcurrentOps: 4,
          opsPerWindow: 20,
          windowMs: 10_000,
          sessionStaleMs: 60_000,
        },
        auditPolicies: { "test.op": policy },
      }),
      handle: async (conn, payload) => {
        conn.send({ type: "ok", opId: payload.opId, result: { handled: true } });
        return outcome;
      },
    };
  }

  interface FullOpLogRow {
    op_id: number | null;
    session_id: string | null;
    method: string | null;
    params: string | null;
    status: string;
    error_code: string | null;
    duration_ms: number;
  }

  function fullRows(db: Database): FullOpLogRow[] {
    return db
      .query(
        "SELECT op_id, session_id, method, params, status, error_code, duration_ms FROM ops_log ORDER BY id",
      )
      .all() as FullOpLogRow[];
  }

  const startRow = {
    opId: null,
    params: { v: 1, event: "start" },
    status: "ok",
    errorCode: null,
    durationMs: 0,
  } as const;

  test("a policy's rows replace the ordinary row and are broadcast", async () => {
    const policy: OpAuditPolicy = { onOp: () => [startRow] };
    const rig = makeRig({}, { ops: policyOps(policy) });
    const channel = new FakeAdminChannel();
    rig.hub.subscribe(channel);
    rig.hub.request(channel, { type: "logs.watch" });
    const tunnel = admittedTunnel(rig, "ex_1");

    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(1, "test.op", { a: 1 }));

    const rows = fullRows(rig.db);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ op_id: null, method: "test.op", status: "ok" });
    expect(JSON.parse(rows[0]?.params ?? "null")).toEqual({ v: 1, event: "start" });
    expect(rows[0]?.session_id).not.toBeNull();

    const events = channel.ofType("logs.entry");
    expect(events).toHaveLength(1);
    // The wire result is unaffected by the policy.
    expect(tunnel.results()).toHaveLength(1);
  });

  test("zero rows from a policy suppress the audit row entirely", async () => {
    const policy: OpAuditPolicy = { onOp: () => [] };
    const rig = makeRig({}, { ops: policyOps(policy) });
    const channel = new FakeAdminChannel();
    rig.hub.subscribe(channel);
    rig.hub.request(channel, { type: "logs.watch" });
    const tunnel = admittedTunnel(rig, "ex_1");

    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(1, "test.op", {}));

    expect(fullRows(rig.db)).toHaveLength(0);
    expect(channel.ofType("logs.entry")).toHaveLength(0);
    expect(tunnel.results()).toHaveLength(1);
  });

  test("a throwing policy falls back to the ordinary row and never breaks the op", async () => {
    const policy: OpAuditPolicy = {
      onOp: () => {
        throw new Error("boom");
      },
    };
    const rig = makeRig({}, { ops: policyOps(policy) });
    const tunnel = admittedTunnel(rig, "ex_1");

    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(1, "test.op", { a: 1 }));

    const rows = fullRows(rig.db);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      op_id: 1,
      method: "test.op",
      status: "ok",
      error_code: null,
    });
    expect(JSON.parse(rows[0]?.params ?? "null")).toEqual({ a: 1 });
    expect(tunnel.results()).toHaveLength(1);
  });

  /** A hook that returns a start row per op and emits a finish row on teardown. */
  function teardownPolicy(): { policy: OpAuditPolicy; teardowns: OpAuditTeardownContext[] } {
    const teardowns: OpAuditTeardownContext[] = [];
    const policy: OpAuditPolicy = {
      onOp: () => [startRow],
      onTeardown: (ctx, emit) => {
        teardowns.push(ctx);
        emit("test.op", {
          opId: null,
          params: { v: 1, event: "finish" },
          status: "err",
          errorCode: ctx.reason,
          durationMs: 5,
        });
      },
    };
    return { policy, teardowns };
  }

  test("session close notifies the policy once; a duplicate close adds nothing", async () => {
    const { policy, teardowns } = teardownPolicy();
    const rig = makeRig({}, { ops: policyOps(policy) });
    const tunnel = admittedTunnel(rig, "ex_1");
    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(1, "test.op", {}));
    expect(fullRows(rig.db)).toHaveLength(1);

    rig.ports.notifyPort.onClosed?.("ex_1", tunnel, {
      code: 1000,
      reason: "exclave_closed",
      initiatedBy: "peer",
    });

    expect(teardowns).toHaveLength(1);
    expect(teardowns[0]).toMatchObject({ exclaveId: "ex_1", reason: "exclave_closed" });
    expect(typeof teardowns[0]?.sessionId).toBe("string");
    const rows = fullRows(rig.db);
    expect(rows).toHaveLength(2);
    expect(rows[1]).toMatchObject({
      op_id: null,
      status: "err",
      error_code: "exclave_closed",
    });
    expect(rows[1]?.session_id).toBe(rows[0]?.session_id);

    // A duplicate close is a no-op, not a double finish.
    rig.ports.notifyPort.onClosed?.("ex_1", tunnel, {
      code: 1000,
      reason: "exclave_closed",
      initiatedBy: "peer",
    });
    expect(teardowns).toHaveLength(1);
    expect(fullRows(rig.db)).toHaveLength(2);
  });

  test("supersede notifies once; the displaced tunnel's late close does not double-fire", async () => {
    const { policy, teardowns } = teardownPolicy();
    const rig = makeRig({}, { ops: policyOps(policy) });
    const tunnel = admittedTunnel(rig, "ex_1");
    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(1, "test.op", {}));

    // A stale slot is displaced by the newcomer.
    rig.hub.ageConnectionsForTest(rig.config.sessionStaleMs + 1_000);
    tunnel.lastActivityAt = Date.now() - rig.config.sessionStaleMs - 1_000;
    rig.ports.notifyPort.onAdmitted?.("ex_1", new FakeTunnel(), makeReady(), makePeer("10.0.0.2"));

    expect(teardowns).toHaveLength(1);
    expect(teardowns[0]?.reason).toBe("superseded");
    expect(fullRows(rig.db)).toHaveLength(2);

    rig.ports.notifyPort.onClosed?.("ex_1", tunnel, {
      code: 4410,
      reason: "superseded",
      initiatedBy: "local",
    });
    expect(teardowns).toHaveLength(1);
    expect(fullRows(rig.db)).toHaveLength(2);
  });

  test("evict notifies once; the kicked tunnel's late close does not double-fire", async () => {
    const { policy, teardowns } = teardownPolicy();
    const rig = makeRig({}, { ops: policyOps(policy) });
    const tunnel = admittedTunnel(rig, "ex_1");
    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(1, "test.op", {}));

    rig.hub.evictExclave("ex_1");
    expect(teardowns).toHaveLength(1);
    expect(teardowns[0]?.reason).toBe("revoked");
    expect(fullRows(rig.db)).toHaveLength(2);

    rig.ports.notifyPort.onClosed?.("ex_1", tunnel, {
      code: 4403,
      reason: "revoked",
      initiatedBy: "local",
    });
    expect(teardowns).toHaveLength(1);
    expect(fullRows(rig.db)).toHaveLength(2);
  });

  test("graceful shutdown persists finish rows before the admin bus closes", async () => {
    const { policy, teardowns } = teardownPolicy();
    const rig = makeRig({}, { ops: policyOps(policy) });
    const channel = new FakeAdminChannel();
    rig.hub.subscribe(channel);
    rig.hub.request(channel, { type: "logs.watch" });
    const tunnel = admittedTunnel(rig, "ex_1");
    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(1, "test.op", {}));

    rig.hub.shutdown();

    expect(teardowns).toHaveLength(1);
    expect(teardowns[0]?.reason).toBe("server_shutdown");
    const rows = fullRows(rig.db);
    expect(rows).toHaveLength(2);
    expect(rows[1]).toMatchObject({ op_id: null, error_code: "server_shutdown" });
    // Both rows were broadcast while the bus was still open.
    expect(channel.ofType("logs.entry")).toHaveLength(2);
  });
});

// ---------------------------------------------------------------------------
// T3 admission atomicity: accept reports failure, commitStaged only on
// success, revoked_at re-checked mid-handshake, zombie READY tunnel closed
// ---------------------------------------------------------------------------

describe("T3 admission atomicity", () => {
  /** HELLO + ATTEST against one tunnel; returns the minted session id. */
  async function handshake(rig: Rig, tunnel: FakeTunnel, exclaveId = "ex_1"): Promise<string> {
    const hello = await rig.ports.authPort.onHello(exclaveId, makeHello(), tunnel);
    if (!hello.ok) throw new Error("welcome expected");
    const attest = await rig.ports.authPort.onAttest(
      exclaveId,
      {
        ...makeAttest([FP_A]),
        posture: { os: "test" },
      },
      tunnel,
    );
    if (!attest.ok) throw new Error("ready expected");
    return hello.welcome.sessionId;
  }

  function sessionCount(db: Database): number {
    const row = db.query("SELECT COUNT(*) AS n FROM sessions").get() as { n: number };
    return row.n;
  }

  test("a failed admission commits no staged state and closes the tunnel", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    const tunnel = new FakeTunnel();
    const sessionId = await handshake(rig, tunnel);
    // Sanity: the attest STAGED a posture but committed nothing yet.
    expect(getExclaveRow(rig.db, "ex_1")?.last_posture_json).toBeNull();

    // Force the session-row insert to fail: a row with the minted id exists.
    rig.db
      .query(
        `INSERT INTO sessions (id, exclave_id, connected_at, last_heartbeat_at)
         VALUES (?, 'ex_1', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')`,
      )
      .run(sessionId);

    rig.ports.notifyPort.onAdmitted?.("ex_1", tunnel, makeReady(), makePeer());

    // The domain refused (the row insert threw): the staged posture was
    // discarded, not committed, and the zombie READY tunnel was closed.
    expect(tunnel.state).toBe("closed");
    expect(getExclaveRow(rig.db, "ex_1")?.last_posture_json).toBeNull();
    expect(getExclaveRow(rig.db, "ex_1")?.binary_version).toBeNull();
    // No session row beyond the pre-existing blocker, and no live slot.
    expect(sessionCount(rig.db)).toBe(1);
    expect(rig.hub.getPresence("ex_1").connected).toBe(false);
  });

  test("a revocation between HELLO and ATTEST refuses the attest (T3)", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    const tunnel = new FakeTunnel();
    const hello = await rig.ports.authPort.onHello("ex_1", makeHello(), tunnel);
    if (!hello.ok) throw new Error("welcome expected");

    rig.db
      .query("UPDATE exclaves SET revoked_at = ? WHERE id = 'ex_1'")
      .run(new Date().toISOString());

    const attest = await rig.ports.authPort.onAttest("ex_1", makeAttest([FP_A]), tunnel);
    expect(attest.ok).toBe(false);
    if (attest.ok) return;
    expect(attest.code).toBe(4403);
    expect(attest.reason).toBe("revoked");
  });

  test("onAdmitted re-checks revoked_at and closes without committing (T3)", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    const tunnel = new FakeTunnel();
    await handshake(rig, tunnel);
    // The revocation lands after the attest staged its mutations.
    rig.db
      .query("UPDATE exclaves SET revoked_at = ? WHERE id = 'ex_1'")
      .run(new Date().toISOString());

    rig.ports.notifyPort.onAdmitted?.("ex_1", tunnel, makeReady(), makePeer());

    expect(tunnel.state).toBe("closed");
    expect(getExclaveRow(rig.db, "ex_1")?.last_posture_json).toBeNull();
    expect(sessionCount(rig.db)).toBe(0);
    expect(rig.hub.getPresence("ex_1").connected).toBe(false);
  });

  test("a refused admission never indexes the tunnel for exclave-id lookups (review follow-up)", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    const tunnel = new FakeTunnel();
    await handshake(rig, tunnel);
    // The revocation lands after the attest staged its mutations.
    rig.db
      .query("UPDATE exclaves SET revoked_at = ? WHERE id = 'ex_1'")
      .run(new Date().toISOString());

    // Spy on the domain heartbeat: an exclave-id-only frame (EVENT_ACK)
    // reaches the connection only through the tunnelsByExclave index.
    const heartbeats: unknown[] = [];
    const originalHeartbeat = rig.hub.heartbeat.bind(rig.hub);
    rig.hub.heartbeat = (peer, at) => {
      heartbeats.push(peer);
      originalHeartbeat(peer, at);
    };

    rig.ports.notifyPort.onAdmitted?.("ex_1", tunnel, makeReady(), makePeer());
    expect(tunnel.state).toBe("closed");

    // A late exclave-id-only frame must not reach the refused connection:
    // the index is populated only on accept, never for a rejected tunnel.
    rig.ports.opsPort.onEventAck?.("ex_1", { type: MESSAGE_TYPE.EVENT_ACK, eventId: 1 });
    expect(heartbeats).toEqual([]);
  });

  test("a conflict displace supersedes the old session row instead of hard-evicting (T3)", async () => {
    const rig = makeRig();
    seedExclave(rig.db, "ex_1", FP_A);
    // First connection admitted and holding a fresh slot.
    const first = new FakeTunnel();
    await handshake(rig, first);
    rig.ports.notifyPort.onAdmitted?.("ex_1", first, makeReady(), makePeer());
    expect(rig.hub.getPresence("ex_1").connected).toBe(true);
    const firstSessionId = getExclaveRow(rig.db, "ex_1") !== undefined ? sessionCount(rig.db) : 0;
    expect(firstSessionId).toBe(1);

    // Second connection for the same exclave while the first is fresh: the
    // domain reads a conflict; the adapter displaces with supersede
    // semantics and admits the newcomer.
    const second = new FakeTunnel();
    await handshake(rig, second);
    rig.ports.notifyPort.onAdmitted?.("ex_1", second, makeReady(), makePeer());

    // The newcomer was admitted; the old tunnel was closed as superseded.
    expect(rig.hub.getPresence("ex_1").connected).toBe(true);
    expect(first.state).toBe("closed");
    // The old session row was CLOSED (superseded), not left open as the
    // hard-delete evict path would leave it.
    const open = rig.db
      .query("SELECT COUNT(*) AS n FROM sessions WHERE disconnected_at IS NULL")
      .get() as { n: number };
    expect(open.n).toBe(1);
    const reasons = rig.db
      .query("SELECT close_reason FROM sessions WHERE disconnected_at IS NOT NULL")
      .all() as Array<{ close_reason: string }>;
    expect(reasons.map((r) => r.close_reason)).toContain("superseded");
  });
});

// ---------------------------------------------------------------------------
// T21 OP_CANCEL: the peer cancels one in-flight op
// ---------------------------------------------------------------------------

describe("T21 OP_CANCEL", () => {
  const limits = {
    maxOpFrameBytes: 131_072,
    maxConcurrentOps: 4,
    opsPerWindow: 20,
    windowMs: 10_000,
    sessionStaleMs: 60_000,
  };

  function admittedTunnel(rig: Rig, exclaveId: string): FakeTunnel {
    seedExclave(rig.db, exclaveId, FP_A);
    const tunnel = new FakeTunnel();
    rig.ports.notifyPort.onAdmitted?.(exclaveId, tunnel, makeReady(), makePeer());
    return tunnel;
  }

  test("cancelling an in-flight op answers cancelled, aborts the handler, drops the late frame", async () => {
    let releaseHandler!: () => void;
    let handlerAborted = false;
    const handler: ExclaveOpsHandler = {
      describe: () => ({ capabilities: ["secrets.list"], limits }),
      handle: (conn, payload) => {
        const signal = payload.signal as AbortSignal;
        signal.addEventListener("abort", () => {
          handlerAborted = true;
        });
        return new Promise<OpOutcome>((resolve) => {
          releaseHandler = () => {
            conn.send({ type: "ok", opId: payload.opId, result: { late: true } });
            resolve({ status: "ok", errorCode: null });
          };
        });
      },
    };
    const rig = makeRig({}, { ops: handler });
    const tunnel = admittedTunnel(rig, "ex_1");

    const pending = rig.ports.opsPort.onOp("ex_1", tunnel, {
      ...makeOp(50, "secrets.list", {}),
      deadlineMs: 60_000,
    });
    // Let the dispatch reach the handler.
    await new Promise((resolve) => setTimeout(resolve, 5));

    // The peer cancels opId 50.
    rig.ports.opsPort.onOpCancel?.("ex_1", { type: MESSAGE_TYPE.OP_CANCEL, opId: 50 });

    // One structured cancelled answer; the handler's signal aborted.
    const errors = tunnel.sent.filter((m) => m.type === MESSAGE_TYPE.ERROR);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatchObject({ opId: 50, code: "cancelled" });
    expect(handlerAborted).toBe(true);

    // The dispatch settled with the cancelled outcome; the audit row says so.
    await pending;
    expect(opLogRows(rig.db)[0]).toMatchObject({
      op_id: 50,
      status: "err",
      error_code: "cancelled",
    });

    // The handler's late frame is dropped (muted) — never a second answer.
    releaseHandler();
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(tunnel.results()).toHaveLength(0);
    expect(tunnel.sent).toHaveLength(1);
  });

  test("cancelling an unknown or already-settled opId is ignored", async () => {
    const rig = makeRig();
    const tunnel = admittedTunnel(rig, "ex_1");

    // Unknown opId: no frame, no audit row.
    rig.ports.opsPort.onOpCancel?.("ex_1", { type: MESSAGE_TYPE.OP_CANCEL, opId: 999 });
    expect(tunnel.sent).toHaveLength(0);
    expect(opLogRows(rig.db)).toHaveLength(0);

    // Already settled: the cancel creates no second answer.
    await rig.ports.opsPort.onOp("ex_1", tunnel, makeOp(51, "secrets.list", {}));
    const sentBefore = tunnel.sent.length;
    rig.ports.opsPort.onOpCancel?.("ex_1", { type: MESSAGE_TYPE.OP_CANCEL, opId: 51 });
    expect(tunnel.sent.length).toBe(sentBefore);
  });

  test("the welcome and ready advertise the op_cancel.v1 capability (T21)", async () => {
    const rig = makeRig();
    const hello = await rig.ports.authPort.onHello("ex_1", makeHello(), new FakeTunnel());
    if (!hello.ok) throw new Error("welcome expected");
    expect(hello.welcome.capabilities).toContain("op_cancel.v1");

    seedExclave(rig.db, "ex_1", FP_A);
    const attest = await rig.ports.authPort.onAttest("ex_1", makeAttest([FP_A]), new FakeTunnel());
    if (!attest.ok) throw new Error("ready expected");
    expect(attest.ready.capabilities).toContain("op_cancel.v1");
  });
});
