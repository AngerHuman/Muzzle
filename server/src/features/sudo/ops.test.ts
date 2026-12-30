import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AdminEvent, ExclavePosture } from "@muzzle/protocol";
import { OPERATIONS_CAPABILITY } from "@muzzle/protocol/operations";
import type { SudoRequestParams, SudoRequestResult } from "@muzzle/protocol/sudo";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import type { ExclaveEventPort, OpsPeer } from "../../core/ops";
import {
  OperationMaterializerRegistry,
  type OperationRow,
  type OperationsServiceDeps,
  WaiterHub,
} from "../operations";
import { createSudoOpsHandler, SUDO_EPHEMERAL_OP_METHODS } from "./ops";
import { getSudoExecution } from "./repository";
import { createSudoExecMaterializer } from "./service";
import { ensureSudoSigningKeys, type SudoGrantSigner, verifyGrantSignature } from "./signing";
import type { SudoServiceDeps } from "./types";

/**
 * The sudo ops handler against an in-memory database (0.10.0 PR 2): the frame
 * contract of `sudo.request` (the sync approved branch, the waiting_human
 * branch, the old-client fail-closed refusal, the lease refusal, the
 * operations-plane error mapping for the idempotency matrix), `sudo.report`,
 * the retired `sudo.status` (unknown_op) and the admission errors. The
 * per-method validation is covered by `validation.test.ts`; these tests assert
 * the frame shape and the wiring to the domain service.
 */

const EXCLAVE_ID = "ex_ops_1";

/**
 * One shared on-disk key pair for the whole file, so the fixture posture can
 * pin the signer's real active kid (the mint gate refuses an unpinned kid).
 */
const SHARED_KEYS_DB = join(mkdtempSync(join(tmpdir(), "muzzle-sudo-ops-test-")), "db.sqlite");
const PINNED_KID = ensureSudoSigningKeys({
  dbPath: SHARED_KEYS_DB,
  sudoSigningAlg: "ed25519",
}).active.kid;

const LINUX_POSTURE: ExclavePosture = {
  os: "linux",
  arch: "x86_64",
  agentUid: 1000,
  executor: {
    available: true,
    version: "2.0.0",
    hostId: "host-1234",
    pinnedGrantKids: [PINNED_KID],
    callerUid: 1000,
  },
};

/** A peer that records every frame the handler sends. */
interface FakePeer extends OpsPeer {
  frames: Array<Record<string, unknown>>;
}

function makePeer(
  exclaveId = EXCLAVE_ID,
  options: { sessionId?: string | null; helloCapabilities?: readonly string[] } = {},
): FakePeer {
  const frames: Array<Record<string, unknown>> = [];
  return {
    frames,
    identity: { exclaveId },
    ...(options.sessionId !== null ? { sessionId: options.sessionId ?? "sess-1" } : {}),
    ...(options.helloCapabilities !== undefined
      ? { helloCapabilities: options.helloCapabilities }
      : {}),
    send(payload) {
      frames.push(payload as Record<string, unknown>);
      return true;
    },
  };
}

interface Harness {
  db: Database;
  deps: SudoServiceDeps;
  handler: ReturnType<typeof createSudoOpsHandler>;
  signer: SudoGrantSigner;
  operationEvents: AdminEvent[];
}

function makeHarness(db: Database): Harness {
  const signer = ensureSudoSigningKeys({ dbPath: SHARED_KEYS_DB, sudoSigningAlg: "ed25519" });
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const eventPort: ExclaveEventPort = { sendEvent: () => 1 };
  const operationEvents: AdminEvent[] = [];
  const hub = new WaiterHub();
  const materializers = new OperationMaterializerRegistry();
  const operationsDeps: OperationsServiceDeps = {
    db,
    config,
    hub,
    materializers,
    adminEvents: { broadcast: (event) => void operationEvents.push(event) },
    projectOperation: (row: OperationRow) => ({
      operationId: row.id,
      exclaveId: row.exclave_id,
      kind: row.kind,
      status: row.status,
      requiresApproval: row.requires_approval === 1,
      summary: row.summary,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      expiresAt: row.expires_at,
    }),
  };
  const deps: SudoServiceDeps = {
    db,
    config,
    signer,
    eventPort,
    adminEvents: { broadcast: () => {} },
    operations: operationsDeps,
  };
  materializers.register(createSudoExecMaterializer(deps));
  return { db, deps, handler: createSudoOpsHandler(deps), signer, operationEvents };
}

/** Inserts one exclave with the sudo gate open by default (fail-open fixture). */
function insertExclave(
  db: Database,
  id: string,
  seed: { sudoEnabled?: number; policy?: string; posture?: ExclavePosture | null } = {},
): void {
  const posture = seed.posture === undefined ? LINUX_POSTURE : seed.posture;
  db.query(
    `INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, created_at,
       sudo_enabled, sudo_policy, last_posture_json, last_posture_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    `exclave-${id}`,
    `hash-${id}`,
    "prefix1",
    "http://localhost:8081",
    "bun-linux-x64",
    "2026-01-01T00:00:00.000Z",
    seed.sudoEnabled ?? 1,
    seed.policy ?? "always",
    posture === null ? null : JSON.stringify(posture),
    "2026-01-01T00:00:00.000Z",
  );
}

function requestParams(overrides: Partial<SudoRequestParams> = {}): Record<string, unknown> {
  return {
    command: "echo",
    execPath: "/bin/echo",
    binarySha256: "ab".repeat(32),
    hostId: "host-1234",
    callerUid: 1000,
    args: ["hello"],
    cwd: "/home/operator",
    reason: "say hello",
    ...overrides,
  };
}

/** Sends one op frame through the handler and returns the frames it produced. */
async function sendOp(
  h: Harness,
  peer: FakePeer,
  opId: number,
  method: string,
  params: Record<string, unknown>,
  extra: Record<string, unknown> = {},
): Promise<Array<Record<string, unknown>>> {
  const before = peer.frames.length;
  await h.handler.handle(peer, { type: "op", opId, method, params, ...extra });
  return peer.frames.slice(before);
}

/** The single frame a send produced (asserts exactly one). */
function oneFrame(frames: Array<Record<string, unknown>>): Record<string, unknown> {
  expect(frames).toHaveLength(1);
  const frame = frames[0];
  if (frame === undefined) throw new Error("no frame");
  return frame;
}

describe("the method table", () => {
  test("the descriptor advertises exactly the live methods; sudo.status is retired", () => {
    const h = makeHarness(openDatabase(":memory:"));
    const descriptor = h.handler.describe();
    expect([...descriptor.capabilities].sort()).toEqual(
      ["sudo.execdDownloadToken", "sudo.report", "sudo.request"].sort(),
    );
    expect(descriptor.capabilities).not.toContain("sudo.status");
    expect(SUDO_EPHEMERAL_OP_METHODS).toEqual(["sudo.execdDownloadToken"]);
  });

  test("a sudo.status frame answers unknown_op", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const peer = makePeer();
    const frame = oneFrame(await sendOp(h, peer, 1, "sudo.status", { requestId: "op_x" }));
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("unknown_op");
  });

  test("an unknown method answers unknown_op; a malformed frame answers bad_request", async () => {
    const h = makeHarness(openDatabase(":memory:"));
    const peer = makePeer();
    expect(oneFrame(await sendOp(h, peer, 1, "sudo.nope", {})).code).toBe("unknown_op");
    const peer2 = makePeer();
    await h.handler.handle(peer2, { type: "op", opId: "bad", method: "sudo.request", params: {} });
    expect(oneFrame(peer2.frames).code).toBe("bad_request");
  });
});

describe("sudo.request frames", () => {
  test("the sync always branch answers an approved result whose grant verifies", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const peer = makePeer();
    const frame = oneFrame(
      await sendOp(h, peer, 1, "sudo.request", requestParams(), { idempotencyKey: "k1" }),
    );
    expect(frame.type).toBe("ok");
    const result = frame.result as SudoRequestResult;
    expect(result.status).toBe("approved");
    if (result.status !== "approved") throw new Error("expected the approved branch");
    expect(result.requestId).toBe(result.operationId);
    expect(result.operationId).toMatch(/^op_[0-9a-f]{48}$/u);
    const payload = verifyGrantSignature(result.grant, h.signer.publicKeys());
    expect(payload?.requestId).toBe(result.operationId);

    // The operation row is born consumed; the execution row carries the jti.
    const row = db
      .query("SELECT status, decision_actor FROM operations WHERE id = ?")
      .get(result.operationId) as { status: string; decision_actor: string };
    expect(row.status).toBe("consumed");
    expect(row.decision_actor).toBe("policy:always");
    expect(getSudoExecution(db, result.operationId)?.jti).toBe(payload?.jti);
  });

  test("the approve policy answers waiting_human for a client with operations.v1", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    const peer = makePeer(EXCLAVE_ID, { helloCapabilities: [OPERATIONS_CAPABILITY] });
    const frame = oneFrame(
      await sendOp(h, peer, 1, "sudo.request", requestParams(), { idempotencyKey: "k2" }),
    );
    expect(frame.type).toBe("ok");
    const result = frame.result as SudoRequestResult;
    expect(result.status).toBe("waiting_human");
    if (result.status !== "waiting_human") throw new Error("expected the waiting branch");
    expect(result.operationId).toMatch(/^op_[0-9a-f]{48}$/u);
    expect(Date.parse(result.expiresAt)).toBeGreaterThan(Date.now());
  });

  test("the approve policy fails closed for an old client: approval_required_upgrade_client", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "approve" });
    const h = makeHarness(db);
    // No HELLO capabilities at all.
    const peer = makePeer();
    const frame = oneFrame(
      await sendOp(h, peer, 1, "sudo.request", requestParams(), { idempotencyKey: "k3" }),
    );
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("approval_required_upgrade_client");
    expect((frame.details as { reason?: string } | undefined)?.reason).toBe(
      "operations_capability_missing",
    );
    // Nothing was parked.
    const count = db.query("SELECT COUNT(*) AS n FROM operations").get() as { n: number };
    expect(count.n).toBe(0);
  });

  test("the lease policy answers bad_request with the policy_not_supported reason", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { policy: "lease" });
    const h = makeHarness(db);
    const peer = makePeer(EXCLAVE_ID, { helloCapabilities: [OPERATIONS_CAPABILITY] });
    const frame = oneFrame(await sendOp(h, peer, 1, "sudo.request", requestParams()));
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("bad_request");
    expect((frame.details as { reason?: string } | undefined)?.reason).toBe("policy_not_supported");
  });

  test("a same-key replay after consumed maps the operations error onto the wire", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const peer = makePeer();
    await sendOp(h, peer, 1, "sudo.request", requestParams(), { idempotencyKey: "k4" });
    const replay = oneFrame(
      await sendOp(h, peer, 2, "sudo.request", requestParams(), { idempotencyKey: "k4" }),
    );
    expect(replay.type).toBe("err");
    expect(replay.code).toBe("operation_already_consumed");

    // The same key with different params answers the mismatch.
    const mismatch = oneFrame(
      await sendOp(h, peer, 3, "sudo.request", requestParams({ args: ["other"] }), {
        idempotencyKey: "k4",
      }),
    );
    expect(mismatch.code).toBe("bad_request");
    expect((mismatch.details as { reason?: string } | undefined)?.reason).toBe(
      "idempotency_mismatch",
    );
  });

  test("a gate refusal and a validation failure answer their own frames", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { sudoEnabled: 0 });
    const h = makeHarness(db);
    const peer = makePeer();
    const refused = oneFrame(await sendOp(h, peer, 1, "sudo.request", requestParams()));
    expect(refused.type).toBe("err");
    expect(refused.code).toBe("sudo_disabled");

    const invalid = oneFrame(
      await sendOp(h, peer, 2, "sudo.request", requestParams({ callerUid: 0 })),
    );
    expect(invalid.type).toBe("err");
    expect(invalid.code).toBe("bad_request");
    expect((invalid.details as { reason?: string } | undefined)?.reason).toBe("callerUid");
  });

  test("an over-long idempotency key is refused before the service runs", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const peer = makePeer();
    const frame = oneFrame(
      await sendOp(h, peer, 1, "sudo.request", requestParams(), {
        idempotencyKey: "k".repeat(129),
      }),
    );
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("bad_request");
    expect((frame.details as { reason?: string } | undefined)?.reason).toBe("idempotencyKey");
    const count = db.query("SELECT COUNT(*) AS n FROM operations").get() as { n: number };
    expect(count.n).toBe(0);
  });
});

describe("sudo.report frames", () => {
  test("a report answers { reported: true } and stamps the telemetry", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const peer = makePeer();
    const requested = oneFrame(
      await sendOp(h, peer, 1, "sudo.request", requestParams(), { idempotencyKey: "k5" }),
    );
    const result = requested.result as Extract<SudoRequestResult, { status: "approved" }>;
    const jti = (
      JSON.parse(Buffer.from(result.grant.payloadB64, "base64url").toString("utf8")) as {
        jti: string;
      }
    ).jti;

    const reported = oneFrame(
      await sendOp(h, peer, 2, "sudo.report", {
        requestId: result.requestId,
        jti,
        exitCode: 0,
        signal: null,
        durationMs: 10,
        stdoutBytes: 3,
        stderrBytes: 0,
        truncated: false,
        outputSha256: "cd".repeat(32),
      }),
    );
    expect(reported.type).toBe("ok");
    expect(reported.result).toEqual({ reported: true });
    expect(getSudoExecution(db, result.operationId)?.reported_at).not.toBeNull();

    // A second report answers already_reported.
    const again = oneFrame(
      await sendOp(h, peer, 3, "sudo.report", {
        requestId: result.requestId,
        jti,
        exitCode: 0,
        durationMs: 10,
        stdoutBytes: 3,
        stderrBytes: 0,
        truncated: false,
        outputSha256: "cd".repeat(32),
      }),
    );
    expect(again.type).toBe("err");
    expect(again.code).toBe("bad_request");
    expect((again.details as { reason?: string } | undefined)?.reason).toBe("already_reported");
  });

  test("an unknown request id answers not_found", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const h = makeHarness(db);
    const peer = makePeer();
    const frame = oneFrame(
      await sendOp(h, peer, 1, "sudo.report", {
        requestId: "op_missing",
        jti: "jti-unknown",
        exitCode: 0,
        durationMs: 1,
        stdoutBytes: 0,
        stderrBytes: 0,
        truncated: false,
        outputSha256: null,
      }),
    );
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("not_found");
  });
});
