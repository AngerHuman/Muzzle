import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AdminEvent, ExclavePosture } from "@muzzle/protocol";
import type { SudoRequestParams } from "@muzzle/protocol/sudo";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import type { ExclaveEventPort, OpsPeer } from "../../core/ops";
import type { ExecdDistribution } from "./execd-dist";
import { createSudoOpsHandler } from "./ops";
import { getSudoRequestForExclave } from "./repository";
import { ensureSudoSigningKeys, type SudoGrantSigner } from "./signing";
import type { SudoServiceDeps } from "./types";

/**
 * The sudo ops handler against an in-memory database: the happy `sudo.request`
 * (frame shape, grant verifies, row persisted, admin broadcast), the error
 * frames (`bad_request`, `sudo_disabled`, `unknown_op`), the
 * idempotent replay and the `sudo.status`/`sudo.report` lifecycle. The
 * per-method validation is already covered by `validation.test.ts`, so these
 * tests assert the frame contract and the wiring to the domain service —
 * `ops_log` is the hub's job and stays out of scope here.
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

function makePeer(exclaveId = EXCLAVE_ID, sessionId: string | null = "sess-1"): FakePeer {
  const frames: Array<Record<string, unknown>> = [];
  return {
    frames,
    identity: { exclaveId },
    ...(sessionId !== null ? { sessionId } : {}),
    send(payload) {
      frames.push(payload as Record<string, unknown>);
      return true;
    },
  };
}

interface TestHarness {
  db: Database;
  deps: SudoServiceDeps;
  signer: SudoGrantSigner;
  broadcasts: AdminEvent[];
}

/** The deps bag: in-memory signer, fixed config, recorded event sinks. */
function makeHarness(db: Database): TestHarness {
  const signer = ensureSudoSigningKeys({ dbPath: SHARED_KEYS_DB, sudoSigningAlg: "ed25519" });
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const eventPort: ExclaveEventPort = { sendEvent: () => 1 };
  const broadcasts: AdminEvent[] = [];
  const deps: SudoServiceDeps = {
    db,
    config,
    signer,
    eventPort,
    adminEvents: { broadcast: (event) => void broadcasts.push(event) },
    expiry: { arm: () => {} },
  };
  return { db, deps, signer, broadcasts };
}

/** Inserts one exclave with the sudo gate open by default (fail-open fixture). */
function insertExclave(
  db: Database,
  id: string,
  seed: { sudoEnabled?: number; target?: string; posture?: ExclavePosture | null } = {},
): void {
  const posture = seed.posture === undefined ? LINUX_POSTURE : seed.posture;
  db.query(
    `INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, created_at,
       sudo_enabled, last_posture_json, last_posture_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    `exclave-${id}`,
    `hash-${id}`,
    "prefix1",
    "http://localhost:8081",
    seed.target ?? "bun-linux-x64",
    "2026-01-01T00:00:00.000Z",
    seed.sudoEnabled ?? 1,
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
    cwd: "/home/operator",
    reason: "say hello",
    ...overrides,
  };
}

function requestPayload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { opId: 7, method: "sudo.request", params: requestParams(), ...overrides };
}

/** The single frame a test just produced; fails loudly when there is none. */
function onlyFrame(peer: FakePeer): Record<string, unknown> {
  const [frame] = peer.frames;
  if (frame === undefined) throw new Error("expected exactly one frame to be sent");
  return frame;
}

describe("createSudoOpsHandler describe", () => {
  test("advertises the four sudo capabilities with the vault-shaped limits", () => {
    const db = openDatabase(":memory:");
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler(deps);
    const descriptor = handler.describe();

    expect(descriptor.capabilities).toEqual([
      "sudo.request",
      "sudo.status",
      "sudo.report",
      "sudo.execdDownloadToken",
    ]);
    expect(descriptor.limits).toEqual({
      maxOpFrameBytes: Math.min(deps.config.opsFrameBytes, 131_072),
      maxConcurrentOps: deps.config.opsMaxConcurrent,
      opsPerWindow: deps.config.opsLimit,
      windowMs: deps.config.opsWindowMs,
      sessionStaleMs: deps.config.sessionStaleMs,
    });
  });
});

describe("sudo.request op", () => {
  test("mints a verified grant: ok frame, persisted row, admin broadcast", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const { deps, signer, broadcasts } = makeHarness(db);
    const handler = createSudoOpsHandler(deps);
    const peer = makePeer();

    const outcome = await handler.handle(peer, requestPayload({ idempotencyKey: "idem-1" }));

    expect(outcome).toEqual({ status: "ok", errorCode: null });
    const frame = onlyFrame(peer);
    expect(frame.type).toBe("ok");
    expect(frame.opId).toBe(7);
    const result = frame.result as {
      status: string;
      requestId: string;
      grant: { payloadB64: string; sigB64: string };
      timeoutMs: number;
      grantExpiresAt: string;
    };
    expect(result.status).toBe("approved");
    expect(result.requestId).toMatch(/^sr_/u);
    expect(result.timeoutMs).toBe(deps.config.sudoDefaultTimeoutMs);

    // The grant verifies against the signer and carries the request identity.
    const payload = signer.verifyGrant(result.grant);
    expect(payload).not.toBeNull();
    expect(payload?.requestId).toBe(result.requestId);
    expect(payload?.exclaveId).toBe(EXCLAVE_ID);
    expect(payload?.execPath).toBe("/bin/echo");
    expect(payload?.argv).toEqual([]);

    // The audit row is persisted approved/auto with the grant blob.
    const row = getSudoRequestForExclave(db, EXCLAVE_ID, result.requestId);
    expect(row?.status).toBe("approved");
    expect(row?.decision_actor).toBe("auto");
    expect(row?.idempotency_key).toBe("idem-1");
    expect(row?.grant_payload_b64).toBe(result.grant.payloadB64);

    expect(broadcasts).toHaveLength(1);
    expect(broadcasts[0]?.type).toBe("sudo.resolved");
  });

  test("replays the same grant for the same idempotencyKey (no new jti)", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler(deps);

    const first = makePeer();
    await handler.handle(first, requestPayload({ idempotencyKey: "idem-replay" }));
    const second = makePeer();
    await handler.handle(second, requestPayload({ idempotencyKey: "idem-replay" }));

    const firstResult = (onlyFrame(first).result as { grant: { payloadB64: string } }).grant;
    const secondResult = (onlyFrame(second).result as { grant: { payloadB64: string } }).grant;
    expect(secondResult.payloadB64).toBe(firstResult.payloadB64);
  });

  test("a request whose identity the posture does not attest is a sudo_unavailable frame", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler(deps);
    const peer = makePeer();

    const outcome = await handler.handle(
      peer,
      requestPayload({ params: requestParams({ hostId: "host-9999" }) }),
    );

    // The machine reason crosses the wire with the frame, so the client can
    // tell a stale posture from a rejected command.
    expect(outcome).toEqual({ status: "err", errorCode: "sudo_unavailable" });
    const frame = onlyFrame(peer);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("sudo_unavailable");
    expect(frame.details).toEqual({ reason: "posture_mismatch", field: "hostId" });
    // Nothing was persisted: the refusal happens before the mint.
    expect(db.query("SELECT COUNT(*) AS n FROM sudo_requests").get() as { n: number }).toEqual({
      n: 0,
    });
  });

  test("an oversized idempotencyKey is a named bad_request, not a stored row", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler(deps);
    const peer = makePeer();

    const outcome = await handler.handle(peer, requestPayload({ idempotencyKey: "k".repeat(129) }));

    expect(outcome).toEqual({ status: "err", errorCode: "bad_request" });
    const frame = onlyFrame(peer);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("bad_request");
    expect(frame.details).toEqual({ reason: "idempotencyKey", maxLength: 128 });
    // Nothing was persisted: the key never reached the indexed column.
    expect(db.query("SELECT COUNT(*) AS n FROM sudo_requests").get() as { n: number }).toEqual({
      n: 0,
    });
  });

  test("an empty or whitespace-only idempotencyKey is no key: every request mints fresh", async () => {
    // `""` used to be a valid key: the second keyless request would replay
    // (or mismatch) against the first instead of minting its own grant.
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler(deps);

    const first = makePeer();
    await handler.handle(first, requestPayload({ idempotencyKey: "" }));
    const second = makePeer();
    await handler.handle(second, requestPayload({ idempotencyKey: "" }));
    const whitespace = makePeer();
    await handler.handle(whitespace, requestPayload({ idempotencyKey: "   " }));

    const firstId = (onlyFrame(first).result as { requestId: string }).requestId;
    const secondId = (onlyFrame(second).result as { requestId: string }).requestId;
    const whitespaceId = (onlyFrame(whitespace).result as { requestId: string }).requestId;

    // Every request minted its own row: none collides on the empty key and
    // none replays another's grant.
    expect(firstId).toMatch(/^sr_/u);
    expect(secondId).not.toBe(firstId);
    expect(whitespaceId).not.toBe(firstId);
    expect(whitespaceId).not.toBe(secondId);

    // No row stores the empty/whitespace key.
    for (const id of [firstId, secondId, whitespaceId]) {
      expect(getSudoRequestForExclave(db, EXCLAVE_ID, id)?.idempotency_key).toBeNull();
    }
  });

  test("invalid params answer a bad_request frame with the field reason", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler(deps);
    const peer = makePeer();

    const outcome = await handler.handle(peer, requestPayload({ params: { command: "echo" } }));

    expect(outcome).toEqual({ status: "err", errorCode: "bad_request" });
    const frame = onlyFrame(peer);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("bad_request");
    expect(frame.details).toMatchObject({ reason: "execPath" });
  });

  test("a disabled gate answers sudo_disabled", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { sudoEnabled: 0 });
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler(deps);
    const peer = makePeer();

    const outcome = await handler.handle(peer, requestPayload());

    expect(outcome).toEqual({ status: "err", errorCode: "sudo_disabled" });
    expect(onlyFrame(peer)).toMatchObject({
      type: "err",
      opId: 7,
      code: "sudo_disabled",
      details: { reason: "disabled" },
    });
  });

  test("a malformed frame (missing opId or non-object params) answers bad_request", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler(deps);

    const noOpId = makePeer();
    const outcome = await handler.handle(noOpId, { method: "sudo.request", params: {} });
    expect(outcome.errorCode).toBe("bad_request");
    expect(onlyFrame(noOpId)).toMatchObject({ type: "err", opId: null, code: "bad_request" });

    const badParams = makePeer();
    await handler.handle(badParams, { opId: 3, method: "sudo.request", params: "nope" });
    expect(onlyFrame(badParams)).toMatchObject({ type: "err", opId: 3, code: "bad_request" });
  });

  test("an unknown method answers unknown_op", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler(deps);
    const peer = makePeer();

    const outcome = await handler.handle(peer, {
      opId: 9,
      method: "secrets.list",
      params: {},
    });

    expect(outcome).toEqual({ status: "err", errorCode: "unknown_op" });
    expect(onlyFrame(peer)).toMatchObject({ type: "err", opId: 9, code: "unknown_op" });
  });
});

describe("sudo.status and sudo.report ops", () => {
  test("status returns the grant before the report; report answers { reported: true } and clears it", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler(deps);

    const requestPeer = makePeer();
    await handler.handle(requestPeer, requestPayload({ idempotencyKey: "idem-lifecycle" }));
    const requestId = (onlyFrame(requestPeer).result as { requestId: string }).requestId;

    // Before the report: the same grant rides back.
    const statusPeer = makePeer();
    const statusOutcome = await handler.handle(statusPeer, {
      opId: 8,
      method: "sudo.status",
      params: { requestId },
    });
    expect(statusOutcome.status).toBe("ok");
    const status = onlyFrame(statusPeer).result as {
      status: string;
      grant: unknown;
      reported: boolean;
    };
    expect(status.status).toBe("approved");
    expect(status.grant).not.toBeNull();
    expect(status.reported).toBe(false);

    // The report: an ok frame with `{ reported: true }`, the grant wiped.
    const reportPeer = makePeer();
    const reportOutcome = await handler.handle(reportPeer, {
      opId: 10,
      method: "sudo.report",
      params: {
        requestId,
        exitCode: 0,
        durationMs: 12,
        stdoutBytes: 5,
        stderrBytes: 0,
        truncated: false,
        outputSha256: "cd".repeat(32),
      },
    });
    expect(reportOutcome).toEqual({ status: "ok", errorCode: null });
    expect(onlyFrame(reportPeer)).toMatchObject({
      type: "ok",
      opId: 10,
      result: { reported: true },
    });

    // After the report: reported true, grant gone.
    const afterPeer = makePeer();
    await handler.handle(afterPeer, {
      opId: 11,
      method: "sudo.status",
      params: { requestId },
    });
    const after = onlyFrame(afterPeer).result as { grant: unknown; reported: boolean };
    expect(after.reported).toBe(true);
    expect(after.grant).toBeNull();
  });

  test("an unknown requestId answers not_found", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler(deps);
    const peer = makePeer();

    const outcome = await handler.handle(peer, {
      opId: 12,
      method: "sudo.status",
      params: { requestId: "sr_missing" },
    });

    expect(outcome).toEqual({ status: "err", errorCode: "not_found" });
    expect(onlyFrame(peer)).toMatchObject({ type: "err", opId: 12, code: "not_found" });
  });

  test("a second report for the same request answers bad_request", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler(deps);

    const requestPeer = makePeer();
    await handler.handle(requestPeer, requestPayload());
    const requestId = (onlyFrame(requestPeer).result as { requestId: string }).requestId;
    const reportParams = {
      requestId,
      exitCode: 0,
      durationMs: 1,
      stdoutBytes: 0,
      stderrBytes: 0,
      truncated: false,
      outputSha256: null,
    };

    const firstPeer = makePeer();
    await handler.handle(firstPeer, { opId: 13, method: "sudo.report", params: reportParams });
    const secondPeer = makePeer();
    const outcome = await handler.handle(secondPeer, {
      opId: 14,
      method: "sudo.report",
      params: reportParams,
    });

    expect(outcome).toEqual({ status: "err", errorCode: "bad_request" });
    expect(onlyFrame(secondPeer)).toMatchObject({
      type: "err",
      code: "bad_request",
      details: { reason: "already_reported" },
    });
  });
});

describe("sudo ops error mapping", () => {
  test("a SudoError becomes an err frame with its code, message and details", async () => {
    const db = openDatabase(":memory:");
    // No exclave row: the service throws `not_found` (an exclave the hub never
    // admitted), which the handler must map onto the error frame verbatim.
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler(deps);
    const peer = makePeer("ex_missing");

    const outcome = await handler.handle(peer, requestPayload());

    expect(outcome).toEqual({ status: "err", errorCode: "not_found" });
    const frame = onlyFrame(peer);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("not_found");
    expect(frame.message).toContain("ex_missing");
    expect(frame.details).toMatchObject({ reason: "exclave", exclaveId: "ex_missing" });
    // The frame carries no `retryable`: the hub's error matrix stamps it.
    expect(Object.hasOwn(frame, "retryable")).toBe(false);
  });
});

describe("sudo.execdDownloadToken op", () => {
  /** A stub distribution wired into the deps under test. */
  function stubDist(): ExecdDistribution {
    return {
      async mintDownloadToken(target: string, _opts: { exclaveId: string }) {
        return {
          token: "exd_stub",
          target,
          version: "2.0.0",
          sha256: "a".repeat(64),
          url: "/api/execd/download",
          expiresAt: "2026-01-01T00:10:00.000Z",
        };
      },
    } as unknown as ExecdDistribution;
  }

  test("dispatches to the service and answers an ok frame with the mint result", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { posture: null });
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler({ ...deps, execdDist: stubDist() });
    // The ephemeral peer carries no session id.
    const peer = makePeer(EXCLAVE_ID, null);

    const outcome = await handler.handle(peer, {
      opId: 3,
      method: "sudo.execdDownloadToken",
      params: {},
    });

    expect(outcome).toEqual({ status: "ok", errorCode: null });
    expect(onlyFrame(peer)).toMatchObject({
      type: "ok",
      opId: 3,
      result: {
        token: "exd_stub",
        target: "bun-linux-x64",
        url: "/api/execd/download",
      },
    });
  });

  test("a disabled gate answers a sudo_disabled err frame", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { sudoEnabled: 0 });
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler({ ...deps, execdDist: stubDist() });
    const peer = makePeer(EXCLAVE_ID, null);

    const outcome = await handler.handle(peer, {
      opId: 4,
      method: "sudo.execdDownloadToken",
      params: {},
    });

    expect(outcome).toEqual({ status: "err", errorCode: "sudo_disabled" });
    expect(onlyFrame(peer)).toMatchObject({
      type: "err",
      opId: 4,
      code: "sudo_disabled",
      details: { reason: "disabled" },
    });
  });

  test("a garbage target answers a bad_request err frame with the field reason", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const { deps } = makeHarness(db);
    const handler = createSudoOpsHandler({ ...deps, execdDist: stubDist() });
    const peer = makePeer(EXCLAVE_ID, null);

    const outcome = await handler.handle(peer, {
      opId: 5,
      method: "sudo.execdDownloadToken",
      params: { target: "sparc-solaris" },
    });

    expect(outcome).toEqual({ status: "err", errorCode: "bad_request" });
    expect(onlyFrame(peer)).toMatchObject({ type: "err", opId: 5, code: "bad_request" });
  });
});
