import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type AdminEvent, type ExclavePosture } from "@muzzle/protocol";
import type { SudoRequestParams } from "@muzzle/protocol/sudo";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { HttpError } from "../../core/errors";
import type { ExclaveEventPort } from "../../core/ops";
import type { PresenceSource } from "../exclaves";
import { type ExecdDistribution, type ExecdDownloadTokenResponse } from "./execd-dist";
import { getExclaveSudoRow, getSudoRequestForExclave } from "./repository";
import {
  evaluateSudoGate,
  getSudoRotationStatus,
  handleSudoExecdDownloadToken,
  handleSudoReport,
  handleSudoRequest,
  handleSudoStatus,
  isExclaveSudoEnabled,
  isExclaveSudoReady,
  onExclaveRevoked,
  parseSudoGateState,
  revokeExclaveSudo,
  type SudoGateState,
  updateExclaveSudoPolicy,
} from "./service";
import { ensureSudoSigningKeys } from "./signing";
import { SudoError, type SudoServiceDeps } from "./types";

/**
 * The sudo domain service against an in-memory database: every gate branch,
 * the happy auto-approve mint (grant verifies, row persisted, admin event,
 * expiry armed), the idempotency trio (replay / mismatch / expired), the
 * status lifecycle (before report, after report, after expiry), the report
 * checks, the readiness probe, the policy/revoke lifecycle (open, disable,
 * operator revoke, 4403 cascade) and the rotation-status gate. Timestamps
 * come from the real clock, so the expiry branches move `grant_expires_at`
 * in the DB instead of waiting.
 */

const EXCLAVE_ID = "ex_1";

/**
 * One shared on-disk key pair for the whole file, so the fixtures can pin
 * the signer's real active kid (the mint gate refuses an unpinned kid, F47).
 */
const SHARED_KEYS_DB = join(mkdtempSync(join(tmpdir(), "muzzle-sudo-service-test-")), "db.sqlite");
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

const DARWIN_POSTURE: ExclavePosture = {
  os: "darwin",
  arch: "arm64",
  agentUid: 1000,
  executor: { ...LINUX_POSTURE.executor },
};

interface ExclaveSeed {
  sudoEnabled?: number;
  posture?: ExclavePosture | null;
  target?: string;
}

/** Inserts one exclave with the sudo gate open by default (fail-open fixture). */
function insertExclave(db: Database, id: string, seed: ExclaveSeed = {}): void {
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

interface TestHarness {
  deps: SudoServiceDeps;
  signer: ReturnType<typeof ensureSudoSigningKeys>;
  events: Array<{ exclaveId: string; kind: string; payload: unknown }>;
  broadcasts: AdminEvent[];
  armedCount(): number;
}

/** The deps bag: in-memory signer, fixed config, recorded event sinks. */
function makeHarness(db: Database): TestHarness {
  const signer = ensureSudoSigningKeys({ dbPath: SHARED_KEYS_DB, sudoSigningAlg: "ed25519" });
  const config = loadConfig(
    { dbPath: ":memory:", sudoGrantTtlSec: 60, sudoDefaultTimeoutMs: 60_000 },
    {},
  );
  const events: Array<{ exclaveId: string; kind: string; payload: unknown }> = [];
  const eventPort: ExclaveEventPort = {
    sendEvent(exclaveId, kind, payload) {
      events.push({ exclaveId, kind, payload });
      return events.length;
    },
  };
  const broadcasts: AdminEvent[] = [];
  let armed = 0;
  const deps: SudoServiceDeps = {
    db,
    config,
    signer,
    eventPort,
    adminEvents: { broadcast: (event) => void broadcasts.push(event) },
    expiry: {
      arm: () => {
        armed += 1;
      },
    },
  };
  return { deps, signer, events, broadcasts, armedCount: () => armed };
}

function requestParams(overrides: Partial<SudoRequestParams> = {}): SudoRequestParams {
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

function gateState(overrides: Partial<SudoGateState> = {}): SudoGateState {
  return {
    enabled: true,
    policy: "always",
    leaseExpiresAt: null,
    posture: LINUX_POSTURE,
    lastPostureAt: null,
    ...overrides,
  };
}

/** The SudoError a synchronous call threw; fails loudly when it did not throw. */
function thrownError(run: () => unknown): SudoError {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(SudoError);
    return error as SudoError;
  }
  throw new Error("expected the call to throw a SudoError");
}

/** The SudoError an awaited call rejected with. */
async function rejectedError(promise: Promise<unknown>): Promise<SudoError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(SudoError);
    return error as SudoError;
  }
  throw new Error("expected the promise to reject with a SudoError");
}

/** The row a write just produced; fails the test loudly when it vanished. */
function mustGetRow(db: Database, exclaveId: string, requestId: string) {
  const row = getSudoRequestForExclave(db, exclaveId, requestId);
  if (row === undefined) throw new Error(`missing sudo_requests row ${requestId}`);
  return row;
}

/** The sudo-gate row of one exclave; fails loudly when it vanished. */
function mustGetGateRow(db: Database, id: string) {
  const row = getExclaveSudoRow(db, id);
  if (row === undefined) throw new Error(`missing exclave row ${id}`);
  return row;
}

/** Stamps the exclave liveness column the rotation gate reads. */
function setLastSeenAt(db: Database, id: string, lastSeenAt: string | null): void {
  db.query("UPDATE exclaves SET last_seen_at = ? WHERE id = ?").run(lastSeenAt, id);
}

/** Rewrites the stored `Attest.posture` of one exclave (a later attestation). */
function setStoredPosture(db: Database, id: string, posture: ExclavePosture): void {
  db.query("UPDATE exclaves SET last_posture_json = ? WHERE id = ?").run(
    JSON.stringify(posture),
    id,
  );
}

/** How many `sudo_requests` rows exist: a refusal must never add one. */
function requestCount(db: Database): number {
  return (db.query("SELECT COUNT(*) AS n FROM sudo_requests").get() as { n: number }).n;
}

/** Moves one exclave into the revoked state (the 4403 cascade input). */
function setRevokedAt(db: Database, id: string, revokedAt = "2026-06-01T00:00:00.000Z"): void {
  db.query("UPDATE exclaves SET revoked_at = ? WHERE id = ?").run(revokedAt, id);
}

/** One `pending` request row: the shape the gate-close turns `revoked`. */
function insertPendingRequest(db: Database, exclaveId: string, id: string): void {
  db.query(
    `INSERT INTO sudo_requests
       (id, exclave_id, host_id, caller_uid, command, exec_path, binary_sha256,
        cwd, reason, status, timeout_ms, created_at)
     VALUES (?, ?, 'host-1234', 1000, 'echo', '/bin/echo', ?, '/home/operator', 'why', 'pending', 60000, ?)`,
  ).run(id, exclaveId, "ab".repeat(32), "2026-01-01T00:00:00.000Z");
}

describe("parseSudoGateState", () => {
  test("decodes a healthy row", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const row = getExclaveSudoRow(db, EXCLAVE_ID);
    if (row === undefined) throw new Error("missing exclave row");
    const state = parseSudoGateState(row);
    expect(state).toEqual({
      enabled: true,
      policy: "always",
      leaseExpiresAt: null,
      posture: LINUX_POSTURE,
      lastPostureAt: "2026-01-01T00:00:00.000Z",
    });
  });

  test("an unknown policy falls back to always; a known one rides through", () => {
    const base = {
      id: EXCLAVE_ID,
      sudo_enabled: 1,
      sudo_policy: "always",
      sudo_lease_expires_at: null,
      last_posture_json: null,
      last_posture_at: null,
      last_seen_at: null,
      revoked_at: null,
      target: "bun-linux-x64",
    };

    const unknownPolicy = parseSudoGateState({ ...base, sudo_policy: "whenever" });
    expect(unknownPolicy.policy).toBe("always");

    const knownPolicy = parseSudoGateState({ ...base, sudo_policy: "lease" });
    expect(knownPolicy.policy).toBe("lease");
  });

  test("an absent or malformed posture reads as null", () => {
    const base = {
      id: EXCLAVE_ID,
      sudo_enabled: 0,
      sudo_policy: "always",
      sudo_lease_expires_at: null,
      last_posture_at: null,
      last_seen_at: null,
      revoked_at: null,
      target: "bun-linux-x64",
    };

    expect(parseSudoGateState({ ...base, last_posture_json: null }).posture).toBeNull();
    expect(parseSudoGateState({ ...base, last_posture_json: "{broken" }).posture).toBeNull();
    // Valid JSON, wrong shape: dropped by the runtime guard.
    expect(parseSudoGateState({ ...base, last_posture_json: '{"os":"linux"}' }).posture).toBeNull();
    expect(
      parseSudoGateState({ ...base, last_posture_json: JSON.stringify(LINUX_POSTURE) }).posture,
    ).toEqual(LINUX_POSTURE);
  });
});

describe("evaluateSudoGate", () => {
  test("no posture is sudo_unavailable before anything else", () => {
    // Posture, OS and executor outrank the switch: even a disabled gate
    // answers no_posture first.
    const error = thrownError(() => evaluateSudoGate(gateState({ posture: null, enabled: false })));
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details).toEqual({ reason: "no_posture" });
  });

  test("a non-linux posture is unsupported_os", () => {
    const error = thrownError(() => evaluateSudoGate(gateState({ posture: DARWIN_POSTURE })));
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details).toEqual({ reason: "unsupported_os" });
  });

  test("an executor that cannot elevate is executor_unavailable", () => {
    const unavailable = thrownError(() =>
      evaluateSudoGate(
        gateState({
          posture: {
            ...LINUX_POSTURE,
            executor: { ...LINUX_POSTURE.executor, available: false },
          },
        }),
      ),
    );
    expect(unavailable.code).toBe("sudo_unavailable");
    expect(unavailable.details).toEqual({ reason: "executor_unavailable" });

    // Root (callerUid 0) never widens an already-root call.
    const root = thrownError(() =>
      evaluateSudoGate(
        gateState({
          posture: {
            ...LINUX_POSTURE,
            executor: { ...LINUX_POSTURE.executor, callerUid: 0 },
          },
        }),
      ),
    );
    expect(root.code).toBe("sudo_unavailable");
    expect(root.details).toEqual({ reason: "executor_unavailable" });
  });

  test('an executor version outside execdVersionAllowed is blocked (absent field reads as "*")', () => {
    // 2.0.0 satisfies the default "*" (absent field) — the legacy case.
    expect(() => evaluateSudoGate(gateState())).not.toThrow();

    const blocked = thrownError(() =>
      evaluateSudoGate(
        gateState({
          posture: { ...LINUX_POSTURE, execdVersionAllowed: "^2.1.0" },
        }),
      ),
    );
    expect(blocked.code).toBe("sudo_unavailable");
    expect(blocked.details).toEqual({
      reason: "executor_version_not_allowed",
      version: "2.0.0",
      execdVersionAllowed: "^2.1.0",
    });

    // 2.1.0 satisfies ^2.1.0; a major jump does not.
    expect(() =>
      evaluateSudoGate(
        gateState({
          posture: {
            ...LINUX_POSTURE,
            execdVersionAllowed: "^2.1.0",
            executor: { ...LINUX_POSTURE.executor, version: "2.1.0" },
          },
        }),
      ),
    ).not.toThrow();
    const major = thrownError(() =>
      evaluateSudoGate(
        gateState({
          posture: {
            ...LINUX_POSTURE,
            execdVersionAllowed: "^2.1.0",
            executor: { ...LINUX_POSTURE.executor, version: "3.0.0" },
          },
        }),
      ),
    );
    expect(major.details?.reason).toBe("executor_version_not_allowed");
  });

  test("a disabled gate is sudo_disabled", () => {
    const error = thrownError(() => evaluateSudoGate(gateState({ enabled: false })));
    expect(error.code).toBe("sudo_disabled");
    expect(error.details).toEqual({ reason: "disabled" });
  });

  test("an open gate is allow-all: any command passes without a scope check", () => {
    expect(() => evaluateSudoGate(gateState())).not.toThrow();
    expect(() => evaluateSudoGate(gateState({ enabled: true }))).not.toThrow();
  });
});

describe("handleSudoRequest", () => {
  test("auto-approves: the grant verifies, the row persists, the admin hears, expiry arms", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const result = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      "sess-1",
      requestParams({ args: ["hi"] }),
      null,
    );
    expect(result.status).toBe("approved");
    if (result.status !== "approved") throw new Error("expected an approved result");

    // The grant verifies against the signer and carries the request identity.
    const payload = harness.signer.verifyGrant(result.grant);
    expect(payload).not.toBeNull();
    if (payload === null) throw new Error("the grant must verify against the signer");
    expect(payload.requestId).toBe(result.requestId);
    expect(payload.exclaveId).toBe(EXCLAVE_ID);
    expect(payload.hostId).toBe("host-1234");
    expect(payload.callerUid).toBe(1000);
    expect(payload.execPath).toBe("/bin/echo");
    expect(payload.binarySha256).toBe("ab".repeat(32));
    expect(payload.argv).toEqual(["hi"]);
    expect(payload.cwd).toBe("/home/operator");
    expect(payload.runAsUid).toBe(0);
    expect(payload.runAsGid).toBe(0);
    expect(payload.timeoutMs).toBe(60_000);
    expect(payload.maxOutputBytes).toBe(1_048_576);
    expect(payload.exp - payload.iat).toBe(60);
    expect(payload.jti).toBeTruthy();
    expect(payload.kid).toBe(harness.signer.active.kid);

    // The persisted row is the audit half of the same mint.
    const row = mustGetRow(db, EXCLAVE_ID, result.requestId);
    expect(row).toMatchObject({
      status: "approved",
      decision_actor: "auto",
      session_id: "sess-1",
      idempotency_key: null,
      jti: payload.jti,
      grant_payload_b64: result.grant.payloadB64,
      grant_sig_b64: result.grant.sigB64,
      timeout_ms: 60_000,
      reported_at: null,
      expires_at: null,
    });
    expect(row.grant_expires_at).toBe(result.grantExpiresAt);
    expect(row.grant_expires_at).toBe(new Date(payload.exp * 1000).toISOString());

    // One `sudo.resolved` admin event with the minimal nudge payload (F63)...
    expect(harness.broadcasts).toHaveLength(1);
    const event = harness.broadcasts[0];
    if (event === undefined) throw new Error("expected one broadcast");
    expect(event).toEqual({ type: "sudo.resolved", id: result.requestId, status: "approved" });

    // ...and the expiry coordinator is re-armed for the new deadline.
    expect(harness.armedCount()).toBe(1);
  });

  test("a revoked exclave cannot mint a grant, however healthy its gate row is", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    setRevokedAt(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const error = await rejectedError(
      handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), null),
    );
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details).toEqual({ reason: "revoked", exclaveId: EXCLAVE_ID });

    // Nothing was minted, persisted or announced.
    expect(harness.broadcasts).toHaveLength(0);
    expect(harness.armedCount()).toBe(0);
  });

  test("an executor that does not pin the active signing kid gets kid_not_pinned, not a masked mint (F47)", async () => {
    const db = openDatabase(":memory:");
    // A posture pinning only a stale kid: the gate's elevate check passes
    // (some kid is pinned), but the mint must refuse.
    insertExclave(db, EXCLAVE_ID, {
      posture: {
        ...LINUX_POSTURE,
        executor: { ...LINUX_POSTURE.executor, pinnedGrantKids: ["stale-kid-0000000"] },
      },
    });
    const harness = makeHarness(db);

    const error = await rejectedError(
      handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), null),
    );
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details).toEqual({ reason: "kid_not_pinned" });

    // Nothing was minted, persisted or announced.
    expect(db.query("SELECT COUNT(*) AS n FROM sudo_requests").get() as { n: number }).toEqual({
      n: 0,
    });
    expect(harness.broadcasts).toHaveLength(0);
    expect(harness.armedCount()).toBe(0);
  });

  test("honours a client requestId and stores the explicit idempotency key", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const result = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams({ requestId: "sr_custom" }),
      "idem-1",
    );
    expect(result.requestId).toBe("sr_custom");
    expect(mustGetRow(db, EXCLAVE_ID, "sr_custom").idempotency_key).toBe("idem-1");

    // The same explicit id again is a conflict, not a silent re-mint.
    const conflict = await rejectedError(
      handleSudoRequest(
        harness.deps,
        EXCLAVE_ID,
        null,
        requestParams({ requestId: "sr_custom" }),
        null,
      ),
    );
    expect(conflict.code).toBe("bad_request");
    // Neutral conflict (F48): the machine reason is there, the id is not echoed.
    expect(conflict.details).toEqual({ reason: "request_id_conflict" });
    expect(conflict.message).not.toContain("sr_custom");
    expect(harness.broadcasts).toHaveLength(1);
  });

  test("a client requestId owned by another exclave is a conflict, not a server error", async () => {
    // `sudo_requests.id` is the global PK: the scoped pre-check would miss
    // the foreign row and let the insert collide into a raw SQLiteError.
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    insertExclave(db, "ex_2");
    const harness = makeHarness(db);

    await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams({ requestId: "sr_shared" }),
      null,
    );

    const conflict = await rejectedError(
      handleSudoRequest(
        harness.deps,
        "ex_2",
        null,
        requestParams({ requestId: "sr_shared" }),
        null,
      ),
    );
    expect(conflict.code).toBe("bad_request");
    // The cross-tenant oracle is closed (F48): the foreign exclave probing
    // "sr_shared" gets the same neutral conflict, no id echo.
    expect(conflict.details).toEqual({ reason: "request_id_conflict" });
    expect(conflict.message).not.toContain("sr_shared");
    // ex_2 minted nothing: one row, one broadcast, one arm.
    expect(getSudoRequestForExclave(db, "ex_2", "sr_shared")).toBeUndefined();
    expect(harness.broadcasts).toHaveLength(1);
    expect(harness.armedCount()).toBe(1);
  });

  test("a generated id that collides globally re-allocates instead of leaking the raw error", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    insertExclave(db, "ex_2");
    const harness = makeHarness(db);

    // ex_1 takes the id the generated candidate would pick first.
    await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams({ requestId: "sr_taken" }),
      null,
    );

    // Drive the generator (F42: no pre-SELECT, so the PK violation at the
    // insert is the collision signal): attempt 0 picks the taken id and
    // spends a jti on the failed insert, attempt 1 picks the fresh id.
    const realUUID = crypto.randomUUID.bind(crypto);
    const sequence = ["taken", "jti-spent", "fresh", "jti-a"];
    let index = 0;
    crypto.randomUUID = () => {
      const next = sequence[index];
      index += 1;
      return (next ?? realUUID()) as ReturnType<typeof realUUID>;
    };
    try {
      const result = await handleSudoRequest(harness.deps, "ex_2", null, requestParams(), null);
      if (result.status !== "approved") throw new Error("expected an approved result");
      expect(result.requestId).toBe("sr_fresh");
      expect(mustGetRow(db, "ex_2", "sr_fresh").exclave_id).toBe("ex_2");
      expect(mustGetRow(db, "ex_2", "sr_fresh").jti).toBe("jti-a");
      expect(mustGetRow(db, EXCLAVE_ID, "sr_taken").exclave_id).toBe(EXCLAVE_ID);
    } finally {
      crypto.randomUUID = realUUID;
    }

    // Both exclaves minted: two rows, two broadcasts, two arms.
    expect(harness.broadcasts).toHaveLength(2);
    expect(harness.armedCount()).toBe(2);
  });

  test("two exclaves mint generated ids without colliding", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    insertExclave(db, "ex_2");
    const harness = makeHarness(db);

    const first = await handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), null);
    const second = await handleSudoRequest(harness.deps, "ex_2", null, requestParams(), null);
    if (first.status !== "approved") throw new Error("expected an approved result");
    if (second.status !== "approved") throw new Error("expected an approved result");

    expect(first.requestId).toMatch(/^sr_/u);
    expect(second.requestId).toMatch(/^sr_/u);
    expect(second.requestId).not.toBe(first.requestId);
    expect(mustGetRow(db, EXCLAVE_ID, first.requestId).exclave_id).toBe(EXCLAVE_ID);
    expect(mustGetRow(db, "ex_2", second.requestId).exclave_id).toBe("ex_2");
  });

  test("an unknown exclave is not_found; the gate runs before anything else", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const missing = await rejectedError(
      handleSudoRequest(harness.deps, "ex_missing", null, requestParams(), null),
    );
    expect(missing.code).toBe("not_found");

    // A disabled exclave answers sudo_disabled even for a valid command.
    insertExclave(db, "ex_off", { sudoEnabled: 0 });
    const disabled = await rejectedError(
      handleSudoRequest(harness.deps, "ex_off", null, requestParams(), null),
    );
    expect(disabled.code).toBe("sudo_disabled");
    expect(harness.broadcasts).toHaveLength(0);
    expect(harness.armedCount()).toBe(0);
  });

  test("a client timeoutMs rides into the grant; junk falls back to the default", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const result = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams({ timeoutMs: 5_000 }),
      null,
    );
    if (result.status !== "approved") throw new Error("expected an approved result");
    expect(result.timeoutMs).toBe(5_000);
    expect(harness.signer.verifyGrant(result.grant)?.timeoutMs).toBe(5_000);

    // Below the wire minimum: clamped, never rejected.
    const clamped = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams({ timeoutMs: 10 }),
      null,
    );
    if (clamped.status !== "approved") throw new Error("expected an approved result");
    expect(clamped.timeoutMs).toBe(1_000);
  });
});

describe("handleSudoRequest posture identity", () => {
  test("a hostId the posture does not attest is posture_mismatch and mints nothing", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const error = await rejectedError(
      handleSudoRequest(
        harness.deps,
        EXCLAVE_ID,
        null,
        requestParams({ hostId: "host-9999" }),
        null,
      ),
    );
    // `sudo_unavailable` is the 409 code; the machine reason names the field.
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details).toEqual({ reason: "posture_mismatch", field: "hostId" });
    // No value is echoed in the message (the request's own ids stay in audit).
    expect(error.message).not.toContain("host-9999");

    expect(requestCount(db)).toBe(0);
    expect(harness.broadcasts).toHaveLength(0);
    expect(harness.armedCount()).toBe(0);
  });

  test("a callerUid the executor did not see is posture_mismatch", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const error = await rejectedError(
      handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams({ callerUid: 1001 }), null),
    );
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details).toEqual({ reason: "posture_mismatch", field: "callerUid" });
    expect(requestCount(db)).toBe(0);
  });

  test("an agentUid that disagrees with the caller uid is posture_mismatch", async () => {
    const db = openDatabase(":memory:");
    // The executor attested hostId + callerUid 1000; the agent claims to run
    // as 2000, so the two local views of the caller disagree.
    insertExclave(db, EXCLAVE_ID, { posture: { ...LINUX_POSTURE, agentUid: 2000 } });
    const harness = makeHarness(db);

    const error = await rejectedError(
      handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), null),
    );
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details).toEqual({ reason: "posture_mismatch", field: "agentUid" });
    expect(requestCount(db)).toBe(0);
  });

  test("a null agentUid fails closed: an uncheckable identity is not a matching one", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { posture: { ...LINUX_POSTURE, agentUid: null } });
    const harness = makeHarness(db);

    const error = await rejectedError(
      handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), null),
    );
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details).toEqual({ reason: "posture_mismatch", field: "agentUid" });
    expect(requestCount(db)).toBe(0);
  });

  test("a missing posture is still the gate's no_posture, before the identity check", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { posture: null });
    const harness = makeHarness(db);

    const error = await rejectedError(
      handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), null),
    );
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details).toEqual({ reason: "no_posture" });
    expect(requestCount(db)).toBe(0);
  });

  test("an exact match mints, and the replay of that request still answers", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const first = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams(),
      "idem-1",
    );
    if (first.status !== "approved") throw new Error("expected an approved result");
    // The signed claim is exactly the attested identity.
    const payload = harness.signer.verifyGrant(first.grant);
    expect(payload?.hostId).toBe("host-1234");
    expect(payload?.callerUid).toBe(1000);
    expect(requestCount(db)).toBe(1);

    const replay = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams(),
      "idem-1",
    );
    if (replay.status !== "approved") throw new Error("expected an approved result");
    expect(replay.grant).toEqual(first.grant);
    expect(requestCount(db)).toBe(1);
  });

  test("a replay under a now-mismatched posture is refused, not served from the row", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const first = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams(),
      "idem-1",
    );
    if (first.status !== "approved") throw new Error("expected an approved result");

    // The host re-attested on another machine (or the agent inflated its
    // claim): the stored posture no longer confirms this request.
    setStoredPosture(db, EXCLAVE_ID, {
      ...LINUX_POSTURE,
      executor: { ...LINUX_POSTURE.executor, hostId: "host-9999" },
    });

    const error = await rejectedError(
      handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), "idem-1"),
    );
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details).toEqual({ reason: "posture_mismatch", field: "hostId" });

    // The check runs before the replay: nothing new was signed or persisted.
    expect(requestCount(db)).toBe(1);
    expect(harness.broadcasts).toHaveLength(1);
    expect(harness.armedCount()).toBe(1);
  });
});

describe("handleSudoRequest idempotency", () => {
  test("the same key replays the same grant — never a new jti", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const first = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams({ args: ["a"] }),
      "idem-1",
    );
    if (first.status !== "approved") throw new Error("expected an approved result");
    const firstJti = harness.signer.verifyGrant(first.grant)?.jti;

    const replay = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams({ args: ["a"] }),
      "idem-1",
    );
    if (replay.status !== "approved") throw new Error("expected an approved result");
    expect(replay.requestId).toBe(first.requestId);
    expect(replay.grant).toEqual(first.grant);
    expect(harness.signer.verifyGrant(replay.grant)?.jti).toBe(firstJti);

    // No second row, no second event, no re-arm.
    expect(harness.broadcasts).toHaveLength(1);
    expect(harness.armedCount()).toBe(1);
  });

  test("params.requestId doubles as the idempotency key", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const first = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams({ requestId: "sr_replay" }),
      null,
    );
    if (first.status !== "approved") throw new Error("expected an approved result");
    const firstJti = harness.signer.verifyGrant(first.grant)?.jti;

    const replay = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams({ requestId: "sr_replay" }),
      null,
    );
    if (replay.status !== "approved") throw new Error("expected an approved result");
    expect(replay.requestId).toBe("sr_replay");
    expect(replay.grant).toEqual(first.grant);
    expect(harness.signer.verifyGrant(replay.grant)?.jti).toBe(firstJti);
    expect(harness.broadcasts).toHaveLength(1);
  });

  test("different args under the same key are an idempotency mismatch", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams({ args: ["a"] }),
      "idem-1",
    );
    const mismatch = await rejectedError(
      handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams({ args: ["b"] }), "idem-1"),
    );
    expect(mismatch.code).toBe("bad_request");
    expect(mismatch.details).toMatchObject({ reason: "idempotency_mismatch" });
  });

  test("a different timeoutMs under the same key is a mismatch, not a silent replay (F49)", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const first = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams({ timeoutMs: 5_000 }),
      "idem-timeout",
    );
    if (first.status !== "approved") throw new Error("expected an approved result");
    expect(first.timeoutMs).toBe(5_000);

    // The same key with another timeout must not ride the old grant back.
    const mismatch = await rejectedError(
      handleSudoRequest(
        harness.deps,
        EXCLAVE_ID,
        null,
        requestParams({ timeoutMs: 30_000 }),
        "idem-timeout",
      ),
    );
    expect(mismatch.code).toBe("bad_request");
    expect(mismatch.details).toMatchObject({ reason: "idempotency_mismatch" });

    // The same timeout replays the very same grant.
    const replay = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams({ timeoutMs: 5_000 }),
      "idem-timeout",
    );
    if (replay.status !== "approved") throw new Error("expected an approved result");
    expect(replay.grant).toEqual(first.grant);
    expect(replay.timeoutMs).toBe(5_000);
  });

  test("an expired or spent grant on a replay is sudo_expired, not a re-mint", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const first = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams(),
      "idem-1",
    );
    if (first.status !== "approved") throw new Error("expected an approved result");

    db.query("UPDATE sudo_requests SET grant_expires_at = ? WHERE id = ?").run(
      "2026-01-01T00:00:00.000Z",
      first.requestId,
    );
    const expired = await rejectedError(
      handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), "idem-1"),
    );
    expect(expired.code).toBe("sudo_expired");
    expect(expired.details).toMatchObject({ reason: "grant_expired", requestId: first.requestId });

    // A reported grant is spent too: the replay still answers sudo_expired.
    const db2 = openDatabase(":memory:");
    insertExclave(db2, EXCLAVE_ID);
    const harness2 = makeHarness(db2);
    const second = await handleSudoRequest(
      harness2.deps,
      EXCLAVE_ID,
      null,
      requestParams(),
      "idem-2",
    );
    if (second.status !== "approved") throw new Error("expected an approved result");
    handleSudoReport(harness2.deps, EXCLAVE_ID, {
      requestId: second.requestId,
      exitCode: 0,
      durationMs: 10,
      stdoutBytes: 1,
      stderrBytes: 0,
      truncated: false,
      outputSha256: null,
    });
    const reported = await rejectedError(
      handleSudoRequest(harness2.deps, EXCLAVE_ID, null, requestParams(), "idem-2"),
    );
    expect(reported.code).toBe("sudo_expired");
  });
});

describe("handleSudoStatus", () => {
  test("serves the grant before report, drops it after, and lazily scrubs on expiry", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const result = await handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), null);
    if (result.status !== "approved") throw new Error("expected an approved result");

    // Before the report: the very same envelope, unreported.
    const before = handleSudoStatus(harness.deps, EXCLAVE_ID, result.requestId);
    expect(before).toEqual({
      requestId: result.requestId,
      status: "approved",
      grant: result.grant,
      timeoutMs: result.timeoutMs,
      grantExpiresAt: result.grantExpiresAt,
      expiresAt: null,
      reported: false,
    });

    // After the report: `reported: true`, the grant is gone (blob wiped).
    handleSudoReport(harness.deps, EXCLAVE_ID, {
      requestId: result.requestId,
      exitCode: 0,
      durationMs: 42,
      stdoutBytes: 3,
      stderrBytes: 0,
      truncated: false,
      outputSha256: "cd".repeat(32),
    });
    const after = handleSudoStatus(harness.deps, EXCLAVE_ID, result.requestId);
    expect(after.reported).toBe(true);
    expect(after.grant).toBeNull();
    expect(after.status).toBe("approved");
    expect(mustGetRow(db, EXCLAVE_ID, result.requestId).grant_payload_b64).toBeNull();

    // After the grant expiry: a fresh request, then move its deadline into the
    // past — status wipes the blob lazily and answers grant: null.
    const second = await handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), null);
    if (second.status !== "approved") throw new Error("expected an approved result");
    db.query("UPDATE sudo_requests SET grant_expires_at = ? WHERE id = ?").run(
      "2026-01-01T00:00:00.000Z",
      second.requestId,
    );
    const expired = handleSudoStatus(harness.deps, EXCLAVE_ID, second.requestId);
    expect(expired.grant).toBeNull();
    expect(expired.reported).toBe(false);
    expect(mustGetRow(db, EXCLAVE_ID, second.requestId).grant_payload_b64).toBeNull();

    // Unknown request and foreign exclave are not_found.
    const missing = thrownError(() => handleSudoStatus(harness.deps, EXCLAVE_ID, "sr_missing"));
    expect(missing.code).toBe("not_found");
    insertExclave(db, "ex_2");
    const foreign = thrownError(() => handleSudoStatus(harness.deps, "ex_2", result.requestId));
    expect(foreign.code).toBe("not_found");
  });

  test("the lazy scrub touches only the caller's exclave rows (F50)", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    insertExclave(db, "ex_2");
    const harness = makeHarness(db);

    // Both exclaves hold a grant whose deadline is already past.
    const mine = await handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), null);
    const theirs = await handleSudoRequest(harness.deps, "ex_2", null, requestParams(), null);
    if (mine.status !== "approved" || theirs.status !== "approved") {
      throw new Error("expected approved results");
    }
    db.query(
      "UPDATE sudo_requests SET grant_expires_at = ? WHERE grant_expires_at IS NOT NULL",
    ).run("2026-01-01T00:00:00.000Z");

    // ex_1's status read scrubs its own expired row...
    const status = handleSudoStatus(harness.deps, EXCLAVE_ID, mine.requestId);
    expect(status.grant).toBeNull();
    expect(mustGetRow(db, EXCLAVE_ID, mine.requestId).grant_payload_b64).toBeNull();
    // ...and leaves ex_2's expired blob alone.
    expect(mustGetRow(db, "ex_2", theirs.requestId).grant_payload_b64).not.toBeNull();
  });
});

describe("handleSudoReport", () => {
  test("stamps the audit, wipes the grant, and enforces jti + single-shot", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const result = await handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), null);
    if (result.status !== "approved") throw new Error("expected an approved result");
    const row = mustGetRow(db, EXCLAVE_ID, result.requestId);
    expect(row.jti).toBeTruthy();

    const report = {
      requestId: result.requestId,
      exitCode: 0,
      signal: null,
      durationMs: 42,
      stdoutBytes: 3,
      stderrBytes: 0,
      truncated: false,
      outputSha256: "cd".repeat(32),
    };

    // A stale jti matches nothing: the row keeps its audit-less state.
    const mismatch = thrownError(() =>
      handleSudoReport(harness.deps, EXCLAVE_ID, { ...report, jti: "wrong" }),
    );
    expect(mismatch.code).toBe("bad_request");
    expect(mismatch.details).toMatchObject({ reason: "jti_mismatch" });
    expect(mustGetRow(db, EXCLAVE_ID, result.requestId).reported_at).toBeNull();
    expect(mustGetRow(db, EXCLAVE_ID, result.requestId).grant_payload_b64).not.toBeNull();

    // The matching jti (or none at all) records the audit and wipes the blob.
    handleSudoReport(harness.deps, EXCLAVE_ID, { ...report, jti: row.jti ?? undefined });
    const reported = mustGetRow(db, EXCLAVE_ID, result.requestId);
    expect(reported.reported_at).not.toBeNull();
    expect(reported.exit_code).toBe(0);
    expect(reported.duration_ms).toBe(42);
    expect(reported.stdout_bytes).toBe(3);
    expect(reported.truncated).toBe(0);
    expect(reported.output_sha256).toBe("cd".repeat(32));
    expect(reported.grant_payload_b64).toBeNull();
    expect(reported.grant_sig_b64).toBeNull();
    // The spent grant stays as audit: its id and expiry survive the wipe.
    expect(reported.jti).toBe(row.jti);
    expect(reported.grant_expires_at).not.toBeNull();

    // A second report is refused.
    const again = thrownError(() => handleSudoReport(harness.deps, EXCLAVE_ID, report));
    expect(again.code).toBe("bad_request");
    expect(again.details).toMatchObject({ reason: "already_reported" });

    // Unknown request and foreign exclave are not_found.
    const missing = thrownError(() =>
      handleSudoReport(harness.deps, EXCLAVE_ID, { ...report, requestId: "sr_missing" }),
    );
    expect(missing.code).toBe("not_found");
    insertExclave(db, "ex_2");
    const foreign = thrownError(() => handleSudoReport(harness.deps, "ex_2", report));
    expect(foreign.code).toBe("not_found");
  });

  test("a report on a pending or revoked row is not_approved; the stamp stays one-shot", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const report = {
      requestId: "sr_pending",
      exitCode: 0,
      signal: null,
      durationMs: 1,
      stdoutBytes: 0,
      stderrBytes: 0,
      truncated: false,
      outputSha256: null,
    };

    // A pending row has no approved grant to report on.
    insertPendingRequest(db, EXCLAVE_ID, "sr_pending");
    const pending = thrownError(() => handleSudoReport(harness.deps, EXCLAVE_ID, report));
    expect(pending.code).toBe("bad_request");
    expect(pending.details).toMatchObject({ reason: "not_approved" });
    expect(mustGetRow(db, EXCLAVE_ID, "sr_pending").reported_at).toBeNull();

    // A revoked row (the gate closed mid-flight) refuses the audit too.
    db.query("UPDATE sudo_requests SET status = 'revoked' WHERE id = ?").run("sr_pending");
    const revoked = thrownError(() => handleSudoReport(harness.deps, EXCLAVE_ID, report));
    expect(revoked.code).toBe("bad_request");
    expect(revoked.details).toMatchObject({ reason: "not_approved" });

    // An approved row reports once; the second report is already_reported
    // (the pre-check here, the `reported_at IS NULL` stamp in the repository).
    const approved = await handleSudoRequest(
      harness.deps,
      EXCLAVE_ID,
      null,
      requestParams({ reason: "reportable" }),
      null,
    );
    if (approved.status !== "approved") throw new Error("expected an approved result");
    const okReport = { ...report, requestId: approved.requestId };
    handleSudoReport(harness.deps, EXCLAVE_ID, okReport);
    const again = thrownError(() => handleSudoReport(harness.deps, EXCLAVE_ID, okReport));
    expect(again.code).toBe("bad_request");
    expect(again.details).toMatchObject({ reason: "already_reported" });
  });
});

describe("isExclaveSudoReady", () => {
  test("true only for an enabled exclave with an elevating posture", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, "ex_ready");
    insertExclave(db, "ex_disabled", { sudoEnabled: 0 });
    insertExclave(db, "ex_no_posture", { posture: null });
    insertExclave(db, "ex_darwin", { posture: DARWIN_POSTURE });
    insertExclave(db, "ex_no_executor", {
      posture: { ...LINUX_POSTURE, executor: { ...LINUX_POSTURE.executor, available: false } },
    });
    const harness = makeHarness(db);

    expect(isExclaveSudoReady(harness.deps, "ex_ready")).toBe(true);
    expect(isExclaveSudoReady(harness.deps, "ex_disabled")).toBe(false);
    expect(isExclaveSudoReady(harness.deps, "ex_no_posture")).toBe(false);
    expect(isExclaveSudoReady(harness.deps, "ex_darwin")).toBe(false);
    expect(isExclaveSudoReady(harness.deps, "ex_no_executor")).toBe(false);
    expect(isExclaveSudoReady(harness.deps, "ex_missing")).toBe(false);
  });

  test("a revoked exclave is never ready, however healthy its gate row is", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, "ex_revoked");
    setRevokedAt(db, "ex_revoked");
    const harness = makeHarness(db);

    // The gate row still reads enabled with an elevating posture; only the
    // revocation stamp takes it out of the ready population.
    expect(getExclaveSudoRow(db, "ex_revoked")?.revoked_at).not.toBeNull();
    expect(isExclaveSudoReady(harness.deps, "ex_revoked")).toBe(false);
  });
});

describe("isExclaveSudoEnabled", () => {
  test("true for an enabled, unrevoked row — even without any posture (the bootstrap mint)", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, "ex_enabled");
    insertExclave(db, "ex_bootstrapping", { posture: null });
    insertExclave(db, "ex_disabled", { sudoEnabled: 0 });
    insertExclave(db, "ex_revoked");
    setRevokedAt(db, "ex_revoked");
    const harness = makeHarness(db);

    expect(isExclaveSudoEnabled(harness.deps, "ex_enabled")).toBe(true);
    // The installer must be able to mint BEFORE execd is installed.
    expect(isExclaveSudoEnabled(harness.deps, "ex_bootstrapping")).toBe(true);
    expect(isExclaveSudoEnabled(harness.deps, "ex_disabled")).toBe(false);
    expect(isExclaveSudoEnabled(harness.deps, "ex_revoked")).toBe(false);
    expect(isExclaveSudoEnabled(harness.deps, "ex_missing")).toBe(false);
  });
});

describe("handleSudoExecdDownloadToken", () => {
  /** A stub distribution: records the mint calls, answers a fixed payload. */
  function stubDist(
    overrides: { mintError?: Error; payload?: Partial<ExecdDownloadTokenResponse> } = {},
  ): { dist: ExecdDistribution; calls: Array<{ target: string; exclaveId: string | null }> } {
    const calls: Array<{ target: string; exclaveId: string | null }> = [];
    const dist = {
      async mintDownloadToken(target: string, opts: { exclaveId?: string | null } = {}) {
        calls.push({ target, exclaveId: opts.exclaveId ?? null });
        if (overrides.mintError !== undefined) throw overrides.mintError;
        return {
          token: "exd_stub",
          target: "bun-linux-x64",
          version: "2.0.0",
          sha256: "a".repeat(64),
          url: "/api/execd/download",
          expiresAt: "2026-01-01T00:10:00.000Z",
          ...overrides.payload,
        };
      },
    } as unknown as ExecdDistribution;
    return { dist, calls };
  }

  /** Captures console.warn lines across an awaited call. */
  async function captureWarnsAsync<T>(
    fn: () => Promise<T>,
  ): Promise<{ result: T; lines: string[] }> {
    const original = console.warn;
    const lines: string[] = [];
    console.warn = (...args: unknown[]) => {
      lines.push(args.map(String).join(" "));
    };
    try {
      return { result: await fn(), lines };
    } finally {
      console.warn = original;
    }
  }

  test("mints for an active, sudo-enabled exclave, bound to its own target", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { posture: null });
    const harness = makeHarness(db);
    const { dist, calls } = stubDist();
    const deps: SudoServiceDeps = { ...harness.deps, execdDist: dist };

    // Absent target defaults to the exclave's own build target.
    const result = await handleSudoExecdDownloadToken(deps, EXCLAVE_ID, {});
    expect(result.token).toBe("exd_stub");
    expect(result.target).toBe("bun-linux-x64");
    expect(result.url).toBe("/api/execd/download");
    expect(result.url).not.toContain("token=");
    expect(calls).toEqual([{ target: "bun-linux-x64", exclaveId: EXCLAVE_ID }]);

    // An explicit matching target is accepted too.
    await handleSudoExecdDownloadToken(deps, EXCLAVE_ID, { target: "bun-linux-x64" });
    expect(calls).toHaveLength(2);
  });

  test("refuses an unknown exclave, a revoked one and a disabled gate", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, "ex_revoked");
    setRevokedAt(db, "ex_revoked");
    insertExclave(db, "ex_disabled", { sudoEnabled: 0 });
    const harness = makeHarness(db);
    const { dist, calls } = stubDist();
    const deps: SudoServiceDeps = { ...harness.deps, execdDist: dist };

    const missing = await rejectedError(handleSudoExecdDownloadToken(deps, "ex_missing", {}));
    expect(missing.code).toBe("not_found");

    const revoked = await rejectedError(handleSudoExecdDownloadToken(deps, "ex_revoked", {}));
    expect(revoked.code).toBe("sudo_unavailable");
    expect(revoked.details?.reason).toBe("revoked");

    const disabled = await rejectedError(handleSudoExecdDownloadToken(deps, "ex_disabled", {}));
    expect(disabled.code).toBe("sudo_disabled");
    expect(disabled.details?.reason).toBe("disabled");

    // No refusal ever reached the distribution.
    expect(calls).toHaveLength(0);
  });

  test("refuses a foreign target (target_mismatch) and a non-execd target (unsupported_target)", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    insertExclave(db, "ex_darwin", { target: "bun-darwin-arm64" });
    const harness = makeHarness(db);
    const { dist, calls } = stubDist();
    const deps: SudoServiceDeps = { ...harness.deps, execdDist: dist };

    const mismatch = await rejectedError(
      handleSudoExecdDownloadToken(deps, EXCLAVE_ID, { target: "bun-linux-arm64" }),
    );
    expect(mismatch.code).toBe("bad_request");
    expect(mismatch.details?.reason).toBe("target_mismatch");

    const unsupported = await rejectedError(handleSudoExecdDownloadToken(deps, "ex_darwin", {}));
    expect(unsupported.code).toBe("sudo_unavailable");
    expect(unsupported.details?.reason).toBe("unsupported_target");

    expect(calls).toHaveLength(0);
  });

  test("maps a distribution failure to sudo_unavailable/download_unavailable", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);
    const { dist } = stubDist({ mintError: new HttpError(502, "GitHub unreachable") });
    const deps: SudoServiceDeps = { ...harness.deps, execdDist: dist };

    const error = await rejectedError(handleSudoExecdDownloadToken(deps, EXCLAVE_ID, {}));
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details?.reason).toBe("download_unavailable");
  });

  test("answers server_error when the distribution is not wired", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const error = await rejectedError(handleSudoExecdDownloadToken(harness.deps, EXCLAVE_ID, {}));
    expect(error.code).toBe("server_error");
    expect(error.details?.reason).toBe("execd_dist_missing");
  });

  test("the audit line never carries the token", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);
    const { dist } = stubDist({ payload: { token: "exd_secrettokenvalue" } });
    const deps: SudoServiceDeps = { ...harness.deps, execdDist: dist };

    const { lines } = await captureWarnsAsync(() =>
      handleSudoExecdDownloadToken(deps, EXCLAVE_ID, {}),
    );
    const minted = lines.filter((line) => line.startsWith("[sudo] execd download token minted "));
    expect(minted).toHaveLength(1);
    expect(minted[0]).not.toContain("exd_secrettokenvalue");
    expect(
      JSON.parse(minted[0]?.replace("[sudo] execd download token minted ", "") ?? "{}"),
    ).toEqual({
      exclaveId: EXCLAVE_ID,
      target: "bun-linux-x64",
      version: "2.0.0",
      expiresAt: "2026-01-01T00:10:00.000Z",
    });
  });
});

describe("updateExclaveSudoPolicy", () => {
  test("an unknown exclave is not_found", () => {
    const db = openDatabase(":memory:");
    const harness = makeHarness(db);
    const error = thrownError(() => updateExclaveSudoPolicy(harness.deps, "ex_missing", {}));
    expect(error.code).toBe("not_found");
    expect(harness.broadcasts).toHaveLength(0);
  });

  test("bootstrap: enabling without an elevating posture OPENS the gate (grants stay fail-closed)", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, "ex_no_posture", { sudoEnabled: 0, posture: null });
    insertExclave(db, "ex_no_executor", {
      sudoEnabled: 0,
      posture: { ...LINUX_POSTURE, executor: { ...LINUX_POSTURE.executor, available: false } },
    });
    const harness = makeHarness(db);

    // The operator may flip the switch before muzzle-execd is installed: the
    // installer mints its download token against exactly this enabled flag.
    for (const id of ["ex_no_posture", "ex_no_executor"]) {
      const record = updateExclaveSudoPolicy(harness.deps, id, { enabled: true });
      expect(record.sudo?.enabled).toBe(true);
      expect(getExclaveSudoRow(db, id)?.sudo_enabled).toBe(1);
    }
    expect(harness.broadcasts).toHaveLength(2);

    // But grants remain fail-closed: no posture means no grant, and the
    // readiness probe stays false until an elevatable posture arrives.
    const error = await rejectedError(
      handleSudoRequest(harness.deps, "ex_no_posture", null, requestParams(), null),
    );
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details?.reason).toBe("no_posture");
    expect(isExclaveSudoReady(harness.deps, "ex_no_posture")).toBe(false);
    expect(isExclaveSudoReady(harness.deps, "ex_no_executor")).toBe(false);
  });

  test("enabling a non-Linux build target is refused as unsupported_target", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, "ex_darwin_target", { sudoEnabled: 0, target: "bun-darwin-arm64" });
    const harness = makeHarness(db);

    const error = thrownError(() =>
      updateExclaveSudoPolicy(harness.deps, "ex_darwin_target", { enabled: true }),
    );
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details).toEqual({
      reason: "unsupported_target",
      exclaveId: "ex_darwin_target",
      target: "bun-darwin-arm64",
    });
    expect(getExclaveSudoRow(db, "ex_darwin_target")?.sudo_enabled).toBe(0);
    expect(harness.broadcasts).toHaveLength(0);
  });

  test("enabling with an attested non-Linux posture is refused as unsupported_target", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, "ex_darwin_posture", { sudoEnabled: 0, posture: DARWIN_POSTURE });
    const harness = makeHarness(db);

    const error = thrownError(() =>
      updateExclaveSudoPolicy(harness.deps, "ex_darwin_posture", { enabled: true }),
    );
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details).toEqual({
      reason: "unsupported_target",
      exclaveId: "ex_darwin_posture",
      os: "darwin",
    });
    expect(getExclaveSudoRow(db, "ex_darwin_posture")?.sudo_enabled).toBe(0);
    expect(harness.broadcasts).toHaveLength(0);
  });

  test("enabling a revoked exclave is refused before the posture check", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, "ex_revoked", { sudoEnabled: 0 });
    setRevokedAt(db, "ex_revoked");
    const harness = makeHarness(db);

    const error = thrownError(() =>
      updateExclaveSudoPolicy(harness.deps, "ex_revoked", { enabled: true }),
    );
    expect(error.code).toBe("sudo_unavailable");
    expect(error.details).toEqual({ reason: "revoked", exclaveId: "ex_revoked" });
    expect(getExclaveSudoRow(db, "ex_revoked")?.sudo_enabled).toBe(0);
    expect(harness.broadcasts).toHaveLength(0);
    expect(harness.events).toHaveLength(0);
  });

  test("enabling with a Linux posture opens the gate and broadcasts exclave.updated", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID, { sudoEnabled: 0 });
    const harness = makeHarness(db);
    const presence: PresenceSource = {
      getPresence: () => ({ connected: true, activeSessions: 2, lastSeenAt: null }),
    };

    const record = updateExclaveSudoPolicy(harness.deps, EXCLAVE_ID, { enabled: true }, presence);

    expect(getExclaveSudoRow(db, EXCLAVE_ID)?.sudo_enabled).toBe(1);
    expect(record.id).toBe(EXCLAVE_ID);
    expect(record.sudo?.enabled).toBe(true);
    // The injected presence source rides into the projected record.
    expect(record.connected).toBe(true);
    expect(record.activeSessions).toBe(2);

    expect(harness.broadcasts).toHaveLength(1);
    const event = harness.broadcasts[0];
    if (event === undefined) throw new Error("expected one broadcast");
    expect(event.type).toBe("exclave.updated");
    if (event.type !== "exclave.updated") throw new Error("expected an exclave.updated event");
    expect(event.exclave.id).toBe(EXCLAVE_ID);
    // No revoke nudge on an open: grants and pendings are untouched. The
    // live session does hear the final gate state through `sudo.state`, so
    // the PATCH takes effect without a reconnect.
    expect(harness.events).toEqual([
      { exclaveId: EXCLAVE_ID, kind: "sudo.state", payload: { enabled: true } },
    ]);
  });

  test("a policy-only patch reshapes the policy without a revoke event", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const record = updateExclaveSudoPolicy(harness.deps, EXCLAVE_ID, {
      policy: "lease",
    });

    expect(record.sudo?.policy).toBe("lease");
    expect(parseSudoGateState(mustGetGateRow(db, EXCLAVE_ID)).policy).toBe("lease");
    // A policy patch carries no revoke nudge — only the `sudo.state` sync of
    // the (unchanged) gate.
    expect(harness.events).toEqual([
      { exclaveId: EXCLAVE_ID, kind: "sudo.state", payload: { enabled: true } },
    ]);
    expect(harness.broadcasts).toHaveLength(1);
    expect(harness.broadcasts[0]?.type).toBe("exclave.updated");
  });
});

describe("updateExclaveSudoPolicy disable", () => {
  test("closing the gate scrubs grants, revokes pendings and pushes sudo.revoke", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const result = await handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), null);
    if (result.status !== "approved") throw new Error("expected an approved result");
    insertPendingRequest(db, EXCLAVE_ID, "sr_pending");
    harness.broadcasts.length = 0;

    const record = updateExclaveSudoPolicy(harness.deps, EXCLAVE_ID, { enabled: false });

    expect(getExclaveSudoRow(db, EXCLAVE_ID)?.sudo_enabled).toBe(0);
    expect(record.sudo?.enabled).toBe(false);
    // The live grant of the approved request is wiped...
    expect(mustGetRow(db, EXCLAVE_ID, result.requestId).grant_payload_b64).toBeNull();
    expect(mustGetRow(db, EXCLAVE_ID, result.requestId).grant_sig_b64).toBeNull();
    // ...and the pending request turned terminal `revoked` by the system.
    const pending = mustGetRow(db, EXCLAVE_ID, "sr_pending");
    expect(pending.status).toBe("revoked");
    expect(pending.decision_actor).toBe("system");
    expect(pending.decided_at).not.toBeNull();

    // The `sudo.revoke` nudge with the policy-disable reason, kill forced —
    // then the final `sudo.state` the live session adopts (no restart).
    expect(harness.events).toEqual([
      {
        exclaveId: EXCLAVE_ID,
        kind: "sudo.revoke",
        payload: { reason: "policy_disabled", killInFlight: true },
      },
      { exclaveId: EXCLAVE_ID, kind: "sudo.state", payload: { enabled: false } },
    ]);
    // ...and the refreshed admin record.
    expect(harness.broadcasts).toHaveLength(1);
    expect(harness.broadcasts[0]?.type).toBe("exclave.updated");
  });
});

describe("revokeExclaveSudo", () => {
  test("the operator revoke closes the gate and forwards killInFlight verbatim", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const result = await handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), null);
    if (result.status !== "approved") throw new Error("expected an approved result");
    insertPendingRequest(db, EXCLAVE_ID, "sr_pending");
    harness.events.length = 0;
    harness.broadcasts.length = 0;

    const revoked = revokeExclaveSudo(harness.deps, EXCLAVE_ID, false);

    expect(getExclaveSudoRow(db, EXCLAVE_ID)?.sudo_enabled).toBe(0);
    expect(revoked.exclave.sudo?.enabled).toBe(false);
    // A live socket received the nudge: the harness event port never answers null.
    expect(revoked.pushed).toBe(true);
    expect(mustGetRow(db, EXCLAVE_ID, result.requestId).grant_payload_b64).toBeNull();
    expect(mustGetRow(db, EXCLAVE_ID, "sr_pending").status).toBe("revoked");

    // The operator chose not to kill the in-flight run: the nudge says so,
    // followed by the final `sudo.state` of the closed gate.
    expect(harness.events).toEqual([
      {
        exclaveId: EXCLAVE_ID,
        kind: "sudo.revoke",
        payload: { reason: "operator_revoked", killInFlight: false },
      },
      { exclaveId: EXCLAVE_ID, kind: "sudo.state", payload: { enabled: false } },
    ]);
    expect(harness.broadcasts).toHaveLength(1);
    expect(harness.broadcasts[0]?.type).toBe("exclave.updated");
  });

  test("killInFlight: true is forwarded too, and an unknown exclave is not_found", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const result = revokeExclaveSudo(harness.deps, EXCLAVE_ID, true);
    expect(result.pushed).toBe(true);
    expect(harness.events[0]?.payload).toEqual({
      reason: "operator_revoked",
      killInFlight: true,
    });

    const missing = thrownError(() => revokeExclaveSudo(harness.deps, "ex_missing", true));
    expect(missing.code).toBe("not_found");
  });

  test("pushed is false when no live socket receives the nudge", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);
    // An offline exclave: the port accepts the push and answers null.
    const silentDeps: SudoServiceDeps = {
      ...harness.deps,
      eventPort: { sendEvent: () => null },
    };

    const result = revokeExclaveSudo(silentDeps, EXCLAVE_ID, true);

    // The gate still closed and the record still refreshed — only the honest
    // delivery flag is false.
    expect(result.pushed).toBe(false);
    expect(result.exclave.sudo?.enabled).toBe(false);
    expect(getExclaveSudoRow(db, EXCLAVE_ID)?.sudo_enabled).toBe(0);
  });
});

describe("onExclaveRevoked", () => {
  test("the 4403 cascade is silent: gate closed, grants wiped, pendings revoked", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const result = await handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), null);
    if (result.status !== "approved") throw new Error("expected an approved result");
    insertPendingRequest(db, EXCLAVE_ID, "sr_pending");
    harness.events.length = 0;
    harness.broadcasts.length = 0;

    onExclaveRevoked(harness.deps, EXCLAVE_ID);

    expect(getExclaveSudoRow(db, EXCLAVE_ID)?.sudo_enabled).toBe(0);
    expect(mustGetRow(db, EXCLAVE_ID, result.requestId).grant_payload_b64).toBeNull();
    expect(mustGetRow(db, EXCLAVE_ID, result.requestId).grant_sig_b64).toBeNull();
    const pending = mustGetRow(db, EXCLAVE_ID, "sr_pending");
    expect(pending.status).toBe("revoked");
    expect(pending.decision_actor).toBe("system");
    // The session is already gone (4403): no revoke nudge, no broadcast, no
    // record. The only push is the best-effort `sudo.state` sync — a real
    // hub answers `null` without a live socket; the harness port always
    // records it.
    expect(harness.events).toEqual([
      { exclaveId: EXCLAVE_ID, kind: "sudo.state", payload: { enabled: false } },
    ]);
    expect(harness.broadcasts).toHaveLength(0);
  });

  test("the cascade is idempotent on an already-revoked exclave and never throws (F52)", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    setRevokedAt(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    // The row is already revoked and the gate already closed: the cascade
    // runs again (a crashed predecessor may have died mid-way) and answers
    // normally instead of throwing into the revoke route.
    onExclaveRevoked(harness.deps, EXCLAVE_ID);
    onExclaveRevoked(harness.deps, EXCLAVE_ID);
    expect(getExclaveSudoRow(db, EXCLAVE_ID)?.sudo_enabled).toBe(0);
    expect(getExclaveSudoRow(db, EXCLAVE_ID)?.revoked_at).not.toBeNull();
  });
});

describe("getSudoRotationStatus", () => {
  const EXPECT_KID = "kid-expected";
  const OTHER_KID = "kid-other";

  /** One exclave with the given liveness and pinned kid, gate enabled. */
  function seedRotationExclave(
    db: Database,
    id: string,
    lastSeenAt: string | null,
    pinnedKids: string[],
  ): void {
    insertExclave(db, id, {
      posture: {
        ...LINUX_POSTURE,
        executor: { ...LINUX_POSTURE.executor, pinnedGrantKids: pinnedKids },
      },
    });
    setLastSeenAt(db, id, lastSeenAt);
  }

  test("fresh + upgraded or stale rotate safely; a fresh unpinned exclave blocks", () => {
    const db = openDatabase(":memory:");
    const now = new Date().toISOString();
    seedRotationExclave(db, "ex_upgraded", now, [EXPECT_KID]);
    seedRotationExclave(db, "ex_stale", "2026-01-01T00:00:00.000Z", [OTHER_KID]);
    seedRotationExclave(db, "ex_never_seen", null, [OTHER_KID]);
    const harness = makeHarness(db);

    const safe = getSudoRotationStatus(harness.deps, EXPECT_KID);
    expect(safe.rotationWindowMs).toBe(86_400_000);
    expect(safe.expectKid).toBe(EXPECT_KID);
    expect(safe.safeToRotate).toBe(true);
    expect(safe.exclaves).toEqual([
      { id: "ex_upgraded", lastSeenAt: now, stale: false, upgraded: true },
      { id: "ex_stale", lastSeenAt: "2026-01-01T00:00:00.000Z", stale: true, upgraded: false },
      { id: "ex_never_seen", lastSeenAt: null, stale: true, upgraded: false },
    ]);

    // A fresh exclave pinned to another kid is neither stale nor upgraded.
    seedRotationExclave(db, "ex_blocking", now, [OTHER_KID]);
    const blocked = getSudoRotationStatus(harness.deps, EXPECT_KID);
    expect(blocked.safeToRotate).toBe(false);
    expect(blocked.exclaves).toContainEqual({
      id: "ex_blocking",
      lastSeenAt: now,
      stale: false,
      upgraded: false,
    });
  });

  test("disabled and revoked exclaves drop off the audit population", () => {
    const db = openDatabase(":memory:");
    const now = new Date().toISOString();
    seedRotationExclave(db, "ex_upgraded", now, [EXPECT_KID]);
    seedRotationExclave(db, "ex_disabled", now, [OTHER_KID]);
    db.query("UPDATE exclaves SET sudo_enabled = 0 WHERE id = 'ex_disabled'").run();
    seedRotationExclave(db, "ex_revoked", now, [OTHER_KID]);
    setRevokedAt(db, "ex_revoked");
    const harness = makeHarness(db);

    const status = getSudoRotationStatus(harness.deps, EXPECT_KID);
    expect(status.exclaves.map((entry) => entry.id)).toEqual(["ex_upgraded"]);
    expect(status.safeToRotate).toBe(true);
  });

  test("an empty population rotates freely; a posture-less exclave is never upgraded", () => {
    const db = openDatabase(":memory:");
    const harness = makeHarness(db);
    expect(getSudoRotationStatus(harness.deps, EXPECT_KID)).toEqual({
      rotationWindowMs: 86_400_000,
      expectKid: EXPECT_KID,
      safeToRotate: true,
      exclaves: [],
    });

    const now = new Date().toISOString();
    seedRotationExclave(db, "ex_no_posture", now, [EXPECT_KID]);
    db.query("UPDATE exclaves SET last_posture_json = NULL WHERE id = 'ex_no_posture'").run();
    const status = getSudoRotationStatus(harness.deps, EXPECT_KID);
    expect(status.exclaves).toEqual([
      { id: "ex_no_posture", lastSeenAt: now, stale: false, upgraded: false },
    ]);
    expect(status.safeToRotate).toBe(false);
  });
});

describe("structured logging (F53)", () => {
  /** Captures console.warn lines for the duration of `fn`. */
  function captureWarns<T>(fn: () => T): { result: T; lines: string[] } {
    const original = console.warn;
    const lines: string[] = [];
    console.warn = (...args: unknown[]) => {
      lines.push(args.map(String).join(" "));
    };
    try {
      return { result: fn(), lines };
    } finally {
      console.warn = original;
    }
  }

  test("a mint logs one structured line with exclaveId, requestId, jti and kid", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const original = console.warn;
    const lines: string[] = [];
    console.warn = (...args: unknown[]) => {
      lines.push(args.map(String).join(" "));
    };
    let result: Awaited<ReturnType<typeof handleSudoRequest>>;
    try {
      result = await handleSudoRequest(harness.deps, EXCLAVE_ID, null, requestParams(), null);
    } finally {
      console.warn = original;
    }
    if (result.status !== "approved") throw new Error("expected an approved result");
    const mint = lines.filter((line) => line.startsWith("[sudo] grant minted "));
    expect(mint).toHaveLength(1);
    expect(JSON.parse(mint[0]?.replace("[sudo] grant minted ", "") ?? "{}")).toEqual({
      exclaveId: EXCLAVE_ID,
      requestId: result.requestId,
      jti: harness.signer.verifyGrant(result.grant)?.jti,
      kid: harness.signer.active.kid,
    });
  });

  test("a gate refusal logs the machine reason", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, "ex_off", { sudoEnabled: 0 });
    const harness = makeHarness(db);

    const { lines } = captureWarns(() => {
      expect(
        handleSudoRequest(harness.deps, "ex_off", null, requestParams(), null),
      ).rejects.toMatchObject({ code: "sudo_disabled" });
    });
    // The async rejection logs inside the handler; await a tick for it.
    await handleSudoRequest(harness.deps, "ex_off", null, requestParams(), null).catch(() => {});
    const refusal = lines.filter((line) => line.startsWith("[sudo] gate refused "));
    expect(refusal.length).toBeGreaterThan(0);
    expect(JSON.parse(refusal[0]?.replace("[sudo] gate refused ", "") ?? "{}")).toMatchObject({
      exclaveId: "ex_off",
      reason: "disabled",
      command: "echo",
    });
  });

  test("a posture mismatch logs the exclaveId, the reason and the conflicting field", async () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);

    const original = console.warn;
    const lines: string[] = [];
    console.warn = (...args: unknown[]) => {
      lines.push(args.map(String).join(" "));
    };
    try {
      await handleSudoRequest(
        harness.deps,
        EXCLAVE_ID,
        null,
        requestParams({ callerUid: 1001 }),
        null,
      ).catch(() => {});
    } finally {
      console.warn = original;
    }
    const refusal = lines.filter((line) => line.startsWith("[sudo] gate refused "));
    expect(refusal).toHaveLength(1);
    expect(JSON.parse(refusal[0]?.replace("[sudo] gate refused ", "") ?? "{}")).toEqual({
      exclaveId: EXCLAVE_ID,
      reason: "posture_mismatch",
      command: "echo",
      field: "callerUid",
    });
  });

  test("a revoke nudge that reaches no live socket logs pushed:false with the reason", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);
    const offlineDeps: SudoServiceDeps = {
      ...harness.deps,
      eventPort: { sendEvent: () => null },
    };

    const { lines } = captureWarns(() => {
      const outcome = revokeExclaveSudo(offlineDeps, EXCLAVE_ID, true);
      expect(outcome.pushed).toBe(false);
    });
    const notPushed = lines.filter((line) => line.startsWith("[sudo] revoke nudge not pushed "));
    expect(notPushed).toHaveLength(1);
    expect(
      JSON.parse(notPushed[0]?.replace("[sudo] revoke nudge not pushed ", "") ?? "{}"),
    ).toEqual({
      exclaveId: EXCLAVE_ID,
      reason: "operator_revoked",
    });
  });

  test("a cascade exception logs the exclaveId instead of throwing", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_ID);
    const harness = makeHarness(db);
    const brokenDb = Object.create(db) as Database;
    brokenDb.transaction = () => {
      throw new Error("disk gone");
    };
    const brokenDeps: SudoServiceDeps = { ...harness.deps, db: brokenDb };

    const { lines } = captureWarns(() => {
      onExclaveRevoked(brokenDeps, EXCLAVE_ID); // must not throw
    });
    const failed = lines.filter((line) => line.startsWith("[sudo] 4403 cascade failed "));
    expect(failed).toHaveLength(1);
    expect(JSON.parse(failed[0]?.replace("[sudo] 4403 cascade failed ", "") ?? "{}")).toEqual({
      exclaveId: EXCLAVE_ID,
      error: "disk gone",
    });
  });
});
