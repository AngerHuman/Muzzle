import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { isSudoRequestRecord } from "@muzzle/protocol";
import { openDatabase } from "../../core/db";
import type { SudoReport } from "./repository";
import {
  createSudoRequest,
  findSudoRequestByIdempotency,
  getExclaveSudoRow,
  getNextSudoDeadlines,
  getSudoRequestForExclave,
  listSudoEnabledExclaveRows,
  listSudoRequestRows,
  pruneSudoRequests,
  reconcileRevokedSudoGates,
  recordSudoReportAndScrubGrant,
  revokePendingForExclave,
  scrubExpiredGrants,
  scrubGrantsForExclave,
  toSudoRequestRecord,
  updateSudoPolicy,
} from "./repository";
import type { NewSudoRequestRow, SudoRequestRow } from "./types";

/**
 * The sudo repository against an in-memory database: the gate columns on
 * `exclaves`, the `sudo_requests` audit lifecycle (mint → idempotency replay
 * → report → scrub → prune) and the row→record projection. Every timestamp is
 * a fixed ISO string — the writes take their clock from the caller, so the
 * transitions are deterministic.
 */

const T0 = "2026-01-01T00:00:00.000Z";
const T1 = "2026-01-02T00:00:00.000Z";
const T2 = "2026-01-03T00:00:00.000Z";
const T3 = "2026-01-04T00:00:00.000Z";
const T4 = "2026-01-05T00:00:00.000Z";
const T5 = "2026-01-06T00:00:00.000Z";

function memoryDb(): Database {
  return openDatabase(":memory:");
}

/** Inserts one minimal exclave with the fail-closed sudo defaults. */
function insertExclave(db: Database, id: string): void {
  db.query(
    `INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).run(id, `exclave-${id}`, `hash-${id}`, "prefix1", "http://localhost:8081", "/app", T0);
}

function newRequestRow(overrides: Partial<NewSudoRequestRow> = {}): NewSudoRequestRow {
  return {
    id: "sr_1",
    exclaveId: "ex_1",
    sessionId: null,
    idempotencyKey: null,
    hostId: "host-1234",
    callerUid: 1000,
    profile: null,
    command: "systemctl",
    execPath: "/usr/bin/systemctl",
    binarySha256: "ab".repeat(32),
    args: [],
    cwd: "/home/operator",
    reason: "restart the service",
    status: "approved",
    decisionActor: "auto",
    decidedAt: T0,
    expiresAt: null,
    timeoutMs: 60_000,
    jti: null,
    grantPayloadB64: null,
    grantSigB64: null,
    grantExpiresAt: null,
    createdAt: T0,
    ...overrides,
  };
}

const REPORT: SudoReport = {
  exitCode: 0,
  signal: null,
  durationMs: 120,
  stdoutBytes: 10,
  stderrBytes: 2,
  truncated: false,
  outputSha256: "cd".repeat(32),
};

/** The row a write just produced; fails the test loudly when it vanished. */
function mustGetRow(db: Database, exclaveId: string, requestId: string): SudoRequestRow {
  const row = getSudoRequestForExclave(db, exclaveId, requestId);
  if (row === undefined) throw new Error(`missing sudo_requests row ${requestId}`);
  return row;
}

describe("exclave sudo gate rows", () => {
  test("getExclaveSudoRow reads the fail-closed defaults; unknown id is undefined", () => {
    const db = memoryDb();
    insertExclave(db, "ex_1");

    expect(getExclaveSudoRow(db, "ex_1")).toEqual({
      id: "ex_1",
      sudo_enabled: 0,
      sudo_policy: "always",
      sudo_allowed_bins: "[]",
      sudo_lease_expires_at: null,
      last_posture_json: null,
      last_posture_at: null,
      last_seen_at: null,
      revoked_at: null,
    });
    expect(getExclaveSudoRow(db, "ex_missing")).toBeUndefined();
  });

  test("updateSudoPolicy moves only the patched columns", () => {
    const db = memoryDb();
    insertExclave(db, "ex_1");

    updateSudoPolicy(db, "ex_1", { policy: "always", allowedBins: ["systemctl", "*"] }, T1);
    expect(getExclaveSudoRow(db, "ex_1")).toMatchObject({
      sudo_policy: "always",
      sudo_allowed_bins: '["systemctl","*"]',
      // Untouched by the patch:
      sudo_enabled: 0,
      sudo_lease_expires_at: null,
    });

    updateSudoPolicy(db, "ex_1", { enabled: true, leaseExpiresAt: "2026-01-07T00:00:00.000Z" }, T2);
    expect(getExclaveSudoRow(db, "ex_1")).toMatchObject({
      sudo_enabled: 1,
      sudo_lease_expires_at: "2026-01-07T00:00:00.000Z",
      // Still untouched:
      sudo_allowed_bins: '["systemctl","*"]',
    });

    // A null lease clears the column; an empty patch and an unknown exclave
    // are no-ops, not errors.
    updateSudoPolicy(db, "ex_1", { leaseExpiresAt: null }, T3);
    expect(getExclaveSudoRow(db, "ex_1")?.sudo_lease_expires_at).toBeNull();
    updateSudoPolicy(db, "ex_1", {}, T4);
    updateSudoPolicy(db, "ex_missing", { enabled: true }, T5);
    expect(getExclaveSudoRow(db, "ex_1")?.sudo_enabled).toBe(1);
  });

  test("listSudoEnabledExclaveRows returns the open, unrevoked gates only", () => {
    const db = memoryDb();
    insertExclave(db, "ex_open");
    insertExclave(db, "ex_closed");
    insertExclave(db, "ex_revoked");
    updateSudoPolicy(db, "ex_open", { enabled: true }, T1);
    updateSudoPolicy(db, "ex_revoked", { enabled: true }, T1);
    db.query("UPDATE exclaves SET revoked_at = ? WHERE id = ?").run(T2, "ex_revoked");

    expect(listSudoEnabledExclaveRows(db).map((row) => row.id)).toEqual(["ex_open"]);
  });
});

describe("sudo_requests audit lifecycle", () => {
  test("createSudoRequest persists the row; getSudoRequestForExclave scopes by exclave", () => {
    const db = memoryDb();
    insertExclave(db, "ex_1");
    insertExclave(db, "ex_2");

    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_1",
        args: ["--no-pager", "status"],
        jti: "jti-1",
        grantPayloadB64: "payload-b64",
        grantSigB64: "sig-b64",
        grantExpiresAt: T1,
      }),
    );

    const row = getSudoRequestForExclave(db, "ex_1", "sr_1");
    expect(row).toMatchObject({
      id: "sr_1",
      exclave_id: "ex_1",
      command: "systemctl",
      exec_path: "/usr/bin/systemctl",
      args_json: '["--no-pager","status"]',
      status: "approved",
      decision_actor: "auto",
      jti: "jti-1",
      grant_payload_b64: "payload-b64",
      grant_sig_b64: "sig-b64",
      grant_expires_at: T1,
      created_at: T0,
    });
    expect(getSudoRequestForExclave(db, "ex_2", "sr_1")).toBeUndefined();
    expect(getSudoRequestForExclave(db, "ex_1", "sr_missing")).toBeUndefined();
  });

  test("findSudoRequestByIdempotency is scoped to the exclave and unique per key", () => {
    const db = memoryDb();
    insertExclave(db, "ex_1");
    insertExclave(db, "ex_2");

    createSudoRequest(
      db,
      newRequestRow({ id: "sr_1", exclaveId: "ex_1", idempotencyKey: "idem-1" }),
    );
    createSudoRequest(
      db,
      newRequestRow({ id: "sr_2", exclaveId: "ex_2", idempotencyKey: "idem-1" }),
    );

    expect(findSudoRequestByIdempotency(db, "ex_1", "idem-1")?.id).toBe("sr_1");
    expect(findSudoRequestByIdempotency(db, "ex_2", "idem-1")?.id).toBe("sr_2");
    expect(findSudoRequestByIdempotency(db, "ex_1", "idem-missing")).toBeUndefined();

    // The partial unique index rejects a second row with the same key.
    expect(() =>
      createSudoRequest(
        db,
        newRequestRow({ id: "sr_3", exclaveId: "ex_1", idempotencyKey: "idem-1" }),
      ),
    ).toThrow(/UNIQUE/i);
  });

  test("listSudoRequestRows pages newest-first with exclave, status and cursor filters", () => {
    const db = memoryDb();
    insertExclave(db, "ex_1");
    insertExclave(db, "ex_2");

    createSudoRequest(db, newRequestRow({ id: "sr_1", createdAt: T1, status: "approved" }));
    createSudoRequest(
      db,
      newRequestRow({ id: "sr_2", exclaveId: "ex_2", createdAt: T2, status: "pending" }),
    );
    createSudoRequest(db, newRequestRow({ id: "sr_3", createdAt: T3, status: "denied" }));

    expect(listSudoRequestRows(db, { limit: 10 }).map((row) => row.id)).toEqual([
      "sr_3",
      "sr_2",
      "sr_1",
    ]);
    // The cursor is the `(created_at, id)` keyset: the boundary row itself
    // drops out, its id breaking ties at a shared timestamp.
    expect(
      listSudoRequestRows(db, { before: { createdAt: T3, id: "sr_3" }, limit: 10 }).map(
        (row) => row.id,
      ),
    ).toEqual(["sr_2", "sr_1"]);
    expect(listSudoRequestRows(db, { status: "pending", limit: 10 }).map((row) => row.id)).toEqual([
      "sr_2",
    ]);
    expect(listSudoRequestRows(db, { exclaveId: "ex_1", limit: 10 }).map((row) => row.id)).toEqual([
      "sr_3",
      "sr_1",
    ]);
    expect(
      listSudoRequestRows(db, { status: "denied", exclaveId: "ex_1", limit: 10 }),
    ).toHaveLength(1);
    expect(listSudoRequestRows(db, { limit: 2 })).toHaveLength(2);
  });

  test("the before cursor tie-breaks on id, so rows sharing a timestamp page without loss", () => {
    const db = memoryDb();
    insertExclave(db, "ex_1");

    // Both rows share one millisecond (ms ISO resolution is coarse enough):
    // only the id breaks the tie between them.
    createSudoRequest(db, newRequestRow({ id: "sr_a", createdAt: T2, status: "approved" }));
    createSudoRequest(db, newRequestRow({ id: "sr_b", createdAt: T2, status: "approved" }));
    createSudoRequest(db, newRequestRow({ id: "sr_z", createdAt: T1, status: "denied" }));

    // Page 1: newest first, id DESC within one timestamp — sr_b leads.
    expect(listSudoRequestRows(db, { limit: 1 }).map((row) => row.id)).toEqual(["sr_b"]);

    // Page 2: the cursor (T2, sr_b) keeps the tie-boundary row sr_a alive.
    expect(
      listSudoRequestRows(db, { before: { createdAt: T2, id: "sr_b" }, limit: 1 }).map(
        (row) => row.id,
      ),
    ).toEqual(["sr_a"]);

    // Page 3: the walk continues past the tie down to the older row.
    expect(
      listSudoRequestRows(db, { before: { createdAt: T2, id: "sr_a" }, limit: 1 }).map(
        (row) => row.id,
      ),
    ).toEqual(["sr_z"]);

    // Page 4: nothing is older than (T1, sr_z) — the walk ends empty.
    expect(
      listSudoRequestRows(db, { before: { createdAt: T1, id: "sr_z" }, limit: 1 }),
    ).toHaveLength(0);

    // The filters compose with the cursor: sr_z (older, different status)
    // survives only the filter that admits it.
    expect(
      listSudoRequestRows(db, {
        status: "approved",
        before: { createdAt: T2, id: "sr_b" },
        limit: 10,
      }).map((row) => row.id),
    ).toEqual(["sr_a"]);
    expect(
      listSudoRequestRows(db, {
        status: "denied",
        before: { createdAt: T2, id: "sr_b" },
        limit: 10,
      }).map((row) => row.id),
    ).toEqual(["sr_z"]);
  });

  test("recordSudoReportAndScrubGrant writes the audit, wipes the grant blob and is one-shot", () => {
    const db = memoryDb();
    insertExclave(db, "ex_1");
    insertExclave(db, "ex_2");

    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_1",
        jti: "jti-1",
        grantPayloadB64: "payload-b64",
        grantSigB64: "sig-b64",
        grantExpiresAt: T1,
      }),
    );
    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_2",
        jti: "jti-2",
        grantPayloadB64: "payload-2",
        grantSigB64: "sig-2",
        grantExpiresAt: T1,
      }),
    );

    const reported = recordSudoReportAndScrubGrant(db, "ex_1", "sr_1", "jti-1", REPORT, T4);
    expect(reported).toMatchObject({
      id: "sr_1",
      exit_code: 0,
      signal: null,
      duration_ms: 120,
      stdout_bytes: 10,
      stderr_bytes: 2,
      truncated: 0,
      output_sha256: "cd".repeat(32),
      reported_at: T4,
      grant_payload_b64: null,
      grant_sig_b64: null,
    });
    // The spent grant stays as audit: its id and expiry survive the wipe.
    expect(reported?.jti).toBe("jti-1");
    expect(reported?.grant_expires_at).toBe(T1);

    // A stale jti matches nothing; the row keeps its blob.
    expect(
      recordSudoReportAndScrubGrant(db, "ex_1", "sr_2", "jti-wrong", REPORT, T5),
    ).toBeUndefined();
    expect(getSudoRequestForExclave(db, "ex_1", "sr_2")?.grant_payload_b64).toBe("payload-2");

    // A null jti matches any row.
    const second = recordSudoReportAndScrubGrant(db, "ex_1", "sr_2", null, REPORT, T5);
    expect(second?.reported_at).toBe(T5);
    expect(second?.grant_payload_b64).toBeNull();

    // The stamp is one-shot at the statement level: once `reported_at` is
    // set the WHERE matches nothing, so a second report reads as undefined
    // (with or without the jti) and the first audit is never overwritten.
    expect(recordSudoReportAndScrubGrant(db, "ex_1", "sr_2", null, REPORT, T5)).toBeUndefined();
    expect(recordSudoReportAndScrubGrant(db, "ex_1", "sr_1", "jti-1", REPORT, T5)).toBeUndefined();
    expect(getSudoRequestForExclave(db, "ex_1", "sr_1")?.reported_at).toBe(T4);
    expect(getSudoRequestForExclave(db, "ex_1", "sr_2")?.reported_at).toBe(T5);

    // Unknown request and foreign exclave read as undefined.
    expect(
      recordSudoReportAndScrubGrant(db, "ex_1", "sr_missing", null, REPORT, T5),
    ).toBeUndefined();
    expect(recordSudoReportAndScrubGrant(db, "ex_2", "sr_1", null, REPORT, T5)).toBeUndefined();
  });

  test("scrubExpiredGrants wipes only the past-due blobs of any exclave", () => {
    const db = memoryDb();
    const now = T3;

    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_expired",
        grantPayloadB64: "p1",
        grantSigB64: "s1",
        grantExpiresAt: T1,
      }),
    );
    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_future",
        grantPayloadB64: "p2",
        grantSigB64: "s2",
        grantExpiresAt: T4,
      }),
    );
    createSudoRequest(db, newRequestRow({ id: "sr_no_grant" }));

    expect(scrubExpiredGrants(db, now)).toBe(1);
    expect(getSudoRequestForExclave(db, "ex_1", "sr_expired")?.grant_payload_b64).toBeNull();
    expect(getSudoRequestForExclave(db, "ex_1", "sr_expired")?.grant_sig_b64).toBeNull();
    expect(getSudoRequestForExclave(db, "ex_1", "sr_future")?.grant_payload_b64).toBe("p2");
    expect(getSudoRequestForExclave(db, "ex_1", "sr_no_grant")?.grant_payload_b64).toBeNull();

    // Idempotent: nothing past due left.
    expect(scrubExpiredGrants(db, now)).toBe(0);
  });

  test("scrubGrantsForExclave wipes only that exclave's unused grants", () => {
    const db = memoryDb();
    insertExclave(db, "ex_1");
    insertExclave(db, "ex_2");

    createSudoRequest(
      db,
      newRequestRow({ id: "sr_1", exclaveId: "ex_1", grantPayloadB64: "p1", grantSigB64: "s1" }),
    );
    createSudoRequest(
      db,
      newRequestRow({ id: "sr_2", exclaveId: "ex_1", grantPayloadB64: null, grantSigB64: null }),
    );
    createSudoRequest(
      db,
      newRequestRow({ id: "sr_3", exclaveId: "ex_2", grantPayloadB64: "p3", grantSigB64: "s3" }),
    );

    expect(scrubGrantsForExclave(db, "ex_1")).toBe(1);
    expect(getSudoRequestForExclave(db, "ex_1", "sr_1")?.grant_payload_b64).toBeNull();
    expect(getSudoRequestForExclave(db, "ex_2", "sr_3")?.grant_payload_b64).toBe("p3");
    expect(scrubGrantsForExclave(db, "ex_missing")).toBe(0);
  });

  test("revokePendingForExclave moves pending rows to system-revoked", () => {
    const db = memoryDb();
    insertExclave(db, "ex_1");
    insertExclave(db, "ex_2");

    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_pending",
        exclaveId: "ex_1",
        status: "pending",
        decisionActor: null,
        decidedAt: null,
        expiresAt: T4,
      }),
    );
    createSudoRequest(
      db,
      newRequestRow({ id: "sr_approved", exclaveId: "ex_1", status: "approved" }),
    );
    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_other",
        exclaveId: "ex_2",
        status: "pending",
        decisionActor: null,
        decidedAt: null,
        expiresAt: T4,
      }),
    );

    expect(revokePendingForExclave(db, "ex_1", T5)).toBe(1);
    expect(getSudoRequestForExclave(db, "ex_1", "sr_pending")).toMatchObject({
      status: "revoked",
      decision_actor: "system",
      decided_at: T5,
    });
    expect(getSudoRequestForExclave(db, "ex_1", "sr_approved")?.status).toBe("approved");
    expect(getSudoRequestForExclave(db, "ex_2", "sr_other")?.status).toBe("pending");

    // Nothing pending left: the second sweep moves zero rows.
    expect(revokePendingForExclave(db, "ex_1", T5)).toBe(0);
  });

  test("getNextSudoDeadlines returns the next upcoming deadlines only", () => {
    const db = memoryDb();
    const now = T3;

    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_grant_far",
        grantPayloadB64: "p1",
        grantSigB64: "s1",
        grantExpiresAt: "2026-01-08T00:00:00.000Z",
      }),
    );
    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_grant_near",
        grantPayloadB64: "p2",
        grantSigB64: "s2",
        grantExpiresAt: "2026-01-07T00:00:00.000Z",
      }),
    );
    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_grant_past",
        grantPayloadB64: "p3",
        grantSigB64: "s3",
        grantExpiresAt: T1,
      }),
    );
    createSudoRequest(db, newRequestRow({ id: "sr_grant_none", grantExpiresAt: T4 }));
    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_pending_far",
        status: "pending",
        decisionActor: null,
        decidedAt: null,
        expiresAt: "2026-01-10T00:00:00.000Z",
      }),
    );
    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_pending_near",
        status: "pending",
        decisionActor: null,
        decidedAt: null,
        expiresAt: "2026-01-09T00:00:00.000Z",
      }),
    );
    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_pending_past",
        status: "pending",
        decisionActor: null,
        decidedAt: null,
        expiresAt: T1,
      }),
    );
    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_pending_no_expiry",
        status: "pending",
        decisionActor: null,
        decidedAt: null,
        expiresAt: null,
      }),
    );

    expect(getNextSudoDeadlines(db, now)).toEqual({
      nextGrantExpiry: "2026-01-07T00:00:00.000Z",
      nextPendingExpiry: "2026-01-09T00:00:00.000Z",
    });

    // Past every deadline: nothing is armed anymore.
    expect(getNextSudoDeadlines(db, "2026-02-01T00:00:00.000Z")).toEqual({
      nextGrantExpiry: null,
      nextPendingExpiry: null,
    });
  });

  test("pruneSudoRequests drops rows older than 30 days, keeps the boundary", () => {
    const db = memoryDb();
    const now = "2026-02-01T00:00:00.000Z";
    const boundary = "2026-01-02T00:00:00.000Z"; // exactly 30 days before `now`

    createSudoRequest(db, newRequestRow({ id: "sr_old", createdAt: "2026-01-01T00:00:00.000Z" }));
    createSudoRequest(db, newRequestRow({ id: "sr_boundary", createdAt: boundary }));
    createSudoRequest(
      db,
      newRequestRow({ id: "sr_recent", createdAt: "2026-01-15T00:00:00.000Z" }),
    );

    expect(pruneSudoRequests(db, now)).toBe(1);
    expect(listSudoRequestRows(db, { limit: 10 }).map((row) => row.id)).toEqual([
      "sr_recent",
      "sr_boundary",
    ]);
  });
});

describe("reconcileRevokedSudoGates", () => {
  test("closes the gate of revoked-but-enabled exclaves and scrubs them; idempotent (F52)", () => {
    const db = memoryDb();
    insertExclave(db, "ex_revoked");
    insertExclave(db, "ex_active");
    db.query("UPDATE exclaves SET sudo_enabled = 1, revoked_at = ? WHERE id = 'ex_revoked'").run(
      T1,
    );
    db.query("UPDATE exclaves SET sudo_enabled = 1 WHERE id = 'ex_active'").run();
    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_live",
        exclaveId: "ex_revoked",
        status: "approved",
        grantPayloadB64: "cGF5",
        grantSigB64: "c2ln",
        grantExpiresAt: T2,
        createdAt: T0,
      }),
    );
    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_pending",
        exclaveId: "ex_revoked",
        status: "pending",
        expiresAt: T2,
        createdAt: T0,
      }),
    );
    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_active",
        exclaveId: "ex_active",
        status: "approved",
        grantPayloadB64: "cGF5",
        grantSigB64: "c2ln",
        grantExpiresAt: T2,
        createdAt: T0,
      }),
    );

    expect(reconcileRevokedSudoGates(db, T3)).toEqual(["ex_revoked"]);
    expect(getExclaveSudoRow(db, "ex_revoked")?.sudo_enabled).toBe(0);
    expect(getSudoRequestForExclave(db, "ex_revoked", "sr_live")?.grant_payload_b64).toBeNull();
    expect(getSudoRequestForExclave(db, "ex_revoked", "sr_pending")?.status).toBe("revoked");
    // The healthy exclave is untouched.
    expect(getExclaveSudoRow(db, "ex_active")?.sudo_enabled).toBe(1);
    expect(getSudoRequestForExclave(db, "ex_active", "sr_active")?.grant_payload_b64).toBe("cGF5");

    // Idempotent: a second run finds nothing left to reconcile.
    expect(reconcileRevokedSudoGates(db, T4)).toEqual([]);
  });
});

describe("toSudoRequestRecord", () => {
  test("maps the row to the protocol record and passes its runtime guard", () => {
    const db = memoryDb();
    insertExclave(db, "ex_1");
    createSudoRequest(
      db,
      newRequestRow({
        id: "sr_1",
        args: ["--no-pager", "status"],
        profile: "admin",
        sessionId: "s1",
        jti: "jti-1",
        grantExpiresAt: T1,
      }),
    );
    const record = toSudoRequestRecord(mustGetRow(db, "ex_1", "sr_1"));
    expect(record).toEqual({
      id: "sr_1",
      exclaveId: "ex_1",
      sessionId: "s1",
      hostId: "host-1234",
      callerUid: 1000,
      profile: "admin",
      command: "systemctl",
      execPath: "/usr/bin/systemctl",
      binarySha256: "ab".repeat(32),
      argsCount: 2,
      argsPreview: "--no-pager status",
      args: ["--no-pager", "status"],
      cwd: "/home/operator",
      reason: "restart the service",
      status: "approved",
      timeoutMs: 60_000,
      jti: "jti-1",
      grantExpiresAt: T1,
      exitCode: null,
      signal: null,
      durationMs: null,
      stdoutBytes: null,
      stderrBytes: null,
      truncated: false,
      outputSha256: null,
      createdAt: T0,
      reportedAt: null,
    });
    expect(isSudoRequestRecord(record)).toBe(true);
  });

  test("a corrupt args blob degrades to an empty list; the report flips truncated", () => {
    const db = memoryDb();
    insertExclave(db, "ex_1");
    db.query(
      `INSERT INTO sudo_requests (id, exclave_id, host_id, caller_uid, command, exec_path,
        binary_sha256, args_json, cwd, reason, status, timeout_ms, created_at)
       VALUES ('sr_corrupt', 'ex_1', 'host-1234', 1000, 'systemctl', '/usr/bin/systemctl', ?,
        '{"broken": true}', '/home/operator', 'restart', 'approved', 60000, ?)`,
    ).run("ab".repeat(32), T0);

    expect(toSudoRequestRecord(mustGetRow(db, "ex_1", "sr_corrupt")).args).toEqual([]);

    recordSudoReportAndScrubGrant(
      db,
      "ex_1",
      "sr_corrupt",
      null,
      { ...REPORT, exitCode: null, signal: "TERM", truncated: true },
      T1,
    );
    const record = toSudoRequestRecord(mustGetRow(db, "ex_1", "sr_corrupt"));
    expect(record.truncated).toBe(true);
    expect(record.exitCode).toBeNull();
    expect(record.signal).toBe("TERM");
    expect(record.reportedAt).toBe(T1);
    expect(isSudoRequestRecord(record)).toBe(true);
  });
});
