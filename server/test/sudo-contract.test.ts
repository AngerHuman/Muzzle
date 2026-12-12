import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { ExclavePosture } from "@muzzle/protocol";
import type { SudoRequestResult, SudoStatusResult } from "@muzzle/protocol/sudo";
import { MESSAGE_TYPE } from "@muzzle/wire";
import {
  closeTrackedConnections,
  type ErrFrame,
  isMessage,
  type OkFrame,
  openExclave,
  opResponse,
  sendOp,
  type TcpConnection,
  type TestContext,
  trackConnection,
  useTestServer,
} from "./helpers";

/**
 * Executable Sudo v2 contract matrix (phase 1, step 1.6). The vectors in
 * `contract/sudo-v2.json` are independent fixtures — they are NOT generated
 * from the server code — so a divergence between the documented contract and
 * the live server is a real failure on one side or the other. This runner only
 * interprets the case schema: per vector it seeds one exclave's gate state
 * (posture / `sudo_enabled` / `sudo_allowed_bins`, straight into SQLite — the
 * fixtures own their state), opens the mTLS channel, sends the op and asserts
 * the `RESULT`/`ERROR` frame including the wire's `retryable` flag, then
 * proves the socket stayed alive with a ping/pong.
 *
 * The end-to-end lifecycle (signature verification, idempotency replay,
 * revoke, the shared budget across features) lives in `sudo.test.ts`; this
 * matrix is the frame-level contract for the gate verdicts and error codes.
 */

// --- the vector schema ------------------------------------------------------------------

/**
 * A dynamic-value marker inside `result`/`details`: the vector asserts the
 * shape of a computed value (an id, a signature, a deadline) instead of a
 * fixture constant. An object whose keys ALL start with `$` is a marker;
 * anything else is a plain subset expectation.
 */
interface ShapeMarker {
  /** The actual value must match this regex. */
  $matches?: string;
  /** The actual number must be >= this bound. */
  $min?: number;
  /** A non-empty string (the base64url halves of a grant envelope). */
  $nonEmpty?: true;
  /** An ISO date string strictly in the future (`grantExpiresAt`). */
  $isoFuture?: true;
  /** Decode the value as base64url JSON and subset-assert it (the grant payload). */
  $decoded?: Record<string, unknown>;
}

interface ContractExpect {
  type: "ok" | "err";
  opId?: number;
  /** The `ErrorMessage.code` of an `err` answer. */
  code?: string;
  /** The wire's `retryable` flag — every err vector must pin it. */
  retryable?: boolean;
  details?: Record<string, unknown>;
  result?: Record<string, unknown>;
  /** The socket survives the op: a ping/pong after the answer must land. */
  socketAlive: boolean;
}

interface ContractSend {
  opId?: number;
  method: string;
  params?: Record<string, unknown>;
  idempotencyKey?: string;
}

/** One exclave's gate state, written straight into the `exclaves` row. */
interface ContractExclaveFixture {
  /** The persisted `Attest.posture`; `null` (or absent) leaves the row posture-less. */
  posture?: ExclavePosture | Record<string, unknown> | null;
  sudoEnabled?: number;
  /**
   * An array is stored as JSON (the normal scope); a bare string is stored
   * raw — the `scope_corrupt` vector corrupts the column on purpose.
   */
  allowedBins?: string[] | string;
}

/**
 * A second step on the SAME connection: `patch` mutates the exclave's rows
 * first (`wipeGrants` erases the persisted grant blobs, the one way a client
 * reaches `sudo_expired` without waiting out the TTL), then `send`/`expect`
 * run like the vector's own step.
 */
interface ContractThen {
  patch?: { wipeGrants: true };
  send: ContractSend;
  expect: ContractExpect;
}

interface ContractVector {
  id: string;
  /** `"limited"` runs the vector on the `opsLimit: 1` server (the shared window). */
  server?: "limited";
  exclave: ContractExclaveFixture;
  send: ContractSend;
  expect: ContractExpect;
  then?: ContractThen;
}

const vectors = JSON.parse(
  readFileSync(join(import.meta.dir, "contract", "sudo-v2.json"), "utf8"),
) as ContractVector[];

const ctx = useTestServer();
/** A second server with a 1-op window: the `rate_limited` vector. */
const ctxLimited = useTestServer({ opsLimit: 1 });

afterEach(async () => {
  await closeTrackedConnections();
});

// --- the fixtures the explicit sequence tests seed --------------------------------------

/** The elevating Linux posture, pinned to the server's active signing kid (F47). */
async function linuxPosture(context: TestContext): Promise<ExclavePosture> {
  return {
    os: "linux",
    arch: "x86_64",
    executor: {
      available: true,
      version: "0.2.0",
      hostId: "host-1234",
      policyHash: "ph-abc123",
      pinnedGrantKids: [await activeSigningKid(context)],
      callerUid: 1000,
    },
  };
}

/** The `sudo.request` params every matrix request starts from (`echo ok`). */
const BASE_PARAMS: Record<string, unknown> = {
  command: "echo",
  execPath: "/bin/echo",
  binarySha256: "a".repeat(64),
  hostId: "host-1234",
  callerUid: 1000,
  args: ["ok"],
  cwd: "/",
  reason: "test",
};

// --- the interpreter ---------------------------------------------------------------------

function isShapeMarker(value: unknown): value is ShapeMarker {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.keys(value).length > 0 &&
    Object.keys(value).every((key) => key.startsWith("$"))
  );
}

/**
 * Subset assertion with `$`-markers for the computed values (the vault
 * runner's `assertSubset`, extended so a grant's `requestId`/`jti`/signature
 * are shape-checked instead of pinned to a fixture constant).
 */
function assertShape(actual: unknown, expected: unknown, path: string): void {
  if (isShapeMarker(expected)) {
    if (expected.$matches !== undefined) {
      expect(typeof actual, `${path} must be a string`).toBe("string");
      expect(actual as string, path).toMatch(new RegExp(expected.$matches, "u"));
    }
    if (expected.$min !== undefined) {
      expect(typeof actual, `${path} must be a number`).toBe("number");
      expect(actual as number, `${path} must be >= ${expected.$min}`).toBeGreaterThanOrEqual(
        expected.$min,
      );
    }
    if (expected.$nonEmpty === true) {
      expect(typeof actual, `${path} must be a string`).toBe("string");
      expect((actual as string).length, path).toBeGreaterThan(0);
    }
    if (expected.$isoFuture === true) {
      expect(typeof actual, `${path} must be an ISO date`).toBe("string");
      const parsed = Date.parse(actual as string);
      expect(Number.isNaN(parsed), `${path} must parse as a date`).toBe(false);
      expect(parsed, `${path} must be in the future`).toBeGreaterThan(Date.now());
    }
    if (expected.$decoded !== undefined) {
      expect(typeof actual, `${path} must be base64url JSON`).toBe("string");
      const decoded: unknown = JSON.parse(
        Buffer.from(actual as string, "base64url").toString("utf8"),
      );
      assertShape(decoded, expected.$decoded, `${path}$decoded`);
    }
    return;
  }

  if (Array.isArray(expected)) {
    expect(Array.isArray(actual), `${path} must be an array`).toBe(true);
    const actualArray = actual as unknown[];
    expect(actualArray.length, `${path} length`).toBe(expected.length);
    expected.forEach((item, index) => {
      assertShape(actualArray[index], item, `${path}[${index}]`);
    });
    return;
  }

  if (expected === null || typeof expected !== "object") {
    expect(actual, path).toEqual(expected);
    return;
  }

  expect(
    typeof actual === "object" && actual !== null && !Array.isArray(actual),
    `${path} must be an object`,
  ).toBe(true);
  const actualRecord = actual as Record<string, unknown>;
  for (const [key, value] of Object.entries(expected as Record<string, unknown>)) {
    expect(Object.hasOwn(actualRecord, key), `${path}.${key} must exist`).toBe(true);
    assertShape(actualRecord[key], value, `${path}.${key}`);
  }
}

async function pingPong(connection: TcpConnection, ts: number): Promise<void> {
  connection.send({ type: MESSAGE_TYPE.PING, ts });
  await connection.waitFor(
    (message) =>
      isMessage(message, MESSAGE_TYPE.PONG) && (message as { echo?: unknown }).echo === ts,
  );
}

/** The active signing kid per test server, fetched once over REST. */
const activeKidByContext = new Map<TestContext, string>();

async function activeSigningKid(context: TestContext): Promise<string> {
  const cached = activeKidByContext.get(context);
  if (cached !== undefined) return cached;
  const response = await context.api("/api/sudo/signing-keys");
  const body = (await response.json()) as { active: { kid: string } };
  activeKidByContext.set(context, body.active.kid);
  return body.active.kid;
}

/**
 * Resolves the `$signingKid` marker in a fixture posture to the server's
 * active kid: the mint gate refuses a posture that does not pin it (F47),
 * and the test servers generate a fresh key per run.
 */
async function resolvePosture(context: TestContext, posture: unknown): Promise<unknown> {
  if (posture === null || typeof posture !== "object") return posture;
  const record = posture as Record<string, unknown>;
  const executor = record.executor as { pinnedGrantKids?: unknown } | undefined;
  const kids = executor?.pinnedGrantKids;
  if (!Array.isArray(kids) || !kids.includes("$signingKid")) return posture;
  const kid = await activeSigningKid(context);
  return {
    ...record,
    executor: {
      ...executor,
      pinnedGrantKids: kids.map((entry) => (entry === "$signingKid" ? kid : entry)),
    },
  };
}

/** Writes one vector's gate state into its exclave row (the fixtures own their state). */
async function seedGateState(
  context: TestContext,
  exclaveId: string,
  fixture: ContractExclaveFixture,
): Promise<void> {
  const posture = await resolvePosture(context, fixture.posture ?? null);
  const allowedBins =
    typeof fixture.allowedBins === "string"
      ? fixture.allowedBins
      : JSON.stringify(fixture.allowedBins ?? []);
  context.instance.db
    .query(
      "UPDATE exclaves SET sudo_enabled = ?, sudo_allowed_bins = ?, last_posture_json = ? WHERE id = ?",
    )
    .run(
      fixture.sudoEnabled ?? 0,
      allowedBins,
      posture === null ? null : JSON.stringify(posture),
      exclaveId,
    );
}

function checkExpect(response: OkFrame | ErrFrame, expected: ContractExpect, label: string): void {
  if (expected.type === "ok") {
    const ok = response as OkFrame;
    expect(ok.type, `${label}.type`).toBe(MESSAGE_TYPE.RESULT);
    if (expected.opId !== undefined) {
      expect(ok.opId, `${label}.opId`).toBe(expected.opId);
    }
    if (expected.result !== undefined) {
      assertShape(ok.result, expected.result, `${label}.result`);
    }
    return;
  }

  const err = response as ErrFrame;
  expect(err.type, `${label}.type`).toBe(MESSAGE_TYPE.ERROR);
  if (expected.opId !== undefined) {
    expect(err.opId, `${label}.opId`).toBe(expected.opId);
  }
  if (expected.code !== undefined) {
    expect(err.code, `${label}.code`).toBe(expected.code);
  }
  if (expected.retryable !== undefined) {
    expect(err.retryable, `${label}.retryable`).toBe(expected.retryable);
  }
  if (expected.details !== undefined) {
    assertShape(err.details, expected.details, `${label}.details`);
  }
}

async function runStep(
  connection: TcpConnection,
  send: ContractSend,
  expected: ContractExpect,
  label: string,
  pingTs: number,
): Promise<void> {
  const opId = send.opId ?? 1;
  sendOp(connection, opId, send.method, send.params ?? {}, send.idempotencyKey);
  const response = await opResponse<OkFrame | ErrFrame>(connection, opId);
  checkExpect(response, expected, label);
  if (expected.socketAlive !== false) {
    await pingPong(connection, pingTs);
  }
}

async function runVector(vector: ContractVector): Promise<void> {
  const context = vector.server === "limited" ? ctxLimited : ctx;
  const built = await context.buildMockExclave();
  await seedGateState(context, built.exclave.id, vector.exclave);
  // The empty attested posture leaves the seeded `last_posture_json` untouched.
  const { connection } = await openExclave(context, built.credentials);
  trackConnection(connection);

  await runStep(connection, vector.send, vector.expect, vector.id, 11);

  const then = vector.then;
  if (then !== undefined) {
    if (then.patch?.wipeGrants === true) {
      context.instance.db
        .query(
          "UPDATE sudo_requests SET grant_payload_b64 = NULL, grant_sig_b64 = NULL WHERE exclave_id = ?",
        )
        .run(built.exclave.id);
    }
    await runStep(connection, then.send, then.expect, `${vector.id}.then`, 12);
  }
}

describe("Sudo v2 contract matrix", () => {
  for (const vector of vectors) {
    test(vector.id, async () => {
      await runVector(vector);
    });
  }
});

// --- the explicit sequences ---------------------------------------------------------------

/** The `jti` inside a grant envelope's payload. */
function jtiOf(grant: { payloadB64: string }): string {
  const payload = JSON.parse(Buffer.from(grant.payloadB64, "base64url").toString("utf8")) as {
    jti: string;
  };
  return payload.jti;
}

/**
 * The report lifecycle needs a sequence (request → report → status → report
 * again), so it lives here as explicit tests instead of the JSON; the frame
 * contract below is the same one the matrix asserts.
 */
describe("sudo.report lifecycle", () => {
  test("report answers {reported:true}; status then reports it with no grant", async () => {
    const built = await ctx.buildMockExclave();
    await seedGateState(ctx, built.exclave.id, {
      posture: await linuxPosture(ctx),
      sudoEnabled: 1,
      allowedBins: ["echo"],
    });
    const { connection } = await openExclave(ctx, built.credentials);
    trackConnection(connection);

    sendOp(connection, 1, "sudo.request", BASE_PARAMS);
    const requested = (await opResponse<OkFrame>(connection, 1)).result as SudoRequestResult;
    if (requested.status !== "approved") {
      throw new Error(`sudo.request answered "${requested.status}", expected "approved"`);
    }

    sendOp(connection, 2, "sudo.report", {
      requestId: requested.requestId,
      jti: jtiOf(requested.grant),
      exitCode: 0,
      signal: null,
      durationMs: 5,
      stdoutBytes: 3,
      stderrBytes: 0,
      truncated: false,
      outputSha256: "b".repeat(64),
    });
    const reported = await opResponse<OkFrame>(connection, 2);
    expect(reported.result).toEqual({ reported: true });

    sendOp(connection, 3, "sudo.status", { requestId: requested.requestId });
    const status = (await opResponse<OkFrame>(connection, 3)).result as unknown as SudoStatusResult;
    expect(status.requestId).toBe(requested.requestId);
    expect(status.status).toBe("approved");
    expect(status.reported).toBe(true);
    expect(status.grant).toBeNull();
  });

  test("a second sudo.report is bad_request/already_reported and the socket survives", async () => {
    const built = await ctx.buildMockExclave();
    await seedGateState(ctx, built.exclave.id, {
      posture: await linuxPosture(ctx),
      sudoEnabled: 1,
      allowedBins: ["echo"],
    });
    const { connection } = await openExclave(ctx, built.credentials);
    trackConnection(connection);

    sendOp(connection, 1, "sudo.request", BASE_PARAMS);
    const requested = (await opResponse<OkFrame>(connection, 1)).result as SudoRequestResult;
    if (requested.status !== "approved") {
      throw new Error(`sudo.request answered "${requested.status}", expected "approved"`);
    }

    const report = {
      requestId: requested.requestId,
      jti: jtiOf(requested.grant),
      exitCode: 0,
      signal: null,
      durationMs: 5,
      stdoutBytes: 3,
      stderrBytes: 0,
      truncated: false,
      outputSha256: "b".repeat(64),
    };
    sendOp(connection, 2, "sudo.report", report);
    await opResponse<OkFrame>(connection, 2);

    sendOp(connection, 3, "sudo.report", report);
    const err = await opResponse<ErrFrame>(connection, 3);
    expect(err.code).toBe("bad_request");
    expect(err.retryable).toBe(false);
    expect(err.details).toEqual({ reason: "already_reported", requestId: requested.requestId });

    await pingPong(connection, 21);
  });
});

// --- the matrix self-checks ----------------------------------------------------------------

describe("Sudo v2 contract completeness", () => {
  const SUDO_METHODS = ["sudo.request", "sudo.status", "sudo.report"] as const;

  function steps(vector: ContractVector): Array<{ send: ContractSend; expect: ContractExpect }> {
    return [
      { send: vector.send, expect: vector.expect },
      ...(vector.then !== undefined
        ? [{ send: vector.then.send, expect: vector.then.expect }]
        : []),
    ];
  }

  test("vector ids are unique", () => {
    const ids = vectors.map((vector) => vector.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  test("every step sends a sudo method, pins retryable on err and keeps the socket alive", () => {
    for (const vector of vectors) {
      for (const { send, expect: expected } of steps(vector)) {
        expect(
          (SUDO_METHODS as readonly string[]).includes(send.method),
          `${vector.id} sends a non-sudo method`,
        ).toBe(true);
        expect(expected.socketAlive, `${vector.id} must keep the socket alive`).toBe(true);
        if (expected.type === "err") {
          expect(
            expected.retryable,
            `${vector.id} err step must pin retryable`,
          ).not.toBeUndefined();
        }
      }
    }
  });

  test("every sudo method is exercised by the matrix or the explicit lifecycle tests", () => {
    const covered = new Set(
      vectors.flatMap((vector) => steps(vector).map((step) => step.send.method)),
    );
    expect(covered.has("sudo.request"), "no vector exercises sudo.request").toBe(true);
    expect(covered.has("sudo.status"), "no vector exercises sudo.status").toBe(true);
    // `sudo.report` needs a sequence (request → report → status → report), so
    // it rides the explicit lifecycle describe above instead of the JSON.
  });
});
