import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  lstatSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EgressGrantDto } from "@muzzle/protocol/egress-dto";
import type { OperationSnapshot } from "@muzzle/protocol/operations";
import type {
  SudoReportParams,
  SudoRequestParams,
  SudoRequestResult,
  SudoRevokeEventPayload,
} from "@muzzle/protocol/sudo";
import type { ExclaveOutboundMessage } from "@muzzle/tunnel/exclave";
import type { Op } from "@muzzle/wire";
import { ErrorMessage, encodeWireMessage, MAX_OP_ID, OpResult } from "@muzzle/wire";
import type { Config } from "../config";
import type { EgressIdentityProvider, EgressIdentityValue } from "../egress/egress-identity";
import type {
  ExclaveEvent,
  ExclaveLimits,
  ExclaveOpAnswer,
  ExclaveSession,
  ExclaveSessionState,
  ExclaveSessionStateChange,
} from "../exclave/session";
import { ApiOpError, ApiRateLimitedError, ApiTransportError, ApiUnsupportedMethodError } from ".";
import { EGRESS_IDENTITY_OPEN_WAIT_MS, isRetryableOp, TcpApi } from "./tcp";
import type { TcpOpsTransport } from "./tcp-ops-transport";

/**
 * `TcpApi` against a fake `ExclaveSession`: the sudo ops, the event plane
 * (`sudo.revoke`) and the reconnect wait, all driven by emitted answers,
 * events and state transitions instead of a real tunnel.
 */

const CONFIG: Config = {
  baseUrl: "http://muzzle.test",
  tcpPort: 8443,
  clientCert: "test-client-cert",
  clientKey: "test-client-key",
  serverCert: "test-server-cert",
  serverCerts: ["test-server-cert"],
  exclaveId: "ex_test",
  execdSocketPath: "/run/muzzle/exec.sock",
  execdVersionAllowed: "*",
  version: "0.2.0",
};

const SUDO_PARAMS: SudoRequestParams = {
  requestId: "sr_1",
  command: "systemctl restart nginx",
  execPath: "/usr/bin/systemctl",
  binarySha256: "ab".repeat(32),
  hostId: "host-1",
  callerUid: 1000,
  cwd: "/home/agent",
  reason: "restart nginx after the deploy",
};

const OPERATION_ID = `op_${"0123456789abcdef".repeat(3)}`;

const APPROVED_RESULT: SudoRequestResult = {
  status: "approved",
  operationId: OPERATION_ID,
  requestId: OPERATION_ID,
  grant: { payloadB64: "grant-payload", sigB64: "grant-sig" },
  timeoutMs: 30_000,
  grantExpiresAt: "2026-12-12T00:00:30.000Z",
};

class FakeExclaveSession implements ExclaveSession {
  readonly sentOps: Op[] = [];
  /** The pre-encoded bytes handed to send alongside each op (SpeedUp Phase 1). */
  readonly sentEncoded: (Uint8Array | undefined)[] = [];
  currentState: ExclaveSessionState = "ready";
  sudoFlag = true;
  // The default fake mimics a 0.10 Hub for capability tokens: operations.v1
  // is advertised (the sudo.request mixed-version guard reads it), while the
  // operations.* METHOD names stay unadvertised so the local method-gate
  // tests keep their meaning.
  advertisedCapabilities = [
    "secrets.list",
    "secrets.get",
    "secrets.inject",
    "sudo.request",
    "sudo.report",
    "operations.v1",
  ];
  advertisedLimits: ExclaveLimits = { maxOpFrameBytes: 131_072, maxConcurrentOps: 4 };

  private readonly messageCallbacks: ((answer: ExclaveOpAnswer) => void)[] = [];
  private eventCallbacks: ((event: ExclaveEvent) => void)[] = [];
  private readonly stateCallbacks: ((change: ExclaveSessionStateChange) => void)[] = [];

  state(): ExclaveSessionState {
    return this.currentState;
  }
  sessionId(): string | null {
    return "sess-fake";
  }
  isReady(): boolean {
    return this.currentState === "ready";
  }
  capabilities(): string[] {
    return this.advertisedCapabilities;
  }
  hasCapability(capability: string): boolean {
    return this.advertisedCapabilities.includes(capability);
  }
  limits(): ExclaveLimits {
    return this.advertisedLimits;
  }
  sudoEnabled(): boolean {
    return this.sudoFlag;
  }
  send(message: ExclaveOutboundMessage, encoded?: Uint8Array): boolean {
    this.sentOps.push(message as Op);
    this.sentEncoded.push(encoded);
    return true;
  }
  onMessage(callback: (answer: ExclaveOpAnswer) => void): void {
    this.messageCallbacks.push(callback);
  }
  onEvent(callback: (event: ExclaveEvent) => void): () => void {
    this.eventCallbacks.push(callback);
    return () => {
      this.eventCallbacks = this.eventCallbacks.filter((entry) => entry !== callback);
    };
  }
  onStateChange(callback: (change: ExclaveSessionStateChange) => void): void {
    this.stateCallbacks.push(callback);
  }
  stop(): Promise<void> {
    return Promise.resolve();
  }

  /** The last op the TcpApi sent (throws when nothing was sent). */
  lastOp(): Op {
    const op = this.sentOps.at(-1);
    if (op === undefined) throw new Error("no op was sent");
    return op;
  }
  /** Delivers one op answer (RESULT/ERROR) to the TcpApi. */
  emitAnswer(answer: ExclaveOpAnswer): void {
    for (const callback of [...this.messageCallbacks]) callback(answer);
  }
  /** Pushes one hub event to the TcpApi. */
  emitEvent(event: ExclaveEvent): void {
    for (const callback of [...this.eventCallbacks]) callback(event);
  }
  /** Applies a state transition and notifies the subscribers. */
  emitState(change: ExclaveSessionStateChange): void {
    this.currentState = change.state;
    for (const callback of [...this.stateCallbacks]) callback(change);
  }
}

describe("TcpApi sudo ops", () => {
  test("sudoRequest puts the idempotencyKey on the op and returns the approved grant", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.sudoRequest(SUDO_PARAMS, "idem-1");
    const op = session.lastOp();
    expect(op.method).toBe("sudo.request");
    expect(op.idempotencyKey).toBe("idem-1");
    expect(op.params).toEqual(SUDO_PARAMS);

    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result: APPROVED_RESULT }));
    expect(await pending).toEqual(APPROVED_RESULT);
  });

  test("sudoRequest returns the waiting_human branch verbatim", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.sudoRequest(SUDO_PARAMS, "idem-1");
    const op = session.lastOp();
    const waitingResult: SudoRequestResult = {
      status: "waiting_human",
      operationId: OPERATION_ID,
      expiresAt: "2026-12-12T00:01:00.000Z",
      summary: "Run systemctl restart nginx as root",
    };
    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result: waitingResult }));

    expect(await pending).toEqual(waitingResult);
  });

  test("sudoRequest rejects a malformed waiting_human branch", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.sudoRequest(SUDO_PARAMS, "idem-1");
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { status: "waiting_human", operationId: OPERATION_ID, expiresAt: 42 },
      }),
    );

    await expect(pending).rejects.toThrow("muzzle: sudo.request returned a malformed result");
  });

  test("sudoRequest fails fast with hub_upgrade_required against a pre-0.10 Hub", async () => {
    const session = new FakeExclaveSession();
    // A pre-0.10 Hub: sudo.request advertised, no operations.v1 token.
    session.advertisedCapabilities = ["secrets.list", "sudo.request", "sudo.report"];
    const api = new TcpApi(CONFIG, session);

    await expect(api.sudoRequest(SUDO_PARAMS, "idem-1")).rejects.toThrow(
      "muzzle: hub_upgrade_required",
    );
    await expect(api.sudoRequest(SUDO_PARAMS, "idem-1")).rejects.toThrow("upgrade the Hub first");
    // Fail fast: no round-trip was made.
    expect(session.sentOps).toHaveLength(0);
  });

  test("sudoRequest names the Hub upgrade when the approved answer omits operationId", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.sudoRequest(SUDO_PARAMS, "idem-1");
    const op = session.lastOp();
    // The pre-0.10 approved shape: a grant, but no operationId.
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: {
          status: "approved",
          requestId: "sr_1",
          grant: { payloadB64: "grant-payload", sigB64: "grant-sig" },
          timeoutMs: 30_000,
          grantExpiresAt: "2026-12-12T00:00:30.000Z",
        },
      }),
    );

    await expect(pending).rejects.toThrow("muzzle: hub_upgrade_required");
    await expect(pending).rejects.toThrow("no operationId");
  });

  test("sudoEnabled mirrors the session's READY flag", () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);
    expect(api.sudoEnabled()).toBe(true);
    session.sudoFlag = false;
    expect(api.sudoEnabled()).toBe(false);
  });

  test("sudoRequest fails fast when the exclave sudo gate is off", async () => {
    const session = new FakeExclaveSession();
    session.sudoFlag = false;
    const api = new TcpApi(CONFIG, session);

    await expect(api.sudoRequest(SUDO_PARAMS, "idem-1")).rejects.toThrow(
      "muzzle: sudo_disabled: sudo is not enabled for this exclave",
    );
    expect(session.sentOps).toHaveLength(0);
  });

  test("a server without sudo.request refuses the op without sending it", async () => {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = ["secrets.list", "secrets.get", "secrets.inject"];
    const api = new TcpApi(CONFIG, session);

    // The human-readable message is preserved verbatim.
    await expect(api.sudoRequest(SUDO_PARAMS, "idem-1")).rejects.toThrow(
      "muzzle: server does not support sudo.request",
    );
    // The error is the typed ApiUnsupportedMethodError, not a plain Error.
    await expect(api.sudoRequest(SUDO_PARAMS, "idem-1")).rejects.toBeInstanceOf(
      ApiUnsupportedMethodError,
    );
    expect(session.sentOps).toHaveLength(0);
  });

  test("invalid sudo.request params are rejected without a round-trip", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    await expect(api.sudoRequest({ ...SUDO_PARAMS, reason: "" }, "idem-1")).rejects.toThrow(
      "muzzle: bad_request: invalid sudo.request params",
    );
    await expect(api.sudoRequest({ ...SUDO_PARAMS, callerUid: 0 }, "idem-1")).rejects.toThrow(
      "muzzle: bad_request: invalid sudo.request params",
    );
    expect(session.sentOps).toHaveLength(0);
  });

  test("a malformed sudo.request result is rejected", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.sudoRequest(SUDO_PARAMS, "idem-1");
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: {
          status: "approved",
          requestId: "sr_1",
          grant: null,
          timeoutMs: 30_000,
          grantExpiresAt: "2026-12-12T00:00:30.000Z",
        },
      }),
    );

    await expect(pending).rejects.toThrow("muzzle: sudo.request returned a malformed result");
  });

  test("sudoReport sends the audit params and resolves void", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);
    const report: SudoReportParams = {
      requestId: "sr_1",
      jti: "jti-1",
      exitCode: 0,
      signal: null,
      durationMs: 123,
      stdoutBytes: 10,
      stderrBytes: 0,
      truncated: false,
      outputSha256: "cd".repeat(32),
    };

    const pending = api.sudoReport(report);
    const op = session.lastOp();
    expect(op.method).toBe("sudo.report");
    expect(op.params).toEqual(report);
    expect(op.idempotencyKey).toBeUndefined();

    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result: null }));
    await expect(pending).resolves.toBeUndefined();
  });

  test("sudoReport surfaces the server error verbatim", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.sudoReport({
      requestId: "sr_1",
      jti: "jti-1",
      exitCode: null,
      durationMs: 0,
      stdoutBytes: 0,
      stderrBytes: 0,
      truncated: false,
      outputSha256: null,
    });
    const op = session.lastOp();
    session.emitAnswer(
      ErrorMessage.build({
        opId: op.opId,
        code: "not_found",
        message: "Request not found.",
        retryable: false,
      }),
    );

    await expect(pending).rejects.toThrow("muzzle: not_found: Request not found.");
  });
});

describe("TcpApi sudo event plane", () => {
  test("a sudo.revoke event notifies listeners", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);
    const revoked: SudoRevokeEventPayload[] = [];
    api.onSudoRevoke((event) => revoked.push(event));

    session.emitEvent({
      eventId: 1,
      kind: "sudo.revoke",
      payload: { reason: "operator_revoked", killInFlight: true },
    });

    expect(revoked).toEqual([{ reason: "operator_revoked", killInFlight: true }]);
  });

  test("onSudoRevoke unsubscribe stops delivery", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);
    let calls = 0;
    const unsubscribe = api.onSudoRevoke(() => {
      calls += 1;
    });

    session.emitEvent({
      eventId: 1,
      kind: "sudo.revoke",
      payload: { reason: "policy_disabled", killInFlight: false },
    });
    expect(calls).toBe(1);

    unsubscribe();
    session.emitEvent({
      eventId: 2,
      kind: "sudo.revoke",
      payload: { reason: "lease_expired", killInFlight: false },
    });
    expect(calls).toBe(1);
  });

  test("a malformed sudo.revoke payload (and an unknown kind) is ignored", () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);
    let calls = 0;
    api.onSudoRevoke(() => {
      calls += 1;
    });

    session.emitEvent({
      eventId: 1,
      kind: "sudo.revoke",
      payload: { reason: "nope", killInFlight: true },
    });
    session.emitEvent({
      eventId: 2,
      kind: "sudo.revoke",
      payload: { reason: "lease_expired", killInFlight: "yes" },
    });
    session.emitEvent({ eventId: 3, kind: "sudo.revoke", payload: null });
    session.emitEvent({ eventId: 4, kind: "brand_new_kind", payload: {} });

    expect(calls).toBe(0);
  });

  test("a session drop rejects pending ops but is not a revoke", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);
    let revokes = 0;
    api.onSudoRevoke(() => {
      revokes += 1;
    });
    const pendingOp = api.get("my_token");

    session.emitState({ state: "backoff" });

    await expect(pendingOp).rejects.toThrow("muzzle: exclave session lost (state=backoff)");
    expect(revokes).toBe(0);
  });

  test("a terminal close code is rejected as non-recoverable", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);
    const pendingOp = api.get("my_token");

    session.emitState({ state: "terminal", closeCode: 4403 });

    let error: unknown;
    try {
      await pendingOp;
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(ApiTransportError);
    expect((error as ApiTransportError).recoverable).toBe(false);
  });
});

describe("TcpApi sudo.state gate push", () => {
  test("a sudo.state event flips sudoEnabled on the live session, no reconnect", () => {
    const session = new FakeExclaveSession();
    // READY carried the closed gate; the operator flips it over REST.
    session.sudoFlag = false;
    const api = new TcpApi(CONFIG, session);
    expect(api.sudoEnabled()).toBe(false);

    session.emitEvent({ eventId: 1, kind: "sudo.state", payload: { enabled: true } });
    expect(api.sudoEnabled()).toBe(true);
    // The session's own flag is untouched — the override lives in the api.
    expect(session.sudoFlag).toBe(false);

    session.emitEvent({ eventId: 2, kind: "sudo.state", payload: { enabled: false } });
    expect(api.sudoEnabled()).toBe(false);
  });

  test("a pushed gate-open rides sudoRequest past the local fast-refuse", async () => {
    const session = new FakeExclaveSession();
    session.sudoFlag = false;
    const api = new TcpApi(CONFIG, session);

    await expect(api.sudoRequest(SUDO_PARAMS, "idem-1")).rejects.toThrow(
      "muzzle: sudo_disabled: sudo is not enabled for this exclave",
    );

    session.emitEvent({ eventId: 1, kind: "sudo.state", payload: { enabled: true } });
    const pending = api.sudoRequest(SUDO_PARAMS, "idem-1");
    const op = session.lastOp();
    expect(op.method).toBe("sudo.request");
    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result: APPROVED_RESULT }));
    expect(await pending).toEqual(APPROVED_RESULT);
  });

  test("a malformed sudo.state payload is ignored", () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    // Wrong shapes leave the flag exactly where it was (deny-by-default).
    session.emitEvent({ eventId: 1, kind: "sudo.state", payload: { enabled: "yes" } });
    session.emitEvent({ eventId: 2, kind: "sudo.state", payload: null });
    session.emitEvent({ eventId: 3, kind: "sudo.state", payload: {} });
    session.emitEvent({ eventId: 4, kind: "sudo.state", payload: ["enabled"] });
    expect(api.sudoEnabled()).toBe(true);

    // A valid payload after junk still lands.
    session.emitEvent({ eventId: 5, kind: "sudo.state", payload: { enabled: false } });
    expect(api.sudoEnabled()).toBe(false);
  });

  test("sudo.revoke closes the gate even over an open override", () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);
    session.emitEvent({ eventId: 1, kind: "sudo.state", payload: { enabled: true } });
    expect(api.sudoEnabled()).toBe(true);

    session.emitEvent({
      eventId: 2,
      kind: "sudo.revoke",
      payload: { reason: "policy_disabled", killInFlight: true },
    });
    expect(api.sudoEnabled()).toBe(false);
  });

  test("a session state transition drops the override (READY is authoritative again)", () => {
    const session = new FakeExclaveSession();
    session.sudoFlag = false;
    const api = new TcpApi(CONFIG, session);
    session.emitEvent({ eventId: 1, kind: "sudo.state", payload: { enabled: true } });
    expect(api.sudoEnabled()).toBe(true);

    // A transient drop: the override described the dead tunnel and dies with it.
    session.emitState({ state: "backoff" });
    expect(api.sudoEnabled()).toBe(false);

    // A `ready` transition resets too — the fresh READY carries the flag.
    session.emitEvent({ eventId: 2, kind: "sudo.state", payload: { enabled: false } });
    expect(api.sudoEnabled()).toBe(false);
    session.sudoFlag = true;
    session.emitState({ state: "ready" });
    expect(api.sudoEnabled()).toBe(true);
  });
});

describe("TcpApi secrets.inject (env map)", () => {
  const ENV = { SITE_USER: "username", SITE_PASS: "password" } as const;

  test("sends one secrets.inject op with the env map and parses the answer", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.getForInject("site_login", { ...ENV }, "sh", ["-c", "true"]);
    const op = session.lastOp();
    expect(op.method).toBe("secrets.inject");
    expect(op.params).toEqual({
      key: "site_login",
      env: { SITE_USER: "username", SITE_PASS: "password" },
      command: "sh",
      args: ["-c", "true"],
    });
    // No legacy envVar/field keys ride along.
    expect(op.params).not.toHaveProperty("envVar");
    expect(op.params).not.toHaveProperty("field");

    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { values: { username: "alice", password: "pw" }, sensitiveFields: ["password"] },
      }),
    );
    expect(await pending).toEqual({
      values: { username: "alice", password: "pw" },
      sensitiveFields: ["password"],
    });
  });

  test("a requested field missing from values is a malformed result", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.getForInject("site_login", { ...ENV }, "sh");
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        // password missing.
        result: { values: { username: "alice" }, sensitiveFields: ["password"] },
      }),
    );
    await expect(pending).rejects.toThrow("malformed result");
  });

  test("a non-record values payload, an extra value or a non-string value is malformed", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const cases: Record<string, unknown>[] = [
      { values: "nope", sensitiveFields: [] },
      { values: { username: "a", password: "b", extra: "c" }, sensitiveFields: [] },
      { values: { username: "a", password: 42 }, sensitiveFields: [] },
    ];
    for (const result of cases) {
      const pending = api.getForInject("site_login", { ...ENV }, "sh");
      const op = session.lastOp();
      session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result }));
      await expect(pending).rejects.toThrow("malformed result");
    }
  });

  test("an omitted or invalid sensitiveFields list is a malformed result, never a fallback", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const cases: Record<string, unknown>[] = [
      { values: { username: "alice", password: "pw" } },
      { values: { username: "alice", password: "pw" }, sensitiveFields: "password" },
      { values: { username: "alice", password: "pw" }, sensitiveFields: ["ok", 5] },
    ];
    for (const result of cases) {
      const pending = api.getForInject("site_login", { ...ENV }, "sh");
      const op = session.lastOp();
      session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result }));
      await expect(pending).rejects.toThrow("malformed result");
    }
  });

  test("an empty sensitiveFields list is honoured: nothing is redacted", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.getForInject("site_login", { ...ENV }, "sh");
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { values: { username: "alice", password: "pw" }, sensitiveFields: [] },
      }),
    );
    expect(await pending).toEqual({
      values: { username: "alice", password: "pw" },
      sensitiveFields: [],
    });
  });
});

describe("TcpApi secrets approval branches (0.10.0 PR 2)", () => {
  const WAITING_RESULT = {
    status: "waiting_human",
    operationId: OPERATION_ID,
    expiresAt: "2026-12-12T00:05:00.000Z",
    summary: "Reveal the site_login password",
  } as const;

  test("secrets.get attaches a fresh per-call idempotencyKey", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const first = api.get("my_token");
    const firstOp = session.lastOp();
    expect(firstOp.method).toBe("secrets.get");
    expect(firstOp.idempotencyKey).toMatch(/^get_[0-9a-f-]{36}$/);
    session.emitAnswer(
      OpResult.build({ opId: firstOp.opId, durationMs: 1, result: { value: "s3cr3t" } }),
    );
    await expect(first).resolves.toBe("s3cr3t");

    // A second call carries a DIFFERENT fresh key (never a reused one).
    const second = api.get("my_token");
    const secondOp = session.lastOp();
    expect(secondOp.idempotencyKey).toMatch(/^get_[0-9a-f-]{36}$/);
    expect(secondOp.idempotencyKey).not.toBe(firstOp.idempotencyKey);
    session.emitAnswer(
      OpResult.build({ opId: secondOp.opId, durationMs: 1, result: { value: "s3cr3t" } }),
    );
    await expect(second).resolves.toBe("s3cr3t");
  });

  test("secrets.get answers the waiting_human branch verbatim (metadata only)", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.get("site_login", "password");
    const op = session.lastOp();
    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result: WAITING_RESULT }));

    expect(await pending).toEqual(WAITING_RESULT);
  });

  test("secrets.get rejects a malformed waiting_human branch", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.get("site_login");
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { status: "waiting_human", operationId: OPERATION_ID, expiresAt: null },
      }),
    );

    await expect(pending).rejects.toThrow("muzzle: secrets.get returned a malformed result");
  });

  test("secrets.inject attaches a fresh per-call idempotencyKey", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.getForInject("site_login", { SITE_PASS: "password" }, "sh");
    const op = session.lastOp();
    expect(op.method).toBe("secrets.inject");
    expect(op.idempotencyKey).toMatch(/^inject_[0-9a-f-]{36}$/);
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { values: { password: "pw" }, sensitiveFields: ["password"] },
      }),
    );
    await expect(pending).resolves.toEqual({
      values: { password: "pw" },
      sensitiveFields: ["password"],
    });
  });

  test("secrets.inject answers the waiting_human branch verbatim (metadata only)", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.getForInject("site_login", { SITE_PASS: "password" }, "sh");
    const op = session.lastOp();
    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result: WAITING_RESULT }));

    expect(await pending).toEqual(WAITING_RESULT);
  });
});

describe("TcpApi rate_limited answers", () => {
  function updateSession(): FakeExclaveSession {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = [
      ...session.advertisedCapabilities,
      "update.check",
      "update.fetch",
    ];
    return session;
  }

  test("a rate_limited error rejects with ApiRateLimitedError carrying retryAfterMs", async () => {
    const session = updateSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.fetchUpdateChunk(0, 1024);
    const op = session.lastOp();
    expect(op.method).toBe("update.fetch");
    session.emitAnswer(
      ErrorMessage.build({
        opId: op.opId,
        code: "rate_limited",
        message: "Operation rate limit exceeded.",
        retryable: true,
        details: { retryAfterMs: 2500 },
      }),
    );

    const error = await pending.catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ApiRateLimitedError);
    expect((error as ApiRateLimitedError).retryAfterMs).toBe(2500);
    expect((error as Error).message).toBe("muzzle: rate_limited: Operation rate limit exceeded.");
  });

  test("a rate_limited error without usable details falls back to the default wait", async () => {
    const session = updateSession();
    const api = new TcpApi(CONFIG, session);

    for (const details of [undefined, null, { retryAfterMs: "soon" }, { retryAfterMs: -5 }]) {
      const pending = api.fetchUpdateChunk(0, 1024);
      const op = session.lastOp();
      session.emitAnswer(
        ErrorMessage.build({
          opId: op.opId,
          code: "rate_limited",
          message: "Operation rate limit exceeded.",
          retryable: true,
          details,
        }),
      );
      const error = await pending.catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(ApiRateLimitedError);
      expect((error as ApiRateLimitedError).retryAfterMs).toBe(1000);
    }
  });

  test("a rate_limited answer with a Hub contextual message surfaces it verbatim (0.9.8 session caps)", async () => {
    // The browser session-cap rejections keep the rate_limited code but carry
    // a cap-specific Hub message and structured details without retryAfterMs:
    // the client must not strip or replace the message, and falls back to the
    // default wait exactly like any details-less rate_limited answer.
    const session = updateSession();
    const api = new TcpApi(CONFIG, session);
    const capMessage =
      "Per-exclave browser session limit reached (1); another browser session is active on this exclave. Close it or retry after it finishes.";

    const pending = api.fetchUpdateChunk(0, 1024);
    const op = session.lastOp();
    session.emitAnswer(
      ErrorMessage.build({
        opId: op.opId,
        code: "rate_limited",
        message: capMessage,
        retryable: true,
        details: { reason: capMessage, cap: "per_exclave", limit: 1 },
      }),
    );

    const error = await pending.catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ApiRateLimitedError);
    expect((error as ApiRateLimitedError).retryAfterMs).toBe(1000);
    expect((error as Error).message).toBe(`muzzle: rate_limited: ${capMessage}`);
  });

  test("other error codes stay plain Errors with the same message", async () => {
    const session = updateSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.fetchUpdateChunk(0, 1024);
    const op = session.lastOp();
    session.emitAnswer(
      ErrorMessage.build({
        opId: op.opId,
        code: "not_found",
        message: "No artifact is available for this exclave.",
        retryable: false,
      }),
    );

    const error = await pending.catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(Error);
    expect(error).not.toBeInstanceOf(ApiRateLimitedError);
    expect((error as Error).message).toBe(
      "muzzle: not_found: No artifact is available for this exclave.",
    );
  });
});

describe("TcpApi waitForReady", () => {
  test("resolves true immediately when the session is ready", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);
    expect(await api.waitForReady(50)).toBe(true);
  });

  test("resolves false when no ready state arrives in time", async () => {
    const session = new FakeExclaveSession();
    session.currentState = "connecting";
    const api = new TcpApi(CONFIG, session);

    expect(await api.waitForReady(20)).toBe(false);
  });

  test("resolves true when the session becomes ready", async () => {
    const session = new FakeExclaveSession();
    session.currentState = "backoff";
    const api = new TcpApi(CONFIG, session);

    const waiting = api.waitForReady(1_000);
    session.emitState({ state: "ready" });

    expect(await waiting).toBe(true);
  });

  test("resolves false on a terminal state", async () => {
    const session = new FakeExclaveSession();
    session.currentState = "connecting";
    const api = new TcpApi(CONFIG, session);

    const waiting = api.waitForReady(1_000);
    session.emitState({ state: "terminal", closeCode: 4403 });

    expect(await waiting).toBe(false);
  });

  test("an already-terminal session resolves false without waiting (F30)", async () => {
    const session = new FakeExclaveSession();
    session.currentState = "terminal";
    const api = new TcpApi(CONFIG, session);

    const started = Date.now();
    expect(await api.waitForReady(2_000)).toBe(false);
    // The verdict comes from the state, not the clock: without the fix the
    // full 2 s timeout would pass first.
    expect(Date.now() - started).toBeLessThan(500);
  });

  test("an already-closed session resolves false without waiting (F30)", async () => {
    const session = new FakeExclaveSession();
    session.currentState = "closed";
    const api = new TcpApi(CONFIG, session);

    const started = Date.now();
    expect(await api.waitForReady(2_000)).toBe(false);
    expect(Date.now() - started).toBeLessThan(500);
  });

  test("resolves false when the signal aborts", async () => {
    const session = new FakeExclaveSession();
    session.currentState = "connecting";
    const api = new TcpApi(CONFIG, session);
    const controller = new AbortController();

    const waiting = api.waitForReady(1_000, controller.signal);
    controller.abort();

    expect(await waiting).toBe(false);
  });

  test("an already-aborted signal resolves false without waiting", async () => {
    const session = new FakeExclaveSession();
    session.currentState = "connecting";
    const api = new TcpApi(CONFIG, session);
    const controller = new AbortController();
    controller.abort();

    expect(await api.waitForReady(1_000, controller.signal)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Browser egress tunnel lifecycle (browser.open grant consumption)
// ---------------------------------------------------------------------------

describe("TcpApi browser egress", () => {
  const GRANT = {
    sessionId: "bs_1",
    exclaveId: "ex_test",
    token: "a".repeat(64),
    grantExpiresAt: 1_800_000_000_000,
    hubBootId: "123e4567-e89b-42d3-a456-426614174000",
    ingressHost: "navigator.example",
    ingressPort: 9444,
    ingressSpkiPins: ["sha256/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG="],
    allowedPorts: [443],
  };

  class FakeManager {
    started = false;
    stoppedWith: string | null = null;
    constructor(private readonly readyResult: boolean) {}
    start(): void {
      this.started = true;
    }
    waitReady(): Promise<boolean> {
      return Promise.resolve(this.readyResult);
    }
    stop(reason?: string): void {
      this.stoppedWith = reason ?? "stopped";
    }
  }

  function browserSession(): FakeExclaveSession {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = ["browser.open", "browser.close"];
    return session;
  }

  async function openWith(session: FakeExclaveSession, api: TcpApi): Promise<void> {
    const pending = api.browserOpen();
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { sessionId: GRANT.sessionId, grant: GRANT },
      }),
    );
    await pending;
  }

  test("browserOpen starts the manager, waits READY and returns only {sessionId}", async () => {
    const session = browserSession();
    const manager = new FakeManager(true);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });

    const pending = api.browserOpen();
    const op = session.lastOp();
    expect(op.method).toBe("browser.open");
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { sessionId: GRANT.sessionId, grant: GRANT },
      }),
    );
    // The MCP-facing result carries ONLY the sessionId — never the grant.
    expect(await pending).toEqual({ sessionId: "bs_1" });
    expect(manager.started).toBe(true);
    expect(manager.stoppedWith).toBeNull();
  });

  test("browserOpen sends the profile param and returns the profile echo", async () => {
    const session = browserSession();
    const manager = new FakeManager(true);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });

    const pending = api.browserOpen({ profile: "work" });
    const op = session.lastOp();
    expect(op.method).toBe("browser.open");
    expect(op.params).toEqual({ profile: "work" });
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: {
          sessionId: GRANT.sessionId,
          grant: GRANT,
          profile: "work",
          profileStatus: "restored",
        },
      }),
    );
    // The profile echo rides the MCP-facing result; the grant still does not.
    expect(await pending).toEqual({
      sessionId: "bs_1",
      profile: "work",
      profileStatus: "restored",
    });
  });

  test("browserOpen omits the profile param when absent and tolerates its absence in the answer", async () => {
    const session = browserSession();
    const manager = new FakeManager(true);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });

    const pending = api.browserOpen({ recordVideo: true });
    const op = session.lastOp();
    expect(op.params).toEqual({ recordVideo: true });
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { sessionId: GRANT.sessionId, grant: GRANT },
      }),
    );
    // Older Hub / unnamed open: no profile fields, result stays {sessionId}.
    expect(await pending).toEqual({ sessionId: "bs_1" });
  });

  test("browserOpen rejects a malformed profile echo (fail closed)", async () => {
    const session = browserSession();
    const manager = new FakeManager(true);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });

    for (const extra of [
      { profile: ".hidden" },
      { profile: 42 },
      { profileStatus: "maybe" },
      { profile: "work", profileStatus: 1 },
    ]) {
      const pending = api.browserOpen({ profile: "work" });
      const op = session.lastOp();
      session.emitAnswer(
        OpResult.build({
          opId: op.opId,
          durationMs: 1,
          result: { sessionId: GRANT.sessionId, grant: GRANT, ...extra },
        }),
      );
      await expect(pending).rejects.toThrow("muzzle: browser.open returned a malformed result");
    }
  });

  test("browserOpen tolerates unknown extra fields in the answer (newer Hub)", async () => {
    const session = browserSession();
    const manager = new FakeManager(true);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });

    const pending = api.browserOpen({ profile: "work" });
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: {
          sessionId: GRANT.sessionId,
          grant: GRANT,
          profile: "work",
          profileStatus: "created",
          futureField: "ignored",
        },
      }),
    );
    expect(await pending).toEqual({
      sessionId: "bs_1",
      profile: "work",
      profileStatus: "created",
    });
  });

  test("browserOpen fails closed when the tunnel never becomes ready", async () => {
    const session = browserSession();
    const manager = new FakeManager(false);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });

    const pending = api.browserOpen();
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { sessionId: GRANT.sessionId, grant: GRANT },
      }),
    );
    await expect(pending).rejects.toThrow("egress tunnel did not become ready");
    expect(manager.stoppedWith).toBe("ready_timeout");
    // Best-effort close of the Hub-side session was attempted.
    expect(session.sentOps.some((o) => o.method === "browser.close")).toBe(true);
  });

  test("browserOpen evicts and stops the manager when start() throws synchronously", async () => {
    const session = browserSession();
    class ThrowingStartManager extends FakeManager {
      stopCalls: string[] = [];
      override start(): void {
        throw new Error("dial tcp: bind: address already in use");
      }
      override stop(reason?: string): void {
        this.stopCalls.push(reason ?? "stopped");
        super.stop(reason);
      }
    }
    const manager = new ThrowingStartManager(true);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });

    const pending = api.browserOpen();
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { sessionId: GRANT.sessionId, grant: GRANT },
      }),
    );
    await expect(pending).rejects.toThrow("egress tunnel failed to start");
    // Best-effort stop of the broken manager.
    expect(manager.stopCalls).toEqual(["start_failed"]);
    // Best-effort close of the Hub-side session was attempted (ready-timeout path parity).
    expect(session.sentOps.some((o) => o.method === "browser.close")).toBe(true);
    // The manager was EVICTED from the registry: a later stopAllEgress must
    // not act on it again (no double-stop of a half-started pool).
    api.stopAllEgress("exit");
    expect(manager.stopCalls).toEqual(["start_failed"]);
  });

  test("browserOpen closes the Hub session when the manager cannot be constructed", async () => {
    const session = browserSession();
    const api = new TcpApi(CONFIG, session, {
      egress: {
        createManager: () => {
          throw new Error("bad grant: cannot build dialer");
        },
        readyTimeoutMs: 1_000,
      },
    });

    const pending = api.browserOpen();
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { sessionId: GRANT.sessionId, grant: GRANT },
      }),
    );
    await expect(pending).rejects.toThrow("egress tunnel failed to start");
    // Best-effort close of the Hub-side session: no orphan browser context
    // outlives a tunnel that never came up.
    expect(session.sentOps.some((o) => o.method === "browser.close")).toBe(true);
  });

  test("browserOpen rejects a malformed grant (fail closed)", async () => {
    const session = browserSession();
    const manager = new FakeManager(true);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });

    const pending = api.browserOpen();
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { sessionId: GRANT.sessionId, grant: { ...GRANT, token: "short" } },
      }),
    );
    await expect(pending).rejects.toThrow("malformed result");
    expect(manager.started).toBe(false);
  });

  test("browserClose stops the session's egress manager", async () => {
    const session = browserSession();
    const manager = new FakeManager(true);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });
    await openWith(session, api);

    const closing = api.browserClose("bs_1");
    const op = session.lastOp();
    expect(op.method).toBe("browser.close");
    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result: { ok: true } }));
    expect(await closing).toEqual({ ok: true });
    expect(manager.stoppedWith).toBe("browser.close");
  });

  test("a locally rejected browserClose keeps the live session's egress manager", async () => {
    const session = browserSession();
    session.advertisedCapabilities.push("secrets.get");
    const manager = new FakeManager(true);
    const api = new TcpApi(CONFIG, session, {
      timeoutMs: 60_000,
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });
    await openWith(session, api);

    // Occupy every in-flight op slot with ops that never answer, so the
    // close is rejected by the local concurrency cap before anything
    // reaches the wire (the A28 failure mode).
    const hanging = [api.get("a"), api.get("b"), api.get("c"), api.get("d")];
    for (const op of hanging) op.catch(() => {});
    const sentBefore = session.sentOps.length;

    await expect(api.browserClose("bs_1")).rejects.toThrow(
      "muzzle: rate_limited: local concurrent-op cap reached",
    );
    // The close never reached the Hub...
    expect(session.sentOps.length).toBe(sentBefore);
    expect(session.sentOps.some((o) => o.method === "browser.close")).toBe(false);
    // ...so the still-active session's egress tunnel — and the media
    // artifact path that rides it — must stay up.
    expect(manager.stoppedWith).toBeNull();
  });

  test("a Hub error answer to browserClose still stops the egress manager", async () => {
    const session = browserSession();
    const manager = new FakeManager(true);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });
    await openWith(session, api);

    // The close op was sent and the Hub answered session_not_found: the
    // session is known dead, so the tunnel stops (fail-closed cleanup).
    const closing = api.browserClose("bs_1");
    const op = session.lastOp();
    expect(op.method).toBe("browser.close");
    session.emitAnswer(
      ErrorMessage.build({
        opId: op.opId,
        code: "session_not_found",
        message: "Browser session is no longer open.",
        retryable: false,
      }),
    );
    await expect(closing).rejects.toThrow("muzzle: session_not_found");
    expect(manager.stoppedWith).toBe("browser.close");
  });

  test("a terminal/closed session state stops every egress manager", async () => {
    const session = browserSession();
    const manager = new FakeManager(true);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });
    await openWith(session, api);

    session.emitState({ state: "closed" });
    expect(manager.stoppedWith).toBe("session closed");
  });

  test("a transient drop rejects in-flight ops as recoverable, keeps the egress managers, and READY resumes the op lifecycle", async () => {
    const session = browserSession();
    session.advertisedCapabilities.push("secrets.get");
    const manager = new FakeManager(true);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });
    await openWith(session, api);
    let revokes = 0;
    api.onSudoRevoke(() => {
      revokes += 1;
    });

    // An in-flight op when the tunnel drops transiently (4408 dead-window
    // close -> backoff): the op dies fail-closed but RECOVERABLE, because a
    // reconnect follows.
    const inFlight = api.get("my_token");
    session.emitState({ state: "backoff", closeCode: 4408 });

    let error: unknown;
    try {
      await inFlight;
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(ApiTransportError);
    expect((error as ApiTransportError).recoverable).toBe(true);
    expect((error as Error).message).toBe("muzzle: exclave session lost (close 4408)");
    // A transient drop is NOT a stop: the egress TLS connections to the
    // navigator are independent of the Hub tunnel, and it is not a revoke.
    expect(manager.stoppedWith).toBeNull();
    expect(revokes).toBe(0);

    // While the session is down, new ops fail fast instead of queueing.
    await expect(api.get("my_token")).rejects.toThrow(
      "muzzle: exclave session down (state=backoff)",
    );

    // The reconnect preserves the op lifecycle: after READY, new ops
    // round-trip on the same TcpApi and the egress manager is still live.
    session.emitState({ state: "ready" });
    const afterReconnect = api.get("my_token");
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({ opId: op.opId, durationMs: 1, result: { value: "s3cr3t" } }),
    );
    await expect(afterReconnect).resolves.toBe("s3cr3t");
    expect(manager.stoppedWith).toBeNull();
  });

  test("a terminal close rejects in-flight ops as non-recoverable and stops every egress manager", async () => {
    const session = browserSession();
    session.advertisedCapabilities.push("secrets.get");
    const manager = new FakeManager(true);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });
    await openWith(session, api);

    const inFlight = api.get("my_token");
    session.emitState({ state: "terminal", closeCode: 4403 });

    let error: unknown;
    try {
      await inFlight;
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(ApiTransportError);
    expect((error as ApiTransportError).recoverable).toBe(false);
    expect((error as Error).message).toBe("muzzle: exclave session lost (close 4403)");
    // Terminal close tears down every egress manager bound to the tunnel:
    // the Hub-side browser sessions are gone with it.
    expect(manager.stoppedWith).toBe("session terminal");

    // The dead session fails new ops fast and never comes back (F30).
    await expect(api.get("my_token")).rejects.toThrow(
      "muzzle: exclave session down (state=terminal)",
    );
    await expect(api.waitForReady(60_000)).resolves.toBe(false);
  });

  test("stopAllEgress stops every manager (exit / self-update path)", async () => {
    const session = browserSession();
    const manager = new FakeManager(true);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });
    await openWith(session, api);

    api.stopAllEgress("exit");
    expect(manager.stoppedWith).toBe("exit");
  });

  describe("browserOpen grant pin-list validation", () => {
    function apiWithGrant(grant: Record<string, unknown>) {
      const session = browserSession();
      const manager = new FakeManager(true);
      const api = new TcpApi(CONFIG, session, {
        egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
      });
      return { session, manager, api, grant };
    }

    async function openWithGrant(grant: Record<string, unknown>) {
      const { session, manager, api } = apiWithGrant(grant);
      const pending = api.browserOpen();
      const op = session.lastOp();
      session.emitAnswer(
        OpResult.build({
          opId: op.opId,
          durationMs: 1,
          result: { sessionId: GRANT.sessionId, grant },
        }),
      );
      return { pending, manager };
    }

    test("accepts a multi-pin grant (current+next during rotation)", async () => {
      const { pending, manager } = await openWithGrant({
        ...GRANT,
        ingressSpkiPins: [
          "sha256/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG=",
          "sha256/c2Vjb25kLXBpbi1mb3Itcm90YXRpb24tdGVzdC0zMkI=",
        ],
      });
      await expect(pending).resolves.toEqual({ sessionId: GRANT.sessionId });
      expect(manager.started).toBe(true);
    });

    test("rejects an empty pin list (fail closed)", async () => {
      const { pending, manager } = await openWithGrant({ ...GRANT, ingressSpkiPins: [] });
      await expect(pending).rejects.toThrow("malformed result");
      expect(manager.started).toBe(false);
    });

    test("rejects a pin without the sha256/ prefix (fail closed)", async () => {
      const { pending, manager } = await openWithGrant({
        ...GRANT,
        ingressSpkiPins: ["abcdefghijklmnopqrstuvwxyz0123456789ABCDE="],
      });
      await expect(pending).rejects.toThrow("malformed result");
      expect(manager.started).toBe(false);
    });

    test("rejects a non-array pins field (fail closed)", async () => {
      const { pending, manager } = await openWithGrant({
        ...GRANT,
        ingressSpkiPins: "sha256/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG=",
      });
      await expect(pending).rejects.toThrow("malformed result");
      expect(manager.started).toBe(false);
    });
  });

  describe("browserOpen grant DTO validation (strict shapes, fail closed)", () => {
    async function openWithGrant(grant: Record<string, unknown>) {
      const session = browserSession();
      const manager = new FakeManager(true);
      const api = new TcpApi(CONFIG, session, {
        egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
      });
      const pending = api.browserOpen();
      const op = session.lastOp();
      session.emitAnswer(
        OpResult.build({
          opId: op.opId,
          durationMs: 1,
          result: { sessionId: GRANT.sessionId, grant },
        }),
      );
      return { pending, manager };
    }

    test("rejects a bad token (wrong length or non-hex)", async () => {
      for (const token of ["short", "g".repeat(64), "A".repeat(64), 123]) {
        const { pending, manager } = await openWithGrant({ ...GRANT, token });
        await expect(pending).rejects.toThrow("malformed result");
        expect(manager.started).toBe(false);
      }
    });

    test("rejects a bad pin format (not sha256/<base64>)", async () => {
      for (const pin of [
        "sha256/***not-base64***",
        "sha256/has spaces in it",
        "sha256/",
        "sha1/abcdefghijklmnopqrstuvwxyz0123456789ABCDE=",
        42,
      ]) {
        const { pending, manager } = await openWithGrant({ ...GRANT, ingressSpkiPins: [pin] });
        await expect(pending).rejects.toThrow("malformed result");
        expect(manager.started).toBe(false);
      }
    });

    test("rejects an empty pin list", async () => {
      const { pending, manager } = await openWithGrant({ ...GRANT, ingressSpkiPins: [] });
      await expect(pending).rejects.toThrow("malformed result");
      expect(manager.started).toBe(false);
    });

    test("rejects an ingress port out of range or non-integer", async () => {
      for (const ingressPort of [0, -1, 65_536, 70_000, 94.5, "9444"]) {
        const { pending, manager } = await openWithGrant({ ...GRANT, ingressPort });
        await expect(pending).rejects.toThrow("malformed result");
        expect(manager.started).toBe(false);
      }
    });

    test("rejects a non-UUID hub boot id", async () => {
      for (const hubBootId of [
        "not-a-uuid",
        "123e4567e89b42d3a456426614174000",
        "123E4567-E89B-42D3-A456-426614174000",
        "",
        42,
      ]) {
        const { pending, manager } = await openWithGrant({ ...GRANT, hubBootId });
        await expect(pending).rejects.toThrow("malformed result");
        expect(manager.started).toBe(false);
      }
    });

    test("rejects a negative or non-integer grantExpiresAt", async () => {
      for (const grantExpiresAt of [-1, 1.5, "1800000000000", Number.NaN]) {
        const { pending, manager } = await openWithGrant({ ...GRANT, grantExpiresAt });
        await expect(pending).rejects.toThrow("malformed result");
        expect(manager.started).toBe(false);
      }
    });

    test("rejects allowedPorts outside EGRESS_ALLOWED_PORTS (SSOT F03)", async () => {
      // Subset violations: ports not in the shared HTTPS-only list.
      for (const allowedPorts of [[80], [443, 80], [8443], [0], [1], [65_536]]) {
        const { pending, manager } = await openWithGrant({ ...GRANT, allowedPorts });
        await expect(pending).rejects.toThrow("malformed result");
        expect(manager.started).toBe(false);
      }
    });

    test("rejects allowedPorts that are non-integer, non-number, empty or non-array", async () => {
      for (const allowedPorts of [[44.3], ["443"], [], "443", 443, null]) {
        const { pending, manager } = await openWithGrant({ ...GRANT, allowedPorts });
        await expect(pending).rejects.toThrow("malformed result");
        expect(manager.started).toBe(false);
      }
    });

    test("rejects id fields outside the session-id shape", async () => {
      for (const sessionId of ["has space", "", "x".repeat(65)]) {
        const { pending, manager } = await openWithGrant({ ...GRANT, sessionId });
        await expect(pending).rejects.toThrow("malformed result");
        expect(manager.started).toBe(false);
      }
      const { pending, manager } = await openWithGrant({ ...GRANT, exclaveId: "bad id!" });
      await expect(pending).rejects.toThrow("malformed result");
      expect(manager.started).toBe(false);
    });

    test("rejects a grant whose sessionId does not match the outer result", async () => {
      const { pending, manager } = await openWithGrant({ ...GRANT, sessionId: "bs_other" });
      await expect(pending).rejects.toThrow("malformed result");
      expect(manager.started).toBe(false);
    });

    test("rejects an empty ingressHost", async () => {
      const { pending, manager } = await openWithGrant({ ...GRANT, ingressHost: "" });
      await expect(pending).rejects.toThrow("malformed result");
      expect(manager.started).toBe(false);
    });

    test("F04: accepts DNS, IPv4 and bare-IPv6 ingressHost grants", async () => {
      for (const ingressHost of [
        "navigator.example",
        "127.0.0.1",
        "2001:4860:4860::8888",
        "::1",
        "::ffff:8.8.8.8",
      ]) {
        const { pending, manager } = await openWithGrant({ ...GRANT, ingressHost });
        await expect(pending).resolves.toEqual({ sessionId: GRANT.sessionId });
        expect(manager.started).toBe(true);
      }
    });

    test("F04: rejects malformed ingressHost grants (controls, empty labels, bracketed/malformed IPv6)", async () => {
      for (const ingressHost of [
        "a..b",
        ".example.com",
        "example.com.",
        "exa mple.com",
        "evil\r\nhost",
        "host\u0000",
        "[::1]",
        "[2001:4860::8888]",
        "2001:4860:::8888",
        "fe80::1%eth0",
        "host:9444",
      ]) {
        const { pending, manager } = await openWithGrant({ ...GRANT, ingressHost });
        await expect(pending).rejects.toThrow("malformed result");
        expect(manager.started).toBe(false);
      }
    });

    test("F04: rejects unknown keys inside the grant (nested strict, fail closed)", async () => {
      const { pending, manager } = await openWithGrant({ ...GRANT, futureField: 1 });
      await expect(pending).rejects.toThrow("malformed result");
      expect(manager.started).toBe(false);
    });

    test("F04/F27: nested grant accept/reject parity with the shared EgressGrantDto", async () => {
      // The production browser.open path (BrowserOpenResultDto nested grant)
      // and the shared @muzzle/protocol/egress-dto EgressGrantDto — the same
      // class the e2e agent's grant-file parser calls — must accept/reject
      // exactly the same shapes.
      const shapes: unknown[] = [
        GRANT,
        { ...GRANT, ingressHost: "127.0.0.1" },
        { ...GRANT, ingressHost: "2001:4860:4860::8888" },
        { ...GRANT, token: "short" },
        { ...GRANT, hubBootId: "not-a-uuid" },
        { ...GRANT, ingressPort: 0 },
        { ...GRANT, ingressSpkiPins: [] },
        { ...GRANT, ingressSpkiPins: ["not-a-pin"] },
        { ...GRANT, allowedPorts: [80] },
        { ...GRANT, allowedPorts: [] },
        { ...GRANT, ingressHost: "[::1]" },
        { ...GRANT, ingressHost: "a..b" },
        { ...GRANT, futureField: 1 },
        "not-an-object",
        null,
        42,
      ];
      for (const shape of shapes) {
        const sharedOk = EgressGrantDto.validate(shape).ok;
        const { pending, manager } = await openWithGrant(shape as Record<string, unknown>);
        if (sharedOk) {
          await expect(pending).resolves.toEqual({ sessionId: GRANT.sessionId });
          expect(manager.started).toBe(true);
        } else {
          await expect(pending).rejects.toThrow("malformed result");
          expect(manager.started).toBe(false);
        }
      }
    });
  });

  describe("browserOpen exclave binding (F04)", () => {
    async function openWithConfig(config: Config, grant: Record<string, unknown>) {
      const session = browserSession();
      const manager = new FakeManager(true);
      const api = new TcpApi(config, session, {
        egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
      });
      const pending = api.browserOpen();
      const op = session.lastOp();
      session.emitAnswer(
        OpResult.build({
          opId: op.opId,
          durationMs: 1,
          result: { sessionId: GRANT.sessionId, grant },
        }),
      );
      return { pending, manager };
    }

    test("accepts a grant bound to the configured exclaveId", async () => {
      const { pending, manager } = await openWithConfig(CONFIG, { ...GRANT, exclaveId: "ex_test" });
      await expect(pending).resolves.toEqual({ sessionId: GRANT.sessionId });
      expect(manager.started).toBe(true);
    });

    test("rejects a grant bound to a DIFFERENT exclaveId (fail closed)", async () => {
      const { pending, manager } = await openWithConfig(CONFIG, {
        ...GRANT,
        exclaveId: "ex_other",
      });
      await expect(pending).rejects.toThrow("malformed result");
      expect(manager.started).toBe(false);
    });

    test("empty configured exclaveId keeps the certificate-only compatibility rule", async () => {
      // A deployment that never set MUZZLE_EMBED_EXCLAVE_ID/EXCLAVE_ID
      // authenticates by mTLS client certificate alone: the exclave-id
      // binding check is skipped (the sessionId binding still applies).
      const certOnlyConfig: Config = { ...CONFIG, exclaveId: "" };
      const { pending, manager } = await openWithConfig(certOnlyConfig, {
        ...GRANT,
        exclaveId: "ex_any",
      });
      await expect(pending).resolves.toEqual({ sessionId: GRANT.sessionId });
      expect(manager.started).toBe(true);
    });

    test("empty configured exclaveId still enforces the sessionId binding", async () => {
      const certOnlyConfig: Config = { ...CONFIG, exclaveId: "" };
      const { pending, manager } = await openWithConfig(certOnlyConfig, {
        ...GRANT,
        sessionId: "bs_other",
      });
      await expect(pending).rejects.toThrow("malformed result");
      expect(manager.started).toBe(false);
    });
  });
});

// ---------------------------------------------------------------------------
// browser.screenshot descriptor path (Phase 0 binary streaming): a Hub that
// saw the browser_direct_media_v1 HELLO capability answers {artifact: {...}}
// and TcpApi fetches the raw bytes via the session's EgressManager
// (fetchArtifact), validating against the descriptor; the inline base64
// answer (old exclaves) passes through unchanged.
// ---------------------------------------------------------------------------

describe("TcpApi browser.screenshot descriptor path", () => {
  const GRANT = {
    sessionId: "bs_shot-1",
    exclaveId: "ex_test",
    token: "a".repeat(64),
    grantExpiresAt: 1_800_000_000_000,
    hubBootId: "123e4567-e89b-42d3-a456-426614174000",
    ingressHost: "navigator.example",
    ingressPort: 9444,
    ingressSpkiPins: ["sha256/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG="],
    allowedPorts: [443],
  };

  const ARTIFACT = {
    artifactId: "f".repeat(32),
    mimeType: "image/jpeg",
    byteLength: 12,
    sha256: "b".repeat(64),
    expiresAt: 1_800_000_000_000,
  };

  class FetchManager {
    started = false;
    stoppedWith: string | null = null;
    readonly fetchCalls: Array<{ artifact: unknown; maxBytes?: number }> = [];
    constructor(private readonly payload: Buffer | Error) {}
    start(): void {
      this.started = true;
    }
    waitReady(): Promise<boolean> {
      return Promise.resolve(true);
    }
    stop(reason?: string): void {
      this.stoppedWith = reason ?? "stopped";
    }
    fetchArtifact(artifact: unknown, opts?: { maxBytes?: number }): Promise<Buffer> {
      this.fetchCalls.push({ artifact, maxBytes: opts?.maxBytes });
      if (this.payload instanceof Error) return Promise.reject(this.payload);
      return Promise.resolve(this.payload);
    }
  }

  function shotSession(): FakeExclaveSession {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = ["browser.open", "browser.close", "browser.screenshot"];
    return session;
  }

  /** Open a browser session so the manager is registered, then answer a screenshot op. */
  async function openAndShoot(
    manager: FetchManager,
    result: Record<string, unknown>,
  ): Promise<{ session: FakeExclaveSession; api: TcpApi; pending: Promise<unknown> }> {
    const session = shotSession();
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });
    const open = api.browserOpen();
    session.emitAnswer(
      OpResult.build({
        opId: session.lastOp().opId,
        durationMs: 1,
        result: { sessionId: GRANT.sessionId, grant: GRANT },
      }),
    );
    await open;
    const pending = api.browserScreenshot(GRANT.sessionId);
    session.emitAnswer(
      OpResult.build({
        opId: session.lastOp().opId,
        durationMs: 1,
        result,
      }),
    );
    return { session, api, pending };
  }

  test("a descriptor answer is fetched via the manager and returned as base64 image", async () => {
    const manager = new FetchManager(Buffer.from("raw-jpeg-bytes"));
    const { pending } = await openAndShoot(manager, { artifact: ARTIFACT });
    const out = (await pending) as { imageBase64: string; mimeType: string };
    expect(out.imageBase64).toBe(Buffer.from("raw-jpeg-bytes").toString("base64"));
    expect(out.mimeType).toBe("image/jpeg");
    expect(manager.fetchCalls).toEqual([{ artifact: ARTIFACT, maxBytes: 2 * 1024 * 1024 }]);
  });

  test("a descriptor answer without a registered manager fails closed", async () => {
    const session = shotSession();
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => new FetchManager(Buffer.from("x")), readyTimeoutMs: 1_000 },
    });
    const pending = api.browserScreenshot(GRANT.sessionId);
    session.emitAnswer(
      OpResult.build({
        opId: session.lastOp().opId,
        durationMs: 1,
        result: { artifact: ARTIFACT },
      }),
    );
    await expect(pending).rejects.toThrow("no egress tunnel available");
  });

  test("a fetch failure surfaces as a structured error", async () => {
    const manager = new FetchManager(new Error("artifact fetch failed: sha_mismatch"));
    const { pending } = await openAndShoot(manager, { artifact: ARTIFACT });
    await expect(pending).rejects.toThrow("sha_mismatch");
  });

  test("a malformed descriptor fails closed before any fetch", async () => {
    const manager = new FetchManager(Buffer.from("x"));
    const { pending } = await openAndShoot(manager, {
      artifact: { ...ARTIFACT, sha256: "not-hex" },
    });
    await expect(pending).rejects.toThrow("malformed artifact descriptor");
    expect(manager.fetchCalls).toEqual([]);
  });

  test("the inline base64 answer (old Hub / old exclave) passes through unchanged", async () => {
    const manager = new FetchManager(Buffer.from("x"));
    const { pending } = await openAndShoot(manager, {
      imageBase64: "aGVsbG8=",
      mimeType: "image/jpeg",
    });
    const out = (await pending) as { imageBase64: string; mimeType: string };
    expect(out).toEqual({ imageBase64: "aGVsbG8=", mimeType: "image/jpeg" });
    expect(manager.fetchCalls).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Browser op result readers: the new optional fields (challenge state,
// post-action act state, fill status) — pass-through, version-skew tolerance
// (absent fields from an older Hub), and fail-closed malformed shapes.
// ---------------------------------------------------------------------------

describe("browser op result readers (challenge / act state / fill status)", () => {
  function apiWithBrowserOps() {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = [
      ...session.advertisedCapabilities,
      "browser.navigate",
      "browser.snapshot",
      "browser.act",
      "browser.fill_secret",
    ];
    const api = new TcpApi(CONFIG, session);
    return { session, api };
  }

  function answerResult(session: FakeExclaveSession, result: Record<string, unknown>): void {
    const op = session.lastOp();
    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result }));
  }

  test("browserAct passes through the post-action state", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserAct("sess-1", { action: "click", ref: "f1e2" });
    answerResult(session, {
      ok: true,
      url: "https://login.test/after",
      title: "After",
      urlChanged: true,
    });
    await expect(pending).resolves.toEqual({
      ok: true,
      url: "https://login.test/after",
      title: "After",
      urlChanged: true,
    });
  });

  test("browserAct sends click_at coordinates on the op params (and omits absent companions)", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserAct("sess-1", { action: "click_at", x: 350, y: 175 });
    const op = session.lastOp();
    expect(op.method).toBe("browser.act");
    expect(op.params).toEqual({ sessionId: "sess-1", action: "click_at", x: 350, y: 175 });
    expect(op.params).not.toHaveProperty("ref");
    expect(op.params).not.toHaveProperty("text");
    expect(op.params).not.toHaveProperty("key");
    answerResult(session, { ok: true, url: "https://login.test/", title: "t", urlChanged: false });
    await expect(pending).resolves.toEqual({
      ok: true,
      url: "https://login.test/",
      title: "t",
      urlChanged: false,
    });
  });

  test("0.9.19: browserAct sends drag from/to/steps on the op params (and omits absent companions)", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserAct("sess-1", {
      action: "drag",
      from: { ref: "e3" },
      to: { x: 400, y: 300 },
      steps: 12,
    });
    const op = session.lastOp();
    expect(op.method).toBe("browser.act");
    expect(op.params).toEqual({
      sessionId: "sess-1",
      action: "drag",
      from: { ref: "e3" },
      to: { x: 400, y: 300 },
      steps: 12,
    });
    expect(op.params).not.toHaveProperty("ref");
    expect(op.params).not.toHaveProperty("text");
    expect(op.params).not.toHaveProperty("key");
    expect(op.params).not.toHaveProperty("x");
    expect(op.params).not.toHaveProperty("y");
    answerResult(session, { ok: true, url: "https://login.test/", title: "t", urlChanged: false });
    await expect(pending).resolves.toEqual({
      ok: true,
      url: "https://login.test/",
      title: "t",
      urlChanged: false,
    });
  });

  test("0.9.19: browserAct sends a batched drag item inside actions[]", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserAct("sess-1", {
      actions: [
        { action: "drag", from: { x: 1, y: 2 }, to: { ref: "f1e2" }, steps: 4 },
        { action: "click", ref: "e5" },
      ],
    });
    const op = session.lastOp();
    expect(op.method).toBe("browser.act");
    expect(op.params).toEqual({
      sessionId: "sess-1",
      actions: [
        { action: "drag", from: { x: 1, y: 2 }, to: { ref: "f1e2" }, steps: 4 },
        { action: "click", ref: "e5" },
      ],
    });
    expect(op.params).not.toHaveProperty("action");
    expect(op.params).not.toHaveProperty("from");
    answerResult(session, {
      ok: true,
      actions: [
        { action: "drag", ok: true },
        { action: "click", ok: true },
      ],
    });
    await expect(pending).resolves.toEqual({
      ok: true,
      actions: [
        { action: "drag", ok: true },
        { action: "click", ok: true },
      ],
    });
  });

  test("browserAct tolerates an older Hub answer ({ok} only)", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserAct("sess-1", { action: "click", ref: "e1" });
    answerResult(session, { ok: true });
    await expect(pending).resolves.toEqual({ ok: true });
  });

  test("browserAct rejects a malformed post-action field (fail closed)", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserAct("sess-1", { action: "click", ref: "e1" });
    answerResult(session, { ok: true, urlChanged: "yes" });
    await expect(pending).rejects.toThrow("malformed result");
  });

  test("SpeedUp Phase 1: the op is encoded ONCE — send receives the pre-encoded bytes", async () => {
    // The TcpApi encodes the op to prove schema validity and measure the
    // frame size, then hands THOSE bytes to session.send so the tunnel
    // kernel never encodes the same op a second time.
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserAct("sess-1", { action: "click", ref: "e1" });
    const op = session.lastOp();
    const encoded = session.sentEncoded.at(-1);
    expect(encoded).toBeDefined();
    // The handed bytes are exactly encodeWireMessage(op) for the sent op.
    expect(encoded).toEqual(encodeWireMessage(op));
    answerResult(session, { ok: true });
    await expect(pending).resolves.toEqual({ ok: true });
  });

  test("SpeedUp Phase 2: browserAct sends a batched actions[] and includeSnapshot", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserAct("sess-1", {
      actions: [
        { action: "fill", ref: "e1", text: "alice" },
        { action: "press", ref: "e1", key: "Enter" },
      ],
      includeSnapshot: true,
    });
    const op = session.lastOp();
    expect(op.method).toBe("browser.act");
    expect(op.params).toEqual({
      sessionId: "sess-1",
      actions: [
        { action: "fill", ref: "e1", text: "alice" },
        { action: "press", ref: "e1", key: "Enter" },
      ],
      includeSnapshot: true,
    });
    expect(op.params).not.toHaveProperty("action");
    answerResult(session, {
      ok: true,
      url: "https://login.test/",
      title: "t",
      urlChanged: false,
      actions: [
        { action: "fill", ok: true },
        { action: "press", ok: true },
      ],
      snapshot: '- heading "Fake"',
    });
    await expect(pending).resolves.toEqual({
      ok: true,
      url: "https://login.test/",
      title: "t",
      urlChanged: false,
      actions: [
        { action: "fill", ok: true },
        { action: "press", ok: true },
      ],
      snapshot: '- heading "Fake"',
    });
  });

  test("SpeedUp Phase 2: browserAct parses a fail-fast batch answer", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserAct("sess-1", {
      actions: [
        { action: "click", ref: "e1" },
        { action: "click", ref: "e2" },
      ],
    });
    answerResult(session, {
      ok: false,
      url: "https://login.test/",
      title: "t",
      urlChanged: false,
      actions: [{ action: "click", ok: false, code: "act_native_control", message: "refused" }],
      stoppedReason: "error",
      snapshotOmitted: "snapshot_too_large",
    });
    await expect(pending).resolves.toEqual({
      ok: false,
      url: "https://login.test/",
      title: "t",
      urlChanged: false,
      actions: [{ action: "click", ok: false, code: "act_native_control", message: "refused" }],
      stoppedReason: "error",
      snapshotOmitted: "snapshot_too_large",
    });
  });

  test("SpeedUp Phase 2: browserNavigate sends waitUntil/includeSnapshot and parses the snapshot", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserNavigate("sess-1", "https://login.test/", {
      waitUntil: "domcontentloaded",
      includeSnapshot: true,
    });
    const op = session.lastOp();
    expect(op.method).toBe("browser.navigate");
    expect(op.params).toEqual({
      sessionId: "sess-1",
      url: "https://login.test/",
      waitUntil: "domcontentloaded",
      includeSnapshot: true,
    });
    answerResult(session, {
      url: "https://login.test/",
      title: "t",
      snapshot: '- heading "Fake"',
    });
    await expect(pending).resolves.toEqual({
      url: "https://login.test/",
      title: "t",
      snapshot: '- heading "Fake"',
    });
  });

  test("SpeedUp Phase 2: browserNavigate parses a structured snapshot omission", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserNavigate("sess-1", "https://login.test/", {
      includeSnapshot: true,
    });
    answerResult(session, {
      url: "https://login.test/",
      title: "t",
      snapshotOmitted: "snapshot_too_large",
    });
    await expect(pending).resolves.toEqual({
      url: "https://login.test/",
      title: "t",
      snapshotOmitted: "snapshot_too_large",
    });
  });

  test("browserNavigate passes the challenge state and httpStatus through", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserNavigate("sess-1", "https://login.test/");
    answerResult(session, {
      url: "https://login.test/",
      title: "Just a moment...",
      challenge: { detected: true, kind: "cloudflare" },
      httpStatus: 404,
    });
    await expect(pending).resolves.toEqual({
      url: "https://login.test/",
      title: "Just a moment...",
      challenge: { detected: true, kind: "cloudflare" },
      httpStatus: 404,
    });
  });

  test("browserNavigate tolerates an absent challenge (older Hub) and rejects a bad kind", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserNavigate("sess-1", "https://login.test/");
    answerResult(session, { url: "https://login.test/", title: "T" });
    await expect(pending).resolves.toEqual({ url: "https://login.test/", title: "T" });

    const pending2 = api.browserNavigate("sess-1", "https://login.test/");
    answerResult(session, {
      url: "https://login.test/",
      title: "T",
      challenge: { detected: true, kind: "bogus" },
    });
    await expect(pending2).rejects.toThrow("malformed challenge state");
  });

  test("browserSnapshot passes the challenge state through", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserSnapshot("sess-1");
    answerResult(session, {
      snapshot: '- heading "Fake"',
      challenge: { detected: true, kind: null },
    });
    await expect(pending).resolves.toEqual({
      snapshot: '- heading "Fake"',
      challenge: { detected: true, kind: null },
    });
  });

  test("browserFillSecret passes status+challenge through and tolerates their absence", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserFillSecret("sess-1", "poc-login");
    answerResult(session, {
      filled: [],
      status: "challenge",
      challenge: { detected: true, kind: "cloudflare" },
    });
    await expect(pending).resolves.toEqual({
      filled: [],
      status: "challenge",
      challenge: { detected: true, kind: "cloudflare" },
    });

    const pending2 = api.browserFillSecret("sess-1", "poc-login");
    answerResult(session, { filled: ["username", "username"] });
    // Older Hub: no status; duplicate field names are still deduped.
    await expect(pending2).resolves.toEqual({ filled: ["username"] });
  });

  test("browserFillSecret rejects a malformed status (fail closed)", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserFillSecret("sess-1", "poc-login");
    answerResult(session, { filled: [], status: "maybe" });
    await expect(pending).rejects.toThrow("malformed result");
  });

  test("browserFillSecret parses the waiting_human approval branch (0.10.0 PR 3)", async () => {
    const { session, api } = apiWithBrowserOps();
    const operationId = `op_${"0123456789abcdef".repeat(3)}`;
    const pending = api.browserFillSecret("sess-1", "poc-login");
    answerResult(session, {
      status: "waiting_human",
      operationId,
      expiresAt: "2026-01-01T00:05:00.000Z",
      summary: 'Fill login secret "poc-login" on login.test',
    });
    await expect(pending).resolves.toEqual({
      status: "waiting_human",
      operationId,
      expiresAt: "2026-01-01T00:05:00.000Z",
      summary: 'Fill login secret "poc-login" on login.test',
    });
  });

  test("browserFillSecret rejects a malformed waiting_human branch (fail closed)", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserFillSecret("sess-1", "poc-login");
    // The branch guard passes (status + operationId) but expiresAt/summary are
    // missing: fail closed instead of handing out a partial waiting result.
    answerResult(session, { status: "waiting_human", operationId: "op_abc" });
    await expect(pending).rejects.toThrow("malformed result");
  });

  test("browserFillSecret attaches a fresh per-call idempotencyKey (0.10.0 PR 3)", async () => {
    const { session, api } = apiWithBrowserOps();

    const first = api.browserFillSecret("sess-1", "poc-login");
    const firstOp = session.lastOp();
    expect(firstOp.method).toBe("browser.fill_secret");
    expect(firstOp.idempotencyKey).toMatch(/^fill_[0-9a-f-]{36}$/);
    answerResult(session, { filled: ["password"], status: "filled" });
    await expect(first).resolves.toEqual({ filled: ["password"], status: "filled" });

    // A second call carries a DIFFERENT fresh key (never a reused one), so a
    // safe retry cannot be deduped against an earlier fill.
    const second = api.browserFillSecret("sess-1", "poc-login");
    const secondOp = session.lastOp();
    expect(secondOp.idempotencyKey).toMatch(/^fill_[0-9a-f-]{36}$/);
    expect(secondOp.idempotencyKey).not.toBe(firstOp.idempotencyKey);
    answerResult(session, { filled: ["password"], status: "filled" });
    await expect(second).resolves.toEqual({ filled: ["password"], status: "filled" });
  });
});

// ---------------------------------------------------------------------------
// 0.9.19 browser.reload: a plain op like browser.navigate (NOT the
// egress-coordinator pattern browser.close uses), the navigate result shape,
// the browser-op deadline group and the non-retryable classification.
// ---------------------------------------------------------------------------

describe("0.9.19 browser.reload op", () => {
  function apiWithReload() {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = [...session.advertisedCapabilities, "browser.reload"];
    const api = new TcpApi(CONFIG, session);
    return { session, api };
  }

  function answerResult(session: FakeExclaveSession, result: Record<string, unknown>): void {
    const op = session.lastOp();
    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result }));
  }

  test("browserReload sends the browser.reload op with sessionId only when no options are given", async () => {
    const { session, api } = apiWithReload();
    const pending = api.browserReload("sess-1");
    const op = session.lastOp();
    expect(op.method).toBe("browser.reload");
    expect(op.params).toEqual({ sessionId: "sess-1" });
    answerResult(session, { url: "https://login.test/", title: "T" });
    await expect(pending).resolves.toEqual({ url: "https://login.test/", title: "T" });
  });

  test("browserReload forwards waitUntil/includeSnapshot/snapshotMode/includeScreenshot", async () => {
    const { session, api } = apiWithReload();
    const pending = api.browserReload("sess-1", {
      waitUntil: "domcontentloaded",
      includeSnapshot: true,
      snapshotMode: "compact",
      includeScreenshot: true,
    });
    const op = session.lastOp();
    expect(op.method).toBe("browser.reload");
    expect(op.params).toEqual({
      sessionId: "sess-1",
      waitUntil: "domcontentloaded",
      includeSnapshot: true,
      snapshotMode: "compact",
      includeScreenshot: true,
    });
    // No url field ever rides the reload op.
    expect(op.params).not.toHaveProperty("url");
    answerResult(session, {
      url: "https://login.test/",
      title: "T",
      snapshot: '- heading "Fake"',
      screenshot: { imageBase64: "aGVsbG8=", mimeType: "image/jpeg", bytes: 5 },
    });
    await expect(pending).resolves.toEqual({
      url: "https://login.test/",
      title: "T",
      snapshot: '- heading "Fake"',
      screenshot: { imageBase64: "aGVsbG8=", mimeType: "image/jpeg", bytes: 5 },
    });
  });

  test("browserReload parses the navigate-shaped result (challenge/httpStatus/omission markers)", async () => {
    const { session, api } = apiWithReload();
    const pending = api.browserReload("sess-1", { includeSnapshot: true });
    answerResult(session, {
      url: "https://login.test/",
      title: "Just a moment...",
      challenge: { detected: true, kind: "cloudflare" },
      httpStatus: 503,
      snapshotOmitted: "snapshot_too_large",
      screenshotOmitted: "sensitive_page",
      screenshotUnchanged: true,
    });
    await expect(pending).resolves.toEqual({
      url: "https://login.test/",
      title: "Just a moment...",
      challenge: { detected: true, kind: "cloudflare" },
      httpStatus: 503,
      snapshotOmitted: "snapshot_too_large",
      screenshotOmitted: "sensitive_page",
      screenshotUnchanged: true,
    });
  });

  test("browserReload rejects a malformed result with the reload op wording (fail closed)", async () => {
    const { session, api } = apiWithReload();
    for (const result of [{ url: 42, title: "T" }, { title: "T" }]) {
      const pending = api.browserReload("sess-1");
      answerResult(session, result);
      await expect(pending).rejects.toThrow("muzzle: browser.reload returned a malformed result");
    }
    // The nested challenge keeps its specific wording (same contract as navigate).
    for (const challenge of [
      { detected: true, kind: "bogus" },
      { detected: "yes", kind: null },
    ]) {
      const pending = api.browserReload("sess-1");
      answerResult(session, { url: "https://x.test/", title: "T", challenge });
      await expect(pending).rejects.toThrow("malformed challenge state");
    }
  });

  test("browserReload resolves to the browser-op deadline group and is NOT retryable", async () => {
    const { session, api } = apiWithReload();
    const pending = api.browserReload("sess-1");
    // The shared protocol matrix: browser.reload joins the 40 s client /
    // 35 s Hub browser-op group, so the wire carries the Hub-safe 35 s cap.
    expect(session.lastOp().deadlineMs).toBe(35_000);
    answerResult(session, { url: "https://login.test/", title: "T" });
    await pending;
    // A timeout may mean the reload already applied — never auto-retry.
    expect(isRetryableOp("browser.reload")).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Browser op result DTO guards: malformed shapes fail closed with the existing
// wording, version-skew shapes (absent optional fields, unknown extra fields
// from a NEWER Hub, null title) are tolerated.
// ---------------------------------------------------------------------------

describe("browser op result DTO guards (malformed vs version-skew)", () => {
  function apiWithOps(ops: string[]) {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = [...session.advertisedCapabilities, ...ops];
    const api = new TcpApi(CONFIG, session);
    return { session, api };
  }

  function answerResult(session: FakeExclaveSession, result: Record<string, unknown>): void {
    const op = session.lastOp();
    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result }));
  }

  test("browserNavigate rejects malformed challenge shapes with the challenge wording", async () => {
    const { session, api } = apiWithOps(["browser.navigate"]);
    const bad = [
      { url: "https://x.test/", title: "T", challenge: "not-an-object" },
      { url: "https://x.test/", title: "T", challenge: { kind: "cloudflare" } },
      { url: "https://x.test/", title: "T", challenge: { detected: "yes", kind: null } },
      { url: "https://x.test/", title: "T", challenge: { detected: true } },
    ];
    for (const result of bad) {
      const pending = api.browserNavigate("sess-1", "https://x.test/");
      answerResult(session, result);
      await expect(pending).rejects.toThrow("malformed challenge state");
    }
  });

  test("browserNavigate rejects a non-string url/title with the op wording", async () => {
    const { session, api } = apiWithOps(["browser.navigate"]);
    for (const result of [
      { url: 42, title: "T" },
      { url: "https://x.test/", title: null },
      { title: "T" },
    ]) {
      const pending = api.browserNavigate("sess-1", "https://x.test/");
      answerResult(session, result);
      await expect(pending).rejects.toThrow("muzzle: browser.navigate returned a malformed result");
    }
  });

  test("browserNavigate tolerates unknown extra fields from a newer Hub", async () => {
    const { session, api } = apiWithOps(["browser.navigate"]);
    const pending = api.browserNavigate("sess-1", "https://x.test/");
    answerResult(session, {
      url: "https://x.test/",
      title: "T",
      challenge: { detected: false, kind: null, futureField: 1 },
      futureTopLevel: "ignored",
    });
    await expect(pending).resolves.toEqual({
      url: "https://x.test/",
      title: "T",
      challenge: { detected: false, kind: null },
    });
  });

  test("browserSnapshot rejects a malformed snapshot and tolerates skew", async () => {
    const { session, api } = apiWithOps(["browser.snapshot"]);
    const bad = api.browserSnapshot("sess-1");
    answerResult(session, { snapshot: 42 });
    await expect(bad).rejects.toThrow("muzzle: browser.snapshot returned a malformed result");

    const ok = api.browserSnapshot("sess-1");
    answerResult(session, { snapshot: "- heading", futureField: true });
    await expect(ok).resolves.toEqual({ snapshot: "- heading" });
  });

  test("browserAct accepts a null title and rejects a non-boolean ok", async () => {
    const { session, api } = apiWithOps(["browser.act"]);
    const withNullTitle = api.browserAct("sess-1", { action: "click", ref: "e1" });
    answerResult(session, { ok: true, title: null, urlChanged: false });
    await expect(withNullTitle).resolves.toEqual({ ok: true, title: null, urlChanged: false });

    for (const result of [{ ok: "yes" }, { ok: true, url: 42 }, { ok: true, title: 42 }]) {
      const pending = api.browserAct("sess-1", { action: "click", ref: "e1" });
      answerResult(session, result);
      await expect(pending).rejects.toThrow("muzzle: browser.act returned a malformed result");
    }
  });

  test("browserFillSecret rejects a non-array filled and a malformed challenge", async () => {
    const { session, api } = apiWithOps(["browser.fill_secret"]);
    const badFilled = api.browserFillSecret("sess-1", "poc-login");
    answerResult(session, { filled: "username" });
    await expect(badFilled).rejects.toThrow(
      "muzzle: browser.fill_secret returned a malformed result",
    );

    const badItem = api.browserFillSecret("sess-1", "poc-login");
    answerResult(session, { filled: ["username", 42] });
    await expect(badItem).rejects.toThrow(
      "muzzle: browser.fill_secret returned a malformed result",
    );

    const badChallenge = api.browserFillSecret("sess-1", "poc-login");
    answerResult(session, { filled: [], challenge: { detected: true, kind: "bogus" } });
    await expect(badChallenge).rejects.toThrow("malformed challenge state");
  });

  test("browserClose validates ok and the recording descriptor with their own wording", async () => {
    const { session, api } = apiWithOps(["browser.close"]);
    const descriptor = {
      artifactId: "f".repeat(32),
      mimeType: "video/webm",
      byteLength: 1024,
      sha256: "b".repeat(64),
      expiresAt: 1_800_000_000_000,
    };

    // Valid recording descriptor passes through (metadata only).
    const ok = api.browserClose("sess-1");
    answerResult(session, { ok: true, recording: descriptor });
    await expect(ok).resolves.toEqual({ ok: true, recording: descriptor });

    // No recording (older Hub / no recordVideo) stays {ok} only.
    const plain = api.browserClose("sess-1");
    answerResult(session, { ok: true });
    await expect(plain).resolves.toEqual({ ok: true });

    // Bad ok -> the op wording.
    const badOk = api.browserClose("sess-1");
    answerResult(session, { ok: "yes" });
    await expect(badOk).rejects.toThrow("muzzle: browser.close returned a malformed result");

    // Malformed recording shapes -> the recording wording.
    for (const result of [
      { ok: true, recording: "not-an-object" },
      { ok: true, recording: { ...descriptor, sha256: "not-hex" } },
      { ok: true, recording: { ...descriptor, mimeType: "video/mp4" } },
      { ok: true, recording: { ...descriptor, extraKey: 1 } },
    ]) {
      const pending = api.browserClose("sess-1");
      answerResult(session, result);
      await expect(pending).rejects.toThrow(
        "muzzle: browser.close returned a malformed recording descriptor",
      );
    }
  });

  test("browserScreenshot rejects a malformed inline answer with the op wording", async () => {
    const { session, api } = apiWithOps(["browser.screenshot"]);
    for (const result of [
      { imageBase64: 42, mimeType: "image/jpeg" },
      { mimeType: "image/jpeg" },
    ]) {
      const pending = api.browserScreenshot("sess-1");
      answerResult(session, result);
      await expect(pending).rejects.toThrow(
        "muzzle: browser.screenshot returned a malformed result",
      );
    }
  });

  test("browserClose passes profileSaved through and rejects a non-boolean one", async () => {
    const { session, api } = apiWithOps(["browser.close"]);

    const saved = api.browserClose("sess-1");
    answerResult(session, { ok: true, profileSaved: true });
    await expect(saved).resolves.toEqual({ ok: true, profileSaved: true });

    // Older Hub / unnamed session: no profileSaved, result stays {ok}.
    const plain = api.browserClose("sess-1");
    answerResult(session, { ok: true });
    await expect(plain).resolves.toEqual({ ok: true });

    const bad = api.browserClose("sess-1");
    answerResult(session, { ok: true, profileSaved: "yes" });
    await expect(bad).rejects.toThrow("muzzle: browser.close returned a malformed result");
  });

  test("browserProfilesList sends an empty params object and rebuilds each summary", async () => {
    const { session, api } = apiWithOps(["browser.profiles.list"]);
    const pending = api.browserProfilesList();
    const op = session.lastOp();
    expect(op.method).toBe("browser.profiles.list");
    expect(op.params).toEqual({});
    answerResult(session, {
      profiles: [
        {
          name: "work",
          lastUsedAt: 1_800_000_000_000,
          expiresAt: 1_802_592_000_000,
          inUse: false,
          futureField: "stripped",
        },
        {
          name: "personal",
          lastUsedAt: 1_799_000_000_000,
          expiresAt: 1_801_592_000_000,
          inUse: true,
        },
      ],
      futureTopLevel: "ignored",
    });
    // Field-by-field rebuild: the per-summary extra key is stripped, the
    // top-level extra key is tolerated (version skew).
    await expect(pending).resolves.toEqual({
      profiles: [
        {
          name: "work",
          lastUsedAt: 1_800_000_000_000,
          expiresAt: 1_802_592_000_000,
          inUse: false,
        },
        {
          name: "personal",
          lastUsedAt: 1_799_000_000_000,
          expiresAt: 1_801_592_000_000,
          inUse: true,
        },
      ],
    });
  });

  test("browserProfilesList rejects malformed answers (fail closed)", async () => {
    const { session, api } = apiWithOps(["browser.profiles.list"]);
    for (const result of [
      {},
      { profiles: "not-an-array" },
      { profiles: [{ name: "work" }] },
      {
        profiles: [{ name: ".hidden", lastUsedAt: 1, expiresAt: 2, inUse: false }],
      },
      {
        profiles: [{ name: "work", lastUsedAt: "yesterday", expiresAt: 2, inUse: false }],
      },
      {
        profiles: [{ name: "work", lastUsedAt: 1, expiresAt: 2, inUse: "no" }],
      },
      { profiles: [42] },
    ]) {
      const pending = api.browserProfilesList();
      answerResult(session, result);
      await expect(pending).rejects.toThrow(
        "muzzle: browser.profiles.list returned a malformed result",
      );
    }
  });

  test("browserProfileDelete sends the profile name and returns ok", async () => {
    const { session, api } = apiWithOps(["browser.profile.delete"]);
    const pending = api.browserProfileDelete("work");
    const op = session.lastOp();
    expect(op.method).toBe("browser.profile.delete");
    expect(op.params).toEqual({ profile: "work" });
    answerResult(session, { ok: true, futureField: "ignored" });
    await expect(pending).resolves.toEqual({ ok: true });
  });

  test("browserProfileDelete rejects a malformed answer and surfaces Hub errors", async () => {
    const { session, api } = apiWithOps(["browser.profile.delete"]);

    const bad = api.browserProfileDelete("work");
    answerResult(session, { ok: "yes" });
    await expect(bad).rejects.toThrow("muzzle: browser.profile.delete returned a malformed result");

    // Hub error codes propagate verbatim (profile_in_use, not_found, ...).
    const inUse = api.browserProfileDelete("work");
    const op = session.lastOp();
    session.emitAnswer(
      ErrorMessage.build({
        opId: op.opId,
        code: "profile_in_use",
        message: "Profile is bound to a live session; close it first.",
        retryable: false,
      }),
    );
    await expect(inUse).rejects.toThrow("muzzle: profile_in_use");
  });

  test("screenshotUnchanged: false is omitted from navigate/reload/act results", async () => {
    const { session, api } = apiWithOps(["browser.navigate", "browser.reload", "browser.act"]);
    // false is the dedup marker's off state — only `true` rides into the
    // public result; a non-boolean still fails closed.
    const navigated = api.browserNavigate("sess-1", "https://x.test/");
    answerResult(session, { url: "https://x.test/", title: "T", screenshotUnchanged: false });
    await expect(navigated).resolves.toEqual({ url: "https://x.test/", title: "T" });

    const reloaded = api.browserReload("sess-1");
    answerResult(session, { url: "https://x.test/", title: "T", screenshotUnchanged: false });
    await expect(reloaded).resolves.toEqual({ url: "https://x.test/", title: "T" });

    const acted = api.browserAct("sess-1", { action: "click", ref: "e1" });
    answerResult(session, { ok: true, screenshotUnchanged: false });
    await expect(acted).resolves.toEqual({ ok: true });

    const bad = api.browserNavigate("sess-1", "https://x.test/");
    answerResult(session, { url: "https://x.test/", title: "T", screenshotUnchanged: "yes" });
    await expect(bad).rejects.toThrow("muzzle: browser.navigate returned a malformed result");
  });

  test("multi-invalid results keep the leading-field error precedence", async () => {
    const { session, api } = apiWithOps(["browser.navigate", "browser.act"]);
    // url/ok are declared BEFORE the tail capture fields; with abortEarly the
    // first field's issue wins, so a bad leading field masks a bad download
    // descriptor — the generic op wording, not the descriptor wording.
    const badNavigate = api.browserNavigate("sess-1", "https://x.test/");
    answerResult(session, { url: 42, title: "T", download: {} });
    await expect(badNavigate).rejects.toThrow(
      "muzzle: browser.navigate returned a malformed result",
    );

    const badAct = api.browserAct("sess-1", { action: "click", ref: "e1" });
    answerResult(session, { ok: "yes", download: {} });
    await expect(badAct).rejects.toThrow("muzzle: browser.act returned a malformed result");

    // Well-formed leading fields let the descriptor wording through.
    const badDownload = api.browserNavigate("sess-1", "https://x.test/");
    answerResult(session, { url: "https://x.test/", title: "T", download: {} });
    await expect(badDownload).rejects.toThrow(
      "muzzle: browser.navigate returned a malformed download descriptor",
    );
  });
});

// ---------------------------------------------------------------------------
// 0.9.2 compact snapshot mode: op param forwarding (mode / maxDepth /
// snapshotMode ride the browser.* ops; absent fields keep the old wire shape)
// ---------------------------------------------------------------------------

describe("0.9.2 snapshot mode op param forwarding", () => {
  function apiWithBrowserOps() {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = [
      ...session.advertisedCapabilities,
      "browser.navigate",
      "browser.snapshot",
      "browser.act",
    ];
    const api = new TcpApi(CONFIG, session);
    return { session, api };
  }

  function answerResult(session: FakeExclaveSession, result: Record<string, unknown>): void {
    const op = session.lastOp();
    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result }));
  }

  test("browserSnapshot forwards mode and maxDepth; {} keeps the old wire shape", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserSnapshot("sess-1", { mode: "interactive", maxDepth: 4 });
    expect(session.lastOp().method).toBe("browser.snapshot");
    expect(session.lastOp().params).toEqual({
      sessionId: "sess-1",
      mode: "interactive",
      maxDepth: 4,
    });
    answerResult(session, { snapshot: '- button "Save" [ref=e5]' });
    await expect(pending).resolves.toEqual({ snapshot: '- button "Save" [ref=e5]' });

    const plain = api.browserSnapshot("sess-1");
    expect(session.lastOp().params).toEqual({ sessionId: "sess-1" });
    answerResult(session, { snapshot: '- heading "Fake"' });
    await expect(plain).resolves.toEqual({ snapshot: '- heading "Fake"' });
  });

  test("browserNavigate forwards snapshotMode with includeSnapshot", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserNavigate("sess-1", "https://example.com/", {
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    expect(session.lastOp().method).toBe("browser.navigate");
    expect(session.lastOp().params).toEqual({
      sessionId: "sess-1",
      url: "https://example.com/",
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    answerResult(session, { url: "https://example.com/", title: "T" });
    await expect(pending).resolves.toMatchObject({ url: "https://example.com/" });
  });

  test("browserAct forwards snapshotMode with includeSnapshot", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserAct("sess-1", {
      action: "click",
      ref: "e5",
      includeSnapshot: true,
      snapshotMode: "interactive",
    });
    expect(session.lastOp().method).toBe("browser.act");
    expect(session.lastOp().params).toEqual({
      sessionId: "sess-1",
      action: "click",
      ref: "e5",
      includeSnapshot: true,
      snapshotMode: "interactive",
    });
    answerResult(session, { ok: true });
    await expect(pending).resolves.toMatchObject({ ok: true });
  });
});

describe("0.9.3 inline screenshot op param forwarding and result parsing", () => {
  function apiWithBrowserOps() {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = [
      ...session.advertisedCapabilities,
      "browser.navigate",
      "browser.act",
    ];
    const api = new TcpApi(CONFIG, session);
    return { session, api };
  }

  function answerResult(session: FakeExclaveSession, result: Record<string, unknown>): void {
    const op = session.lastOp();
    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result }));
  }

  const shot = { imageBase64: "aGVsbG8=", mimeType: "image/jpeg" as const, bytes: 5 };

  test("browserNavigate forwards includeScreenshot and parses the inline screenshot", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserNavigate("sess-1", "https://example.com/", {
      includeScreenshot: true,
    });
    expect(session.lastOp().method).toBe("browser.navigate");
    expect(session.lastOp().params).toEqual({
      sessionId: "sess-1",
      url: "https://example.com/",
      includeScreenshot: true,
    });
    answerResult(session, { url: "https://example.com/", title: "T", screenshot: shot });
    await expect(pending).resolves.toEqual({
      url: "https://example.com/",
      title: "T",
      screenshot: shot,
    });
  });

  test("browserNavigate parses screenshotOmitted and screenshotUnchanged", async () => {
    const { session, api } = apiWithBrowserOps();
    const omitted = api.browserNavigate("sess-1", "https://example.com/");
    answerResult(session, {
      url: "https://example.com/",
      title: "T",
      screenshotOmitted: "sensitive_page",
    });
    await expect(omitted).resolves.toEqual({
      url: "https://example.com/",
      title: "T",
      screenshotOmitted: "sensitive_page",
    });
    const unchanged = api.browserNavigate("sess-1", "https://example.com/");
    answerResult(session, {
      url: "https://example.com/",
      title: "T",
      screenshotUnchanged: true,
    });
    await expect(unchanged).resolves.toEqual({
      url: "https://example.com/",
      title: "T",
      screenshotUnchanged: true,
    });
  });

  test("browserNavigate rejects a malformed inline screenshot (fail closed)", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserNavigate("sess-1", "https://example.com/", {
      includeScreenshot: true,
    });
    answerResult(session, {
      url: "https://example.com/",
      title: "T",
      screenshot: { imageBase64: 42, mimeType: "image/png", bytes: -1 },
    });
    await expect(pending).rejects.toThrow(/malformed/);
    const badReason = api.browserNavigate("sess-1", "https://example.com/");
    answerResult(session, {
      url: "https://example.com/",
      title: "T",
      screenshotOmitted: "not_a_reason",
    });
    await expect(badReason).rejects.toThrow(/malformed/);
  });

  test("browserAct forwards includeScreenshot and parses the inline screenshot fields", async () => {
    const { session, api } = apiWithBrowserOps();
    const pending = api.browserAct("sess-1", {
      action: "click",
      ref: "e5",
      includeScreenshot: true,
    });
    expect(session.lastOp().method).toBe("browser.act");
    expect(session.lastOp().params).toEqual({
      sessionId: "sess-1",
      action: "click",
      ref: "e5",
      includeScreenshot: true,
    });
    answerResult(session, {
      ok: true,
      url: "https://example.com/",
      title: "T",
      urlChanged: false,
      screenshot: shot,
    });
    await expect(pending).resolves.toEqual({
      ok: true,
      url: "https://example.com/",
      title: "T",
      urlChanged: false,
      screenshot: shot,
    });
    const omitted = api.browserAct("sess-1", { action: "click", ref: "e5" });
    answerResult(session, { ok: true, screenshotOmitted: "too_large" });
    await expect(omitted).resolves.toEqual({ ok: true, screenshotOmitted: "too_large" });
  });
});

// ---------------------------------------------------------------------------
// Navigator file download support: the browser.downloads op, the per-session
// descriptor cache (populated from navigate/act results and downloads
// answers, cleared on close) and the client-local save flow (bytes fetched
// over the egress manager, then written atomically to a local path).
// ---------------------------------------------------------------------------

describe("TcpApi browser downloads (navigator file download support)", () => {
  const GRANT = {
    sessionId: "bs_dl-1",
    exclaveId: "ex_test",
    token: "a".repeat(64),
    grantExpiresAt: 1_800_000_000_000,
    hubBootId: "123e4567-e89b-42d3-a456-426614174000",
    ingressHost: "navigator.example",
    ingressPort: 9444,
    ingressSpkiPins: ["sha256/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG="],
    allowedPorts: [443],
  };

  const PAYLOAD = Buffer.from("hello download");
  const DESCRIPTOR = {
    artifactId: "c".repeat(32),
    filename: "report.pdf",
    mimeType: "application/octet-stream",
    byteLength: PAYLOAD.length,
    sha256: createHash("sha256").update(PAYLOAD).digest("hex"),
    expiresAt: 1_800_000_000_000,
  };

  class FetchManager {
    started = false;
    stoppedWith: string | null = null;
    readonly fetchCalls: Array<{ artifact: unknown; maxBytes?: number }> = [];
    constructor(private readonly payload: Buffer | Error) {}
    start(): void {
      this.started = true;
    }
    waitReady(): Promise<boolean> {
      return Promise.resolve(true);
    }
    stop(reason?: string): void {
      this.stoppedWith = reason ?? "stopped";
    }
    fetchArtifact(artifact: unknown, opts?: { maxBytes?: number }): Promise<Buffer> {
      this.fetchCalls.push({ artifact, maxBytes: opts?.maxBytes });
      if (this.payload instanceof Error) return Promise.reject(this.payload);
      return Promise.resolve(this.payload);
    }
  }

  let dir: string;
  let previousDownloadDir: string | undefined;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "muzzle-dl-"));
    // 0.10.4 T26a: browser_download_save is confined to the safe download
    // root (MUZZLE_DOWNLOAD_DIR, default <cwd>/muzzle-downloads) — point the
    // root at this suite's temp dir so the saves below stay inside it.
    previousDownloadDir = process.env.MUZZLE_DOWNLOAD_DIR;
    process.env.MUZZLE_DOWNLOAD_DIR = dir;
  });
  afterAll(() => {
    if (previousDownloadDir === undefined) {
      delete process.env.MUZZLE_DOWNLOAD_DIR;
    } else {
      process.env.MUZZLE_DOWNLOAD_DIR = previousDownloadDir;
    }
    rmSync(dir, { recursive: true, force: true });
  });

  function dlSession(ops: string[]): FakeExclaveSession {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = [...session.advertisedCapabilities, ...ops];
    return session;
  }

  function answerResult(session: FakeExclaveSession, result: Record<string, unknown>): void {
    const op = session.lastOp();
    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result }));
  }

  function makeApi(session: FakeExclaveSession, manager: FetchManager): TcpApi {
    return new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });
  }

  /** Open a browser session so the egress manager is registered. */
  async function openSession(session: FakeExclaveSession, api: TcpApi): Promise<void> {
    const open = api.browserOpen();
    answerResult(session, { sessionId: GRANT.sessionId, grant: GRANT });
    await open;
  }

  /** Open a session and cache DESCRIPTOR via a browser.downloads answer. */
  async function openWithCachedDownload(
    manager: FetchManager,
  ): Promise<{ session: FakeExclaveSession; api: TcpApi }> {
    const session = dlSession(["browser.open", "browser.downloads"]);
    const api = makeApi(session, manager);
    await openSession(session, api);
    const listed = api.browserDownloads(GRANT.sessionId);
    answerResult(session, { downloads: [DESCRIPTOR] });
    await listed;
    return { session, api };
  }

  test("browserDownloads calls the browser.downloads op, returns and caches the descriptors", async () => {
    const session = dlSession(["browser.open", "browser.downloads"]);
    const manager = new FetchManager(PAYLOAD);
    const api = makeApi(session, manager);
    await openSession(session, api);

    const pending = api.browserDownloads(GRANT.sessionId);
    const op = session.lastOp();
    expect(op.method).toBe("browser.downloads");
    expect(op.params).toEqual({ sessionId: GRANT.sessionId });
    answerResult(session, { downloads: [DESCRIPTOR] });
    await expect(pending).resolves.toEqual([DESCRIPTOR]);

    // The answered descriptors are cached: a save needs no re-list.
    const destPath = join(dir, "listed.bin");
    const saved = await api.browserDownloadSave({
      sessionId: GRANT.sessionId,
      artifactId: DESCRIPTOR.artifactId,
      destPath,
    });
    expect(saved).toEqual({
      path: destPath,
      byteLength: PAYLOAD.length,
      sha256: DESCRIPTOR.sha256,
    });
    expect(readFileSync(destPath).equals(PAYLOAD)).toBe(true);
    // The fetch rode the egress manager with the media descriptor rebuilt
    // field-by-field (the download-only filename key is not passed to the
    // strict media descriptor DTO) and the default per-MIME cap.
    expect(manager.fetchCalls).toEqual([
      {
        artifact: {
          artifactId: DESCRIPTOR.artifactId,
          mimeType: DESCRIPTOR.mimeType,
          byteLength: DESCRIPTOR.byteLength,
          sha256: DESCRIPTOR.sha256,
          expiresAt: DESCRIPTOR.expiresAt,
        },
        maxBytes: undefined,
      },
    ]);
  });

  test("browserDownloads fails closed on malformed descriptor items (strict item DTO)", async () => {
    const session = dlSession(["browser.downloads"]);
    const api = new TcpApi(CONFIG, session);

    const badSha = api.browserDownloads("sess-1");
    answerResult(session, { downloads: [{ ...DESCRIPTOR, sha256: "not-hex" }] });
    await expect(badSha).rejects.toThrow(
      "muzzle: browser.downloads returned a malformed download descriptor",
    );

    const badFilename = api.browserDownloads("sess-1");
    answerResult(session, { downloads: [{ ...DESCRIPTOR, filename: "../evil.sh" }] });
    await expect(badFilename).rejects.toThrow("malformed download descriptor");

    const extraKey = api.browserDownloads("sess-1");
    answerResult(session, { downloads: [{ ...DESCRIPTOR, bogus: 1 }] });
    await expect(extraKey).rejects.toThrow("malformed download descriptor");

    const notArray = api.browserDownloads("sess-1");
    answerResult(session, { downloads: "nope" });
    await expect(notArray).rejects.toThrow("malformed");
  });

  test("browserNavigate/browserAct results expose the download descriptor and cache it", async () => {
    const session = dlSession(["browser.open", "browser.navigate", "browser.act"]);
    const manager = new FetchManager(PAYLOAD);
    const api = makeApi(session, manager);
    await openSession(session, api);

    const nav = api.browserNavigate(GRANT.sessionId, "https://example.com/report");
    answerResult(session, {
      url: "https://example.com/report",
      title: "Report",
      download: DESCRIPTOR,
    });
    const navResult = await nav;
    expect(navResult.download).toEqual(DESCRIPTOR);

    const act = api.browserAct(GRANT.sessionId, { action: "click", ref: "e5" });
    answerResult(session, { ok: true, download: DESCRIPTOR });
    const actResult = await act;
    expect(actResult.download).toEqual(DESCRIPTOR);

    // Cached from the navigate/act results: save without any downloads call.
    const destPath = join(dir, "from-act.bin");
    const saved = await api.browserDownloadSave({
      sessionId: GRANT.sessionId,
      artifactId: DESCRIPTOR.artifactId,
      destPath,
    });
    expect(saved.sha256).toBe(DESCRIPTOR.sha256);
    expect(readFileSync(destPath).equals(PAYLOAD)).toBe(true);
  });

  test("0.9.19: a browserReload result exposes the download descriptor and caches it", async () => {
    const session = dlSession(["browser.open", "browser.reload"]);
    const manager = new FetchManager(PAYLOAD);
    const api = makeApi(session, manager);
    await openSession(session, api);

    const reload = api.browserReload(GRANT.sessionId);
    const op = session.lastOp();
    expect(op.method).toBe("browser.reload");
    answerResult(session, {
      url: "https://example.com/report",
      title: "Report",
      download: DESCRIPTOR,
    });
    const reloadResult = await reload;
    expect(reloadResult.download).toEqual(DESCRIPTOR);

    // Cached from the reload result: save without any downloads call.
    const destPath = join(dir, "from-reload.bin");
    const saved = await api.browserDownloadSave({
      sessionId: GRANT.sessionId,
      artifactId: DESCRIPTOR.artifactId,
      destPath,
    });
    expect(saved.sha256).toBe(DESCRIPTOR.sha256);
    expect(readFileSync(destPath).equals(PAYLOAD)).toBe(true);
  });

  test("0.9.19: a malformed download descriptor on reload fails closed with the reload wording", async () => {
    const session = dlSession(["browser.reload"]);
    const api = new TcpApi(CONFIG, session);
    const pending = api.browserReload("sess-1");
    answerResult(session, {
      url: "https://example.com/",
      title: "T",
      download: { ...DESCRIPTOR, filename: "../evil.sh" },
    });
    await expect(pending).rejects.toThrow(
      "muzzle: browser.reload returned a malformed download descriptor",
    );
  });

  test("a navigate answer without a download field stays clean (version skew)", async () => {
    const session = dlSession(["browser.navigate"]);
    const api = new TcpApi(CONFIG, session);
    const pending = api.browserNavigate("sess-1", "https://example.com/");
    answerResult(session, { url: "https://example.com/", title: "T" });
    const result = await pending;
    expect(Object.hasOwn(result, "download")).toBe(false);
  });

  test("a malformed download descriptor on navigate/act fails closed", async () => {
    const session = dlSession(["browser.navigate", "browser.act"]);
    const api = new TcpApi(CONFIG, session);

    const nav = api.browserNavigate("sess-1", "https://example.com/");
    answerResult(session, {
      url: "https://example.com/",
      title: "T",
      download: { ...DESCRIPTOR, filename: "../evil.sh" },
    });
    await expect(nav).rejects.toThrow(
      "muzzle: browser.navigate returned a malformed download descriptor",
    );

    const act = api.browserAct("sess-1", { action: "click", ref: "e1" });
    answerResult(session, { ok: true, download: { ...DESCRIPTOR, byteLength: -1 } });
    await expect(act).rejects.toThrow(
      "muzzle: browser.act returned a malformed download descriptor",
    );
  });

  test("browserClose clears the session's cached download descriptors", async () => {
    const session = dlSession(["browser.open", "browser.downloads", "browser.close"]);
    const manager = new FetchManager(PAYLOAD);
    const api = makeApi(session, manager);
    await openSession(session, api);

    const listed = api.browserDownloads(GRANT.sessionId);
    answerResult(session, { downloads: [DESCRIPTOR] });
    await listed;

    const closed = api.browserClose(GRANT.sessionId);
    answerResult(session, { ok: true });
    await closed;

    await expect(
      api.browserDownloadSave({
        sessionId: GRANT.sessionId,
        artifactId: DESCRIPTOR.artifactId,
        destPath: join(dir, "after-close.bin"),
      }),
    ).rejects.toThrow("download_not_found");
  });

  test("browserDownloadSave writes the fetched bytes atomically, leaving no temp file", async () => {
    const manager = new FetchManager(PAYLOAD);
    const { api } = await openWithCachedDownload(manager);
    const destPath = join(dir, "atomic.bin");
    const saved = await api.browserDownloadSave({
      sessionId: GRANT.sessionId,
      artifactId: DESCRIPTOR.artifactId,
      destPath,
    });
    expect(saved).toEqual({
      path: destPath,
      byteLength: PAYLOAD.length,
      sha256: DESCRIPTOR.sha256,
    });
    expect(readFileSync(destPath).equals(PAYLOAD)).toBe(true);
    expect(readdirSync(dir).filter((name) => name.startsWith(".muzzle-download-"))).toEqual([]);
  });

  test("browserDownloadSave refuses an existing destination without overwrite", async () => {
    const manager = new FetchManager(PAYLOAD);
    const { api } = await openWithCachedDownload(manager);
    const destPath = join(dir, "existing.bin");
    writeFileSync(destPath, "original-content");
    await expect(
      api.browserDownloadSave({
        sessionId: GRANT.sessionId,
        artifactId: DESCRIPTOR.artifactId,
        destPath,
      }),
    ).rejects.toThrow("download_exists");
    // The existing file is untouched.
    expect(readFileSync(destPath).toString()).toBe("original-content");
  });

  test("browserDownloadSave with overwrite: true replaces an existing regular file", async () => {
    const manager = new FetchManager(PAYLOAD);
    const { api } = await openWithCachedDownload(manager);
    const destPath = join(dir, "overwrite.bin");
    writeFileSync(destPath, "original-content");
    const saved = await api.browserDownloadSave({
      sessionId: GRANT.sessionId,
      artifactId: DESCRIPTOR.artifactId,
      destPath,
      overwrite: true,
    });
    expect(saved.path).toBe(destPath);
    expect(readFileSync(destPath).equals(PAYLOAD)).toBe(true);
  });

  test("browserDownloadSave refuses a symbolic-link destination even with overwrite: true", async () => {
    const manager = new FetchManager(PAYLOAD);
    const { api } = await openWithCachedDownload(manager);
    const targetPath = join(dir, "target.bin");
    writeFileSync(targetPath, "target-content");
    const linkPath = join(dir, "link.bin");
    symlinkSync(targetPath, linkPath);
    await expect(
      api.browserDownloadSave({
        sessionId: GRANT.sessionId,
        artifactId: DESCRIPTOR.artifactId,
        destPath: linkPath,
        overwrite: true,
      }),
    ).rejects.toThrow("symbolic link");
    // Neither the link target nor the link itself was touched.
    expect(readFileSync(targetPath).toString()).toBe("target-content");
    expect(lstatSync(linkPath).isSymbolicLink()).toBe(true);
  });

  test("0.10.4 T26a: browserDownloadSave refuses a destination outside the safe download root before any fetch", async () => {
    const manager = new FetchManager(PAYLOAD);
    const { api } = await openWithCachedDownload(manager);
    const outside = mkdtempSync(join(tmpdir(), "muzzle-dl-outside-"));
    try {
      await expect(
        api.browserDownloadSave({
          sessionId: GRANT.sessionId,
          artifactId: DESCRIPTOR.artifactId,
          destPath: join(outside, "evil.bin"),
        }),
      ).rejects.toThrow("download_save_refused");
      // Fail-fast: the confinement refusal happens BEFORE the bytes move.
      expect(manager.fetchCalls).toEqual([]);
      expect(readdirSync(outside)).toEqual([]);
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });

  test("browserDownloadSave fails structured on an unknown artifactId, before any fetch", async () => {
    const manager = new FetchManager(PAYLOAD);
    const { api } = await openWithCachedDownload(manager);
    await expect(
      api.browserDownloadSave({
        sessionId: GRANT.sessionId,
        artifactId: "d".repeat(32),
        destPath: join(dir, "unknown.bin"),
      }),
    ).rejects.toThrow("download_not_found");
    expect(manager.fetchCalls).toEqual([]);
  });

  test("browserDownloadSave fails closed when no egress tunnel is available", async () => {
    // No browser.open: the descriptor is cached via the op answer, but no
    // egress manager is registered for the session.
    const session = dlSession(["browser.downloads"]);
    const api = new TcpApi(CONFIG, session);
    const listed = api.browserDownloads(GRANT.sessionId);
    answerResult(session, { downloads: [DESCRIPTOR] });
    await listed;
    await expect(
      api.browserDownloadSave({
        sessionId: GRANT.sessionId,
        artifactId: DESCRIPTOR.artifactId,
        destPath: join(dir, "no-tunnel.bin"),
      }),
    ).rejects.toThrow("no egress tunnel available");
  });

  test("a fetch failure surfaces structured and writes nothing", async () => {
    const manager = new FetchManager(new Error("artifact fetch failed: sha_mismatch"));
    const { api } = await openWithCachedDownload(manager);
    const destPath = join(dir, "fail.bin");
    await expect(
      api.browserDownloadSave({
        sessionId: GRANT.sessionId,
        artifactId: DESCRIPTOR.artifactId,
        destPath,
      }),
    ).rejects.toThrow("sha_mismatch");
    expect(readdirSync(dir)).not.toContain("fail.bin");
    expect(readdirSync(dir).filter((name) => name.startsWith(".muzzle-download-"))).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// F05: per-method deadlines, late answers and the retry contract
// ---------------------------------------------------------------------------

describe("TcpApi F05 deadlines, late answers and retry contract", () => {
  const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

  /** Captures console.warn output for the duration of fn. */
  async function withCapturedWarnings(fn: () => Promise<void>): Promise<string[]> {
    const warnings: string[] = [];
    const original = console.warn;
    console.warn = (...args: unknown[]) => {
      warnings.push(args.map(String).join(" "));
    };
    try {
      await fn();
    } finally {
      console.warn = original;
    }
    return warnings;
  }

  function browserCapableSession(): FakeExclaveSession {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = ["browser.open", "browser.close", "secrets.get"];
    return session;
  }

  test("the wire deadline is the Hub-safe matrix cap; a caller override is honoured below it", async () => {
    // Default (matrix) client: secrets.get client deadline 10_000, Hub cap
    // 9_000 → the wire carries the cap, so the Hub's op_timeout beats the
    // local timer.
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);
    const pending = api.get("k");
    expect(session.lastOp().deadlineMs).toBe(9_000);
    session.emitAnswer(
      OpResult.build({ opId: session.lastOp().opId, durationMs: 1, result: { value: "v" } }),
    );
    await pending;

    // browser.open: client 180_000, Hub cap 170_000 → wire carries 170_000.
    const browserSess = browserCapableSession();
    const browserApi = new TcpApi(CONFIG, browserSess, {
      egress: { createManager: () => new FakeManagerLike(), readyTimeoutMs: 1_000 },
    });
    const openPending = browserApi.browserOpen().catch(() => {});
    expect(browserSess.lastOp().method).toBe("browser.open");
    expect(browserSess.lastOp().deadlineMs).toBe(170_000);
    browserSess.emitAnswer(
      ErrorMessage.build({
        opId: browserSess.lastOp().opId,
        code: "server_error",
        message: "stop",
        retryable: false,
      }),
    );
    await openPending;

    // A caller override BELOW the cap is honoured as-is on the wire.
    const lowSess = new FakeExclaveSession();
    const lowApi = new TcpApi(CONFIG, lowSess, { timeoutMs: 5_000 });
    const lowPending = lowApi.get("k");
    expect(lowSess.lastOp().deadlineMs).toBe(5_000);
    lowSess.emitAnswer(
      OpResult.build({ opId: lowSess.lastOp().opId, durationMs: 1, result: { value: "v" } }),
    );
    await lowPending;

    // A caller override ABOVE the cap is clamped to the Hub cap on the wire.
    const highSess = new FakeExclaveSession();
    const highApi = new TcpApi(CONFIG, highSess, { timeoutMs: 60_000 });
    const highPending = highApi.get("k");
    expect(highSess.lastOp().deadlineMs).toBe(9_000);
    highSess.emitAnswer(
      OpResult.build({ opId: highSess.lastOp().opId, durationMs: 1, result: { value: "v" } }),
    );
    await highPending;

    // An invalid override (non-positive) falls back to the matrix deadline.
    const junkSess = new FakeExclaveSession();
    const junkApi = new TcpApi(CONFIG, junkSess, { timeoutMs: 0 });
    const junkPending = junkApi.get("k");
    expect(junkSess.lastOp().deadlineMs).toBe(9_000);
    junkSess.emitAnswer(
      OpResult.build({ opId: junkSess.lastOp().opId, durationMs: 1, result: { value: "v" } }),
    );
    await junkPending;
  });

  test("timeout followed by a late RESULT: ignored safely with a metadata-only diagnostic", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session, { timeoutMs: 50 });
    const pending = api.get("k");
    const op = session.lastOp();
    await expect(pending).rejects.toThrow("timed out after 50ms");

    const warnings = await withCapturedWarnings(async () => {
      // The Hub answers late, after the local timer fired.
      session.emitAnswer(
        OpResult.build({
          opId: op.opId,
          durationMs: 1,
          result: { value: "secret-payload-value" },
        }),
      );
      await sleep(10);
    });
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain(`late result for timed-out op ${op.opId}`);
    expect(warnings[0]).toContain("secrets.get");
    // Metadata only: the late payload value never reaches the diagnostic.
    expect(warnings[0]).not.toContain("secret-payload-value");
  });

  test("timeout followed by a late ERROR: ignored safely with a diagnostic", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session, { timeoutMs: 50 });
    const pending = api.get("k");
    const op = session.lastOp();
    await expect(pending).rejects.toThrow("timed out");

    const warnings = await withCapturedWarnings(async () => {
      session.emitAnswer(
        ErrorMessage.build({
          opId: op.opId,
          code: "server_error",
          message: "late failure",
          retryable: false,
        }),
      );
      await sleep(10);
    });
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain(`late error for timed-out op ${op.opId}`);
  });

  test("the opId wrap skips a pending opId instead of colliding (T17)", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);
    const transport = (api as unknown as { transport: TcpOpsTransport }).transport;

    // Park opId 1 in flight, then force the allocator to the wrap point.
    const firstPending = api.get("k");
    expect(session.lastOp().opId).toBe(1);
    (transport as unknown as { nextOpId: number }).nextOpId = MAX_OP_ID;

    // MAX_OP_ID itself is free and is allocated as-is...
    const secondPending = api.get("k");
    expect(session.lastOp().opId).toBe(MAX_OP_ID);

    // ...but the NEXT allocation wraps to 1 — still pending — so it must
    // skip to 2 rather than miscorrelate the answers on one opId.
    const thirdPending = api.get("k");
    expect(session.lastOp().opId).toBe(2);

    // Every answer correlates to its own op.
    session.emitAnswer(OpResult.build({ opId: 2, durationMs: 1, result: { value: "c" } }));
    await expect(thirdPending).resolves.toBe("c");
    session.emitAnswer(OpResult.build({ opId: MAX_OP_ID, durationMs: 1, result: { value: "b" } }));
    await expect(secondPending).resolves.toBe("b");
    session.emitAnswer(OpResult.build({ opId: 1, durationMs: 1, result: { value: "a" } }));
    await expect(firstPending).resolves.toBe("a");
  });

  test("a late answer for a never-seen opId stays silent (stale/foreign, as before)", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session, { timeoutMs: 50 });
    void api.get("k").catch(() => {});
    await sleep(80);

    const warnings = await withCapturedWarnings(async () => {
      session.emitAnswer(OpResult.build({ opId: 999, durationMs: 1, result: { value: "x" } }));
      await sleep(10);
    });
    expect(warnings).toHaveLength(0);
  });

  test("late open cleanup: a late browser.open result with a sessionId gets a best-effort close", async () => {
    const session = browserCapableSession();
    const api = new TcpApi(CONFIG, session, { timeoutMs: 50 });
    const pending = api.browserOpen();
    const openOp = session.lastOp();
    expect(openOp.method).toBe("browser.open");
    await expect(pending).rejects.toThrow("timed out");

    await withCapturedWarnings(async () => {
      // The open completes Hub-side after the client gave up.
      session.emitAnswer(
        OpResult.build({
          opId: openOp.opId,
          durationMs: 1,
          result: { sessionId: "bs_late" },
        }),
      );
      await sleep(10);
    });

    // A best-effort browser.close went out for the orphaned session, as a
    // NEW op with a fresh opId (no recursion on the timed-out id).
    const closeOp = session.sentOps.find((op) => op.method === "browser.close");
    if (closeOp === undefined) throw new Error("no best-effort browser.close was sent");
    expect(closeOp.opId).not.toBe(openOp.opId);
    expect((closeOp.params as Record<string, unknown>).sessionId).toBe("bs_late");
    // Settle the close so nothing dangles.
    session.emitAnswer(OpResult.build({ opId: closeOp.opId, durationMs: 1, result: { ok: true } }));
    await sleep(10);
  });

  test("late open cleanup: a late browser.open result WITHOUT a sessionId sends no close", async () => {
    const session = browserCapableSession();
    const api = new TcpApi(CONFIG, session, { timeoutMs: 50 });
    const pending = api.browserOpen();
    const openOp = session.lastOp();
    await expect(pending).rejects.toThrow("timed out");

    await withCapturedWarnings(async () => {
      session.emitAnswer(
        OpResult.build({ opId: openOp.opId, durationMs: 1, result: { unexpected: true } }),
      );
      await sleep(10);
    });
    expect(session.sentOps.filter((op) => op.method === "browser.close")).toHaveLength(0);
  });

  test("a non-idempotent op is never auto-retried after a timeout", async () => {
    const session = browserCapableSession();
    const api = new TcpApi(CONFIG, session, { timeoutMs: 50 });
    void api.browserOpen().catch(() => {});
    await sleep(120);
    // Exactly one browser.open ever left the client — no automatic retry.
    expect(session.sentOps.filter((op) => op.method === "browser.open")).toHaveLength(1);
    expect(isRetryableOp("browser.open")).toBe(false);
  });

  test("a caller-driven retry of a safe read-only op after a timeout succeeds (fresh opId)", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session, { timeoutMs: 50 });
    expect(isRetryableOp("secrets.get")).toBe(true);

    const first = api.get("k");
    const firstOp = session.lastOp();
    await expect(first).rejects.toThrow("timed out");

    // The caller retries explicitly: a new op with a fresh opId.
    const second = api.get("k");
    const secondOp = session.lastOp();
    expect(secondOp.opId).not.toBe(firstOp.opId);
    session.emitAnswer(
      OpResult.build({ opId: secondOp.opId, durationMs: 1, result: { value: "v" } }),
    );
    await expect(second).resolves.toBe("v");
  });

  test("a duplicate retry with the same idempotencyKey rides the wire (explicit safe retry)", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const first = api.sudoRequest(SUDO_PARAMS, "idem-dup");
    const firstOp = session.lastOp();
    session.emitAnswer(
      OpResult.build({ opId: firstOp.opId, durationMs: 1, result: APPROVED_RESULT }),
    );
    await first;

    // The caller retries with the SAME key: the Hub replays the grant, so
    // the retry is explicit and safe. The client passes the key through.
    const second = api.sudoRequest(SUDO_PARAMS, "idem-dup");
    const secondOp = session.lastOp();
    expect(secondOp.opId).not.toBe(firstOp.opId);
    expect(firstOp.idempotencyKey).toBe("idem-dup");
    expect(secondOp.idempotencyKey).toBe("idem-dup");
    session.emitAnswer(
      OpResult.build({ opId: secondOp.opId, durationMs: 1, result: APPROVED_RESULT }),
    );
    await second;
  });

  test("onSent is preserved on timeout: a timed-out browserClose still stops the egress manager", async () => {
    const session = browserCapableSession();
    const manager = new FakeManagerLike(true);
    const api = new TcpApi(CONFIG, session, {
      timeoutMs: 50,
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });
    // Open succeeds (answered immediately, well inside the 50 ms budget).
    const openPending = api.browserOpen();
    const openOp = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: openOp.opId,
        durationMs: 1,
        result: { sessionId: "bs_1", grant: F05_GRANT },
      }),
    );
    await openPending;
    expect(manager.started).toBe(true);

    // The close op is sent (onSent fires synchronously) but never answered.
    const closing = api.browserClose("bs_1");
    expect(session.lastOp().method).toBe("browser.close");
    await expect(closing).rejects.toThrow("timed out");
    // The onSent invariant held: the tunnel stopped even though the op
    // timed out, because the close may have taken effect Hub-side.
    expect(manager.stoppedWith).toBe("browser.close");
  });
});

/** A minimal EgressManagerLike double for the F05 tests. */
class FakeManagerLike {
  started = false;
  stoppedWith: string | null = null;
  constructor(private readonly readyResult = true) {}
  start(): void {
    this.started = true;
  }
  waitReady(): Promise<boolean> {
    return Promise.resolve(this.readyResult);
  }
  stop(reason?: string): void {
    this.stoppedWith = reason ?? "stopped";
  }
}

/** The egress grant the F05 late-open tests answer with. */
const F05_GRANT = {
  sessionId: "bs_1",
  exclaveId: "ex_test",
  token: "a".repeat(64),
  grantExpiresAt: 1_800_000_000_000,
  hubBootId: "123e4567-e89b-42d3-a456-426614174000",
  ingressHost: "navigator.example",
  ingressPort: 9444,
  ingressSpkiPins: ["sha256/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG="],
  allowedPorts: [443],
};

// ---------------------------------------------------------------------------
// 0.9.18 browser_open hybrid egress identity
// ---------------------------------------------------------------------------

describe("TcpApi browser_open egress identity (0.9.18)", () => {
  const makeGrant = (sessionId: string) => ({
    sessionId,
    exclaveId: "ex_test",
    token: "a".repeat(64),
    grantExpiresAt: 1_800_000_000_000,
    hubBootId: "123e4567-e89b-42d3-a456-426614174000",
    ingressHost: "navigator.example",
    ingressPort: 9444,
    ingressSpkiPins: ["sha256/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG="],
    allowedPorts: [443],
  });

  class FakeManager {
    started = false;
    constructor(private readonly readyResult: boolean) {}
    start(): void {
      this.started = true;
    }
    waitReady(): Promise<boolean> {
      return Promise.resolve(this.readyResult);
    }
    stop(): void {}
  }

  function browserSession(): FakeExclaveSession {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = ["browser.open", "browser.close"];
    return session;
  }

  class FakeIdentityProvider implements EgressIdentityProvider {
    ready: EgressIdentityValue | null = null;
    waitCalls = 0;
    /** The timeoutMs of the last waitForIdentity call (bounds assertion). */
    lastTimeoutMs: number | null = null;
    waitImpl: (timeoutMs: number, signal?: AbortSignal) => Promise<EgressIdentityValue | null> =
      () => Promise.resolve(null);

    currentIdentity(): EgressIdentityValue | null {
      return this.ready;
    }

    waitForIdentity(timeoutMs: number, signal?: AbortSignal): Promise<EgressIdentityValue | null> {
      this.waitCalls += 1;
      this.lastTimeoutMs = timeoutMs;
      return this.waitImpl(timeoutMs, signal);
    }
  }

  function makeApi(session: FakeExclaveSession, provider?: FakeIdentityProvider) {
    const manager = new FakeManager(true);
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
      ...(provider !== undefined ? { egressIdentity: provider } : {}),
    });
    return { api, manager };
  }

  function answerOpen(
    session: FakeExclaveSession,
    sessionId: string,
    extra: Record<string, unknown> = {},
  ) {
    answerOpAt(session, session.sentOps.length - 1, sessionId, extra);
  }

  function answerOpAt(
    session: FakeExclaveSession,
    index: number,
    sessionId: string,
    extra: Record<string, unknown> = {},
  ) {
    const op = session.sentOps[index];
    if (op === undefined) throw new Error(`no op at index ${index}`);
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { sessionId, grant: makeGrant(sessionId), ...extra },
      }),
    );
  }

  test("a ready identity rides the op params immediately, with no wait and no warning", async () => {
    const session = browserSession();
    const provider = new FakeIdentityProvider();
    provider.ready = { locale: "pl-PL", timezone: "Europe/Warsaw" };
    const { api } = makeApi(session, provider);

    const pending = api.browserOpen();
    const op = session.lastOp();
    expect(op.method).toBe("browser.open");
    expect(op.params).toEqual({ egressLocale: "pl-PL", egressTimezone: "Europe/Warsaw" });
    // The ready cache never enters the bounded wait.
    expect(provider.waitCalls).toBe(0);
    answerOpen(session, "bs_1");
    expect(await pending).toEqual({ sessionId: "bs_1" });
  });

  test("a partial identity (timezone only, unmapped country) sends only egressTimezone, no warning", async () => {
    const session = browserSession();
    const provider = new FakeIdentityProvider();
    // Unmapped country: the worker resolved a timezone but no locale.
    provider.ready = { timezone: "Antarctica/McMurdo" };
    const { api } = makeApi(session, provider);

    const pending = api.browserOpen();
    const op = session.lastOp();
    expect(op.params).toEqual({ egressTimezone: "Antarctica/McMurdo" });
    expect("egressLocale" in (op.params as Record<string, unknown>)).toBe(false);
    expect(provider.waitCalls).toBe(0);
    answerOpen(session, "bs_1");
    // An identity WAS attached (partially), so no fallback warning.
    expect(await pending).toEqual({ sessionId: "bs_1" });
  });

  test("an in-flight probe wait defers the op, then attaches the resolved identity", async () => {
    const session = browserSession();
    const provider = new FakeIdentityProvider();
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    provider.waitImpl = async () => {
      await gate;
      return { locale: "de-DE", timezone: "Europe/Berlin" };
    };
    const { api } = makeApi(session, provider);

    const pending = api.browserOpen();
    // The open waits on the in-flight probe: no op has left yet.
    await Bun.sleep(10);
    expect(session.sentOps).toHaveLength(0);
    // The per-caller bound is the exported 5 s open-wait constant (strictly
    // above the worker's 4 s total probe budget).
    expect(provider.lastTimeoutMs).toBe(EGRESS_IDENTITY_OPEN_WAIT_MS);
    expect(EGRESS_IDENTITY_OPEN_WAIT_MS).toBe(5000);
    release();
    await waitForOp(session);
    const op = session.lastOp();
    expect(op.params).toEqual({ egressLocale: "de-DE", egressTimezone: "Europe/Berlin" });
    answerOpen(session, "bs_1");
    expect(await pending).toEqual({ sessionId: "bs_1" });
  });

  test("failed/timeout wait opens WITHOUT the fields and answers the structured warning", async () => {
    const session = browserSession();
    const provider = new FakeIdentityProvider();
    provider.waitImpl = () => Promise.resolve(null);
    const { api } = makeApi(session, provider);

    const pending = api.browserOpen();
    await waitForOp(session);
    const op = session.lastOp();
    expect(op.params).toEqual({});
    answerOpen(session, "bs_1");
    const result = await pending;
    expect(result.sessionId).toBe("bs_1");
    const warning = result.egressIdentityWarning;
    expect(warning).toBeDefined();
    expect(warning?.code).toBe("egress_identity_unavailable");
    expect(warning?.locale).toBe("en-US");
    expect(warning?.timezone).toBe("UTC");
    expect(typeof warning?.message).toBe("string");
    // No raw IP and no secrets in the warning.
    expect(warning?.message).not.toMatch(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/);
  });

  test("the warning is suppressed when the open restored a profile (frozen identity)", async () => {
    const session = browserSession();
    const provider = new FakeIdentityProvider();
    provider.waitImpl = () => Promise.resolve(null);
    const { api } = makeApi(session, provider);

    const pending = api.browserOpen({ profile: "work" });
    await waitForOp(session);
    answerOpen(session, "bs_1", { profile: "work", profileStatus: "restored" });
    const result = await pending;
    expect(result.profileStatus).toBe("restored");
    expect(result.egressIdentityWarning).toBeUndefined();
  });

  test("the warning IS present for a profile created during the fallback", async () => {
    const session = browserSession();
    const provider = new FakeIdentityProvider();
    provider.waitImpl = () => Promise.resolve(null);
    const { api } = makeApi(session, provider);

    const pending = api.browserOpen({ profile: "work" });
    await waitForOp(session);
    answerOpen(session, "bs_1", { profile: "work", profileStatus: "created" });
    const result = await pending;
    expect(result.profileStatus).toBe("created");
    expect(result.egressIdentityWarning?.code).toBe("egress_identity_unavailable");
  });

  test("an aborted wait rejects the open immediately without sending the op", async () => {
    const session = browserSession();
    const provider = new FakeIdentityProvider();
    provider.waitImpl = (_timeoutMs, signal) =>
      new Promise((_, reject) => {
        signal?.addEventListener("abort", () => reject(new Error("wait cancelled")));
      });
    const { api } = makeApi(session, provider);

    const controller = new AbortController();
    const pending = api.browserOpen({}, controller.signal);
    controller.abort();
    await expect(pending).rejects.toThrow("wait cancelled");
    expect(session.sentOps).toHaveLength(0);
  });

  test("concurrent opens during the wait share the single-flight and both attach the identity", async () => {
    const session = browserSession();
    const provider = new FakeIdentityProvider();
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    provider.waitImpl = async () => {
      await gate;
      return { locale: "pl-PL", timezone: "Europe/Warsaw" };
    };
    const { api } = makeApi(session, provider);

    const first = api.browserOpen();
    const second = api.browserOpen();
    await Bun.sleep(10);
    expect(session.sentOps).toHaveLength(0);
    release();
    await waitForOps(session, 2);
    for (const op of session.sentOps) {
      expect(op.params).toEqual({ egressLocale: "pl-PL", egressTimezone: "Europe/Warsaw" });
    }
    answerOpAt(session, 0, "bs_1");
    answerOpAt(session, 1, "bs_2");
    const [r1, r2] = await Promise.all([first, second]);
    expect(r1.egressIdentityWarning).toBeUndefined();
    expect(r2.egressIdentityWarning).toBeUndefined();
  });

  test("a late probe completion warms the next open (no warning, fields attached)", async () => {
    const session = browserSession();
    const provider = new FakeIdentityProvider();
    provider.waitImpl = () => Promise.resolve(null);
    const { api } = makeApi(session, provider);

    // First open falls back (the wait answered null).
    const firstPending = api.browserOpen();
    await waitForOp(session);
    answerOpen(session, "bs_1");
    const first = await firstPending;
    expect(first.egressIdentityWarning?.code).toBe("egress_identity_unavailable");

    // The probe completed late and warmed the cache: the next open uses the
    // ready value immediately, without entering the wait again.
    provider.ready = { locale: "pl-PL", timezone: "Europe/Warsaw" };
    const waitsBefore = provider.waitCalls;
    const secondPending = api.browserOpen();
    const op = session.lastOp();
    expect(op.params).toEqual({ egressLocale: "pl-PL", egressTimezone: "Europe/Warsaw" });
    expect(provider.waitCalls).toBe(waitsBefore);
    answerOpen(session, "bs_2");
    const second = await secondPending;
    expect(second.egressIdentityWarning).toBeUndefined();
  });

  test("no provider keeps the pre-0.9.18 wire shape (no egress fields, no warning)", async () => {
    const session = browserSession();
    const { api } = makeApi(session);
    const pending = api.browserOpen({ recordVideo: true });
    const op = session.lastOp();
    expect(op.params).toEqual({ recordVideo: true });
    answerOpen(session, "bs_1");
    expect(await pending).toEqual({ sessionId: "bs_1" });
  });
});

async function waitForOp(session: FakeExclaveSession): Promise<void> {
  await waitForOps(session, 1);
}

async function waitForOps(session: FakeExclaveSession, count: number): Promise<void> {
  const deadline = Date.now() + 5000;
  while (session.sentOps.length < count) {
    if (Date.now() > deadline)
      throw new Error(`expected ${count} ops, got ${session.sentOps.length}`);
    await Bun.sleep(5);
  }
}

describe("TcpApi operations plane (0.10.0 PR 1)", () => {
  const OPERATION_ID = `op_${"0123456789abcdef".repeat(3)}`;
  const SNAPSHOT: OperationSnapshot = {
    operationId: OPERATION_ID,
    kind: "sudo.exec",
    status: "waiting_human",
    requiresApproval: true,
    summary: "Run cat as root",
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    expiresAt: "2026-01-01T00:05:00.000Z",
  };

  function makeOperationsApi(): { session: FakeExclaveSession; api: TcpApi } {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = [
      ...session.advertisedCapabilities,
      "operations.get",
      "operations.wait",
      "operations.claim",
      "operations.cancel",
      "operations.v1",
    ];
    return { session, api: new TcpApi(CONFIG, session) };
  }

  test("operationGet sends operations.get and parses the structured snapshot", async () => {
    const { session, api } = makeOperationsApi();
    const pending = api.operationGet(OPERATION_ID);
    const op = session.lastOp();
    expect(op.method).toBe("operations.get");
    expect(op.params).toEqual({ operationId: OPERATION_ID });

    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result: SNAPSHOT }));
    expect(await pending).toEqual(SNAPSHOT);
  });

  test("operationWait forwards waitMs and parses the snapshot", async () => {
    const { session, api } = makeOperationsApi();
    const pending = api.operationWait(OPERATION_ID, 5000);
    const op = session.lastOp();
    expect(op.method).toBe("operations.wait");
    expect(op.params).toEqual({ operationId: OPERATION_ID, waitMs: 5000 });

    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result: SNAPSHOT }));
    expect(await pending).toEqual(SNAPSHOT);
  });

  test("operationWait omits waitMs when absent", async () => {
    const { session, api } = makeOperationsApi();
    const pending = api.operationWait(OPERATION_ID);
    const op = session.lastOp();
    expect(op.params).toEqual({ operationId: OPERATION_ID });
    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result: SNAPSHOT }));
    await pending;
  });

  test("operationClaim sends operations.claim and parses the claim result", async () => {
    const { session, api } = makeOperationsApi();
    const claimResult = {
      operationId: OPERATION_ID,
      kind: "sudo.exec",
      requestId: OPERATION_ID,
      grant: { payloadB64: "p", sigB64: "s" },
      timeoutMs: 30_000,
      grantExpiresAt: "2026-01-01T00:01:00.000Z",
    };
    const pending = api.operationClaim(OPERATION_ID);
    const op = session.lastOp();
    expect(op.method).toBe("operations.claim");
    expect(op.params).toEqual({ operationId: OPERATION_ID });

    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result: claimResult }));
    expect(await pending).toEqual(claimResult);
  });

  test("operationCancel sends operations.cancel and parses the snapshot", async () => {
    const { session, api } = makeOperationsApi();
    const pending = api.operationCancel(OPERATION_ID);
    const op = session.lastOp();
    expect(op.method).toBe("operations.cancel");
    expect(op.params).toEqual({ operationId: OPERATION_ID });

    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { ...SNAPSHOT, status: "cancelled" },
      }),
    );
    expect((await pending).status).toBe("cancelled");
  });

  test("a malformed snapshot result is rejected", async () => {
    const { session, api } = makeOperationsApi();
    const pending = api.operationGet(OPERATION_ID);
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({ opId: op.opId, durationMs: 1, result: { operationId: 42 } }),
    );
    await expect(pending).rejects.toThrow("muzzle: operations.get returned a malformed result");
  });

  test("a server without operations.* refuses the call locally", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);
    await expect(api.operationGet(OPERATION_ID)).rejects.toBeInstanceOf(ApiUnsupportedMethodError);
    expect(session.sentOps).toHaveLength(0);
  });

  test("an error frame answers ApiOpError carrying the machine code and details", async () => {
    const { session, api } = makeOperationsApi();
    const pending = api.operationClaim(OPERATION_ID);
    const op = session.lastOp();
    session.emitAnswer(
      ErrorMessage.build({
        opId: op.opId,
        code: "operation_already_consumed",
        message: "Operation was already consumed.",
        retryable: false,
        details: { operationId: OPERATION_ID, status: "consumed" },
      }),
    );

    // The rendered message is unchanged (message-based assertions keep working).
    await expect(pending).rejects.toThrow(
      "muzzle: operation_already_consumed: Operation was already consumed.",
    );
    // The typed error carries the machine code and the frame details.
    const rejection = api.operationClaim(OPERATION_ID);
    const second = session.lastOp();
    session.emitAnswer(
      ErrorMessage.build({
        opId: second.opId,
        code: "operation_already_consumed",
        message: "Operation was already consumed.",
        retryable: false,
        details: { operationId: OPERATION_ID, status: "consumed" },
      }),
    );
    const error = await rejection.catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ApiOpError);
    const opError = error as ApiOpError;
    expect(opError.code).toBe("operation_already_consumed");
    expect(opError.details).toEqual({ operationId: OPERATION_ID, status: "consumed" });
  });

  test("hasCapability reflects the advertised welcome capabilities", () => {
    const { session } = makeOperationsApi();
    expect(session.hasCapability("operations.v1")).toBe(true);
    expect(session.hasCapability("operations.get")).toBe(true);
    expect(session.hasCapability("browser.open")).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// HITP Phase 1 PR 3 — browser.request_takeover over the TCP transport: the
// mixed-version guard (hub_upgrade_required), the op shape (params +
// per-call idempotencyKey) and the result reader's fail-closed validation.
// ---------------------------------------------------------------------------

describe("TcpApi browserRequestTakeover (HITP PR 3)", () => {
  const TAKEOVER_OPERATION_ID = `op_${"a".repeat(48)}`;

  function apiWithTakeoverSupport() {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = [
      ...session.advertisedCapabilities,
      "browser.open",
      "browser.request_takeover",
    ];
    const api = new TcpApi(CONFIG, session);
    return { session, api };
  }

  function answerResult(session: FakeExclaveSession, result: Record<string, unknown>): void {
    const op = session.lastOp();
    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result }));
  }

  const WAITING_RESULT = {
    status: "waiting_human",
    operationId: TAKEOVER_OPERATION_ID,
    expiresAt: "2026-12-12T00:01:00.000Z",
    sessionId: "sess-1",
  } as const;

  test("sends the op with sessionId/reason and a fresh takeover idempotencyKey", async () => {
    const { session, api } = apiWithTakeoverSupport();
    const pending = api.browserRequestTakeover("sess-1", "please solve the captcha");
    const op = session.lastOp();
    expect(op.method).toBe("browser.request_takeover");
    expect(op.params).toEqual({ sessionId: "sess-1", reason: "please solve the captcha" });
    expect(op.idempotencyKey).toMatch(/^takeover_/);

    answerResult(session, WAITING_RESULT);
    await expect(pending).resolves.toEqual(WAITING_RESULT);
  });

  test("omits the reason param when none is given", async () => {
    const { session, api } = apiWithTakeoverSupport();
    const pending = api.browserRequestTakeover("sess-1");
    expect(session.lastOp().params).toEqual({ sessionId: "sess-1" });
    answerResult(session, WAITING_RESULT);
    await expect(pending).resolves.toEqual(WAITING_RESULT);
  });

  test("rejects a malformed waiting result with the browser wording", async () => {
    const { session, api } = apiWithTakeoverSupport();
    for (const result of [
      { ...WAITING_RESULT, expiresAt: 42 },
      { ...WAITING_RESULT, operationId: "op_short" },
      { ...WAITING_RESULT, status: "ready" },
      { status: "waiting_human", operationId: TAKEOVER_OPERATION_ID },
    ]) {
      const pending = api.browserRequestTakeover("sess-1");
      answerResult(session, result);
      await expect(pending).rejects.toThrow(
        "muzzle: browser.request_takeover returned a malformed result",
      );
    }
  });

  test("fails fast with hub_upgrade_required when the Hub predates the takeover op", async () => {
    const session = new FakeExclaveSession();
    // A Hub with the browser feature but no browser.request_takeover.
    session.advertisedCapabilities = [...session.advertisedCapabilities, "browser.open"];
    const api = new TcpApi(CONFIG, session);

    await expect(api.browserRequestTakeover("sess-1")).rejects.toThrow(
      "muzzle: hub_upgrade_required",
    );
    await expect(api.browserRequestTakeover("sess-1")).rejects.toThrow("upgrade the Hub first");
    // Fail fast: no round-trip was made.
    expect(session.sentOps).toHaveLength(0);
  });

  test("fails fast with hub_upgrade_required when operations.v1 is missing", async () => {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = [
      "browser.open",
      "browser.request_takeover",
      // operations.v1 deliberately absent.
    ];
    const api = new TcpApi(CONFIG, session);

    await expect(api.browserRequestTakeover("sess-1")).rejects.toThrow(
      "muzzle: hub_upgrade_required",
    );
    expect(session.sentOps).toHaveLength(0);
  });

  test("a Hub without the browser feature keeps the typed unsupported-method deny", async () => {
    const session = new FakeExclaveSession();
    // No browser.* capability at all: the transport's own method gate answers.
    const api = new TcpApi(CONFIG, session);
    await expect(api.browserRequestTakeover("sess-1")).rejects.toBeInstanceOf(
      ApiUnsupportedMethodError,
    );
    expect(session.sentOps).toHaveLength(0);
  });
});
