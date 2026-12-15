import { describe, expect, test } from "bun:test";
import type {
  SudoReportParams,
  SudoRequestParams,
  SudoRequestResult,
  SudoRevokeEventPayload,
} from "@muzzle/protocol/sudo";
import type { ExclaveOutboundMessage } from "@muzzle/tunnel/exclave";
import type { Op } from "@muzzle/wire";
import { ErrorMessage, OpResult } from "@muzzle/wire";
import type { Config } from "../config";
import type {
  ExclaveEvent,
  ExclaveLimits,
  ExclaveOpAnswer,
  ExclaveSession,
  ExclaveSessionState,
  ExclaveSessionStateChange,
} from "../exclave/session";
import { ApiTransportError } from ".";
import { TcpApi } from "./tcp";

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

const APPROVED_RESULT: SudoRequestResult = {
  status: "approved",
  requestId: "sr_1",
  grant: { payloadB64: "grant-payload", sigB64: "grant-sig" },
  timeoutMs: 30_000,
  grantExpiresAt: "2026-12-12T00:00:30.000Z",
};

class FakeExclaveSession implements ExclaveSession {
  readonly sentOps: Op[] = [];
  currentState: ExclaveSessionState = "ready";
  sudoFlag = true;
  advertisedCapabilities = [
    "secrets.list",
    "secrets.get",
    "secrets.inject",
    "sudo.request",
    "sudo.status",
    "sudo.report",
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
  protocolVersion(): number | null {
    return 1;
  }
  capabilities(): string[] {
    return this.advertisedCapabilities;
  }
  limits(): ExclaveLimits {
    return this.advertisedLimits;
  }
  sudoEnabled(): boolean {
    return this.sudoFlag;
  }
  send(message: ExclaveOutboundMessage): boolean {
    this.sentOps.push(message as Op);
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

  test("sudoRequest returns the pending branch verbatim", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.sudoRequest(SUDO_PARAMS, "idem-1");
    const op = session.lastOp();
    const pendingResult: SudoRequestResult = {
      status: "pending",
      requestId: "sr_1",
      expiresAt: "2026-12-12T00:01:00.000Z",
    };
    session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result: pendingResult }));

    expect(await pending).toEqual(pendingResult);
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

    await expect(api.sudoRequest(SUDO_PARAMS, "idem-1")).rejects.toThrow(
      "muzzle: server does not support sudo.request",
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

  test("sudoStatus sends { requestId } and parses the result", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.sudoStatus("sr_1");
    const op = session.lastOp();
    expect(op.method).toBe("sudo.status");
    expect(op.params).toEqual({ requestId: "sr_1" });
    expect(op.idempotencyKey).toBeUndefined();

    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: {
          requestId: "sr_1",
          status: "approved",
          grant: { payloadB64: "grant-payload", sigB64: "grant-sig" },
          timeoutMs: 30_000,
          grantExpiresAt: "2026-12-12T00:00:30.000Z",
          expiresAt: null,
          reported: false,
        },
      }),
    );

    expect(await pending).toEqual({
      requestId: "sr_1",
      status: "approved",
      grant: { payloadB64: "grant-payload", sigB64: "grant-sig" },
      timeoutMs: 30_000,
      grantExpiresAt: "2026-12-12T00:00:30.000Z",
      expiresAt: null,
      reported: false,
    });
  });

  test("sudoStatus rejects a result with an unknown status", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.sudoStatus("sr_1");
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: {
          requestId: "sr_1",
          status: "maybe",
          grant: null,
          timeoutMs: null,
          grantExpiresAt: null,
          expiresAt: null,
          reported: false,
        },
      }),
    );

    await expect(pending).rejects.toThrow("muzzle: sudo.status returned a malformed result");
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

describe("TcpApi secrets.inject env-name gate", () => {
  test("a denied envVar is rejected before any op frame is sent", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    for (const envVar of ["LD_PRELOAD", "PATH", "NO_PROXY"]) {
      await expect(api.getForInject("my_token", envVar, "sh")).rejects.toThrow(
        "is reserved: the child's runtime, shell or TLS stack reads it",
      );
    }
    await expect(api.getForInject("my_token", "1BAD", "sh")).rejects.toThrow(
      "muzzle: envVar must be 1–256 chars",
    );
    expect(session.sentOps).toHaveLength(0);
  });

  test("a safe envVar still sends the op and returns the value", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.getForInject("my_token", "LI_PASS", "sh", ["-c", "true"]);
    const op = session.lastOp();
    expect(op.method).toBe("secrets.inject");
    expect(op.params).toEqual({
      key: "my_token",
      envVar: "LI_PASS",
      command: "sh",
      args: ["-c", "true"],
    });

    session.emitAnswer(
      OpResult.build({ opId: op.opId, durationMs: 1, result: { value: "s3cret" } }),
    );
    expect(await pending).toBe("s3cret");
  });
});

describe("TcpApi getForInjectMany (multi-field env map)", () => {
  const ENV = { SITE_USER: "username", SITE_PASS: "password" } as const;

  test("an invalid env map is rejected before any op frame is sent", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    // Denied / malformed env names.
    await expect(api.getForInjectMany("k", { LD_PRELOAD: "password" }, "sh")).rejects.toThrow(
      "not allowed",
    );
    await expect(api.getForInjectMany("k", { "1BAD": "password" }, "sh")).rejects.toThrow(
      "not allowed",
    );
    // An own `__proto__` key (as a decoded JSON body can carry) is refused.
    await expect(
      api.getForInjectMany("k", JSON.parse('{"__proto__":"password"}'), "sh"),
    ).rejects.toThrow("not allowed");
    // Bad field values.
    await expect(api.getForInjectMany("k", { OK: "bad field!" }, "sh")).rejects.toThrow(
      "field name",
    );
    // Empty and oversized maps.
    await expect(api.getForInjectMany("k", {}, "sh")).rejects.toThrow("at least one");
    await expect(
      api.getForInjectMany(
        "k",
        Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`V${i}`, "password"])),
        "sh",
      ),
    ).rejects.toThrow("at most 16");
    expect(session.sentOps).toHaveLength(0);
  });

  test("sends one secrets.inject op with the env map and parses the multi-field result", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.getForInjectMany("site_login", { ...ENV }, "sh", ["-c", "true"]);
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
        result: {
          values: { username: "alice", password: "pw" },
          type: "login",
          sensitiveFields: ["password"],
        },
      }),
    );
    expect(await pending).toEqual({
      values: { username: "alice", password: "pw" },
      type: "login",
      sensitiveFields: ["password"],
    });
  });

  test("a requested field missing from values is a malformed result", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.getForInjectMany("site_login", { ...ENV }, "sh");
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: {
          values: { username: "alice" }, // password missing
          type: "login",
          sensitiveFields: ["password"],
        },
      }),
    );
    await expect(pending).rejects.toThrow("malformed result");
  });

  test("a non-record values payload, an unknown type or extra values are malformed", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const cases: Record<string, unknown>[] = [
      { values: "nope", type: "login", sensitiveFields: [] },
      { values: { username: "a", password: "b" }, type: "bogus", sensitiveFields: [] },
      { values: { username: "a", password: "b", extra: "c" }, type: "login", sensitiveFields: [] },
      { values: { username: "a", password: 42 }, type: "login", sensitiveFields: [] },
      { values: { username: "a", password: "b" }, type: "login", sensitiveFields: ["ok", 5] },
    ];
    for (const result of cases) {
      const pending = api.getForInjectMany("site_login", { ...ENV }, "sh");
      const op = session.lastOp();
      session.emitAnswer(OpResult.build({ opId: op.opId, durationMs: 1, result }));
      await expect(pending).rejects.toThrow("malformed result");
    }
  });

  test("an omitted sensitiveFields list fails closed: every requested field is sensitive", async () => {
    const session = new FakeExclaveSession();
    const api = new TcpApi(CONFIG, session);

    const pending = api.getForInjectMany("site_login", { ...ENV }, "sh");
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { values: { username: "alice", password: "pw" }, type: "login" },
      }),
    );
    expect(await pending).toEqual({
      values: { username: "alice", password: "pw" },
      type: "login",
      sensitiveFields: ["username", "password"],
    });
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
