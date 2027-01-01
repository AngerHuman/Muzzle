import { describe, expect, test } from "bun:test";
import type {
  ExecdExecResult,
  ExecdPrepareParams,
  ExecdPrepareResult,
  ExecdProbeResult,
} from "@muzzle/protocol/execd";
import type { OperationClaimResult, OperationSnapshot } from "@muzzle/protocol/operations";
import type {
  SudoGrantEnvelope,
  SudoReportParams,
  SudoRequestParams,
  SudoRequestResult,
  SudoRevokeEventPayload,
} from "@muzzle/protocol/sudo";
import { SUDO_REQUEST_LIMITS } from "@muzzle/protocol/sudo";
import {
  Api,
  ApiOpError,
  ApiTransportError,
  type InjectResult,
  type SecretSummaryList,
} from "../api";
import { type ExecdClient, ExecdError } from "../execd/client";
import { OperationContinuationError } from "./operations";
import { SudoExecTool } from "./sudo";

// --- fakes ----------------------------------------------------------------------------

const OPERATION_ID = `op_${"0123456789abcdef".repeat(3)}`;

function makeConfig() {
  return {
    baseUrl: "http://mock",
    tcpPort: 8443,
    clientCert: "mock-cert",
    clientKey: "mock-key",
    serverCert: "mock-server-cert",
    serverCerts: ["mock-server-cert"],
    exclaveId: "ex_test",
    execdSocketPath: "/run/muzzle/exec.sock",
    execdVersionAllowed: "*",
    version: "0.2.0",
  };
}

/** A snapshot factory with stable defaults. */
function snapshot(overrides: Partial<OperationSnapshot> = {}): OperationSnapshot {
  return {
    operationId: OPERATION_ID,
    kind: "sudo.exec",
    status: "waiting_human",
    requiresApproval: true,
    summary: "Run id as root",
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    expiresAt: "2026-01-01T00:05:00.000Z",
    ...overrides,
  };
}

class FakeApi extends Api {
  enabled = true;
  requestResult: SudoRequestResult;
  requestError?: Error;
  /** Runs right before `sudoRequest` answers — the hook for mid-flight revokes. */
  onRequest?: () => void;
  reportError?: Error;
  /** When set, every `sudoReport` waits for this promise first (F29). */
  reportGate?: Promise<void>;

  /** Programmable operations.wait answer; `sliceMs` simulates the Hub hold. */
  waitBehavior: (operationId: string, waitMs?: number) => OperationSnapshot = () => {
    throw new Error("muzzle: not wired");
  };
  sliceMs = 0;
  /** Programmable operations.claim answer (or throwing behavior). */
  claimBehavior: () => unknown = () => {
    throw new Error("muzzle: not wired");
  };

  readonly requestCalls: { params: SudoRequestParams; idempotencyKey: string }[] = [];
  readonly reportCalls: SudoReportParams[] = [];
  readonly waitCalls: { operationId: string; waitMs?: number }[] = [];
  readonly claimCalls: string[] = [];
  private readonly revokeListeners = new Set<(event: SudoRevokeEventPayload) => void>();

  constructor(grant: SudoGrantEnvelope) {
    super(makeConfig());
    this.requestResult = {
      status: "approved",
      operationId: OPERATION_ID,
      requestId: OPERATION_ID,
      grant,
      timeoutMs: 30_000,
      grantExpiresAt: "2026-01-01T00:01:00Z",
    };
  }

  async get(): Promise<string> {
    throw new Error("muzzle: not wired");
  }
  async list(): Promise<SecretSummaryList> {
    throw new Error("muzzle: not wired");
  }
  async getForInject(): Promise<InjectResult> {
    throw new Error("muzzle: not wired");
  }

  // The sudo tests never call the browser ops; the stubs exist so FakeApi
  // stays a valid `Api`.
  async browserOpen(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserNavigate(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserReload(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserSnapshot(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserAct(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserFillSecret(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserScreenshot(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserDownloads(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserDownloadSave(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserClose(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserProfilesList(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserProfileDelete(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserRequestTakeover(): Promise<never> {
    throw new Error("muzzle: not wired");
  }

  async sudoRequest(params: SudoRequestParams, idempotencyKey: string): Promise<SudoRequestResult> {
    this.requestCalls.push({ params, idempotencyKey });
    this.onRequest?.();
    if (this.requestError !== undefined) throw this.requestError;
    return this.requestResult;
  }

  async sudoReport(params: SudoReportParams): Promise<void> {
    this.reportCalls.push(params);
    if (this.reportGate !== undefined) await this.reportGate;
    if (this.reportError !== undefined) throw this.reportError;
  }

  onSudoRevoke(listener: (event: SudoRevokeEventPayload) => void): () => void {
    this.revokeListeners.add(listener);
    return () => {
      this.revokeListeners.delete(listener);
    };
  }

  sudoEnabled(): boolean {
    return this.enabled;
  }

  async waitForReady(_timeoutMs: number, _signal?: AbortSignal): Promise<boolean> {
    return true;
  }

  operationGet(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async operationWait(operationId: string, waitMs?: number): Promise<OperationSnapshot> {
    this.waitCalls.push({ operationId, waitMs });
    if (this.sliceMs > 0) await Bun.sleep(this.sliceMs);
    return this.waitBehavior(operationId, waitMs);
  }
  async operationClaim(operationId: string): Promise<OperationClaimResult> {
    this.claimCalls.push(operationId);
    return this.claimBehavior() as OperationClaimResult;
  }
  operationCancel(): Promise<never> {
    throw new Error("muzzle: not wired");
  }

  emitRevoke(event: SudoRevokeEventPayload): void {
    for (const listener of Array.from(this.revokeListeners)) listener(event);
  }
}

class FakeExecd implements ExecdClient {
  readonly prepareCalls: ExecdPrepareParams[] = [];
  prepareResult: ExecdPrepareResult;
  prepareError?: Error;

  readonly execCalls: { grant: SudoGrantEnvelope; timeoutMs: number }[] = [];
  execResult: ExecdExecResult;
  /** When set, `exec` delegates to it — the hook for deferred/parked runs. */
  execHandler?: (grant: SudoGrantEnvelope, timeoutMs: number) => Promise<ExecdExecResult>;

  readonly cancelCalls: { jti: string; reason?: string }[] = [];
  probeResult: ExecdProbeResult | null = null;

  constructor(prepareResult: ExecdPrepareResult, execResult: ExecdExecResult) {
    this.prepareResult = prepareResult;
    this.execResult = execResult;
  }

  async probe(): Promise<ExecdProbeResult | null> {
    return this.probeResult;
  }

  async prepare(input: ExecdPrepareParams, _signal?: AbortSignal): Promise<ExecdPrepareResult> {
    this.prepareCalls.push(input);
    if (this.prepareError !== undefined) throw this.prepareError;
    return this.prepareResult;
  }

  async exec(
    grant: SudoGrantEnvelope,
    timeoutMs: number,
    _signal?: AbortSignal,
  ): Promise<ExecdExecResult> {
    this.execCalls.push({ grant, timeoutMs });
    if (this.execHandler !== undefined) return this.execHandler(grant, timeoutMs);
    return this.execResult;
  }

  async cancel(jti: string, reason?: string): Promise<boolean> {
    this.cancelCalls.push({ jti, reason });
    return true;
  }
}

// --- fixtures ---------------------------------------------------------------------------

function makeGrant(jti: string): SudoGrantEnvelope {
  const payload = {
    v: 1,
    kid: "kid_test",
    alg: "ed25519",
    jti,
    requestId: OPERATION_ID,
    exclaveId: "ex_test",
    hostId: "host_test",
    callerUid: 1000,
    execPath: "/usr/bin/id",
    binarySha256: "ab".repeat(32),
    argv: ["id", "-u"],
    cwd: "/tmp",
    runAsUid: 0,
    runAsGid: 0,
    timeoutMs: 30_000,
    maxOutputBytes: 1_048_576,
    iat: 0,
    exp: 60,
  };
  return {
    payloadB64: Buffer.from(JSON.stringify(payload)).toString("base64url"),
    sigB64: Buffer.from("test-signature").toString("base64url"),
  };
}

function makePrepareResult(overrides?: Partial<ExecdPrepareResult>): ExecdPrepareResult {
  return {
    hostId: "host_test",
    callerUid: 1000,
    command: "id",
    execPath: "/usr/bin/id",
    binarySha256: "ab".repeat(32),
    argv: ["id", "-u"],
    cwd: "/tmp",
    maxTimeoutMs: 30_000,
    maxOutputBytes: 1_048_576,
    ...overrides,
  };
}

function makeExecResult(overrides?: Partial<ExecdExecResult>): ExecdExecResult {
  return {
    jti: "jti_1",
    requestId: OPERATION_ID,
    exitCode: 0,
    signal: null,
    durationMs: 42,
    stdout: "uid=0(root)\n",
    stderr: "",
    stdoutBytes: 12,
    stderrBytes: 0,
    stdoutTruncated: false,
    stderrTruncated: false,
    outputSha256: "cd".repeat(32),
    ...overrides,
  };
}

/** The waiting_human sudo.request answer. */
function waitingResult(): SudoRequestResult {
  return {
    status: "waiting_human",
    operationId: OPERATION_ID,
    expiresAt: "2026-01-01T00:05:00.000Z",
    summary: "Run id as root",
  };
}

/** The sudo.exec claim answer (the freshly minted grant). */
function sudoExecClaim(grant: SudoGrantEnvelope): OperationClaimResult {
  return {
    operationId: OPERATION_ID,
    kind: "sudo.exec",
    requestId: OPERATION_ID,
    grant,
    timeoutMs: 30_000,
    grantExpiresAt: "2026-01-01T00:01:00Z",
  };
}

const VALID_INPUT = {
  command: "id",
  args: ["-u"],
  cwd: "/tmp",
  reason: "check",
};

/** Builds a full harness: fake Api + fake execd + the tool under test. */
function harness(options?: {
  prepare?: Partial<ExecdPrepareResult>;
  exec?: Partial<ExecdExecResult>;
  grant?: SudoGrantEnvelope;
  /** Test seam: the inline approval-wait budget (kept short in tests). */
  inlineWaitMs?: number;
}) {
  const grant = options?.grant ?? makeGrant("jti_1");
  const api = new FakeApi(grant);
  const execd = new FakeExecd(makePrepareResult(options?.prepare), makeExecResult(options?.exec));
  const tool = new SudoExecTool(api, execd, { inlineWaitMs: options?.inlineWaitMs ?? 200 });
  return { api, execd, tool };
}

// --- tests --------------------------------------------------------------------------------

describe("SudoExecTool", () => {
  test("happy path: prepare → sudo.request(approved) → exec → sudo.report", async () => {
    const { api, execd, tool } = harness();

    const result = await tool.execute(VALID_INPUT);

    // The prepared facts ride the request; a fresh per-call idempotency key
    // is attached (the deprecated params.requestId keeps the same value).
    const call = api.requestCalls[0];
    expect(call).toBeDefined();
    expect(call?.params.requestId).toBe(call?.idempotencyKey);
    expect(call?.idempotencyKey).toMatch(/^sr_/);
    expect(call?.params.command).toBe("id");
    expect(call?.params.execPath).toBe("/usr/bin/id");
    expect(call?.params.binarySha256).toBe("ab".repeat(32));
    expect(call?.params.hostId).toBe("host_test");
    expect(call?.params.callerUid).toBe(1000);
    // No profile rides the request any more: v2 is allow-all, the Hub decides.
    expect("profile" in (call?.params ?? {})).toBe(false);
    expect(call?.params.args).toEqual(["id", "-u"]);
    expect(call?.params.cwd).toBe("/tmp");
    expect(call?.params.reason).toBe("check");
    expect(call?.params.timeoutMs).toBe(30_000);

    // The exec ran once under the granted envelope; the result is the exec's.
    expect(execd.execCalls).toHaveLength(1);
    expect(result).toEqual({
      exitCode: 0,
      signal: null,
      durationMs: 42,
      stdout: "uid=0(root)\n",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
    });

    // The audit row carries the Hub-generated operationId as requestId
    // (0.10.0 PR 2) plus the jti and the byte accounting — never the output.
    expect(api.reportCalls).toHaveLength(1);
    const report = api.reportCalls[0];
    expect(report?.requestId).toBe(OPERATION_ID);
    expect(report?.jti).toBe("jti_1");
    expect(report?.exitCode).toBe(0);
    expect(report?.signal).toBeNull();
    expect(report?.durationMs).toBe(42);
    expect(report?.stdoutBytes).toBe(12);
    expect(report?.stderrBytes).toBe(0);
    expect(report?.truncated).toBe(false);
    expect(report?.outputSha256).toBe("cd".repeat(32));

    // The sync fast-path never touches the operations plane.
    expect(api.waitCalls).toHaveLength(0);
    expect(api.claimCalls).toHaveLength(0);
  });

  test("the answer carries the 1 MiB SHARED stdout+stderr budget (T15)", async () => {
    const budget = SUDO_REQUEST_LIMITS.maxOutputBytes; // 1 MiB, the grant's cap
    const bigStdout = "o".repeat(budget); // exactly the budget on stdout alone
    const bigStderr = "e".repeat(budget);
    const { tool } = harness({
      exec: {
        stdout: bigStdout,
        stderr: bigStderr,
        stdoutBytes: budget,
        stderrBytes: budget,
      },
    });

    const answer = (await tool.execute(VALID_INPUT)) as {
      stdout: string;
      stderr: string;
      stdoutTruncated: boolean;
      stderrTruncated: boolean;
    };
    // stdout keeps the whole budget; stderr gets nothing but is honestly
    // flagged — the two streams compete for ONE pool, not 1 MiB each.
    expect(Buffer.byteLength(answer.stdout, "utf8")).toBe(budget);
    expect(answer.stdoutTruncated).toBe(false);
    expect(answer.stderr).toBe("");
    expect(answer.stderrTruncated).toBe(true);
    expect(
      Buffer.byteLength(answer.stdout, "utf8") + Buffer.byteLength(answer.stderr, "utf8"),
    ).toBe(budget);
  });

  test("the shared budget splits between the streams and flags the cut (T15)", async () => {
    const budget = SUDO_REQUEST_LIMITS.maxOutputBytes;
    const half = budget / 2;
    const { tool } = harness({
      exec: {
        stdout: "o".repeat(half + 100),
        stderr: "e".repeat(half + 100),
        stdoutBytes: half + 100,
        stderrBytes: half + 100,
      },
    });

    const answer = (await tool.execute(VALID_INPUT)) as {
      stdout: string;
      stderr: string;
      stdoutTruncated: boolean;
      stderrTruncated: boolean;
    };
    // stdout is under the budget alone, so it survives whole; stderr is cut to
    // the remaining half.
    expect(answer.stdout).toBe("o".repeat(half + 100));
    expect(answer.stdoutTruncated).toBe(false);
    expect(Buffer.byteLength(answer.stderr, "utf8")).toBe(budget - (half + 100));
    expect(answer.stderrTruncated).toBe(true);
  });

  test("an answer within the shared budget passes through untouched", async () => {
    const { tool } = harness({
      exec: { stdout: "small out", stderr: "small err", stdoutBytes: 9, stderrBytes: 9 },
    });
    const answer = (await tool.execute(VALID_INPUT)) as {
      stdout: string;
      stderr: string;
      stdoutTruncated: boolean;
      stderrTruncated: boolean;
    };
    expect(answer.stdout).toBe("small out");
    expect(answer.stderr).toBe("small err");
    expect(answer.stdoutTruncated).toBe(false);
    expect(answer.stderrTruncated).toBe(false);
  });

  test("sudo_enabled=false refuses locally without touching the executor", async () => {
    const { api, execd, tool } = harness();
    api.enabled = false;

    await expect(tool.execute(VALID_INPUT)).rejects.toThrow(
      "muzzle: sudo_disabled: sudo is not enabled for this exclave",
    );
    expect(execd.prepareCalls).toHaveLength(0);
    expect(execd.execCalls).toHaveLength(0);
    expect(api.requestCalls).toHaveLength(0);
  });

  test("an executor refusal passes through without a Hub round-trip", async () => {
    const { api, execd, tool } = harness();
    // v2 refusals are about the file, the host pairing or the protocol —
    // never a policy verdict, which no longer exists on the host.
    const denial = new ExecdError(
      "binary_unsafe",
      "muzzle: execd: binary_unsafe: `/usr/bin/id` is on the denylist",
      false,
    );
    execd.prepareError = denial;

    await expect(tool.execute(VALID_INPUT)).rejects.toBe(denial);
    expect(api.requestCalls).toHaveLength(0);
    expect(execd.execCalls).toHaveLength(0);
  });

  test("a protocol_mismatch from the executor is terminal and actionable", async () => {
    const { api, execd, tool } = harness();
    const mismatch = new ExecdError(
      "protocol_mismatch",
      "muzzle: execd: protocol_mismatch: daemon speaks 1.0.0, client requires 2.0.0",
      false,
      { daemonVersion: "1.0.0", clientVersion: "2.0.0" },
    );
    execd.prepareError = mismatch;

    // Terminal, not a recoverable transport failure: no operations polling.
    await expect(tool.execute(VALID_INPUT)).rejects.toBe(mismatch);
    expect(api.requestCalls).toHaveLength(0);
    expect(api.waitCalls).toHaveLength(0);
    expect(api.claimCalls).toHaveLength(0);
  });

  test("a revoke between prepare and sudo.request refuses the exec (Race B)", async () => {
    const { api, execd, tool } = harness();
    // The revoke lands while the Hub round-trip is in flight.
    api.onRequest = () => api.emitRevoke({ reason: "operator_revoked", killInFlight: false });

    await expect(tool.execute(VALID_INPUT)).rejects.toThrow(
      "muzzle: sudo_denied: access revoked before the command started",
    );
    expect(execd.execCalls).toHaveLength(0);
    // 0.10.7 T18: the Hub DID mint the grant, so the refusal reports the
    // terminal outcome — the Hub row must not keep a live-looking grant.
    expect(api.reportCalls).toHaveLength(1);
    expect(api.reportCalls[0]).toMatchObject({
      requestId: OPERATION_ID,
      jti: "jti_1",
      exitCode: null,
      signal: null,
      durationMs: 0,
    });
  });

  test("an MCP cancel landing after the mint reports the grant terminally (0.10.7 T18)", async () => {
    const { api, execd, tool } = harness();
    const controller = new AbortController();
    // The cancel lands while the sudo.request round-trip is in flight: the
    // grant is minted, the exec never runs.
    api.onRequest = () => controller.abort();

    await expect(tool.execute(VALID_INPUT, controller.signal)).rejects.toThrow(
      "muzzle: sudo_denied: cancelled before execution",
    );
    expect(execd.execCalls).toHaveLength(0);
    expect(api.reportCalls).toHaveLength(1);
    expect(api.reportCalls[0]).toMatchObject({
      requestId: OPERATION_ID,
      jti: "jti_1",
      exitCode: null,
      signal: null,
      durationMs: 0,
      stdoutBytes: 0,
      stderrBytes: 0,
      truncated: false,
      outputSha256: null,
    });
  });

  test("a killInFlight revoke during exec cancels the jti; a soft revoke does not", async () => {
    // killInFlight: true → execd.cancel(jti, reason).
    {
      const { api, execd, tool } = harness();
      const started = Promise.withResolvers<void>();
      const done = Promise.withResolvers<ExecdExecResult>();
      execd.execHandler = () => {
        started.resolve();
        return done.promise;
      };

      const running = tool.execute(VALID_INPUT);
      await started.promise;
      // The in-flight jti is registered: the killInFlight revoke cancels it.
      api.emitRevoke({ reason: "operator_revoked", killInFlight: true });
      done.resolve(makeExecResult());
      await running;

      expect(execd.cancelCalls).toEqual([{ jti: "jti_1", reason: "operator_revoked" }]);
    }

    // killInFlight: false → the epoch bumps, but nothing is cancelled.
    {
      const { api, execd, tool } = harness();
      const started = Promise.withResolvers<void>();
      const done = Promise.withResolvers<ExecdExecResult>();
      execd.execHandler = () => {
        started.resolve();
        return done.promise;
      };

      const running = tool.execute(VALID_INPUT);
      await started.promise;
      api.emitRevoke({ reason: "policy_disabled", killInFlight: false });
      done.resolve(makeExecResult());
      const result = await running;

      expect(execd.cancelCalls).toHaveLength(0);
      // A revoke during the exec does not poison the finished run.
      expect(result).toMatchObject({ exitCode: 0 });
    }
  });

  test("an aborted signal cancels before prepare", async () => {
    const { api, execd, tool } = harness();
    const controller = new AbortController();
    controller.abort();

    await expect(tool.execute(VALID_INPUT, controller.signal)).rejects.toThrow(
      "muzzle: sudo_denied: cancelled before execution",
    );
    expect(execd.prepareCalls).toHaveLength(0);
    expect(api.requestCalls).toHaveLength(0);
  });

  test("a transport failure on sudo.request fails closed with sudo_transport_lost", async () => {
    // Recoverable drop.
    {
      const { api, execd, tool } = harness();
      api.requestError = new ApiTransportError("muzzle: exclave session lost (close 4408)");

      await expect(tool.execute(VALID_INPUT)).rejects.toThrow("muzzle: sudo_transport_lost");
      // No recovery read exists any more: no wait, no claim, no exec, no report.
      expect(api.waitCalls).toHaveLength(0);
      expect(api.claimCalls).toHaveLength(0);
      expect(execd.execCalls).toHaveLength(0);
      expect(api.reportCalls).toHaveLength(0);
    }

    // Terminal drop (non-recoverable) fails closed the same way.
    {
      const { api, execd, tool } = harness();
      api.requestError = new ApiTransportError("muzzle: exclave session lost (close 4403)", false);

      await expect(tool.execute(VALID_INPUT)).rejects.toThrow("muzzle: sudo_transport_lost");
      expect(execd.execCalls).toHaveLength(0);
    }

    // An op deadline is a transport failure too — never a silent retry.
    {
      const { api, execd, tool } = harness();
      api.requestError = new ApiTransportError("muzzle: op sudo.request timed out after 10000ms");

      await expect(tool.execute(VALID_INPUT)).rejects.toThrow("muzzle: sudo_transport_lost");
      expect(api.requestCalls).toHaveLength(1);
      expect(execd.execCalls).toHaveLength(0);
    }
  });

  test("a same-key replay after consumed answers a clear structured error", async () => {
    const { api, execd, tool } = harness();
    api.requestError = new ApiOpError(
      "operation_already_consumed",
      "muzzle: operation_already_consumed: Operation was already consumed.",
      { operationId: OPERATION_ID, status: "consumed" },
    );

    const result = (await tool.execute(VALID_INPUT)) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_already_consumed");
    expect(String(result.message)).toContain("one-shot");
    // The one-shot grant is never re-minted: no claim, no exec.
    expect(api.claimCalls).toHaveLength(0);
    expect(execd.execCalls).toHaveLength(0);
  });

  test("a domain verdict on sudo.request still propagates verbatim", async () => {
    const { api, execd, tool } = harness();
    api.requestError = new ApiOpError(
      "sudo_denied",
      "muzzle: sudo_denied: command not allowed by policy",
    );

    await expect(tool.execute(VALID_INPUT)).rejects.toThrow(
      "muzzle: sudo_denied: command not allowed by policy",
    );
    expect(execd.execCalls).toHaveLength(0);
  });

  test("waiting_human approved inside the inline window claims seamlessly and execs", async () => {
    const grant = makeGrant("jti_1");
    const { api, execd, tool } = harness({ grant, inlineWaitMs: 2_000 });
    api.requestResult = waitingResult();
    // The admin approves during the wait: slice 1 still waiting, slice 2 ready.
    let waits = 0;
    api.sliceMs = 10;
    api.waitBehavior = () => {
      waits += 1;
      return waits < 2 ? snapshot({ status: "waiting_human" }) : snapshot({ status: "ready" });
    };
    api.claimBehavior = () => sudoExecClaim(grant);

    const result = await tool.execute(VALID_INPUT);

    // One request, a bounded wait, exactly one one-shot claim, one exec.
    expect(api.requestCalls).toHaveLength(1);
    expect(api.waitCalls.length).toBeGreaterThanOrEqual(2);
    expect(api.waitCalls[0]?.operationId).toBe(OPERATION_ID);
    expect(api.claimCalls).toEqual([OPERATION_ID]);
    expect(execd.execCalls).toHaveLength(1);
    // The exec ran under the CLAIMED grant (minted at claim time).
    expect(execd.execCalls[0]?.grant).toBe(grant);
    expect(execd.execCalls[0]?.timeoutMs).toBe(30_000);
    // The report carries the operationId as requestId.
    expect(api.reportCalls).toHaveLength(1);
    expect(api.reportCalls[0]?.requestId).toBe(OPERATION_ID);
    expect(result).toMatchObject({ exitCode: 0, stdout: "uid=0(root)\n" });
  });

  test("waiting_human still waiting after the inline window answers the structured result", async () => {
    const { api, execd, tool } = harness({ inlineWaitMs: 100 });
    api.requestResult = waitingResult();
    api.sliceMs = 20;
    api.waitBehavior = () => snapshot({ status: "waiting_human" });

    const result = (await tool.execute(VALID_INPUT)) as Record<string, unknown>;

    expect(result).toEqual({
      status: "waiting_human",
      operationId: OPERATION_ID,
      expiresAt: "2026-01-01T00:05:00.000Z",
      summary: "Run id as root",
    });
    // The one-shot operation is NOT burned: no claim, no exec, no report.
    expect(api.claimCalls).toHaveLength(0);
    expect(execd.execCalls).toHaveLength(0);
    expect(api.reportCalls).toHaveLength(0);
  });

  test("the inline wait respects the abort signal mid-slice", async () => {
    const { api, execd, tool } = harness({ inlineWaitMs: 30_000 });
    api.requestResult = waitingResult();
    // The fake holds every slice for 5 s; the abort must cut it to ~ms.
    api.sliceMs = 5_000;
    api.waitBehavior = () => snapshot({ status: "waiting_human" });

    const controller = new AbortController();
    const started = Date.now();
    const executing = tool.execute(VALID_INPUT, controller.signal);
    await Bun.sleep(50);
    controller.abort();

    await expect(executing).rejects.toThrow("aborted");
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(api.claimCalls).toHaveLength(0);
    expect(execd.execCalls).toHaveLength(0);
  });

  test("a denied operation inside the window answers the structured terminal error", async () => {
    const { api, execd, tool } = harness({ inlineWaitMs: 2_000 });
    api.requestResult = waitingResult();
    api.waitBehavior = () => snapshot({ status: "denied", decisionNote: "not allowed by policy" });

    const result = (await tool.execute(VALID_INPUT)) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_terminal");
    expect(result.operationStatus).toBe("denied");
    expect(result.decisionNote).toBe("not allowed by policy");
    expect(api.claimCalls).toHaveLength(0);
    expect(execd.execCalls).toHaveLength(0);
  });

  test("an already-consumed operation inside the window answers operation_already_consumed", async () => {
    const { api, execd, tool } = harness({ inlineWaitMs: 2_000 });
    api.requestResult = waitingResult();
    api.waitBehavior = () => snapshot({ status: "consumed" });

    const result = (await tool.execute(VALID_INPUT)) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_already_consumed");
    expect(api.claimCalls).toHaveLength(0);
    expect(execd.execCalls).toHaveLength(0);
  });

  test("a claim domain error inside the window maps to its structured answer (no retry)", async () => {
    const { api, execd, tool } = harness({ inlineWaitMs: 2_000 });
    api.requestResult = waitingResult();
    api.waitBehavior = () => snapshot({ status: "ready" });
    api.claimBehavior = () => {
      throw new ApiOpError(
        "operation_failed",
        "muzzle: operation_failed: posture no longer matches.",
        { operationId: OPERATION_ID, status: "failed" },
      );
    };

    const result = (await tool.execute(VALID_INPUT)) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_failed");
    // One-shot: exactly one claim call, no auto-retry, no exec.
    expect(api.claimCalls).toEqual([OPERATION_ID]);
    expect(execd.execCalls).toHaveLength(0);
  });

  test("a malformed grant payload refuses before the exec", async () => {
    const { api, execd, tool } = harness({ grant: { payloadB64: "not-json", sigB64: "x" } });

    await expect(tool.execute(VALID_INPUT)).rejects.toThrow(
      "muzzle: sudo_denied: grant is malformed",
    );
    // The Hub approved and the grant was spent — the executor never saw it.
    expect(api.requestCalls).toHaveLength(1);
    expect(execd.execCalls).toHaveLength(0);
  });

  test("timeoutMs is clamped into the host budget; absent means the host ceiling", async () => {
    // Input over the host ceiling: the clamp wins, both on the request and on
    // the exec the grant carries.
    {
      const { api, execd, tool } = harness();
      await tool.execute({ ...VALID_INPUT, timeoutMs: 120_000 });
      expect(api.requestCalls[0]?.params.timeoutMs).toBe(30_000);
      expect(execd.execCalls[0]?.timeoutMs).toBe(30_000);
    }

    // Absent input: the prepared `maxTimeoutMs` (the host's compiled-in
    // ceiling) is the budget.
    {
      const { api, execd, tool } = harness();
      await tool.execute(VALID_INPUT);
      expect(api.requestCalls[0]?.params.timeoutMs).toBe(30_000);
      expect(execd.execCalls[0]?.timeoutMs).toBe(30_000);
    }

    // Under the cap: the clamp keeps the input value.
    {
      const { api, execd, tool } = harness();
      await tool.execute({ ...VALID_INPUT, timeoutMs: 5_000 });
      expect(api.requestCalls[0]?.params.timeoutMs).toBe(5_000);
      expect(execd.execCalls[0]?.timeoutMs).toBe(30_000); // the Hub's approved budget
    }
  });

  test("an execd refusal is reported with a null outcome, then propagated", async () => {
    const { api, execd, tool } = harness();
    execd.execHandler = async () => {
      throw new ExecdError("grant_replayed", "muzzle: execd: grant_replayed: spent", false);
    };

    await expect(tool.execute(VALID_INPUT)).rejects.toThrow("grant_replayed");
    expect(api.reportCalls).toHaveLength(1);
    expect(api.reportCalls[0]).toMatchObject({
      requestId: OPERATION_ID,
      exitCode: null,
      signal: null,
      stdoutBytes: 0,
      stderrBytes: 0,
      truncated: false,
      outputSha256: null,
    });
    // The failed exec left no registered jti: a later killInFlight revoke
    // cancels nothing.
    api.emitRevoke({ reason: "operator_revoked", killInFlight: true });
    expect(execd.cancelCalls).toEqual([]);
  });

  test("a failing sudo.report never breaks the command answer", async () => {
    const { api, tool } = harness();
    api.reportError = new Error("muzzle: server_error: report lost");
    const errors: string[] = [];
    const originalError = console.error;
    console.error = (message: string) => {
      errors.push(message);
    };
    try {
      const result = await tool.execute(VALID_INPUT);
      expect(result).toMatchObject({ exitCode: 0, stdout: "uid=0(root)\n" });
    } finally {
      console.error = originalError;
    }
    expect(errors).toHaveLength(1);
    expect(errors[0]).toContain("sudo.report failed");
    expect(errors[0]).toContain("report lost");
  });

  test("an in-flight sudo.report stays trackable and drainable (F29)", async () => {
    const { api, tool } = harness();
    const gate = Promise.withResolvers<void>();
    api.reportGate = gate.promise;

    await tool.execute(VALID_INPUT);
    // The command answered, but its audit row is still on the wire: the
    // fire-and-forget report must stay trackable, not vanish with the task
    // (the stdin-EOF shutdown drains exactly this set).
    expect(api.reportCalls).toHaveLength(1);
    expect(tool.pendingReportCount).toBe(1);

    let drained = false;
    const drain = tool.drainPendingReports().then(() => {
      drained = true;
    });
    await Bun.sleep(20);
    expect(drained).toBe(false);

    gate.resolve();
    await drain;
    expect(drained).toBe(true);
    expect(tool.pendingReportCount).toBe(0);
  });

  test("the registered sudo.exec continuation execs a claimed grant (wait_for_operation path)", async () => {
    const grant = makeGrant("jti_1");
    const { api, execd, tool } = harness();
    // The continuation's beforeClaim fails closed when the gate is closed.
    api.enabled = false;
    await expect(
      tool.continuation.beforeClaim?.({
        operationId: OPERATION_ID,
        snapshot: snapshot({ status: "ready" }),
      }),
    ).rejects.toThrow("sudo_disabled");

    // With the gate open, beforeClaim captures the revoke epoch and
    // afterClaim execs via execd and reports (the wait_for_operation order).
    api.enabled = true;
    await tool.continuation.beforeClaim?.({
      operationId: OPERATION_ID,
      snapshot: snapshot({ status: "ready" }),
    });
    const outcome = (await tool.continuation.afterClaim?.({
      operationId: OPERATION_ID,
      claim: sudoExecClaim(grant),
    })) as Record<string, unknown>;
    expect(execd.execCalls).toHaveLength(1);
    expect(execd.execCalls[0]?.grant).toBe(grant);
    expect(api.reportCalls).toHaveLength(1);
    expect(api.reportCalls[0]?.requestId).toBe(OPERATION_ID);
    expect(outcome).toMatchObject({ exitCode: 0 });
  });

  test("a revoke during the claim refuses the exec (review S3, Race B)", async () => {
    const grant = makeGrant("jti_1");
    const { api, execd, tool } = harness();
    await tool.continuation.beforeClaim?.({
      operationId: OPERATION_ID,
      snapshot: snapshot({ status: "ready" }),
    });
    // The operator revokes while the claim is in flight: the epoch moved.
    api.emitRevoke({ reason: "operator_revoked", killInFlight: false });

    let error: unknown = null;
    try {
      await tool.continuation.afterClaim?.({
        operationId: OPERATION_ID,
        claim: sudoExecClaim(grant),
      });
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(OperationContinuationError);
    expect((error as OperationContinuationError).code).toBe("sudo_revoked");
    // The grant never reached the executor...
    expect(execd.execCalls).toHaveLength(0);
    // ...and the minted-but-never-executed grant is reported terminally so
    // the Hub row does not keep a live-looking grant.
    expect(api.reportCalls).toHaveLength(1);
    expect(api.reportCalls[0]?.exitCode).toBeNull();
    expect(api.reportCalls[0]?.requestId).toBe(OPERATION_ID);
  });

  test("an aborted signal refuses the continuation exec (review S3)", async () => {
    const grant = makeGrant("jti_1");
    const { api, execd, tool } = harness();
    await tool.continuation.beforeClaim?.({
      operationId: OPERATION_ID,
      snapshot: snapshot({ status: "ready" }),
    });
    const controller = new AbortController();
    controller.abort();

    let error: unknown = null;
    try {
      await tool.continuation.afterClaim?.({
        operationId: OPERATION_ID,
        claim: sudoExecClaim(grant),
        signal: controller.signal,
      });
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(OperationContinuationError);
    expect((error as OperationContinuationError).code).toBe("sudo_aborted");
    expect(execd.execCalls).toHaveLength(0);
    // 0.10.7 T18: the claim minted the grant and the cancel landed before
    // the exec — the terminal report goes out so the Hub row does not keep
    // a live-looking grant.
    expect(api.reportCalls).toHaveLength(1);
    expect(api.reportCalls[0]).toMatchObject({
      requestId: OPERATION_ID,
      jti: "jti_1",
      exitCode: null,
      signal: null,
      durationMs: 0,
    });
  });

  test("afterClaim without a captured epoch fails closed (review S3)", async () => {
    const grant = makeGrant("jti_1");
    const { execd, tool } = harness();
    // No beforeClaim ran for this operationId: the epoch is unknown, so the
    // exec is refused rather than run on an unverified gate state.
    let error: unknown = null;
    try {
      await tool.continuation.afterClaim?.({
        operationId: OPERATION_ID,
        claim: sudoExecClaim(grant),
      });
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(OperationContinuationError);
    expect((error as OperationContinuationError).code).toBe("sudo_revoked");
    expect(execd.execCalls).toHaveLength(0);
  });

  test("input validation rejects bad shapes before any round-trip", async () => {
    const { api, execd, tool } = harness();
    const bad = [
      [{ ...VALID_INPUT, command: "" }, "command is required"],
      [{ ...VALID_INPUT, command: "x".repeat(1025) }, "command must be at most 1024"],
      [{ ...VALID_INPUT, args: "id" }, "args must be an array"],
      [
        { ...VALID_INPUT, args: Array.from({ length: 129 }, (_, i) => `a${i}`) },
        "args must be at most 128 entries",
      ],
      [{ ...VALID_INPUT, args: ["a".repeat(1025)] }, "args[0] must be at most 1024 characters"],
      [{ ...VALID_INPUT, args: ["bad\0arg"] }, "args[0] must not contain NUL"],
      [{ ...VALID_INPUT, cwd: 42 }, "cwd must be a string"],
      [{ ...VALID_INPUT, cwd: "x".repeat(1025) }, "cwd must be at most 1024"],
      [{ ...VALID_INPUT, reason: "" }, "reason is required"],
      [{ ...VALID_INPUT, reason: "x".repeat(513) }, "reason must be at most 512"],
      [{ ...VALID_INPUT, timeoutMs: 500 }, "timeoutMs must be between 1000 and 600000"],
      [{ ...VALID_INPUT, timeoutMs: 600_001 }, "timeoutMs must be between 1000 and 600000"],
      [{ ...VALID_INPUT, timeoutMs: 1500.5 }, "timeoutMs must be an integer"],
      [{ ...VALID_INPUT, timeoutMs: "5000" }, "timeoutMs must be an integer"],
      [{ ...VALID_INPUT, command: "   " }, "command is required"],
      [{ ...VALID_INPUT, command: 42 }, "command is required"],
      [{ ...VALID_INPUT, reason: "\t\n " }, "reason is required"],
      [{ ...VALID_INPUT, args: ["ok", 7] }, "args[1] must be a string"],
      [
        { ...VALID_INPUT, args: ["ok", "x".repeat(1025)] },
        "args[1] must be at most 1024 characters",
      ],
      [{ ...VALID_INPUT, args: ["ok", "nu\0l"] }, "args[1] must not contain NUL"],
      [{ ...VALID_INPUT, cwd: null }, "cwd must be a string"],
      // Strict unknown-key policy (F16 matrix): a typo'd key fails loudly.
      [{ ...VALID_INPUT, extra: 1 }, 'Unknown key "extra"'],
      ["not-an-object", "arguments must be an object"],
      [["id"], "arguments must be an object"],
      [null, "arguments must be an object"],
    ] as const;

    for (const [input, message] of bad) {
      await expect(tool.execute(input)).rejects.toThrow(`muzzle: bad_request: ${message}`);
    }
    expect(api.requestCalls).toHaveLength(0);
    expect(execd.prepareCalls).toHaveLength(0);
    expect(execd.execCalls).toHaveLength(0);
  });

  test("empty args stay optional and the request carries no profile", async () => {
    const { api, execd, tool } = harness();

    await tool.execute({ command: "id", reason: "check", args: [] });

    // The empty args array reaches the executor; the request carries the
    // prepared argv and no profile field.
    expect(execd.prepareCalls[0]?.args).toEqual([]);
    expect(api.requestCalls[0]?.params.args).toEqual(["id", "-u"]);
    expect("profile" in (api.requestCalls[0]?.params ?? {})).toBe(false);
    expect(execd.execCalls).toHaveLength(1);
  });
});
