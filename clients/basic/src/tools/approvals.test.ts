import { beforeEach, describe, expect, test } from "bun:test";
import { BROWSER_CHALLENGE_KINDS, BROWSER_FILL_STATUSES } from "@muzzle/protocol/browser-dto";
import type { OperationSnapshot } from "@muzzle/protocol/operations";
import { type Api, ApiOpError } from "../api";
import { BrowserFillSecretTool } from "./browser";
import { InjectSecretTool, pendingInjectContinuations } from "./inject";
import {
  OperationContinuationRegistry,
  readSecretBrowserClaim,
  WaitForOperationTool,
} from "./operations";
import { GetPlainSecretTool } from "./plain";

/**
 * The approval-gated tool flows (0.10.0 PR 2) against a mocked Api: the
 * waiting_human inline wait (approve inside the window claims seamlessly,
 * still waiting answers the structured result, the abort signal is
 * respected), the inject PendingContinuationMap (continuation_lost fails
 * closed WITHOUT claiming), and the registered continuations driving the
 * wait_for_operation ready path.
 */

const OPERATION_ID = `op_${"0123456789abcdef".repeat(3)}`;

const WAITING_RESULT = {
  status: "waiting_human",
  operationId: OPERATION_ID,
  expiresAt: "2026-01-01T00:05:00.000Z",
  summary: "Reveal the site_login password",
};

/** A snapshot factory with stable defaults. */
function snapshot(overrides: Partial<OperationSnapshot> = {}): OperationSnapshot {
  return {
    operationId: OPERATION_ID,
    kind: "secret.plain",
    status: "waiting_human",
    requiresApproval: true,
    summary: "Reveal the site_login password",
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    expiresAt: "2026-01-01T00:05:00.000Z",
    ...overrides,
  };
}

interface FakeState {
  getResult: unknown;
  injectResult: unknown;
  fillResult: unknown;
  waitBehavior: (operationId: string, waitMs?: number) => OperationSnapshot;
  claimBehavior: (operationId: string) => unknown;
  sliceMs: number;
}

/** A partial Api over just the methods the approval-gated tools call. */
function makeFakeApi(state: Partial<FakeState>) {
  const calls = { get: 0, inject: 0, fill: 0, wait: 0, claim: 0, getOp: 0 };
  const api = {
    async get() {
      calls.get += 1;
      return state.getResult;
    },
    async getForInject() {
      calls.inject += 1;
      return state.injectResult;
    },
    async browserFillSecret() {
      calls.fill += 1;
      return state.fillResult;
    },
    async operationWait(operationId: string, waitMs?: number) {
      calls.wait += 1;
      if (state.sliceMs !== undefined && state.sliceMs > 0) await Bun.sleep(state.sliceMs);
      return state.waitBehavior?.(operationId, waitMs) ?? snapshot();
    },
    async operationClaim(operationId: string) {
      calls.claim += 1;
      return state.claimBehavior?.(operationId);
    },
    async operationGet() {
      calls.getOp += 1;
      return snapshot();
    },
  } as unknown as Api;
  return { api, calls };
}

const INJECT_INPUT = {
  key: "site_login",
  env: { SITE_PASS: "password" },
  command: "sh",
  args: ["-c", 'printf "%s" "$SITE_PASS"'],
};

beforeEach(() => {
  pendingInjectContinuations.clear();
});

describe("get_plain_secret approval flow (0.10.0 PR 2)", () => {
  test("the sync fast-path is unchanged (bare value)", async () => {
    const { api, calls } = makeFakeApi({ getResult: "top-secret-xyz" });
    const tool = new GetPlainSecretTool(api, { inlineWaitMs: 100 });

    expect(await tool.execute({ key: "my_token" })).toBe("top-secret-xyz");
    expect(calls.wait).toBe(0);
    expect(calls.claim).toBe(0);
  });

  test("waiting_human approved inside the window claims seamlessly and returns the value", async () => {
    const { api, calls } = makeFakeApi({
      getResult: WAITING_RESULT,
      waitBehavior: () => snapshot({ status: "ready", kind: "secret.plain" }),
      claimBehavior: () => ({
        operationId: OPERATION_ID,
        kind: "secret.plain",
        value: "top-secret-xyz",
      }),
    });
    const tool = new GetPlainSecretTool(api, { inlineWaitMs: 2_000 });

    const result = await tool.execute({ key: "site_login", field: "password" });

    expect(result).toBe("top-secret-xyz");
    expect(calls.wait).toBeGreaterThanOrEqual(1);
    expect(calls.claim).toBe(1);
  });

  test("still waiting after the inline window answers the structured waiting_human result", async () => {
    const { api, calls } = makeFakeApi({
      getResult: WAITING_RESULT,
      waitBehavior: () => snapshot({ status: "waiting_human" }),
      sliceMs: 20,
    });
    const tool = new GetPlainSecretTool(api, { inlineWaitMs: 100 });

    const result = (await tool.execute({ key: "site_login" })) as Record<string, unknown>;

    expect(result).toEqual(WAITING_RESULT);
    // The one-shot operation is NOT burned.
    expect(calls.claim).toBe(0);
  });

  test("the inline wait respects the abort signal mid-slice", async () => {
    const { api, calls } = makeFakeApi({
      getResult: WAITING_RESULT,
      waitBehavior: () => snapshot({ status: "waiting_human" }),
      sliceMs: 5_000,
    });
    const tool = new GetPlainSecretTool(api, { inlineWaitMs: 30_000 });

    const controller = new AbortController();
    const started = Date.now();
    const executing = tool.execute({ key: "site_login" }, controller.signal);
    await Bun.sleep(50);
    controller.abort();

    await expect(executing).rejects.toThrow("aborted");
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(calls.claim).toBe(0);
  });

  test("a denied operation answers the structured terminal error with the decision note", async () => {
    const { api, calls } = makeFakeApi({
      getResult: WAITING_RESULT,
      waitBehavior: () =>
        snapshot({ status: "denied", kind: "secret.plain", decisionNote: "not allowed" }),
    });
    const tool = new GetPlainSecretTool(api, { inlineWaitMs: 2_000 });

    const result = (await tool.execute({ key: "site_login" })) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_terminal");
    expect(result.operationStatus).toBe("denied");
    expect(result.decisionNote).toBe("not allowed");
    expect(calls.claim).toBe(0);
  });

  test("a claim domain error maps to its structured answer (never retried)", async () => {
    const { api, calls } = makeFakeApi({
      getResult: WAITING_RESULT,
      waitBehavior: () => snapshot({ status: "ready", kind: "secret.plain" }),
      claimBehavior: () => {
        throw new ApiOpError(
          "operation_already_consumed",
          "muzzle: operation_already_consumed: Operation was already consumed.",
          { operationId: OPERATION_ID, status: "consumed" },
        );
      },
    });
    const tool = new GetPlainSecretTool(api, { inlineWaitMs: 2_000 });

    const result = (await tool.execute({ key: "site_login" })) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_already_consumed");
    expect(calls.claim).toBe(1);
  });

  test("the wait_for_operation ready path claims through the registered secret.plain continuation", async () => {
    const { api, calls } = makeFakeApi({
      waitBehavior: () => snapshot({ status: "ready", kind: "secret.plain" }),
      claimBehavior: () => ({
        operationId: OPERATION_ID,
        kind: "secret.plain",
        value: "top-secret-xyz",
      }),
    });
    const plainTool = new GetPlainSecretTool(api);
    const registry = new OperationContinuationRegistry();
    registry.register(plainTool.continuation);
    const waitTool = new WaitForOperationTool(api, registry);

    const result = (await waitTool.execute({ operationId: OPERATION_ID })) as Record<
      string,
      unknown
    >;
    expect(result.status).toBe("consumed");
    expect(result.kind).toBe("secret.plain");
    // The continuation hands the revealed value to the agent.
    expect(result.continuation).toBe("top-secret-xyz");
    expect(calls.claim).toBe(1);
  });
});

describe("inject_secret approval flow (0.10.0 PR 2)", () => {
  test("waiting_human approved inside the window claims seamlessly and spawns redacted", async () => {
    const { api, calls } = makeFakeApi({
      injectResult: WAITING_RESULT,
      waitBehavior: () => snapshot({ status: "ready", kind: "secret.inject" }),
      claimBehavior: () => ({
        operationId: OPERATION_ID,
        kind: "secret.inject",
        values: { password: "login-pw-value" },
        sensitiveFields: ["password"],
      }),
    });
    const tool = new InjectSecretTool(api, { inlineWaitMs: 2_000 });

    const result = (await tool.execute(INJECT_INPUT)) as Record<string, unknown>;

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe("[REDACTED]");
    expect(String(result.stdout)).not.toContain("login-pw-value");
    expect(calls.claim).toBe(1);
    // The continuation context is consumed by the claim.
    expect(pendingInjectContinuations.has(OPERATION_ID)).toBe(false);
  });

  test("still waiting answers the structured result and KEEPS the continuation context", async () => {
    const { api, calls } = makeFakeApi({
      injectResult: WAITING_RESULT,
      waitBehavior: () => snapshot({ status: "waiting_human", kind: "secret.inject" }),
      sliceMs: 20,
    });
    const tool = new InjectSecretTool(api, { inlineWaitMs: 100 });

    const result = (await tool.execute(INJECT_INPUT)) as Record<string, unknown>;

    expect(result).toEqual(WAITING_RESULT);
    expect(calls.claim).toBe(0);
    // The non-secret continuation context stays for a later wait_for_operation.
    const context = pendingInjectContinuations.get(OPERATION_ID);
    expect(context).toBeDefined();
    expect(context?.command).toBe("sh");
    expect(context?.env).toEqual({ SITE_PASS: "password" });
    // Value-free: no secret material rides the map.
    expect(JSON.stringify(context)).not.toContain("login-pw-value");
  });

  test("a terminal operation drops the continuation context", async () => {
    const { api } = makeFakeApi({
      injectResult: WAITING_RESULT,
      waitBehavior: () => snapshot({ status: "denied", kind: "secret.inject" }),
    });
    const tool = new InjectSecretTool(api, { inlineWaitMs: 2_000 });

    const result = (await tool.execute(INJECT_INPUT)) as Record<string, unknown>;
    expect(result.code).toBe("operation_terminal");
    expect(pendingInjectContinuations.has(OPERATION_ID)).toBe(false);
  });

  test("a claim domain error drops the continuation context (review S4)", async () => {
    // Ready inside the inline window, but the claim loses the one-shot race
    // (already consumed): the context must not linger as a dead map entry.
    const { api, calls } = makeFakeApi({
      injectResult: WAITING_RESULT,
      waitBehavior: () => snapshot({ status: "ready", kind: "secret.inject" }),
      claimBehavior: () => {
        throw new ApiOpError(
          "operation_already_consumed",
          "muzzle: operation_already_consumed: Operation was already consumed.",
          { operationId: OPERATION_ID, status: "consumed" },
        );
      },
    });
    const tool = new InjectSecretTool(api, { inlineWaitMs: 2_000 });

    const result = (await tool.execute(INJECT_INPUT)) as Record<string, unknown>;

    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_already_consumed");
    expect(calls.claim).toBe(1);
    // No dead entry: the operation will never be claimed through this path.
    expect(pendingInjectContinuations.has(OPERATION_ID)).toBe(false);
    expect(pendingInjectContinuations.size).toBe(0);
  });

  test("continuation_lost fails closed WITHOUT claiming (wait_for_operation ready path)", async () => {
    // The client restarted (or the entry was evicted): the map is empty.
    const { api, calls } = makeFakeApi({
      waitBehavior: () => snapshot({ status: "ready", kind: "secret.inject" }),
      claimBehavior: () => {
        throw new Error("muzzle: claim must never be called");
      },
    });
    const injectTool = new InjectSecretTool(api);
    const registry = new OperationContinuationRegistry();
    registry.register(injectTool.continuation);
    const waitTool = new WaitForOperationTool(api, registry);

    const result = (await waitTool.execute({ operationId: OPERATION_ID })) as Record<
      string,
      unknown
    >;

    expect(result.status).toBe("error");
    expect(result.code).toBe("continuation_lost");
    // The one-shot operation is NOT burned: zero claim calls.
    expect(calls.claim).toBe(0);
  });

  test("wait_for_operation claims a pending inject through the stored continuation", async () => {
    // Step 1: inject_secret returns waiting_human and stores the context.
    const first = makeFakeApi({
      injectResult: WAITING_RESULT,
      waitBehavior: () => snapshot({ status: "waiting_human", kind: "secret.inject" }),
      sliceMs: 20,
    });
    const injectTool = new InjectSecretTool(first.api, { inlineWaitMs: 100 });
    const waiting = (await injectTool.execute(INJECT_INPUT)) as Record<string, unknown>;
    expect(waiting.status).toBe("waiting_human");
    expect(pendingInjectContinuations.has(OPERATION_ID)).toBe(true);

    // Step 2: the admin approves; wait_for_operation claims and spawns.
    const second = makeFakeApi({
      waitBehavior: () => snapshot({ status: "ready", kind: "secret.inject" }),
      claimBehavior: () => ({
        operationId: OPERATION_ID,
        kind: "secret.inject",
        values: { password: "login-pw-value" },
        sensitiveFields: ["password"],
      }),
    });
    const registry = new OperationContinuationRegistry();
    registry.register(injectTool.continuation);
    const waitTool = new WaitForOperationTool(second.api, registry);

    const result = (await waitTool.execute({ operationId: OPERATION_ID })) as Record<
      string,
      unknown
    >;

    expect(result.status).toBe("consumed");
    expect(result.kind).toBe("secret.inject");
    expect(second.calls.claim).toBe(1);
    const continuation = result.continuation as Record<string, unknown>;
    expect(continuation.exitCode).toBe(0);
    expect(continuation.stdout).toBe("[REDACTED]");
    // The stored context is consumed.
    expect(pendingInjectContinuations.has(OPERATION_ID)).toBe(false);
  });

  test("the sync fast-path is unchanged (spawns directly, no operations plane)", async () => {
    const { api, calls } = makeFakeApi({
      injectResult: {
        values: { password: "login-pw-value" },
        sensitiveFields: ["password"],
      },
    });
    const tool = new InjectSecretTool(api, { inlineWaitMs: 100 });

    const result = (await tool.execute(INJECT_INPUT)) as Record<string, unknown>;
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe("[REDACTED]");
    expect(calls.wait).toBe(0);
    expect(calls.claim).toBe(0);
    expect(pendingInjectContinuations.size).toBe(0);
  });
});

describe("browser_fill_secret approval flow (0.10.0 PR 3)", () => {
  const FILL_INPUT = { sessionId: "sess_1", secretKey: "site_login" };
  const FILL_WAITING = {
    status: "waiting_human",
    operationId: OPERATION_ID,
    expiresAt: "2026-01-01T00:05:00.000Z",
    summary: 'Fill login secret "site_login" on login.test',
  };
  const BROWSER_CLAIM = {
    operationId: OPERATION_ID,
    kind: "secret.browser",
    filled: ["password"],
    status: "filled",
  };

  test("the sync fast-path is unchanged (value-free fill answer, no operations plane)", async () => {
    const { api, calls } = makeFakeApi({
      fillResult: { filled: ["password"], status: "filled" },
    });
    const tool = new BrowserFillSecretTool(api, { inlineWaitMs: 100 });

    const result = await tool.execute(FILL_INPUT);
    expect(result).toEqual({ filled: ["password"], status: "filled" });
    expect(calls.wait).toBe(0);
    expect(calls.claim).toBe(0);
  });

  test("waiting_human approved inside the window claims and returns the value-free fill result", async () => {
    const { api, calls } = makeFakeApi({
      fillResult: FILL_WAITING,
      waitBehavior: () => snapshot({ status: "ready", kind: "secret.browser" }),
      claimBehavior: () => BROWSER_CLAIM,
    });
    const tool = new BrowserFillSecretTool(api, { inlineWaitMs: 2_000 });

    const result = await tool.execute(FILL_INPUT);
    expect(result).toEqual({ filled: ["password"], status: "filled" });
    expect(calls.wait).toBeGreaterThanOrEqual(1);
    expect(calls.claim).toBe(1);
    // Value-free: no secret material rides the tool result.
    expect(JSON.stringify(result)).not.toContain("password-value");
  });

  test("still waiting after the inline window answers the structured waiting_human result", async () => {
    const { api, calls } = makeFakeApi({
      fillResult: FILL_WAITING,
      waitBehavior: () => snapshot({ status: "waiting_human", kind: "secret.browser" }),
      sliceMs: 20,
    });
    const tool = new BrowserFillSecretTool(api, { inlineWaitMs: 100 });

    const result = (await tool.execute(FILL_INPUT)) as Record<string, unknown>;
    expect(result).toEqual(FILL_WAITING);
    expect(calls.claim).toBe(0);
  });

  test("a terminal operation answers the structured error and never claims", async () => {
    const { api, calls } = makeFakeApi({
      fillResult: FILL_WAITING,
      waitBehavior: () => snapshot({ status: "denied", kind: "secret.browser" }),
    });
    const tool = new BrowserFillSecretTool(api, { inlineWaitMs: 2_000 });

    const result = (await tool.execute(FILL_INPUT)) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_terminal");
    expect(calls.claim).toBe(0);
  });

  test("a claim domain error answers the structured error", async () => {
    const { api, calls } = makeFakeApi({
      fillResult: FILL_WAITING,
      waitBehavior: () => snapshot({ status: "ready", kind: "secret.browser" }),
      claimBehavior: () => {
        throw new ApiOpError(
          "operation_failed",
          "muzzle: operation_failed: Browser page host changed since the approval.",
          { operationId: OPERATION_ID, reason: "host_changed" },
        );
      },
    });
    const tool = new BrowserFillSecretTool(api, { inlineWaitMs: 2_000 });

    const result = (await tool.execute(FILL_INPUT)) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_failed");
    expect(calls.claim).toBe(1);
  });

  test("the wait_for_operation ready path claims through the secret.browser continuation, value-free", async () => {
    const { api, calls } = makeFakeApi({
      waitBehavior: () => snapshot({ status: "ready", kind: "secret.browser" }),
      claimBehavior: () => BROWSER_CLAIM,
    });
    const fillTool = new BrowserFillSecretTool(api);
    const registry = new OperationContinuationRegistry();
    registry.register(fillTool.continuation);
    const waitTool = new WaitForOperationTool(api, registry);

    const result = (await waitTool.execute({ operationId: OPERATION_ID })) as Record<
      string,
      unknown
    >;
    expect(result.status).toBe("consumed");
    expect(result.kind).toBe("secret.browser");
    expect(result.continuation).toEqual({ filled: ["password"], status: "filled" });
    expect(calls.claim).toBe(1);
    // Review B1 regression: the raw claim never rides the tool result, and
    // the secret.browser claim is value-free by construction anyway.
    expect("claim" in result).toBe(false);
    expect(JSON.stringify(result)).not.toContain("password-value");
  });

  test("readSecretBrowserClaim rejects a malformed claim", () => {
    expect(() =>
      readSecretBrowserClaim({
        operationId: OPERATION_ID,
        kind: "secret.browser",
        filled: "password",
        status: "filled",
      } as never),
    ).toThrow("malformed");
    expect(() =>
      readSecretBrowserClaim({
        operationId: OPERATION_ID,
        kind: "secret.plain",
        value: "x",
      } as never),
    ).toThrow("malformed");
  });

  test("readSecretBrowserClaim accepts every shared vocabulary value (SSOT-09)", () => {
    // The claim reader validates against the shared protocol lists, so every
    // value the Hub wire DTOs accept is accepted here — no local mirror can
    // drift and reject a legitimate answer.
    for (const status of BROWSER_FILL_STATUSES) {
      const claim = readSecretBrowserClaim({
        operationId: OPERATION_ID,
        kind: "secret.browser",
        filled: ["password"],
        status,
      } as never);
      expect(claim.status).toBe(status);
    }
    for (const kind of BROWSER_CHALLENGE_KINDS) {
      const claim = readSecretBrowserClaim({
        operationId: OPERATION_ID,
        kind: "secret.browser",
        filled: [],
        status: "challenge",
        challenge: { detected: true, kind },
      } as never);
      expect(claim.challenge).toEqual({ detected: true, kind });
    }
    // null kind (UNVERIFIABLE) stays valid.
    const unverifiable = readSecretBrowserClaim({
      operationId: OPERATION_ID,
      kind: "secret.browser",
      filled: [],
      status: "challenge",
      challenge: { detected: true, kind: null },
    } as never);
    expect(unverifiable.challenge).toEqual({ detected: true, kind: null });
  });

  test("readSecretBrowserClaim rejects an unknown status or a malformed challenge (fail closed)", () => {
    // An unrecognized status must not be forwarded to the agent.
    expect(() =>
      readSecretBrowserClaim({
        operationId: OPERATION_ID,
        kind: "secret.browser",
        filled: ["password"],
        status: "maybe",
      } as never),
    ).toThrow("malformed");
    // A challenge with an unknown kind or a non-boolean detected flag is
    // rejected instead of being passed through verbatim.
    expect(() =>
      readSecretBrowserClaim({
        operationId: OPERATION_ID,
        kind: "secret.browser",
        filled: [],
        status: "challenge",
        challenge: { detected: true, kind: "recaptcha" },
      } as never),
    ).toThrow("malformed");
    expect(() =>
      readSecretBrowserClaim({
        operationId: OPERATION_ID,
        kind: "secret.browser",
        filled: [],
        status: "challenge",
        challenge: { detected: "yes", kind: null },
      } as never),
    ).toThrow("malformed");
  });
});
