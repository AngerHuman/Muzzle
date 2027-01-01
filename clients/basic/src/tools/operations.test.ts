import { describe, expect, test } from "bun:test";
import type { OperationSnapshot } from "@muzzle/protocol/operations";
import { OPERATION_ID_MESSAGE, operationWaitMessage } from "@muzzle/protocol/operations-dto";
import { type Api, ApiOpError } from "../api";
import {
  CancelOperationInputDto,
  CancelOperationTool,
  claimOperationOnce,
  OperationContinuationError,
  OperationContinuationRegistry,
  operationConsumedResult,
  operationTerminalResult,
  readBrowserTakeoverClaim,
  readSecretInjectClaim,
  readSecretPlainClaim,
  readSudoExecClaim,
  WaitForOperationInputDto,
  WaitForOperationTool,
  waitInlineForOperation,
} from "./operations";

/**
 * The operations MCP tools against a fake Api: DTO validation, the bounded
 * wait loop (structured waiting answer on timeout — not an error), the ready
 * branch (continuation gate fail-closed pre-claim, the one-shot claim never
 * retried, afterClaim), the consumed/terminal structured answers, abort, and
 * cancel_operation's structured domain errors.
 */

const OPERATION_ID = `op_${"0123456789abcdef".repeat(3)}`;

/** A snapshot factory with stable defaults. */
function snapshot(overrides: Partial<OperationSnapshot> = {}): OperationSnapshot {
  return {
    operationId: OPERATION_ID,
    kind: "sudo.exec",
    status: "waiting_human",
    requiresApproval: true,
    summary: "Run cat as root",
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    expiresAt: "2026-01-01T00:05:00.000Z",
    ...overrides,
  };
}

interface FakeApi {
  api: Api;
  waitCalls: number;
  claimCalls: number;
  cancelCalls: number;
  getCalls: number;
}

/**
 * A fake Api over just the operations methods. `waitBehavior` decides each
 * wait answer; `sliceMs` simulates the Hub holding the long-poll slice.
 */
function makeFakeApi(options: {
  waitBehavior: (
    operationId: string,
    waitMs?: number,
  ) => OperationSnapshot | Promise<OperationSnapshot>;
  claimBehavior?: () => unknown;
  cancelBehavior?: () => unknown;
  getBehavior?: () => OperationSnapshot;
  sliceMs?: number;
}): FakeApi {
  const state = { waitCalls: 0, claimCalls: 0, cancelCalls: 0, getCalls: 0 };
  const api = {
    async operationWait(operationId: string, waitMs?: number) {
      state.waitCalls += 1;
      const slice = Math.min(waitMs ?? 25_000, options.sliceMs ?? 0);
      if (slice > 0) await Bun.sleep(slice);
      return options.waitBehavior(operationId, waitMs);
    },
    async operationClaim(_operationId: string) {
      state.claimCalls += 1;
      if (options.claimBehavior === undefined) {
        return { operationId: OPERATION_ID, kind: "sudo.exec", artifact: "fake-artifact" };
      }
      return options.claimBehavior();
    },
    async operationCancel(_operationId: string) {
      state.cancelCalls += 1;
      if (options.cancelBehavior === undefined) return snapshot({ status: "cancelled" });
      return options.cancelBehavior();
    },
    async operationGet(_operationId: string) {
      state.getCalls += 1;
      return options.getBehavior?.() ?? snapshot();
    },
  } as unknown as Api;
  return {
    api,
    get waitCalls() {
      return state.waitCalls;
    },
    get claimCalls() {
      return state.claimCalls;
    },
    get cancelCalls() {
      return state.cancelCalls;
    },
    get getCalls() {
      return state.getCalls;
    },
  };
}

describe("operations tool DTOs", () => {
  test("wait_for_operation accepts a well-formed id and an in-range timeoutMs", () => {
    expect(WaitForOperationInputDto.validate({ operationId: OPERATION_ID }).ok).toBe(true);
    expect(
      WaitForOperationInputDto.validate({ operationId: OPERATION_ID, timeoutMs: 5000 }).ok,
    ).toBe(true);
  });

  test("wait_for_operation rejects malformed ids, out-of-range timeouts and unknown keys", () => {
    expect(WaitForOperationInputDto.validate({ operationId: "op_abc" }).ok).toBe(false);
    expect(
      WaitForOperationInputDto.validate({ operationId: OPERATION_ID, timeoutMs: 500 }).ok,
    ).toBe(false);
    expect(
      WaitForOperationInputDto.validate({ operationId: OPERATION_ID, timeoutMs: 61_000 }).ok,
    ).toBe(false);
    expect(
      WaitForOperationInputDto.validate({ operationId: OPERATION_ID, timeoutMs: 1.5 }).ok,
    ).toBe(false);
    expect(WaitForOperationInputDto.validate({ operationId: OPERATION_ID, extra: true }).ok).toBe(
      false,
    );
  });

  test("cancel_operation accepts only the id and rejects unknown keys", () => {
    expect(CancelOperationInputDto.validate({ operationId: OPERATION_ID }).ok).toBe(true);
    expect(CancelOperationInputDto.validate({ operationId: "bad" }).ok).toBe(false);
    expect(CancelOperationInputDto.validate({ operationId: OPERATION_ID, extra: 1 }).ok).toBe(
      false,
    );
  });

  test("the DTO refusal texts are the shared canonical ones (DRY-14)", () => {
    const badId = WaitForOperationInputDto.validate({ operationId: "op_abc" });
    expect(badId.ok).toBe(false);
    if (!badId.ok) expect(badId.issues[0]?.message).toBe(OPERATION_ID_MESSAGE);

    const badTimeout = WaitForOperationInputDto.validate({
      operationId: OPERATION_ID,
      timeoutMs: 500,
    });
    expect(badTimeout.ok).toBe(false);
    if (!badTimeout.ok) {
      expect(badTimeout.issues[0]?.message).toBe(operationWaitMessage("timeoutMs"));
    }

    // The MCP root message is retained on the subclass.
    const notObject = CancelOperationInputDto.validate("nope");
    expect(notObject.ok).toBe(false);
    if (!notObject.ok) expect(notObject.issues[0]?.message).toBe("arguments must be an object");
  });
});

describe("wait_for_operation", () => {
  test("timeout answers a structured waiting state with a hint — not an error", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "waiting_human" }),
      sliceMs: 30,
    });
    const tool = new WaitForOperationTool(fake.api);
    const result = (await tool.execute({ operationId: OPERATION_ID, timeoutMs: 1000 })) as Record<
      string,
      unknown
    >;
    expect(result.status).toBe("waiting_human");
    expect(result.operationId).toBe(OPERATION_ID);
    expect(typeof result.retryAfterMs).toBe("number");
    expect(result.expiresAt).toBe("2026-01-01T00:05:00.000Z");
    expect(String(result.hint)).toContain("wait_for_operation");
    expect(fake.claimCalls).toBe(0);
  });

  test("a pending operation answers the pending structured state", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "pending" }),
      sliceMs: 30,
    });
    const tool = new WaitForOperationTool(fake.api);
    const result = (await tool.execute({ operationId: OPERATION_ID, timeoutMs: 1000 })) as Record<
      string,
      unknown
    >;
    expect(result.status).toBe("pending");
  });

  test("ready with no registered continuation fails closed WITHOUT claiming", async () => {
    const fake = makeFakeApi({ waitBehavior: () => snapshot({ status: "ready" }) });
    const tool = new WaitForOperationTool(fake.api);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_unsupported");
    expect(result.kind).toBe("sudo.exec");
    expect(fake.claimCalls).toBe(0);
  });

  test("ready with a registered continuation: beforeClaim, one claim, afterClaim", async () => {
    const fake = makeFakeApi({ waitBehavior: () => snapshot({ status: "ready" }) });
    const registry = new OperationContinuationRegistry();
    const calls: string[] = [];
    registry.register({
      kind: "sudo.exec",
      async beforeClaim() {
        calls.push("beforeClaim");
      },
      afterClaim({ claim }) {
        calls.push("afterClaim");
        return { spawned: true, claimKind: claim.kind };
      },
    });
    const tool = new WaitForOperationTool(fake.api, registry);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("consumed");
    expect(result.operationId).toBe(OPERATION_ID);
    expect(calls).toEqual(["beforeClaim", "afterClaim"]);
    expect(fake.claimCalls).toBe(1);
    // Review B1: the RAW claim never rides the MCP tool result — only the
    // continuation's sanitized outcome does.
    expect(result.claim).toBeUndefined();
    expect(JSON.stringify(result)).not.toContain("fake-artifact");
    expect(result.continuation).toEqual({ spawned: true, claimKind: "sudo.exec" });
  });

  test("a continuation without afterClaim fails closed WITHOUT claiming (review B1)", async () => {
    const fake = makeFakeApi({ waitBehavior: () => snapshot({ status: "ready" }) });
    const registry = new OperationContinuationRegistry();
    // A beforeClaim-only continuation cannot sanitize the raw claim (secret
    // values / the signed grant envelope), so the one-shot operation must
    // not be burned and no raw artifact may reach the agent.
    registry.register({
      kind: "secret.inject",
      async beforeClaim() {},
    });
    const tool = new WaitForOperationTool(fake.api, registry);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_unsupported");
    expect(fake.claimCalls).toBe(0);
    expect(JSON.stringify(result)).not.toContain("fake-artifact");
  });

  test("secret.inject continuation: no raw claim values or sensitiveFields leak (review B1)", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "ready", kind: "secret.inject" }),
      claimBehavior: () => ({
        operationId: OPERATION_ID,
        kind: "secret.inject",
        values: { password: "s3cr3t-value", username: "operator" },
        sensitiveFields: ["password"],
      }),
    });
    const registry = new OperationContinuationRegistry();
    registry.register({
      kind: "secret.inject",
      afterClaim: () => ({ exitCode: 0, stdout: "done", stderr: "" }),
    });
    const tool = new WaitForOperationTool(fake.api, registry);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("consumed");
    expect(fake.claimCalls).toBe(1);
    // The revealed values and the raw claim must not appear anywhere in the
    // MCP tool result.
    expect(result.claim).toBeUndefined();
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain("s3cr3t-value");
    expect(serialized).not.toContain("sensitiveFields");
    expect(serialized).not.toContain("password");
    expect(result.continuation).toEqual({ exitCode: 0, stdout: "done", stderr: "" });
  });

  test("sudo.exec continuation: no signed grant envelope leaks (review B1)", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "ready", kind: "sudo.exec" }),
      claimBehavior: () => ({
        operationId: OPERATION_ID,
        kind: "sudo.exec",
        requestId: OPERATION_ID,
        grant: { payloadB64: "R1JBTlQtUEFZTE9BRA", sigB64: "U0lHLUJZNARQ" },
        timeoutMs: 10_000,
        grantExpiresAt: "2026-01-01T00:01:00.000Z",
      }),
    });
    const registry = new OperationContinuationRegistry();
    registry.register({
      kind: "sudo.exec",
      afterClaim: () => ({ exitCode: 0, stdout: "Linux" }),
    });
    const tool = new WaitForOperationTool(fake.api, registry);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("consumed");
    expect(result.claim).toBeUndefined();
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain("R1JBTlQtUEFZTE9BRA");
    expect(serialized).not.toContain("U0lHLUJZNARQ");
    expect(serialized).not.toContain("grant");
    expect(result.continuation).toEqual({ exitCode: 0, stdout: "Linux" });
  });

  test("a throwing beforeClaim (continuation_lost) fails closed pre-claim", async () => {
    const fake = makeFakeApi({ waitBehavior: () => snapshot({ status: "ready" }) });
    const registry = new OperationContinuationRegistry();
    registry.register({
      kind: "sudo.exec",
      async beforeClaim() {
        throw new OperationContinuationError(
          "continuation_lost",
          "local continuation state is gone after a client restart",
        );
      },
      afterClaim: () => "unreached",
    });
    const tool = new WaitForOperationTool(fake.api, registry);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("continuation_lost");
    // The one-shot operation was NOT burned.
    expect(fake.claimCalls).toBe(0);
  });

  test("consumed answers operation_already_consumed with no artifact re-revealed", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "consumed", consumedAt: "2026-01-01T00:01:00.000Z" }),
    });
    const tool = new WaitForOperationTool(fake.api);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_already_consumed");
    expect(JSON.stringify(result)).not.toContain("fake-artifact");
    expect(fake.claimCalls).toBe(0);
  });

  test("a denied operation answers a structured terminal error with the decision note", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "denied", decisionNote: "not allowed by policy" }),
    });
    const tool = new WaitForOperationTool(fake.api);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_terminal");
    expect(result.operationStatus).toBe("denied");
    expect(result.decisionNote).toBe("not allowed by policy");
  });

  test("an expired operation answers the structured terminal error with the error code", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "expired", errorCode: "operation_expired" }),
    });
    const tool = new WaitForOperationTool(fake.api);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.code).toBe("operation_terminal");
    expect(result.operationStatus).toBe("expired");
    expect(result.errorCode).toBe("operation_expired");
    // The missed claim names the wait window and the remediation (never
    // approved: no decidedAt on the snapshot).
    expect(result.message).toContain("expired while waiting for a human decision");
    expect(result.message).toContain("Retry the original request");
  });

  test("an approved-then-unclaimed operation names the 60 s claim window in the message", async () => {
    const fake = makeFakeApi({
      waitBehavior: () =>
        snapshot({
          status: "expired",
          errorCode: "operation_expired",
          decidedAt: "2026-01-01T00:01:00.000Z",
          decisionActor: "Ops",
        }),
    });
    const tool = new WaitForOperationTool(fake.api);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.code).toBe("operation_terminal");
    expect(result.operationStatus).toBe("expired");
    expect(result.message).toContain("60 s claim window after approval");
    expect(result.message).toContain("Retry the original request");
  });

  test("a claim domain error maps to its structured answer and is NOT retried", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "ready" }),
      claimBehavior: () => {
        throw new ApiOpError(
          "operation_already_consumed",
          "muzzle: operation_already_consumed: Operation was already consumed.",
          { operationId: OPERATION_ID, status: "consumed" },
        );
      },
    });
    const registry = new OperationContinuationRegistry();
    registry.register({ kind: "sudo.exec", afterClaim: () => "unreached" });
    const tool = new WaitForOperationTool(fake.api, registry);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_already_consumed");
    // One-shot: exactly one claim call, no auto-retry.
    expect(fake.claimCalls).toBe(1);
  });

  test("a claim transport failure propagates (no structured mask, no retry)", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "ready" }),
      claimBehavior: () => {
        throw new Error("muzzle: exclave session lost (close 1006)");
      },
    });
    const registry = new OperationContinuationRegistry();
    registry.register({ kind: "sudo.exec", afterClaim: () => "unreached" });
    const tool = new WaitForOperationTool(fake.api, registry);
    await expect(tool.execute({ operationId: OPERATION_ID })).rejects.toThrow(
      "exclave session lost",
    );
    expect(fake.claimCalls).toBe(1);
  });

  test("a delayed completion across wait slices reaches the result", async () => {
    // The operation stays waiting_human for the first two slices, then ready.
    let calls = 0;
    const fake = makeFakeApi({
      waitBehavior: () => {
        calls += 1;
        return calls < 3 ? snapshot({ status: "waiting_human" }) : snapshot({ status: "ready" });
      },
      sliceMs: 20,
    });
    const registry = new OperationContinuationRegistry();
    registry.register({ kind: "sudo.exec", afterClaim: () => "done" });
    const tool = new WaitForOperationTool(fake.api, registry);
    const result = (await tool.execute({
      operationId: OPERATION_ID,
      timeoutMs: 5_000,
    })) as Record<string, unknown>;
    expect(result.status).toBe("consumed");
    expect(fake.waitCalls).toBe(3);
    expect(fake.claimCalls).toBe(1);
  });

  test("an aborted signal stops the wait loop", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "waiting_human" }),
      sliceMs: 30,
    });
    const tool = new WaitForOperationTool(fake.api);
    const controller = new AbortController();
    const executing = tool.execute(
      { operationId: OPERATION_ID, timeoutMs: 30_000 },
      controller.signal,
    );
    await Bun.sleep(60);
    controller.abort();
    await expect(executing).rejects.toThrow("aborted");
  });

  test("an abort interrupts an active long-poll slice promptly (mid-slice)", async () => {
    // The fake holds each slice for 5 s; the abort must cut it to ~ms.
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "waiting_human" }),
      sliceMs: 5_000,
    });
    const tool = new WaitForOperationTool(fake.api);
    const controller = new AbortController();
    const started = Date.now();
    const executing = tool.execute(
      { operationId: OPERATION_ID, timeoutMs: 30_000 },
      controller.signal,
    );
    await Bun.sleep(50);
    controller.abort();
    await expect(executing).rejects.toThrow("aborted");
    expect(Date.now() - started).toBeLessThan(1_000);
  });

  // CR16-04: the shared pollOperation primitive freezes the differences
  // between the tool wait and the inline wait.

  test("the tool wait caps each slice at 25 s (WAIT_SLICE_MS)", async () => {
    const seen: number[] = [];
    const fake = makeFakeApi({
      waitBehavior: (_id, waitMs) => {
        seen.push(waitMs ?? -1);
        return snapshot({ status: "ready" });
      },
    });
    const tool = new WaitForOperationTool(fake.api);
    await tool.execute({ operationId: OPERATION_ID, timeoutMs: 30_000 });
    // One slice: min(30_000 remaining, 25_000 cap).
    expect(seen).toEqual([25_000]);
  });

  test("the inline wait caps each slice at 1 s and clamps up to the wire minimum", async () => {
    const seen: number[] = [];
    let calls = 0;
    const fake = makeFakeApi({
      waitBehavior: (_id, waitMs) => {
        seen.push(waitMs ?? -1);
        calls += 1;
        return calls < 3 ? snapshot({ status: "waiting_human" }) : snapshot({ status: "ready" });
      },
    });
    const outcome = await waitInlineForOperation(fake.api, OPERATION_ID, { totalMs: 5_000 });
    expect(outcome.outcome).toBe("ready");
    // Every slice is exactly the 1 s inline cap (INLINE_WAIT_SLICE_MS).
    expect(seen).toEqual([1_000, 1_000, 1_000]);
  });

  test("the inline wait rounds a partial last slice UP to the wire minimum", async () => {
    const seen: number[] = [];
    const fake = makeFakeApi({
      waitBehavior: (_id, waitMs) => {
        seen.push(waitMs ?? -1);
        return snapshot({ status: "ready" });
      },
    });
    // 100 ms of budget left: the inline wait rounds UP to the 1 s wire
    // minimum (the budget overshoots by under one slice) — the tool wait
    // would send the remaining budget as-is instead.
    const outcome = await waitInlineForOperation(fake.api, OPERATION_ID, { totalMs: 100 });
    expect(outcome.outcome).toBe("ready");
    expect(seen).toEqual([1_000]);
  });

  test("the tool and inline waits use distinct abort messages", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "waiting_human" }),
      sliceMs: 5_000,
    });
    const tool = new WaitForOperationTool(fake.api);
    const toolController = new AbortController();
    const executing = tool.execute(
      { operationId: OPERATION_ID, timeoutMs: 30_000 },
      toolController.signal,
    );
    await Bun.sleep(50);
    toolController.abort();
    await expect(executing).rejects.toThrow("muzzle: wait_for_operation aborted");

    const inlineController = new AbortController();
    const waiting = waitInlineForOperation(fake.api, OPERATION_ID, {
      totalMs: 5_000,
      signal: inlineController.signal,
    });
    await Bun.sleep(50);
    inlineController.abort();
    await expect(waiting).rejects.toThrow("muzzle: operation wait aborted");
  });

  test("a wait domain error (not_found) answers structured instead of throwing", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => {
        throw new ApiOpError("not_found", "muzzle: not_found: Operation not found.", {
          reason: "operation",
          operationId: OPERATION_ID,
        });
      },
    });
    const tool = new WaitForOperationTool(fake.api);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("not_found");
    expect(result.operationId).toBe(OPERATION_ID);
  });

  test("a wait transport failure still propagates (not masked as structured)", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => {
        throw new Error("muzzle: exclave session down (state=closed)");
      },
    });
    const tool = new WaitForOperationTool(fake.api);
    await expect(tool.execute({ operationId: OPERATION_ID })).rejects.toThrow("session down");
  });

  test("invalid input throws before any round-trip", async () => {
    const fake = makeFakeApi({ waitBehavior: () => snapshot() });
    const tool = new WaitForOperationTool(fake.api);
    await expect(tool.execute({ operationId: "bad" })).rejects.toThrow();
    expect(fake.waitCalls).toBe(0);
  });
});

describe("the inline approval wait helpers (0.10.0 PR 2)", () => {
  test("waitInlineForOperation classifies ready inside the budget", async () => {
    const fake = makeFakeApi({ waitBehavior: () => snapshot({ status: "ready" }) });
    const outcome = await waitInlineForOperation(fake.api, OPERATION_ID, { totalMs: 1_000 });
    expect(outcome.outcome).toBe("ready");
  });

  test("waitInlineForOperation answers still_waiting when the budget elapses", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "waiting_human" }),
      sliceMs: 20,
    });
    const outcome = await waitInlineForOperation(fake.api, OPERATION_ID, { totalMs: 100 });
    expect(outcome.outcome).toBe("still_waiting");
    expect(fake.claimCalls).toBe(0);
  });

  test("waitInlineForOperation classifies terminal and consumed snapshots", async () => {
    const denied = makeFakeApi({
      waitBehavior: () => snapshot({ status: "denied", decisionNote: "no" }),
    });
    expect(
      (await waitInlineForOperation(denied.api, OPERATION_ID, { totalMs: 1_000 })).outcome,
    ).toBe("terminal");
    const consumed = makeFakeApi({ waitBehavior: () => snapshot({ status: "consumed" }) });
    expect(
      (await waitInlineForOperation(consumed.api, OPERATION_ID, { totalMs: 1_000 })).outcome,
    ).toBe("consumed");
  });

  test("waitInlineForOperation respects the abort signal mid-slice", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "waiting_human" }),
      sliceMs: 5_000,
    });
    const controller = new AbortController();
    const started = Date.now();
    const waiting = waitInlineForOperation(fake.api, OPERATION_ID, {
      totalMs: 30_000,
      signal: controller.signal,
    });
    await Bun.sleep(50);
    controller.abort();
    await expect(waiting).rejects.toThrow("aborted");
    expect(Date.now() - started).toBeLessThan(1_000);
  });

  test("waitInlineForOperation never sends a waitMs below the wire minimum", async () => {
    const seen: (number | undefined)[] = [];
    const fake = makeFakeApi({
      waitBehavior: (_operationId, waitMs) => {
        seen.push(waitMs);
        return snapshot({ status: "waiting_human" });
      },
    });
    await waitInlineForOperation(fake.api, OPERATION_ID, { totalMs: 50 });
    expect(seen.length).toBeGreaterThanOrEqual(1);
    for (const waitMs of seen) {
      expect(waitMs).toBeGreaterThanOrEqual(1_000);
    }
  });

  test("claimOperationOnce maps a domain error and never retries", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot(),
      claimBehavior: () => {
        throw new ApiOpError("operation_failed", "muzzle: operation_failed: TOCTOU.", {
          operationId: OPERATION_ID,
        });
      },
    });
    const outcome = await claimOperationOnce(fake.api, OPERATION_ID);
    expect(outcome.outcome).toBe("error");
    if (outcome.outcome === "error") expect(outcome.result.code).toBe("operation_failed");
    expect(fake.claimCalls).toBe(1);
  });

  test("claimOperationOnce propagates a transport failure (fail closed)", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot(),
      claimBehavior: () => {
        throw new Error("muzzle: exclave session lost (close 1006)");
      },
    });
    await expect(claimOperationOnce(fake.api, OPERATION_ID)).rejects.toThrow("session lost");
    expect(fake.claimCalls).toBe(1);
  });

  test("the claim readers fail closed on a wrong kind or a malformed payload", () => {
    const sudoClaim = {
      operationId: OPERATION_ID,
      kind: "sudo.exec",
      requestId: OPERATION_ID,
      grant: { payloadB64: "p", sigB64: "s" },
      timeoutMs: 30_000,
      grantExpiresAt: "2026-01-01T00:01:00Z",
    };
    expect(readSudoExecClaim(sudoClaim).requestId).toBe(OPERATION_ID);
    // Wrong kind.
    expect(() => readSudoExecClaim({ operationId: OPERATION_ID, kind: "secret.plain" })).toThrow(
      "malformed result",
    );
    // Malformed payload (grant missing).
    expect(() =>
      readSudoExecClaim({ operationId: OPERATION_ID, kind: "sudo.exec", requestId: "x" }),
    ).toThrow("malformed result");

    expect(
      readSecretPlainClaim({ operationId: OPERATION_ID, kind: "secret.plain", value: "v" }).value,
    ).toBe("v");
    expect(() =>
      readSecretPlainClaim({ operationId: OPERATION_ID, kind: "secret.plain", value: 42 }),
    ).toThrow("malformed result");

    const injectClaim = readSecretInjectClaim({
      operationId: OPERATION_ID,
      kind: "secret.inject",
      values: { password: "pw" },
      sensitiveFields: ["password"],
    });
    expect(injectClaim.values).toEqual({ password: "pw" });
    expect(() =>
      readSecretInjectClaim({
        operationId: OPERATION_ID,
        kind: "secret.inject",
        values: { password: 42 },
        sensitiveFields: [],
      }),
    ).toThrow("malformed result");
  });

  test("readSudoExecClaim validates via DTO but returns the original grant reference", () => {
    // CR16-04: the DTO check proves the shape only — the envelope that
    // reaches execd must be the SAME reference (sudo.test.ts pins the exec
    // grant with toBe), never the DTO's parsed copy.
    const grant = { payloadB64: "p", sigB64: "s" };
    const claim = readSudoExecClaim({
      operationId: OPERATION_ID,
      kind: "sudo.exec",
      requestId: OPERATION_ID,
      grant,
      timeoutMs: 30_000,
      grantExpiresAt: "2026-01-01T00:01:00Z",
    });
    expect(claim.grant).toBe(grant);
    // Open-union tolerance: extra fields are stripped, never rejected.
    const withExtra = readSudoExecClaim({
      operationId: OPERATION_ID,
      kind: "sudo.exec",
      requestId: OPERATION_ID,
      grant: { payloadB64: "p", sigB64: "s", futureField: 1 },
      timeoutMs: 30_000,
      grantExpiresAt: "2026-01-01T00:01:00Z",
      futureTopLevel: true,
    } as never);
    expect(withExtra.requestId).toBe(OPERATION_ID);
  });
});

/**
 * 0.10.7 T4 — operations materialization truth on the client: a consumed
 * snapshot that carries an errorCode is a post-consume materialization
 * failure, and every structured answer must report the failure truthfully
 * (error status, errorCode/errorMessage surfaced), never a clean
 * "already consumed" success-shaped answer.
 */
describe("materialization-failure truth (0.10.7 T4)", () => {
  test("operationConsumedResult surfaces a failed materialization, not a clean consumed", () => {
    const failed = operationConsumedResult(
      snapshot({
        status: "consumed",
        errorCode: "materialization_failed",
        errorMessage: "signing key unavailable",
        consumedAt: "2026-01-01T00:01:00.000Z",
      }),
    );
    expect(failed.status).toBe("error");
    expect(failed.code).toBe("operation_failed");
    expect(failed.operationStatus).toBe("consumed");
    expect(failed.errorCode).toBe("materialization_failed");
    expect(failed.errorMessage).toBe("signing key unavailable");
    expect(failed.message).toContain("materialization failed");
    expect(failed.message).toContain("signing key unavailable");
    expect(failed.message).toContain("fresh operation");
  });

  test("operationConsumedResult keeps the clean one-shot answer without an errorCode", () => {
    const clean = operationConsumedResult(snapshot({ status: "consumed" }));
    expect(clean.status).toBe("error");
    expect(clean.code).toBe("operation_already_consumed");
    expect(clean.errorCode).toBeUndefined();
    expect(clean.errorMessage).toBeUndefined();
    expect(clean.message).toContain("never re-revealed");
  });

  test("operationTerminalResult delegates a consumed snapshot to the consumed vocabulary", () => {
    const failed = operationTerminalResult(
      snapshot({ status: "consumed", errorCode: "materialization_failed" }),
    );
    expect(failed.code).toBe("operation_failed");
    expect(failed.errorCode).toBe("materialization_failed");
    const clean = operationTerminalResult(snapshot({ status: "consumed" }));
    expect(clean.code).toBe("operation_already_consumed");
  });

  test("wait_for_operation answers a consumed+errorCode snapshot with the failure, no claim", async () => {
    const fake = makeFakeApi({
      waitBehavior: () =>
        snapshot({
          status: "consumed",
          errorCode: "materialization_failed",
          errorMessage: "signing key unavailable",
          consumedAt: "2026-01-01T00:01:00.000Z",
        }),
    });
    const tool = new WaitForOperationTool(fake.api);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_failed");
    expect(result.errorCode).toBe("materialization_failed");
    expect(result.errorMessage).toBe("signing key unavailable");
    expect(String(result.message)).toContain("materialization failed");
    // Not retried as if cleanly consumed: the one-shot operation is never claimed.
    expect(fake.claimCalls).toBe(0);
  });

  test("wait_for_operation keeps the clean consumed answer for a clean snapshot", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot({ status: "consumed", consumedAt: "2026-01-01T00:01:00.000Z" }),
    });
    const tool = new WaitForOperationTool(fake.api);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_already_consumed");
    expect(result.errorCode).toBeUndefined();
    expect(fake.claimCalls).toBe(0);
  });

  test("waitInlineForOperation classifies a failed materialization as terminal, not clean consumed", async () => {
    const failed = makeFakeApi({
      waitBehavior: () => snapshot({ status: "consumed", errorCode: "materialization_failed" }),
    });
    const outcome = await waitInlineForOperation(failed.api, OPERATION_ID, { totalMs: 1_000 });
    expect(outcome.outcome).toBe("terminal");
    // The terminal route still answers truthfully (delegation to the consumed vocabulary).
    if (outcome.outcome === "terminal") {
      const result = operationTerminalResult(outcome.snapshot);
      expect(result.code).toBe("operation_failed");
      expect(result.errorCode).toBe("materialization_failed");
    }
    // A clean consumed snapshot still classifies as consumed (no regression).
    const clean = makeFakeApi({ waitBehavior: () => snapshot({ status: "consumed" }) });
    expect(
      (await waitInlineForOperation(clean.api, OPERATION_ID, { totalMs: 1_000 })).outcome,
    ).toBe("consumed");
  });

  test("a wire already-consumed error carries the failure metadata into the structured answer", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot(),
      cancelBehavior: () => {
        throw new ApiOpError(
          "operation_already_consumed",
          "muzzle: operation_already_consumed: Operation was already consumed, but its materialization failed (materialization_failed).",
          {
            operationId: OPERATION_ID,
            status: "consumed",
            errorCode: "materialization_failed",
            errorMessage: "signing key unavailable",
          },
        );
      },
    });
    const tool = new CancelOperationTool(fake.api);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_already_consumed");
    expect(result.errorCode).toBe("materialization_failed");
    expect(result.errorMessage).toBe("signing key unavailable");
  });
});

describe("cancel_operation", () => {
  test("cancels and returns the cancelled snapshot", async () => {
    const fake = makeFakeApi({ waitBehavior: () => snapshot() });
    const tool = new CancelOperationTool(fake.api);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("cancelled");
    expect(fake.cancelCalls).toBe(1);
  });

  test("a domain error (not_found / already terminal) answers structured", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot(),
      cancelBehavior: () => {
        throw new ApiOpError(
          "operation_already_terminal",
          "muzzle: operation_already_terminal: Operation is already terminal (denied).",
          { operationId: OPERATION_ID, status: "denied", decisionNote: "no" },
        );
      },
    });
    const tool = new CancelOperationTool(fake.api);
    const result = (await tool.execute({ operationId: OPERATION_ID })) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_already_terminal");
    expect(result.operationStatus).toBe("denied");
    expect(result.decisionNote).toBe("no");
  });

  test("a transport failure propagates", async () => {
    const fake = makeFakeApi({
      waitBehavior: () => snapshot(),
      cancelBehavior: () => {
        throw new Error("muzzle: exclave session down (state=closed)");
      },
    });
    const tool = new CancelOperationTool(fake.api);
    await expect(tool.execute({ operationId: OPERATION_ID })).rejects.toThrow("session down");
  });

  test("invalid input throws before any round-trip", async () => {
    const fake = makeFakeApi({ waitBehavior: () => snapshot() });
    const tool = new CancelOperationTool(fake.api);
    await expect(tool.execute({ operationId: "bad" })).rejects.toThrow();
    expect(fake.cancelCalls).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// HITP Phase 1 PR 3 — the browser.takeover claim reader and the terminal
// message branch: the operator released control (row decided -> ready) but
// the 60 s claim window elapsed, so the agent is directed to observe the
// page directly instead of retrying the takeover request.
// ---------------------------------------------------------------------------

describe("browser.takeover claim reader and terminal message (HITP PR 3)", () => {
  test("readBrowserTakeoverClaim validates the value-free release metadata", () => {
    const claim = readBrowserTakeoverClaim({
      operationId: OPERATION_ID,
      kind: "browser.takeover",
      sessionId: "sess-1",
      releasedBy: "operator:ann",
      releasedAt: "2026-01-01T00:01:00.000Z",
    } as never);
    expect(claim).toEqual({
      operationId: OPERATION_ID,
      kind: "browser.takeover",
      sessionId: "sess-1",
      releasedBy: "operator:ann",
      releasedAt: "2026-01-01T00:01:00.000Z",
    });
  });

  test("readBrowserTakeoverClaim fails closed on a wrong kind or malformed payload", () => {
    // Wrong kind.
    expect(() =>
      readBrowserTakeoverClaim({ operationId: OPERATION_ID, kind: "sudo.exec" } as never),
    ).toThrow("malformed result");
    // Malformed payload (sessionId not a string).
    expect(() =>
      readBrowserTakeoverClaim({
        operationId: OPERATION_ID,
        kind: "browser.takeover",
        sessionId: 42,
      } as never),
    ).toThrow("malformed result");
  });

  test("an expired takeover row that was already decided directs the agent to browser_snapshot", () => {
    const result = operationTerminalResult(
      snapshot({
        kind: "browser.takeover",
        status: "expired",
        decidedAt: "2026-01-01T00:01:00.000Z",
        errorCode: "operation_expired",
      }),
    );
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_terminal");
    expect(result.message).toContain("operator already released control");
    expect(result.message).toContain("browser_snapshot");
    // The generic approval-window wording must NOT appear.
    expect(result.message).not.toContain("claim window after approval elapsed; no grant");
  });

  test("an expired takeover row never decided keeps the generic wait-window message", () => {
    const result = operationTerminalResult(
      snapshot({ kind: "browser.takeover", status: "expired" }),
    );
    expect(result.message).toContain("expired while waiting for a human decision");
    expect(result.message).not.toContain("browser_snapshot");
  });

  test("a non-takeover expired row keeps the generic approval-window message", () => {
    const result = operationTerminalResult(
      snapshot({ status: "expired", decidedAt: "2026-01-01T00:01:00.000Z" }),
    );
    expect(result.message).toContain("60 s claim window after approval elapsed");
    expect(result.message).not.toContain("browser_snapshot");
  });
});
