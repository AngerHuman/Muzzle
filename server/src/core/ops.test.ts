import { describe, expect, test } from "bun:test";
import { OPERATION_LIMITS } from "@muzzle/protocol/operations";
import { MAX_OP_ID } from "@muzzle/wire";
import { loadConfig } from "./config";
import type {
  ExclaveOpsDescriptor,
  ExclaveOpsHandler,
  ExclaveOpsLimits,
  MethodRateLimit,
  OpAuditContext,
  OpAuditPolicy,
  OpOutcome,
  OpsPeer,
} from "./ops";
import {
  buildOpsLimits,
  composeExclaveOps,
  mapOperationErrorCode,
  OP_SEND_FAILED_ERROR_CODE,
  OpsIdempotencyKeyError,
  ordinaryAuditRow,
  parseOpId,
  readOpIdempotencyKey,
  sendOpsError,
  sendOpsOk,
} from "./ops";

/**
 * `composeExclaveOps`: the capability union, method dispatch to the right
 * sub-handler, the shared sliding window (one budget for every composed
 * feature), and the frame-admission errors. The sub-handlers are fakes —
 * the vault and sudo handlers own their own unit tests. The shared helpers
 * (`parseOpId`, `buildOpsLimits`) that the composer and every feature
 * handler build on are tested here too.
 */

const DEFAULT_LIMITS = {
  maxOpFrameBytes: 131_072,
  maxConcurrentOps: 4,
  opsPerWindow: 20,
  windowMs: 10_000,
  sessionStaleMs: 60_000,
};

interface FakePeer extends OpsPeer {
  frames: Array<Record<string, unknown>>;
}

function makePeer(exclaveId = "ex_1"): FakePeer {
  const frames: Array<Record<string, unknown>> = [];
  return {
    frames,
    identity: { exclaveId },
    sessionId: "sess-1",
    send(payload) {
      frames.push(payload as Record<string, unknown>);
      return true;
    },
  };
}

interface FakeHandler extends ExclaveOpsHandler {
  calls: Array<Record<string, unknown>>;
}

function fakeHandler(
  capabilities: string[],
  overrides: {
    limits?: ExclaveOpsLimits;
    methodRateLimits?: Record<string, MethodRateLimit>;
    auditPolicies?: Record<string, OpAuditPolicy>;
  } = {},
): FakeHandler {
  const calls: Array<Record<string, unknown>> = [];
  return {
    calls,
    describe(): ExclaveOpsDescriptor {
      return {
        capabilities,
        limits: overrides.limits ?? DEFAULT_LIMITS,
        ...(overrides.methodRateLimits !== undefined
          ? { methodRateLimits: overrides.methodRateLimits }
          : {}),
        ...(overrides.auditPolicies !== undefined
          ? { auditPolicies: overrides.auditPolicies }
          : {}),
      };
    },
    async handle(conn, payload): Promise<OpOutcome> {
      calls.push(payload);
      conn.send({ type: "ok", opId: payload.opId, result: { handled: true } });
      return { status: "ok", errorCode: null };
    },
  };
}

/** The single frame a test just produced; fails loudly when there is none. */
function onlyFrame(peer: FakePeer): Record<string, unknown> {
  const [frame] = peer.frames;
  if (frame === undefined) throw new Error("expected exactly one frame to be sent");
  return frame;
}

function testConfig(overrides: Partial<ReturnType<typeof loadConfig>> = {}) {
  return loadConfig({ dbPath: ":memory:", ...overrides }, {});
}

describe("composeExclaveOps describe", () => {
  test("advertises the union of the handlers' capabilities, in composition order", () => {
    const composed = composeExclaveOps(
      [fakeHandler(["a.one"]), fakeHandler(["b.two", "a.one"])],
      testConfig(),
    );
    expect(composed.describe().capabilities).toEqual(["a.one", "b.two"]);
  });

  test("takes limits from the first handler", () => {
    const first: ExclaveOpsLimits = { ...DEFAULT_LIMITS, maxConcurrentOps: 3 };
    const composed = composeExclaveOps(
      [fakeHandler(["a.one"], { limits: first }), fakeHandler(["b.two"])],
      testConfig(),
    );
    const descriptor = composed.describe();
    expect(descriptor.limits).toEqual(first);
  });

  test("an empty composition advertises nothing and falls back to the config limits", () => {
    const config = testConfig();
    const composed = composeExclaveOps([], config);
    expect(composed.describe()).toEqual({
      capabilities: [],
      limits: {
        maxOpFrameBytes: Math.min(config.opsFrameBytes, 131_072),
        maxConcurrentOps: config.opsMaxConcurrent,
        opsPerWindow: config.opsLimit,
        windowMs: config.opsWindowMs,
        sessionStaleMs: config.sessionStaleMs,
      },
    });
  });

  test("advertises the union of the handlers' methodRateLimits, first declaration wins", () => {
    const composed = composeExclaveOps(
      [
        fakeHandler(["a.one"], { methodRateLimits: { "a.one": { limit: 100 } } }),
        fakeHandler(["b.two"], {
          methodRateLimits: { "a.one": { limit: 1 }, "b.two": { limit: 50, windowMs: 1000 } },
        }),
      ],
      testConfig(),
    );
    expect(composed.describe().methodRateLimits).toEqual({
      "a.one": { limit: 100 },
      "b.two": { limit: 50, windowMs: 1000 },
    });
  });

  test("a composition without isolated methods advertises no methodRateLimits key", () => {
    const composed = composeExclaveOps([fakeHandler(["a.one"])], testConfig());
    expect(composed.describe()).not.toHaveProperty("methodRateLimits");
  });
});

describe("composeExclaveOps dispatch", () => {
  test("routes a method to the handler that advertises it", async () => {
    const vault = fakeHandler(["a.one"]);
    const sudo = fakeHandler(["b.two"]);
    const composed = composeExclaveOps([vault, sudo], testConfig());

    const peer = makePeer();
    const outcome = await composed.handle(peer, {
      opId: 5,
      method: "b.two",
      params: {},
    });

    expect(outcome).toEqual({ status: "ok", errorCode: null });
    expect(vault.calls).toHaveLength(0);
    expect(sudo.calls).toEqual([{ opId: 5, method: "b.two", params: {} }]);
    expect(onlyFrame(peer)).toMatchObject({ type: "ok", opId: 5 });
  });

  test("a method no handler advertises answers unknown_op", async () => {
    const vault = fakeHandler(["a.one"]);
    const composed = composeExclaveOps([vault], testConfig());
    const peer = makePeer();

    const outcome = await composed.handle(peer, {
      opId: 6,
      method: "nope.nope",
      params: {},
    });

    expect(outcome).toEqual({ status: "err", errorCode: "unknown_op" });
    expect(vault.calls).toHaveLength(0);
    expect(onlyFrame(peer)).toMatchObject({ type: "err", opId: 6, code: "unknown_op" });
  });

  test("a malformed frame answers bad_request without touching the handlers", async () => {
    const vault = fakeHandler(["a.one"]);
    const composed = composeExclaveOps([vault], testConfig());

    const noOpId = makePeer();
    const outcome = await composed.handle(noOpId, { method: "a.one", params: {} });
    expect(outcome).toEqual({ status: "err", errorCode: "bad_request" });
    expect(onlyFrame(noOpId)).toMatchObject({ type: "err", opId: null, code: "bad_request" });

    const badParams = makePeer();
    await composed.handle(badParams, { opId: 2, method: "a.one", params: "nope" });
    expect(onlyFrame(badParams)).toMatchObject({ type: "err", opId: 2, code: "bad_request" });

    expect(vault.calls).toHaveLength(0);
  });

  test("a sub-handler defect becomes server_error", async () => {
    const broken: ExclaveOpsHandler = {
      describe: () => ({ capabilities: ["x.boom"], limits: DEFAULT_LIMITS }),
      handle: async () => {
        throw new Error("defect");
      },
    };
    const composed = composeExclaveOps([broken], testConfig());
    const peer = makePeer();

    const outcome = await composed.handle(peer, { opId: 4, method: "x.boom", params: {} });

    expect(outcome).toEqual({ status: "err", errorCode: "server_error" });
    expect(onlyFrame(peer)).toMatchObject({ type: "err", opId: 4, code: "server_error" });
  });
});

describe("composeExclaveOps shared rate limit", () => {
  test("one window for every composed method: the second op is rate_limited with retryAfterMs", async () => {
    const config = testConfig({ opsLimit: 1, opsWindowMs: 10_000 });
    const vault = fakeHandler(["a.one"]);
    const sudo = fakeHandler(["b.two"]);
    const composed = composeExclaveOps([vault, sudo], config);

    const first = makePeer();
    const firstOutcome = await composed.handle(first, {
      opId: 1,
      method: "a.one",
      params: {},
    });
    expect(firstOutcome.status).toBe("ok");

    // A different method on the same exclave spends the same window.
    const second = makePeer();
    const secondOutcome = await composed.handle(second, {
      opId: 2,
      method: "b.two",
      params: {},
    });
    expect(secondOutcome).toMatchObject({ status: "err", errorCode: "rate_limited" });
    // The backoff rides the outcome too, so an audit policy can respect it.
    expect(secondOutcome.retryAfterMs).toBeGreaterThan(0);
    expect(secondOutcome.retryAfterMs).toBeLessThanOrEqual(10_000);
    const frame = onlyFrame(second);
    expect(frame.code).toBe("rate_limited");
    // 0.9.8: the ops-window throttle keeps the generic shared text — the
    // browser session-cap messages never leak into this path.
    expect(frame.message).toBe("Operation rate limit exceeded.");
    const details = frame.details as { retryAfterMs: number };
    expect(details.retryAfterMs).toBeGreaterThan(0);
    expect(details.retryAfterMs).toBeLessThanOrEqual(10_000);
    expect(sudo.calls).toHaveLength(0);

    // A different exclave owns its own window.
    const other = makePeer("ex_2");
    const otherOutcome = await composed.handle(other, {
      opId: 3,
      method: "b.two",
      params: {},
    });
    expect(otherOutcome.status).toBe("ok");
  });
});

describe("composeExclaveOps isolated method rate limit", () => {
  test("an isolated method spends its own window, not the shared budget", async () => {
    // Shared budget of 1: any shared spend would be visible immediately.
    const config = testConfig({ opsLimit: 1, opsWindowMs: 10_000 });
    const handler = fakeHandler(["a.one", "a.iso"], {
      methodRateLimits: { "a.iso": { limit: 2 } },
    });
    const composed = composeExclaveOps([handler], config);

    // Two isolated calls are admitted and never touch the shared window.
    for (const opId of [1, 2]) {
      const peer = makePeer();
      const outcome = await composed.handle(peer, { opId, method: "a.iso", params: {} });
      expect(outcome).toEqual({ status: "ok", errorCode: null });
    }

    // The shared budget is still whole: an ordinary method is admitted.
    const shared = makePeer();
    const sharedOutcome = await composed.handle(shared, {
      opId: 3,
      method: "a.one",
      params: {},
    });
    expect(sharedOutcome.status).toBe("ok");

    // The third isolated call hits its own limit, with retryAfterMs.
    const limited = makePeer();
    const limitedOutcome = await composed.handle(limited, {
      opId: 4,
      method: "a.iso",
      params: {},
    });
    expect(limitedOutcome).toMatchObject({ status: "err", errorCode: "rate_limited" });
    expect(limitedOutcome.retryAfterMs).toBeGreaterThan(0);
    const frame = onlyFrame(limited);
    expect(frame.code).toBe("rate_limited");
    const details = frame.details as { retryAfterMs: number };
    expect(details.retryAfterMs).toBeGreaterThan(0);
    expect(details.retryAfterMs).toBeLessThanOrEqual(10_000);
    expect(handler.calls).toHaveLength(3);
  });

  test("the isolated window is per exclave", async () => {
    const config = testConfig({ opsLimit: 1, opsWindowMs: 10_000 });
    const handler = fakeHandler(["a.iso"], { methodRateLimits: { "a.iso": { limit: 1 } } });
    const composed = composeExclaveOps([handler], config);

    const first = makePeer("ex_1");
    expect((await composed.handle(first, { opId: 1, method: "a.iso", params: {} })).status).toBe(
      "ok",
    );
    const limited = makePeer("ex_1");
    expect(
      (await composed.handle(limited, { opId: 2, method: "a.iso", params: {} })).errorCode,
    ).toBe("rate_limited");

    // A different exclave owns its own isolated window.
    const other = makePeer("ex_2");
    expect((await composed.handle(other, { opId: 3, method: "a.iso", params: {} })).status).toBe(
      "ok",
    );
  });

  test("a malformed frame still spends the shared window, not the isolated one", async () => {
    const config = testConfig({ opsLimit: 1, opsWindowMs: 10_000 });
    const handler = fakeHandler(["a.one", "a.iso"], {
      methodRateLimits: { "a.iso": { limit: 100 } },
    });
    const composed = composeExclaveOps([handler], config);

    // Malformed (params not a record) despite naming the isolated method.
    const malformed = makePeer();
    const malformedOutcome = await composed.handle(malformed, {
      opId: 1,
      method: "a.iso",
      params: "nope",
    });
    expect(malformedOutcome).toEqual({ status: "err", errorCode: "bad_request" });

    // The malformed frame spent the one shared slot: an ordinary method is
    // now rate_limited, while the isolated method is unaffected.
    const shared = makePeer();
    expect(
      (await composed.handle(shared, { opId: 2, method: "a.one", params: {} })).errorCode,
    ).toBe("rate_limited");
    const isolated = makePeer();
    expect((await composed.handle(isolated, { opId: 3, method: "a.iso", params: {} })).status).toBe(
      "ok",
    );
  });

  test("an unknown method spends the shared window", async () => {
    const config = testConfig({ opsLimit: 1, opsWindowMs: 10_000 });
    const isolated = fakeHandler(["a.iso"], { methodRateLimits: { "a.iso": { limit: 100 } } });
    const plain = fakeHandler(["a.one"]);
    const composed = composeExclaveOps([isolated, plain], config);

    // The unknown frame answers unknown_op and spends the one shared slot.
    const unknown = makePeer();
    expect(
      (await composed.handle(unknown, { opId: 1, method: "nope.nope", params: {} })).errorCode,
    ).toBe("unknown_op");

    // So an ordinary method is now rate_limited...
    expect(
      (await composed.handle(makePeer(), { opId: 2, method: "a.one", params: {} })).errorCode,
    ).toBe("rate_limited");

    // ...while the isolated method still owns a whole window of its own.
    expect(
      (await composed.handle(makePeer(), { opId: 3, method: "a.iso", params: {} })).status,
    ).toBe("ok");
  });
});

describe("parseOpId", () => {
  test("accepts integers in 1..MAX_OP_ID and echoes them back", () => {
    expect(parseOpId(1)).toBe(1);
    expect(parseOpId(42)).toBe(42);
    expect(parseOpId(MAX_OP_ID)).toBe(MAX_OP_ID);
  });

  test("echoes null for anything else", () => {
    expect(parseOpId(0)).toBeNull();
    expect(parseOpId(-1)).toBeNull();
    expect(parseOpId(MAX_OP_ID + 1)).toBeNull();
    expect(parseOpId(1.5)).toBeNull();
    expect(parseOpId("3")).toBeNull();
    expect(parseOpId(null)).toBeNull();
    expect(parseOpId(undefined)).toBeNull();
  });
});

describe("buildOpsLimits", () => {
  test("clamps the advertised frame cap to the wire maximum", () => {
    const config = testConfig({ opsFrameBytes: 1_000_000 });
    expect(buildOpsLimits(config)).toEqual({
      maxOpFrameBytes: 131_072,
      maxConcurrentOps: config.opsMaxConcurrent,
      opsPerWindow: config.opsLimit,
      windowMs: config.opsWindowMs,
      sessionStaleMs: config.sessionStaleMs,
    });
  });

  test("a config below the ErrorMessage cap is floored at the cap (T20)", () => {
    // T20 lower bound: the knob never goes below the 16 KiB ErrorMessage
    // wire cap, so a structured error answer always fits the budget.
    const config = testConfig({ opsFrameBytes: 4096 });
    expect(config.opsFrameBytes).toBe(16_384);
    expect(buildOpsLimits(config).maxOpFrameBytes).toBe(16_384);
  });
});

describe("composeExclaveOps audit policies", () => {
  test("merges auditPolicies first declaration wins, like methodRateLimits", () => {
    const first: OpAuditPolicy = { onOp: () => [] };
    const second: OpAuditPolicy = { onOp: () => [] };
    const composed = composeExclaveOps(
      [
        fakeHandler(["a.one"], { auditPolicies: { "a.one": first } }),
        fakeHandler(["b.two"], { auditPolicies: { "a.one": second, "b.two": second } }),
      ],
      testConfig(),
    );
    const policies = composed.describe().auditPolicies;
    expect(policies?.["a.one"]).toBe(first);
    expect(policies?.["b.two"]).toBe(second);
  });

  test("a composition without policies advertises no auditPolicies key", () => {
    const composed = composeExclaveOps([fakeHandler(["a.one"])], testConfig());
    expect(composed.describe()).not.toHaveProperty("auditPolicies");
  });

  test("the composer never invokes a policy itself", async () => {
    let calls = 0;
    const policy: OpAuditPolicy = {
      onOp: () => {
        calls += 1;
        return [];
      },
    };
    const composed = composeExclaveOps(
      [fakeHandler(["a.one"], { auditPolicies: { "a.one": policy } })],
      testConfig(),
    );
    const peer = makePeer();
    const outcome = await composed.handle(peer, { opId: 1, method: "a.one", params: {} });
    expect(outcome.status).toBe("ok");
    expect(calls).toBe(0);
  });
});

describe("ordinaryAuditRow", () => {
  test("carries the opId, the raw params and the outcome, with a non-negative duration", () => {
    const ctx: OpAuditContext = {
      exclaveId: "ex_1",
      sessionId: "sess-1",
      method: "a.one",
      opId: 7,
      params: { offset: 0 },
      outcome: { status: "err", errorCode: "bad_request" },
      startedAt: performance.now() - 5,
    };
    const row = ordinaryAuditRow(ctx);
    expect(row).toMatchObject({
      opId: 7,
      params: { offset: 0 },
      status: "err",
      errorCode: "bad_request",
    });
    expect(row.durationMs).toBeGreaterThanOrEqual(0);
  });
});

describe("readOpIdempotencyKey (review S5: DTO-validated, no handwritten checks)", () => {
  test("an absent key reads as null", () => {
    expect(readOpIdempotencyKey({})).toBeNull();
    expect(readOpIdempotencyKey({ idempotencyKey: undefined })).toBeNull();
  });

  test("a blank or whitespace-only key reads as null (never the shared replay bucket)", () => {
    expect(readOpIdempotencyKey({ idempotencyKey: "" })).toBeNull();
    expect(readOpIdempotencyKey({ idempotencyKey: "   " })).toBeNull();
    expect(readOpIdempotencyKey({ idempotencyKey: "\t\n" })).toBeNull();
  });

  test("a present key is returned verbatim, up to the bound", () => {
    expect(readOpIdempotencyKey({ idempotencyKey: "idem-1" })).toBe("idem-1");
    const atBound = "k".repeat(OPERATION_LIMITS.maxIdempotencyKeyLength);
    expect(readOpIdempotencyKey({ idempotencyKey: atBound })).toBe(atBound);
  });

  test("a non-string key throws OpsIdempotencyKeyError", () => {
    for (const bad of [42, true, null, ["idem-1"], { key: "idem-1" }]) {
      expect(() => readOpIdempotencyKey({ idempotencyKey: bad })).toThrow(OpsIdempotencyKeyError);
    }
  });

  test("an over-long key throws OpsIdempotencyKeyError", () => {
    const tooLong = "k".repeat(OPERATION_LIMITS.maxIdempotencyKeyLength + 1);
    expect(() => readOpIdempotencyKey({ idempotencyKey: tooLong })).toThrow(OpsIdempotencyKeyError);
  });

  test("hub-internal frame fields next to the key are ignored (non-strict options)", () => {
    expect(
      readOpIdempotencyKey({ idempotencyKey: "idem-1", signal: true, deadlineMs: 5_000 }),
    ).toBe("idem-1");
  });
});

describe("sendOpsOk/sendOpsError honest delivery contract (T20)", () => {
  function peerWith(sendResult: boolean) {
    const frames: Array<Record<string, unknown>> = [];
    const peer = {
      frames,
      identity: { exclaveId: "ex_1" },
      send(payload: unknown) {
        frames.push(payload as Record<string, unknown>);
        return sendResult;
      },
    };
    return peer;
  }

  test("sendOpsOk records a delivered ok", () => {
    const peer = peerWith(true);
    expect(sendOpsOk(peer, 7, { handled: true })).toEqual({ status: "ok", errorCode: null });
    expect(peer.frames).toHaveLength(1);
  });

  test("sendOpsOk never audits an ok whose frame did not leave", () => {
    const peer = peerWith(false);
    expect(sendOpsOk(peer, 7, { handled: true })).toEqual({
      status: "err",
      errorCode: OP_SEND_FAILED_ERROR_CODE,
    });
  });

  test("sendOpsError keeps the op code when the frame was delivered", () => {
    const peer = peerWith(true);
    expect(sendOpsError(peer, 7, "not_found", "Secret not found.")).toEqual({
      status: "err",
      errorCode: "not_found",
    });
  });

  test("sendOpsError records the delivery failure when the frame did not leave", () => {
    const peer = peerWith(false);
    expect(sendOpsError(peer, 7, "not_found", "Secret not found.")).toEqual({
      status: "err",
      errorCode: OP_SEND_FAILED_ERROR_CODE,
    });
  });
});

describe("composeExclaveOps session-end cleanup and table safety (T15)", () => {
  test("onSessionEnd drops the exclave's shared and isolated windows (no per-connection leak)", async () => {
    const config = testConfig({ opsLimit: 1, opsWindowMs: 10_000 });
    const handler = fakeHandler(["a.one", "a.iso"], {
      methodRateLimits: { "a.iso": { limit: 1 } },
    });
    const composed = composeExclaveOps([handler], config);

    // Spend both of ex_1's windows to their limits.
    expect(
      (await composed.handle(makePeer("ex_1"), { opId: 1, method: "a.one", params: {} })).status,
    ).toBe("ok");
    expect(
      (await composed.handle(makePeer("ex_1"), { opId: 2, method: "a.iso", params: {} })).status,
    ).toBe("ok");
    expect(
      (await composed.handle(makePeer("ex_1"), { opId: 3, method: "a.one", params: {} })).errorCode,
    ).toBe("rate_limited");
    expect(
      (await composed.handle(makePeer("ex_1"), { opId: 4, method: "a.iso", params: {} })).errorCode,
    ).toBe("rate_limited");

    // A different exclave spends its own shared window, which the cleanup of
    // ex_1 must NOT touch.
    expect(
      (await composed.handle(makePeer("ex_2"), { opId: 5, method: "a.one", params: {} })).status,
    ).toBe("ok");

    // Session end clears ex_1's entries from BOTH tables: the reconnecting
    // exclave gets a fresh budget instead of leaking stale entries forever.
    composed.onSessionEnd?.("ex_1");
    expect(
      (await composed.handle(makePeer("ex_1"), { opId: 6, method: "a.one", params: {} })).status,
    ).toBe("ok");
    expect(
      (await composed.handle(makePeer("ex_1"), { opId: 7, method: "a.iso", params: {} })).status,
    ).toBe("ok");

    // ex_2's window is untouched by ex_1's cleanup.
    expect(
      (await composed.handle(makePeer("ex_2"), { opId: 8, method: "a.one", params: {} })).errorCode,
    ).toBe("rate_limited");
  });

  test("peer-supplied exclave ids cannot pollute or read the window tables' prototype", async () => {
    const config = testConfig({ opsLimit: 1, opsWindowMs: 10_000 });
    const composed = composeExclaveOps([fakeHandler(["a.one"])], config);

    // Hostile keys behave as ordinary own keys: each gets its own window...
    for (const [opId, exclaveId] of [
      [1, "__proto__"],
      [2, "constructor"],
      [3, "toString"],
    ] as const) {
      expect(
        (await composed.handle(makePeer(exclaveId), { opId, method: "a.one", params: {} })).status,
      ).toBe("ok");
    }
    // ...and the limit applies per hostile id (own-property storage, not the
    // prototype chain — a plain {} table would read Object.prototype here).
    expect(
      (await composed.handle(makePeer("__proto__"), { opId: 4, method: "a.one", params: {} }))
        .errorCode,
    ).toBe("rate_limited");
    expect(
      (await composed.handle(makePeer("constructor"), { opId: 5, method: "a.one", params: {} }))
        .errorCode,
    ).toBe("rate_limited");
    expect(
      (await composed.handle(makePeer("hasOwnProperty"), { opId: 6, method: "a.one", params: {} }))
        .status,
    ).toBe("ok");

    // Nothing leaked onto Object.prototype or onto fresh objects: the hostile
    // ids were stored as own keys of the null-prototype tables only.
    const fresh = {} as Record<string, unknown>;
    expect(Object.keys(fresh)).toEqual([]);
    expect(Object.getPrototypeOf(fresh)).toBe(Object.prototype);

    // Cleanup works for hostile ids too.
    composed.onSessionEnd?.("__proto__");
    expect(
      (await composed.handle(makePeer("__proto__"), { opId: 7, method: "a.one", params: {} }))
        .status,
    ).toBe("ok");
  });
});

describe("mapOperationErrorCode — the shared operations-to-wire mapping (0.10.14 T44)", () => {
  test("codes both wire vocabularies carry pass through unchanged", () => {
    expect(mapOperationErrorCode("bad_request")).toBe("bad_request");
    expect(mapOperationErrorCode("not_found")).toBe("not_found");
    expect(mapOperationErrorCode("rate_limited")).toBe("rate_limited");
    expect(mapOperationErrorCode("operation_already_consumed")).toBe("operation_already_consumed");
    expect(mapOperationErrorCode("operation_already_terminal")).toBe("operation_already_terminal");
  });

  test("every other domain code fails closed to server_error", () => {
    // The full domain vocabulary minus the passthrough codes: an exclave must
    // not learn domain internals (operation_expired, exclave_revoked, ...).
    for (const code of [
      "operation_not_ready",
      "operation_terminal",
      "operation_failed",
      "operation_unsupported",
      "operation_conflict",
      "operation_expired",
      "materialization_failed",
      "exclave_revoked",
      "sudo_gate_closed",
      "server_error",
    ] as const) {
      expect(mapOperationErrorCode(code), code).toBe("server_error");
    }
  });
});
