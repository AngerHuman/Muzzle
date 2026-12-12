import { describe, expect, test } from "bun:test";
import { MAX_OP_ID } from "@muzzle/wire";
import { loadConfig } from "./config";
import type { ExclaveOpsDescriptor, ExclaveOpsHandler, OpOutcome, OpsPeer } from "./ops";
import { buildOpsLimits, composeExclaveOps, parseOpId } from "./ops";

/**
 * `composeExclaveOps`: the capability union, method dispatch to the right
 * sub-handler, the shared sliding window (one budget for every composed
 * feature), the frame-admission errors and the `oversize` forwarding. The
 * sub-handlers are fakes — the vault and sudo handlers own their own unit
 * tests. The shared helpers (`parseOpId`, `buildOpsLimits`) that the composer
 * and every feature handler build on are tested here too.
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
  oversizes: number[];
}

function fakeHandler(
  capabilities: string[],
  overrides: { protocolVersion?: number } = {},
): FakeHandler {
  const calls: Array<Record<string, unknown>> = [];
  const oversizes: number[] = [];
  return {
    calls,
    oversizes,
    describe(): ExclaveOpsDescriptor {
      return {
        protocolVersion: overrides.protocolVersion ?? 1,
        capabilities,
        limits: DEFAULT_LIMITS,
      };
    },
    async handle(conn, payload): Promise<OpOutcome> {
      calls.push(payload);
      conn.send({ type: "ok", opId: payload.opId, result: { handled: true } });
      return { status: "ok", errorCode: null };
    },
    oversize(_conn, bytes): void {
      oversizes.push(bytes);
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

  test("takes protocolVersion and limits from the first handler", () => {
    const composed = composeExclaveOps(
      [
        fakeHandler(["a.one"], { protocolVersion: 3 }),
        fakeHandler(["b.two"], { protocolVersion: 9 }),
      ],
      testConfig(),
    );
    const descriptor = composed.describe();
    expect(descriptor.protocolVersion).toBe(3);
    expect(descriptor.limits).toEqual(DEFAULT_LIMITS);
  });

  test("an empty composition advertises nothing and falls back to the config limits", () => {
    const config = testConfig();
    const composed = composeExclaveOps([], config);
    expect(composed.describe()).toEqual({
      protocolVersion: 1,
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
      describe: () => ({ protocolVersion: 1, capabilities: ["x.boom"], limits: DEFAULT_LIMITS }),
      handle: async () => {
        throw new Error("defect");
      },
      oversize: () => {},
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
    expect(secondOutcome).toEqual({ status: "err", errorCode: "rate_limited" });
    const frame = onlyFrame(second);
    expect(frame.code).toBe("rate_limited");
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

describe("composeExclaveOps oversize", () => {
  test("forwards to the first handler", () => {
    const vault = fakeHandler(["a.one"]);
    const sudo = fakeHandler(["b.two"]);
    const composed = composeExclaveOps([vault, sudo], testConfig());
    const peer = makePeer();

    composed.oversize?.(peer, 4096);

    expect(vault.oversizes).toEqual([4096]);
    expect(sudo.oversizes).toEqual([]);
  });

  test("an empty composition answers the too_large frame itself", () => {
    const composed = composeExclaveOps([], testConfig());
    const peer = makePeer();

    composed.oversize?.(peer, 4096);

    expect(onlyFrame(peer)).toMatchObject({
      type: "err",
      opId: null,
      code: "bad_request",
      details: { reason: "too_large", bytes: 4096 },
    });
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

  test("a config below the wire cap advertises its own frame size", () => {
    const config = testConfig({ opsFrameBytes: 4096 });
    expect(buildOpsLimits(config).maxOpFrameBytes).toBe(4096);
  });
});
