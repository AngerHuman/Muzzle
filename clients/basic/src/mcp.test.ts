import { describe, expect, test } from "bun:test";
import type { Api } from "./api";
import {
  createMcpHandler,
  decodeMcpState,
  encodeMcpState,
  type JsonRpcRequest,
  MAX_CONCURRENT_TOOL_CALLS,
  MAX_QUEUED_TOOL_CALLS,
  type McpResponse,
} from "./mcp";
import { Tool } from "./tools";
import { BUILD_VERSION } from "./version";

class StubTool extends Tool {
  readonly name: string;
  readonly description = "stub tool";
  readonly inputSchema = { type: "object", properties: {} };
  executions = 0;

  constructor(
    name: string,
    private readonly result: unknown,
  ) {
    super({} as Api);
    this.name = name;
  }

  async execute(_input: unknown): Promise<unknown> {
    this.executions += 1;
    return this.result;
  }
}

function makeHandler(
  options: {
    version?: string;
    initialState?: Parameters<typeof createMcpHandler>[0]["initialState"];
  } = {},
) {
  const logs: string[] = [];
  const handler = createMcpHandler({
    tools: [new StubTool("whoami", { pid: 42 })],
    log: (msg) => logs.push(msg),
    ...options,
  });
  return { handler, logs };
}

function resultOf(response: McpResponse | undefined): Record<string, unknown> {
  if (!response || !("result" in response)) throw new Error("expected a result response");
  return response.result;
}

function errorOf(response: McpResponse | undefined): { code: number; message: string } {
  if (!response || !("error" in response)) throw new Error("expected an error response");
  return response.error;
}

const MODERN_META = { "io.modelcontextprotocol/protocolVersion": "2026-07-28" };

describe("server/discover (modern, 2026-07-28)", () => {
  test("returns resultType complete with the supported version and serverInfo", async () => {
    const { handler } = makeHandler();
    const response = await handler.handle({ id: 1, method: "server/discover", params: {} });

    expect(response?.id).toBe(1);
    expect(resultOf(response)).toEqual({
      resultType: "complete",
      supportedVersions: ["2026-07-28"],
      capabilities: { tools: {} },
      _meta: {
        "io.modelcontextprotocol/serverInfo": { name: "muzzle", version: BUILD_VERSION },
      },
    });
  });

  test("modern flow works without initialize: list, call and ping all carry resultType", async () => {
    const { handler } = makeHandler();
    await handler.handle({ id: 1, method: "server/discover", params: {} });

    const list = await handler.handle({ id: 2, method: "tools/list", params: {} });
    expect(resultOf(list).resultType).toBe("complete");
    // Tools serialize through toJSON, exactly as on the wire.
    const tools = JSON.parse(JSON.stringify(resultOf(list).tools));
    expect(tools).toEqual([
      { name: "whoami", description: "stub tool", inputSchema: { type: "object", properties: {} } },
    ]);

    // tools/call is allowed immediately after discover, no notifications/initialized.
    const call = await handler.handle({
      id: 3,
      method: "tools/call",
      params: { name: "whoami", arguments: {} },
    });
    expect(resultOf(call)).toEqual({
      resultType: "complete",
      content: [{ type: "text", text: JSON.stringify({ pid: 42 }, null, 2) }],
    });

    const ping = await handler.handle({ id: 4, method: "ping", params: {} });
    expect(resultOf(ping)).toEqual({ resultType: "complete" });
  });

  test("a request carrying the modern protocolVersion _meta is modern even without discover", async () => {
    const { handler } = makeHandler();
    const call = await handler.handle({
      id: "req-1",
      method: "tools/call",
      params: { name: "whoami", arguments: {}, _meta: MODERN_META },
    });
    expect(resultOf(call).resultType).toBe("complete");
  });
});

describe("serverInfo version", () => {
  test("both handshakes advertise the build-embedded product version", async () => {
    const { handler } = makeHandler();
    const discovered = await handler.handle({ id: 1, method: "server/discover", params: {} });
    const initialized = await handler.handle({ id: 2, method: "initialize", params: {} });

    const modern = resultOf(discovered)._meta as Record<string, { version: string }>;
    const legacy = resultOf(initialized).serverInfo as { version: string };
    expect(modern["io.modelcontextprotocol/serverInfo"]?.version).toBe(BUILD_VERSION);
    expect(legacy.version).toBe(BUILD_VERSION);
    // Never the empty string a build without MUZZLE_EMBED_VERSION could carry.
    expect(BUILD_VERSION).not.toBe("");
  });

  test("an explicit version wins (the Hub passes the version it was built as)", async () => {
    const { handler } = makeHandler({ version: "0.3.0" });
    const discovered = await handler.handle({ id: 1, method: "server/discover", params: {} });
    const initialized = await handler.handle({ id: 2, method: "initialize", params: {} });

    const modern = resultOf(discovered)._meta as Record<string, { version: string }>;
    expect(modern["io.modelcontextprotocol/serverInfo"]?.version).toBe("0.3.0");
    expect((resultOf(initialized).serverInfo as { version: string }).version).toBe("0.3.0");
  });
});

describe("initialize (legacy, 2024-11-05)", () => {
  test("answers with the legacy handshake and no resultType", async () => {
    const { handler } = makeHandler();
    const response = await handler.handle({ id: 1, method: "initialize", params: {} });

    expect(resultOf(response)).toEqual({
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: "muzzle", version: BUILD_VERSION },
    });
  });

  test("tools/call is -32002 before notifications/initialized and works after it", async () => {
    const { handler, logs } = makeHandler();
    await handler.handle({ id: 1, method: "initialize", params: {} });

    const early = await handler.handle({
      id: 2,
      method: "tools/call",
      params: { name: "whoami", arguments: {} },
    });
    expect(errorOf(early)).toEqual({ code: -32002, message: "Server not initialized" });

    const notification: JsonRpcRequest = { method: "notifications/initialized" };
    expect(await handler.handle(notification)).toBeUndefined();
    expect(logs).toContain("Server initialized");

    const call = await handler.handle({
      id: 3,
      method: "tools/call",
      params: { name: "whoami", arguments: {} },
    });
    expect(resultOf(call)).toEqual({
      content: [{ type: "text", text: JSON.stringify({ pid: 42 }, null, 2) }],
    });
    // Legacy results never carry resultType.
    expect(resultOf(call)).not.toHaveProperty("resultType");
  });
});

describe("cacheable list results (ttlMs / cacheScope)", () => {
  const LIST_METHODS = ["tools/list", "prompts/list", "resources/list"];

  test("modern list results carry a TTL and a cache scope", async () => {
    const { handler } = makeHandler();
    await handler.handle({ id: 1, method: "server/discover", params: {} });

    for (const [index, method] of LIST_METHODS.entries()) {
      const result = resultOf(await handler.handle({ id: index + 2, method, params: {} }));
      expect(result.resultType).toBe("complete");
      expect(typeof result.ttlMs).toBe("number");
      expect(Number.isInteger(result.ttlMs)).toBe(true);
      expect(result.ttlMs as number).toBeGreaterThanOrEqual(0);
      // Private: the list is per-exclave, never shareable between clients.
      expect(result.cacheScope).toBe("private");
    }
  });

  test("legacy list results stay free of ttlMs, cacheScope and resultType", async () => {
    const { handler } = makeHandler();
    await handler.handle({ id: 1, method: "initialize", params: {} });

    for (const [index, method] of LIST_METHODS.entries()) {
      const result = resultOf(await handler.handle({ id: index + 2, method, params: {} }));
      expect(result).not.toHaveProperty("ttlMs");
      expect(result).not.toHaveProperty("cacheScope");
      expect(result).not.toHaveProperty("resultType");
    }
  });
});

describe("era and request-shape edge cases", () => {
  test("initialize after discover flips back to legacy until a modern _meta arrives", async () => {
    const { handler } = makeHandler();
    await handler.handle({ id: 1, method: "server/discover", params: {} });
    const modern = resultOf(await handler.handle({ id: 2, method: "tools/list", params: {} }));
    expect(modern.cacheScope).toBe("private");

    await handler.handle({ id: 3, method: "initialize", params: {} });

    // No _meta: the handler is in legacy mode again.
    const legacy = resultOf(await handler.handle({ id: 4, method: "tools/list", params: {} }));
    expect(legacy).not.toHaveProperty("resultType");
    expect(legacy).not.toHaveProperty("ttlMs");
    expect(legacy).not.toHaveProperty("cacheScope");

    // An explicit modern protocolVersion switches the answer back to modern.
    const again = resultOf(
      await handler.handle({ id: 5, method: "tools/list", params: { _meta: MODERN_META } }),
    );
    expect(again.resultType).toBe("complete");
    expect(again.cacheScope).toBe("private");
  });

  test("a foreign protocolVersion in _meta does not make the request modern", async () => {
    const { handler } = makeHandler();
    const list = await handler.handle({
      id: 1,
      method: "tools/list",
      params: { _meta: { "io.modelcontextprotocol/protocolVersion": "2025-03-26" } },
    });
    const result = resultOf(list);
    expect(result).not.toHaveProperty("resultType");
    expect(result).not.toHaveProperty("ttlMs");

    const call = await handler.handle({
      id: 2,
      method: "tools/call",
      params: {
        name: "whoami",
        arguments: {},
        _meta: { "io.modelcontextprotocol/protocolVersion": "2025-03-26" },
      },
    });
    expect(errorOf(call)).toEqual({ code: -32002, message: "Server not initialized" });
  });

  test("a modern _meta with a non-string value is not modern either", async () => {
    const { handler } = makeHandler();
    const result = resultOf(
      await handler.handle({
        id: 1,
        method: "tools/list",
        params: { _meta: { "io.modelcontextprotocol/protocolVersion": 20260728 } },
      }),
    );
    expect(result).not.toHaveProperty("resultType");
  });

  test("list methods answer with empty or absent params in both eras", async () => {
    const legacyHandler = makeHandler().handler;
    const noParams = resultOf(await legacyHandler.handle({ id: 1, method: "tools/list" }));
    expect(JSON.parse(JSON.stringify(noParams.tools))).toHaveLength(1);

    const emptyParams = resultOf(
      await legacyHandler.handle({ id: 2, method: "prompts/list", params: {} }),
    );
    expect(emptyParams).toEqual({ prompts: [] });

    const modernHandler = makeHandler().handler;
    await modernHandler.handle({ id: 3, method: "server/discover" });
    const modernNoParams = resultOf(
      await modernHandler.handle({ id: 4, method: "resources/list" }),
    );
    expect(modernNoParams).toEqual({
      resultType: "complete",
      resources: [],
      ttlMs: 60_000,
      cacheScope: "private",
    });
  });

  test("notifications without an id get no response", async () => {
    const { handler, logs } = makeHandler();

    expect(await handler.handle({ method: "notifications/initialized" })).toBeUndefined();
    expect(logs).toContain("Server initialized");
    expect(await handler.handle({ method: "ping" })).toBeUndefined();
    expect(await handler.handle({ method: "notifications/cancelled" })).toBeUndefined();
    expect(await handler.handle({ method: "made/up" })).toBeUndefined();
  });

  test("0.10.4 T8: request methods without an id get no answer either", async () => {
    const { handler } = makeHandler();
    expect(await handler.handle({ method: "server/discover", params: {} })).toBeUndefined();
    expect(await handler.handle({ method: "initialize", params: {} })).toBeUndefined();
    expect(await handler.handle({ method: "tools/list", params: {} })).toBeUndefined();
  });

  test("0.10.4 T8: an id-less tools/call is refused — no execution, no answer", async () => {
    // Regression: an id-less tools/call ran fire-and-forget, bypassing the
    // concurrency cap and abortAll, and stdio printed a truthy id-less
    // response for it.
    const tool = new StubTool("whoami", { pid: 42 });
    const logs: string[] = [];
    const handler = createMcpHandler({ tools: [tool], log: (msg) => logs.push(msg) });
    await handler.handle({ id: 1, method: "server/discover", params: {} });

    const response = await handler.handle({
      method: "tools/call",
      params: { name: "whoami", arguments: {} },
    });
    expect(response).toBeUndefined();
    expect(tool.executions).toBe(0);
    expect(logs.some((line) => line.includes("refused id-less tools/call"))).toBe(true);

    // The refusal does not poison the handler: an id-bearing call still runs.
    const call = await handler.handle({
      id: 2,
      method: "tools/call",
      params: { name: "whoami", arguments: {} },
    });
    expect(resultOf(call).resultType).toBe("complete");
    expect(tool.executions).toBe(1);
  });
});

describe("ids and errors", () => {
  test("string and numeric ids are echoed back", async () => {
    const { handler } = makeHandler();
    const numeric = await handler.handle({ id: 7, method: "ping", params: {} });
    expect(numeric?.id).toBe(7);
    const textual = await handler.handle({ id: "abc-123", method: "ping", params: {} });
    expect(textual?.id).toBe("abc-123");
  });

  test("unknown method answers -32601", async () => {
    const { handler } = makeHandler();
    const response = await handler.handle({ id: 9, method: "resources/read", params: {} });
    expect(errorOf(response)).toEqual({ code: -32601, message: "Unknown method: resources/read" });
  });

  test("unknown tool answers -32000", async () => {
    const { handler } = makeHandler();
    await handler.handle({ id: 1, method: "server/discover", params: {} });
    const response = await handler.handle({
      id: 2,
      method: "tools/call",
      params: { name: "nope", arguments: {} },
    });
    expect(errorOf(response)).toEqual({ code: -32000, message: "Tool nope not found" });
  });
});

/** Tool whose executions stay pending until the test resolves them. */
class ControlledTool extends Tool {
  readonly name: string;
  readonly description = "controlled tool";
  readonly inputSchema = { type: "object", properties: {} };

  readonly calls: Array<{
    signal: AbortSignal | undefined;
    resolve: (value: unknown) => void;
  }> = [];

  constructor(name: string) {
    super({} as Api);
    this.name = name;
  }

  execute(_input: unknown, signal?: AbortSignal): Promise<unknown> {
    let resolve!: (value: unknown) => void;
    const promise = new Promise<unknown>((resolver) => {
      resolve = resolver;
    });
    this.calls.push({ signal, resolve });
    return promise;
  }

  /** Resolves the most recent pending execution. */
  resolveLatest(value: unknown): void {
    const latest = this.calls.at(-1);
    latest?.resolve(value);
  }
}

function makeHandlerWith(tools: Tool[]) {
  return createMcpHandler({ tools, log: () => {} });
}

describe("concurrent tools/call and cancellation", () => {
  test("a slow tools/call does not block ping, tools/list or a fast tools/call", async () => {
    const slow = new ControlledTool("slow");
    const fast = new ControlledTool("fast");
    const handler = makeHandlerWith([slow, fast]);
    await handler.handle({ id: 0, method: "server/discover", params: {} });

    const finished: number[] = [];
    const call1 = handler
      .handle({ id: 1, method: "tools/call", params: { name: "slow" } })
      .then((response) => {
        finished.push(1);
        return response;
      });
    const call2 = handler
      .handle({ id: 2, method: "tools/call", params: { name: "fast" } })
      .then((response) => {
        finished.push(2);
        return response;
      });

    // Everything else is answered while the slow tool is still running.
    const ping = await handler.handle({ id: 3, method: "ping", params: {} });
    expect(resultOf(ping)).toEqual({ resultType: "complete" });
    const list = await handler.handle({ id: 4, method: "tools/list", params: {} });
    expect(JSON.parse(JSON.stringify(resultOf(list).tools))).toHaveLength(2);

    fast.resolveLatest({ quick: true });
    expect(resultOf(await call2)).toEqual({
      resultType: "complete",
      content: [{ type: "text", text: JSON.stringify({ quick: true }, null, 2) }],
    });

    expect(slow.calls).toHaveLength(1);
    // Answer #2 landed before answer #1.
    expect(finished).toEqual([2]);

    slow.resolveLatest({ late: true });
    expect(resultOf(await call1)).toEqual({
      resultType: "complete",
      content: [{ type: "text", text: JSON.stringify({ late: true }, null, 2) }],
    });
    expect(finished).toEqual([2, 1]);

    // Finishing freed the slot: the same id can be reused.
    const reuse = handler.handle({ id: 1, method: "tools/call", params: { name: "fast" } });
    fast.resolveLatest({ reused: true });
    expect((await reuse)?.id).toBe(1);
  });

  test("notifications/cancelled aborts the in-flight tool and suppresses its answer", async () => {
    const tool = new ControlledTool("controlled");
    const handler = makeHandlerWith([tool]);
    await handler.handle({ id: 0, method: "server/discover", params: {} });

    const call = handler.handle({ id: 1, method: "tools/call", params: { name: "controlled" } });
    const signal = tool.calls[0]?.signal;
    expect(signal).toBeDefined();
    expect(signal?.aborted).toBe(false);

    const cancelled = await handler.handle({
      method: "notifications/cancelled",
      params: { requestId: 1, reason: "user asked to stop" },
    });
    expect(cancelled).toBeUndefined();
    expect(signal?.aborted).toBe(true);
    expect(signal?.reason).toBe("user asked to stop");

    // The tool eventually settles, but a cancelled request sends no result.
    tool.calls[0]?.resolve({ late: true });
    expect(await call).toBeUndefined();

    // The settled (cancelled) call's finally freed the slot: id 1 is reusable.
    const again = handler.handle({ id: 1, method: "tools/call", params: { name: "controlled" } });
    tool.resolveLatest({ fresh: true });
    expect(resultOf(await again)).toEqual({
      resultType: "complete",
      content: [{ type: "text", text: JSON.stringify({ fresh: true }, null, 2) }],
    });
  });

  test("cancelling a running call keeps its in-flight entry until the tool settles", async () => {
    const tool = new ControlledTool("controlled");
    const handler = makeHandlerWith([tool]);
    await handler.handle({ id: 0, method: "server/discover", params: {} });

    const running: Promise<McpResponse | undefined>[] = [];
    for (let id = 1; id <= MAX_CONCURRENT_TOOL_CALLS; id += 1) {
      running.push(handler.handle({ id, method: "tools/call", params: { name: "controlled" } }));
    }
    expect(tool.calls).toHaveLength(MAX_CONCURRENT_TOOL_CALLS);

    // Cancel the first call: the tool sees the abort…
    await handler.handle({ method: "notifications/cancelled", params: { requestId: 1 } });
    expect(tool.calls[0]?.signal?.aborted).toBe(true);

    // …but the entry stays until the execution settles, so the id is not free
    // for reuse…
    const duplicate = await handler.handle({
      id: 1,
      method: "tools/call",
      params: { name: "controlled" },
    });
    expect(errorOf(duplicate)).toEqual({ code: -32600, message: "Duplicate request id" });

    // …and the cap is not bypassed: a fresh call queues instead of starting.
    const fresh = handler.handle({
      id: 100,
      method: "tools/call",
      params: { name: "controlled" },
    });
    expect(tool.calls).toHaveLength(MAX_CONCURRENT_TOOL_CALLS);

    // The cancelled tool settles: the slot frees for the queued call, and only
    // then can the cancelled id be reused.
    tool.calls[0]?.resolve({ late: true });
    expect(await running[0]).toBeUndefined();
    expect(tool.calls).toHaveLength(MAX_CONCURRENT_TOOL_CALLS + 1);

    tool.calls[MAX_CONCURRENT_TOOL_CALLS]?.resolve({ fresh: true });
    expect(resultOf(await fresh)).toEqual({
      resultType: "complete",
      content: [{ type: "text", text: JSON.stringify({ fresh: true }, null, 2) }],
    });

    const reuse = handler.handle({ id: 1, method: "tools/call", params: { name: "controlled" } });
    tool.resolveLatest({ again: true });
    expect((await reuse)?.id).toBe(1);
  });

  test("cancelling an unknown requestId is a safe no-op", async () => {
    const { handler } = makeHandler();
    await handler.handle({ id: 1, method: "server/discover", params: {} });

    expect(
      await handler.handle({ method: "notifications/cancelled", params: { requestId: 99 } }),
    ).toBeUndefined();

    // A request-shaped cancelled notification still answers, as before.
    const answered = await handler.handle({
      id: 2,
      method: "notifications/cancelled",
      params: { requestId: 99, reason: "ghost" },
    });
    expect(resultOf(answered)).toEqual({ resultType: "complete" });

    // Subsequent calls are unaffected.
    const call = await handler.handle({
      id: 3,
      method: "tools/call",
      params: { name: "whoami", arguments: {} },
    });
    expect(resultOf(call)).toEqual({
      resultType: "complete",
      content: [{ type: "text", text: JSON.stringify({ pid: 42 }, null, 2) }],
    });
  });

  test("abortAll aborts every active call, suppresses their answers and clears the map", async () => {
    const tool = new ControlledTool("controlled");
    const handler = makeHandlerWith([tool]);
    await handler.handle({ id: 0, method: "server/discover", params: {} });

    const call1 = handler.handle({ id: 1, method: "tools/call", params: { name: "controlled" } });
    const call2 = handler.handle({ id: 2, method: "tools/call", params: { name: "controlled" } });
    expect(tool.calls).toHaveLength(2);
    expect(tool.calls[0]?.signal?.aborted).toBe(false);

    handler.abortAll("stdin_closed");
    expect(tool.calls.every((entry) => entry.signal?.aborted)).toBe(true);
    expect(tool.calls[0]?.signal?.reason).toBe("stdin_closed");

    tool.calls.forEach((entry) => {
      entry.resolve({ late: true });
    });
    expect(await call1).toBeUndefined();
    expect(await call2).toBeUndefined();

    // inFlight is empty: both ids are reusable.
    const reuse = handler.handle({ id: 1, method: "tools/call", params: { name: "controlled" } });
    tool.resolveLatest({ fresh: true });
    expect((await reuse)?.id).toBe(1);
  });

  test("a duplicate in-flight request id answers -32600", async () => {
    const tool = new ControlledTool("controlled");
    const handler = makeHandlerWith([tool]);
    await handler.handle({ id: 0, method: "server/discover", params: {} });

    const first = handler.handle({ id: 1, method: "tools/call", params: { name: "controlled" } });
    const duplicate = await handler.handle({
      id: 1,
      method: "tools/call",
      params: { name: "controlled" },
    });
    expect(errorOf(duplicate)).toEqual({ code: -32600, message: "Duplicate request id" });

    tool.resolveLatest({ done: true });
    expect((await first)?.id).toBe(1);
  });

  test("cap+1 parallel calls: the extra one queues and every call is answered", async () => {
    const tool = new ControlledTool("controlled");
    const handler = makeHandlerWith([tool]);
    await handler.handle({ id: 0, method: "server/discover", params: {} });

    const total = MAX_CONCURRENT_TOOL_CALLS + 1;
    const answers = new Map<number, McpResponse | undefined>();
    const calls: Array<Promise<void>> = [];
    for (let id = 1; id <= total; id += 1) {
      calls.push(
        handler
          .handle({ id, method: "tools/call", params: { name: "controlled" } })
          .then((response) => {
            answers.set(id, response);
          }),
      );
    }

    // Only the cap's worth of executions started; the extra call waits in the
    // queue instead of being rejected with -32000.
    expect(tool.calls).toHaveLength(MAX_CONCURRENT_TOOL_CALLS);
    expect(answers.size).toBe(0);

    // Settling the running calls frees their slots: the queued call runs.
    for (const entry of tool.calls) entry.resolve({ late: true });
    await Promise.all(calls.slice(0, MAX_CONCURRENT_TOOL_CALLS));
    expect(tool.calls).toHaveLength(total);

    tool.calls[total - 1]?.resolve({ fresh: true });
    await Promise.all(calls);

    // Every call got an answer, and none was a rejection.
    expect(answers.size).toBe(total);
    for (let id = 1; id <= total; id += 1) {
      expect(resultOf(answers.get(id))).toHaveProperty("content");
    }
  });

  test("a queue beyond MAX_QUEUED_TOOL_CALLS answers a retryable error", async () => {
    const tool = new ControlledTool("controlled");
    const handler = makeHandlerWith([tool]);
    await handler.handle({ id: 0, method: "server/discover", params: {} });

    for (let id = 1; id <= MAX_CONCURRENT_TOOL_CALLS + MAX_QUEUED_TOOL_CALLS; id += 1) {
      void handler.handle({ id, method: "tools/call", params: { name: "controlled" } });
    }
    expect(tool.calls).toHaveLength(MAX_CONCURRENT_TOOL_CALLS);

    const overflow = await handler.handle({
      id: 999_999,
      method: "tools/call",
      params: { name: "controlled" },
    });
    expect(errorOf(overflow).code).toBe(-32000);
    expect(errorOf(overflow).message).toMatch(/retry/i);
  });

  test("a cancelled queued call leaves no trace and frees its queue slot", async () => {
    const tool = new ControlledTool("controlled");
    const handler = makeHandlerWith([tool]);
    await handler.handle({ id: 0, method: "server/discover", params: {} });

    for (let id = 1; id <= MAX_CONCURRENT_TOOL_CALLS; id += 1) {
      void handler.handle({ id, method: "tools/call", params: { name: "controlled" } });
    }
    // Queued, not running: no execution started for it.
    const queued = handler.handle({
      id: 500,
      method: "tools/call",
      params: { name: "controlled" },
    });
    let settled = false;
    void queued.then(() => {
      settled = true;
    });
    await Bun.sleep(0);
    expect(settled).toBe(false);
    expect(tool.calls).toHaveLength(MAX_CONCURRENT_TOOL_CALLS);

    // Cancelling drops the queue entry: a cancelled request sends no result.
    await handler.handle({ method: "notifications/cancelled", params: { requestId: 500 } });
    expect(await queued).toBeUndefined();
    expect(tool.calls).toHaveLength(MAX_CONCURRENT_TOOL_CALLS);

    // The freed queue slot takes the next arrival: resolving a running call
    // starts the queued one, and its answer rides the same path.
    const next = handler.handle({ id: 501, method: "tools/call", params: { name: "controlled" } });
    expect(tool.calls).toHaveLength(MAX_CONCURRENT_TOOL_CALLS);
    tool.calls[0]?.resolve({ late: true });
    await Bun.sleep(0);
    expect(tool.calls).toHaveLength(MAX_CONCURRENT_TOOL_CALLS + 1);
    tool.resolveLatest({ fresh: true });
    expect((await next)?.id).toBe(501);
  });
});

/**
 * A self-update execs the new binary into the same pid and the same pipes
 * (`docs/design/self-update.md`). The client's `initialize` happened in the old
 * image, so unless the handler state crosses the exec, the very next legacy
 * `tools/call` would be answered `-32002 Server not initialized`.
 */
describe("conversation state across an activation", () => {
  test("a legacy client is initialized after initialize + notifications/initialized", async () => {
    const { handler } = makeHandler();
    await handler.handle({ id: 1, method: "initialize", params: {} });
    await handler.handle({ method: "notifications/initialized" });

    expect(handler.state()).toEqual({ era: "legacy", legacyInitialized: true });

    const carried = decodeMcpState(encodeMcpState(handler.state()));
    expect(carried).toEqual({ era: "legacy", legacyInitialized: true });
  });

  test("a handler started from the inherited state serves tools/call without initialize", async () => {
    const inherited = decodeMcpState(encodeMcpState({ era: "legacy", legacyInitialized: true }));
    const { handler } = makeHandler({ initialState: inherited });

    const response = await handler.handle({
      id: 7,
      method: "tools/call",
      params: { name: "whoami", arguments: {} },
    });

    // The old image answered `initialize` once; the new one must not ask again.
    expect(resultOf(response)).toEqual({
      content: [{ type: "text", text: JSON.stringify({ pid: 42 }, null, 2) }],
    });
  });

  test("without the inherited state the same call is refused, as before", async () => {
    const { handler } = makeHandler();
    const response = await handler.handle({
      id: 7,
      method: "tools/call",
      params: { name: "whoami", arguments: {} },
    });
    expect(errorOf(response)).toEqual({ code: -32002, message: "Server not initialized" });
  });

  test("a modern conversation keeps its era across the exec", async () => {
    const inherited = decodeMcpState(encodeMcpState({ era: "modern", legacyInitialized: false }));
    const { handler } = makeHandler({ initialState: inherited });
    const response = await handler.handle({
      id: 1,
      method: "tools/call",
      params: {
        name: "whoami",
        arguments: {},
        _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28" },
      },
    });
    expect(resultOf(response)).toMatchObject({ resultType: "complete" });
  });

  test("a partial inherited state keeps the fields that are present", () => {
    expect(decodeMcpState('{"era":"legacy"}')).toEqual({ era: "legacy" });
    expect(decodeMcpState('{"initialized":true}')).toEqual({ legacyInitialized: true });
    expect(decodeMcpState("{}")).toEqual({});
  });

  test("a malformed inherited state is ignored, not fatal", () => {
    expect(decodeMcpState(undefined)).toBeUndefined();
    expect(decodeMcpState("")).toBeUndefined();
    expect(decodeMcpState("{")).toBeUndefined();
    expect(decodeMcpState("[]")).toBeUndefined();
    expect(decodeMcpState('{"era":"ancient","initialized":true}')).toBeUndefined();
    expect(decodeMcpState('{"era":"legacy","initialized":"yes"}')).toBeUndefined();
  });
});

describe("error-path robustness (the stdio process must never die on a tool failure)", () => {
  class ThrowingTool extends Tool {
    readonly name = "thrower";
    readonly description = "throwing tool";
    readonly inputSchema = { type: "object", properties: {} };

    constructor(private readonly thrown: unknown) {
      super({} as Api);
    }

    async execute(_input: unknown): Promise<unknown> {
      throw this.thrown;
    }
  }

  /** The text block of a tools/call result, with the isError flag asserted. */
  function toolErrorText(response: McpResponse | undefined): string {
    const result = resultOf(response);
    expect(result.isError).toBe(true);
    const content = result.content as { type: string; text: string }[];
    expect(content).toHaveLength(1);
    expect(content[0]?.type).toBe("text");
    return content[0]?.text ?? "";
  }

  test("a tool throwing a plain string answers an isError result with that message", async () => {
    const handler = makeHandlerWith([new ThrowingTool("string failure")]);
    await handler.handle({ id: 0, method: "server/discover", params: {} });
    const response = await handler.handle({
      id: 1,
      method: "tools/call",
      params: { name: "thrower", arguments: {} },
    });
    expect(response?.id).toBe(1);
    expect(toolErrorText(response)).toBe("string failure");
    // Modern answers carry resultType like every other successful result.
    expect(resultOf(response).resultType).toBe("complete");
  });

  test("a legacy tool failure answers an isError result without resultType", async () => {
    const handler = makeHandlerWith([new ThrowingTool("string failure")]);
    await handler.handle({ id: 0, method: "initialize", params: {} });
    await handler.handle({ method: "notifications/initialized" });
    const response = await handler.handle({
      id: 1,
      method: "tools/call",
      params: { name: "thrower", arguments: {} },
    });
    expect(toolErrorText(response)).toBe("string failure");
    expect(resultOf(response)).not.toHaveProperty("resultType");
  });

  test("a tool throwing a null-prototype object still answers exactly once", async () => {
    // String(value) throws for null-prototype objects — the error-formatting
    // path itself must not become a second crash that kills the process.
    const hostile = Object.create(null) as Record<string, unknown>;
    const handler = makeHandlerWith([new ThrowingTool(hostile)]);
    await handler.handle({ id: 0, method: "server/discover", params: {} });
    const response = await handler.handle({
      id: 7,
      method: "tools/call",
      params: { name: "thrower", arguments: {} },
    });
    expect(typeof toolErrorText(response)).toBe("string");
    expect(response?.id).toBe(7);
  });

  test("a tool whose result cannot be serialized answers an isError result", async () => {
    // JSON.stringify throws on a circular result — inside runToolCall's try,
    // so it must surface as a tool-error result, not an unhandled rejection.
    class CircularTool extends Tool {
      readonly name = "circular";
      readonly description = "circular tool";
      readonly inputSchema = { type: "object", properties: {} };

      constructor() {
        super({} as Api);
      }

      async execute(): Promise<unknown> {
        const value: Record<string, unknown> = {};
        value.self = value;
        return value;
      }
    }
    const handler = makeHandlerWith([new CircularTool()]);
    await handler.handle({ id: 0, method: "server/discover", params: {} });
    const response = await handler.handle({
      id: 3,
      method: "tools/call",
      params: { name: "circular", arguments: {} },
    });
    expect(resultOf(response).isError).toBe(true);
    expect(typeof toolErrorText(response)).toBe("string");
  });

  test("a tool that throws after its request was cancelled sends no response", async () => {
    class AbortThrowingTool extends Tool {
      readonly name = "abort-thrower";
      readonly description = "abort-throwing tool";
      readonly inputSchema = { type: "object", properties: {} };

      constructor() {
        super({} as Api);
      }

      execute(_input: unknown, signal?: AbortSignal): Promise<unknown> {
        return new Promise<unknown>((_resolve, reject) => {
          signal?.addEventListener("abort", () => reject(new Error("aborted")));
        });
      }
    }
    const handler = makeHandlerWith([new AbortThrowingTool()]);
    await handler.handle({ id: 0, method: "server/discover", params: {} });

    const call = handler.handle({
      id: 1,
      method: "tools/call",
      params: { name: "abort-thrower", arguments: {} },
    });
    await handler.handle({ method: "notifications/cancelled", params: { requestId: 1 } });
    // A cancelled request sends no result — not even a tool-error one.
    expect(await call).toBeUndefined();
  });
});

describe("0.9.3 native content block sanitization ($mcpContent)", () => {
  async function callTool(result: unknown, modern = false) {
    const handler = createMcpHandler({
      tools: [new StubTool("shot", result)],
      log: () => {},
    });
    if (modern) {
      await handler.handle({ id: 1, method: "server/discover", params: {} });
    } else {
      await handler.handle({ id: 1, method: "initialize", params: {} });
      await handler.handle({ method: "notifications/initialized" });
    }
    const call = await handler.handle({
      id: 2,
      method: "tools/call",
      params: { name: "shot", arguments: {} },
    });
    return resultOf(call).content as {
      type: string;
      text?: string;
      data?: string;
      mimeType?: string;
    }[];
  }

  test("keeps well-formed text and image blocks, stripping extra keys", async () => {
    const content = await callTool({
      $mcpContent: [
        { type: "text", text: "{}", extra: "dropped" },
        { type: "image", data: "aGVsbG8=", mimeType: "image/jpeg", rogue: true },
      ],
    });
    expect(content).toEqual([
      { type: "text", text: "{}" },
      { type: "image", data: "aGVsbG8=", mimeType: "image/jpeg" },
    ]);
  });

  test("drops malformed blocks and never serializes raw base64 into a text block", async () => {
    const content = await callTool({
      $mcpContent: [
        { type: "image", data: 42 },
        { type: "video", data: "aGVsbG8=" },
        "not-a-block",
      ],
    });
    // No well-formed block survives: a fixed safe text answers instead of
    // JSON-serializing the raw result (which would leak the base64).
    expect(content).toEqual([
      { type: "text", text: "muzzle: tool returned no valid content blocks" },
    ]);
    expect(JSON.stringify(content)).not.toContain("aGVsbG8=");
  });

  test("mixed [text, image] content works on the modern 2026-07-28 revision too", async () => {
    const content = await callTool(
      {
        $mcpContent: [
          { type: "text", text: '{"screenshotAttached":true}' },
          { type: "image", data: "aGVsbG8=", mimeType: "image/jpeg" },
        ],
      },
      true,
    );
    expect(content).toEqual([
      { type: "text", text: '{"screenshotAttached":true}' },
      { type: "image", data: "aGVsbG8=", mimeType: "image/jpeg" },
    ]);
  });
});
