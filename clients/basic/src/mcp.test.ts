import { describe, expect, test } from "bun:test";
import type { Api } from "./api";
import { createMcpHandler, type JsonRpcRequest, type McpResponse } from "./mcp";
import { Tool } from "./tools";

class StubTool extends Tool {
  readonly name: string;
  readonly description = "stub tool";
  readonly inputSchema = { type: "object", properties: {} };

  constructor(
    name: string,
    private readonly result: unknown,
  ) {
    super({} as Api);
    this.name = name;
  }

  async execute(_input: unknown): Promise<unknown> {
    return this.result;
  }
}

function makeHandler() {
  const logs: string[] = [];
  const handler = createMcpHandler({
    tools: [new StubTool("whoami", { pid: 42 })],
    log: (msg) => logs.push(msg),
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
        "io.modelcontextprotocol/serverInfo": { name: "muzzle", version: "1.0.0" },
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

describe("initialize (legacy, 2024-11-05)", () => {
  test("answers with the legacy handshake and no resultType", async () => {
    const { handler } = makeHandler();
    const response = await handler.handle({ id: 1, method: "initialize", params: {} });

    expect(resultOf(response)).toEqual({
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: "muzzle", version: "1.0.0" },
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
