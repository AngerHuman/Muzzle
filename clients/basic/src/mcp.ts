import type { Tool } from "./tools";

/** JSON-RPC 2.0 request id: number or string. */
export type JsonRpcId = number | string;

export const PROTOCOL_VERSION_LEGACY = "2024-11-05";
export const PROTOCOL_VERSION_MODERN = "2026-07-28";

const MODERN_PROTOCOL_VERSION_META = "io.modelcontextprotocol/protocolVersion";
const MODERN_SERVER_INFO_META = "io.modelcontextprotocol/serverInfo";

// Revision 2026-07-28 list results are cacheable (SEP-2549) and carry required,
// default-less `ttlMs`/`cacheScope`. The tool list is static for the lifetime of
// the process, so the TTL is conservative and the scope matches the default
// `server/discover` falls back to.
const MODERN_LIST_TTL_MS = 60_000;
const MODERN_LIST_CACHE_SCOPE = "private";

// Upper bound on simultaneously running tools/call requests; guards the
// in-flight map against unbounded growth when a client floods the pipe.
export const MAX_CONCURRENT_TOOL_CALLS = 32;

export interface JsonRpcRequest {
  id?: JsonRpcId;
  method: string;
  params?: {
    name?: string;
    arguments?: Record<string, unknown>;
    _meta?: Record<string, unknown>;
  } & Record<string, unknown>;
}

export type McpResponse =
  | { id: JsonRpcId | undefined; result: Record<string, unknown> }
  | { id: JsonRpcId | undefined; error: { code: number; message: string } };

export interface McpHandler {
  handle(request: JsonRpcRequest): Promise<McpResponse | undefined>;
  /**
   * Aborts every in-flight `tools/call` (via its `AbortController`) and
   * clears the in-flight map, so the same request ids can be reused.
   */
  abortAll(reason?: string): void;
}

interface HandlerState {
  era: "unknown" | "legacy" | "modern";
  legacyInitialized: boolean;
}

/**
 * Dispatches MCP JSON-RPC requests for both protocol revisions:
 *
 * - `2026-07-28` (modern, stateless): `server/discover` replaces the
 *   `initialize` + `notifications/initialized` handshake, and every successful
 *   result carries `resultType: "complete"`. A request whose
 *   `params._meta["io.modelcontextprotocol/protocolVersion"]` is `"2026-07-28"`
 *   is treated as modern even before `server/discover` arrives.
 * - `2024-11-05` (legacy): the previous behavior, byte-for-byte — `tools/call`
 *   answers `-32002 Server not initialized` until `notifications/initialized`,
 *   and results carry no `resultType`.
 */
export function createMcpHandler(deps: { tools: Tool[]; log: (msg: string) => void }): McpHandler {
  const state: HandlerState = { era: "unknown", legacyInitialized: false };

  // In-flight `tools/call` requests by id, so `notifications/cancelled` and
  // `abortAll` can reach the running tool's AbortSignal.
  const inFlight = new Map<JsonRpcId, AbortController>();

  function isModern(params: JsonRpcRequest["params"]): boolean {
    if (state.era === "modern") return true;
    const meta = params?._meta;
    return (
      typeof meta === "object" &&
      meta !== null &&
      meta[MODERN_PROTOCOL_VERSION_META] === PROTOCOL_VERSION_MODERN
    );
  }

  // Revision 2026-07-28 servers MUST stamp every successful result with
  // resultType; legacy responses are returned unchanged for compatibility.
  function formatResult(result: Record<string, unknown>, modern: boolean) {
    return modern ? { resultType: "complete", ...result } : result;
  }

  // `ttlMs` and `cacheScope` are mandatory on modern list results (no schema
  // defaults), so they are stamped here rather than at each call site.
  function formatListResult(result: Record<string, unknown>, modern: boolean) {
    if (!modern) return result;
    return formatResult(
      { ...result, ttlMs: MODERN_LIST_TTL_MS, cacheScope: MODERN_LIST_CACHE_SCOPE },
      true,
    );
  }

  async function handle(request: JsonRpcRequest): Promise<McpResponse | undefined> {
    const { id, method, params } = request;
    const modern = isModern(params);

    switch (method) {
      case "server/discover":
        state.era = "modern";
        return {
          id,
          result: formatResult(
            {
              supportedVersions: [PROTOCOL_VERSION_MODERN],
              capabilities: { tools: {} },
              _meta: {
                [MODERN_SERVER_INFO_META]: { name: "muzzle", version: "1.0.0" },
              },
            },
            true,
          ),
        };

      case "initialize":
        state.era = "legacy";
        return {
          id,
          result: {
            protocolVersion: PROTOCOL_VERSION_LEGACY,
            capabilities: { tools: {} },
            serverInfo: { name: "muzzle", version: "1.0.0" },
          },
        };

      case "notifications/initialized":
        state.legacyInitialized = true;
        deps.log("Server initialized");
        return undefined;

      case "tools/list":
        return { id, result: formatListResult({ tools: deps.tools }, modern) };

      case "tools/call": {
        // Legacy clients must finish the initialize handshake first; the
        // stateless modern revision calls tools right after server/discover.
        if (!modern && !state.legacyInitialized) {
          return { id, error: { code: -32002, message: "Server not initialized" } };
        }

        const name = params?.name;
        const args = params?.arguments || {};

        const tool = deps.tools.find((t) => t.name === name);

        if (inFlight.size >= MAX_CONCURRENT_TOOL_CALLS) {
          return { id, error: { code: -32000, message: "Too many concurrent tool calls" } };
        }

        // Only id-bearing requests occupy a slot: they can be cancelled while
        // running. Notifications run fire-and-forget, as before.
        let controller: AbortController | undefined;
        if (id !== undefined) {
          if (inFlight.has(id)) {
            return { id, error: { code: -32600, message: "Duplicate request id" } };
          }
          controller = new AbortController();
          inFlight.set(id, controller);
        }

        try {
          if (!tool) throw new Error(`Tool ${name} not found`);
          const result = await tool.execute(args, controller?.signal);
          const text = typeof result === "string" ? result : JSON.stringify(result, null, 2);
          // Per the MCP spec a cancelled request must not send a result.
          if (controller?.signal.aborted) return undefined;
          return { id, result: formatResult({ content: [{ type: "text", text }] }, modern) };
        } catch (error) {
          if (controller?.signal.aborted) return undefined;
          // Every id-bearing request gets an answer: a thrown string must not
          // escape as an unhandled rejection and leave the client waiting.
          const message = error instanceof Error ? error.message : String(error);
          return { id, error: { code: -32000, message } };
        } finally {
          // `notifications/cancelled` may already have removed the entry; only
          // delete when the map still holds our own controller.
          if (id !== undefined && inFlight.get(id) === controller) {
            inFlight.delete(id);
          }
        }
      }

      case "ping":
        if (id !== undefined) return { id, result: formatResult({}, modern) };
        return undefined;

      case "resources/list":
        if (id !== undefined) return { id, result: formatListResult({ resources: [] }, modern) };
        return undefined;

      case "prompts/list":
        if (id !== undefined) return { id, result: formatListResult({ prompts: [] }, modern) };
        return undefined;

      case "notifications/cancelled": {
        const requestId = params?.requestId;
        if (typeof requestId === "string" || typeof requestId === "number") {
          const controller = inFlight.get(requestId);
          if (controller) {
            controller.abort(params?.reason);
            inFlight.delete(requestId);
          }
        }
        // Requests keep answering for compatibility; plain notifications do not.
        if (id !== undefined) return { id, result: formatResult({}, modern) };
        return undefined;
      }

      default:
        if (id !== undefined) {
          return { id, error: { code: -32601, message: `Unknown method: ${method}` } };
        }
        return undefined;
    }
  }

  function abortAll(reason?: string): void {
    for (const controller of inFlight.values()) {
      controller.abort(reason);
    }
    inFlight.clear();
  }

  return { handle, abortAll };
}
