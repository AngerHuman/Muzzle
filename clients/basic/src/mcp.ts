import { IsBoolean, IsIn, IsOptional, Validator } from "@muzzle/validator";
import { messageOf } from "./egress/utils";
import type { Tool } from "./tools";
import { BUILD_VERSION } from "./version";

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

// Upper bound on simultaneously running tools/call requests. A client that
// floods past the cap gets a queue slot and waits, not a -32000 rejection.
export const MAX_CONCURRENT_TOOL_CALLS = 32;

// Upper bound on tools/call requests waiting for a free slot. The queue exists
// so a fan-out near the cap waits; beyond it the handler answers a retryable
// -32000 instead of pinning unbounded request payloads in memory.
export const MAX_QUEUED_TOOL_CALLS = 256;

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
   * Aborts every in-flight `tools/call` (via its `AbortController`), drops
   * every queued one, and clears the in-flight map, so the same request ids
   * can be reused.
   */
  abortAll(reason?: string): void;
  /**
   * The era and initialize flag of this conversation. A self-update execs a new
   * binary into the same pid and the same stdin/stdout, so the new image has to
   * learn that the client already finished `initialize` — otherwise the next
   * legacy `tools/call` would be answered `-32002 Server not initialized`.
   */
  state(): McpHandlerState;
}

/** The slice of handler state that survives an exec (see {@link encodeMcpState}). */
export interface McpHandlerState {
  era: "unknown" | "legacy" | "modern";
  legacyInitialized: boolean;
}

/** Env var carrying {@link McpHandlerState} across an activation. */
export const MCP_STATE_ENV = "MUZZLE_MCP_STATE";

/**
 * One JSON object: `{ era, initialized }`. Validated on the way back in, because
 * the variable is inherited from whatever image exec'd this one — a malformed
 * value must fall back to a fresh conversation, never crash the server.
 */
class McpStateDto extends Validator {
  @IsIn(["unknown", "legacy", "modern"])
  @IsOptional()
  era?: "unknown" | "legacy" | "modern";

  @IsBoolean()
  @IsOptional()
  initialized?: boolean;
}

export function encodeMcpState(state: McpHandlerState): string {
  return JSON.stringify({
    era: state.era,
    initialized: state.legacyInitialized,
  });
}

/** The inherited state, or `undefined` when the variable is absent or unusable. */
export function decodeMcpState(raw: string | undefined): Partial<McpHandlerState> | undefined {
  if (raw === undefined || raw.trim() === "") return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return undefined;
  const value = parsed as Record<string, unknown>;
  const result = McpStateDto.validate({
    era: value.era,
    initialized: value.initialized,
  });
  if (!result.ok) return undefined;
  const state: Partial<McpHandlerState> = {};
  if (result.value.era !== undefined) state.era = result.value.era;
  if (result.value.initialized !== undefined) state.legacyInitialized = result.value.initialized;
  return state;
}

/** A `tools/call` waiting for a free slot; resolved exactly once. */
interface QueuedToolCall {
  id: JsonRpcId;
  tool: Tool;
  args: Record<string, unknown>;
  modern: boolean;
  resolve: (response: McpResponse | undefined) => void;
}

/**
 * An MCP content block as returned in tools/call results. Tools that need
 * native content (e.g. image blocks for screenshots) return
 * `{ $mcpContent: McpContentBlock[] }` from execute(); everything else is
 * serialized as JSON text.
 */
export interface McpContentBlock {
  type: "text" | "image";
  text?: string;
  data?: string;
  mimeType?: string;
}

/** The well-known key a tool result uses to carry native MCP content blocks. */
export const MCP_CONTENT_KEY = "$mcpContent";

/**
 * Sanitize one native content block: rebuild it with ONLY the permitted
 * keys for its type — a text block keeps { type, text }, an image block
 * keeps { type, data, mimeType }. Anything else (extra keys, wrong types)
 * is dropped. The image `data` (base64) is passed through to the wire but
 * NEVER logged. Returns null for a block that is not a well-formed
 * text/image block.
 */
function sanitizeContentBlock(block: unknown): McpContentBlock | null {
  if (typeof block !== "object" || block === null || Array.isArray(block)) return null;
  const record = block as Record<string, unknown>;
  if (record.type === "text" && typeof record.text === "string") {
    return { type: "text", text: record.text };
  }
  if (
    record.type === "image" &&
    typeof record.data === "string" &&
    typeof record.mimeType === "string"
  ) {
    return { type: "image", data: record.data, mimeType: record.mimeType };
  }
  return null;
}

/**
 * Resolves a tool's return value into MCP content blocks. A result object
 * with a `$mcpContent` array is used directly (native content, sanitized to
 * the permitted block shapes); anything else is JSON-serialized as a single
 * text block — the historical behavior.
 */
function resolveContent(result: unknown): McpContentBlock[] {
  if (
    typeof result === "object" &&
    result !== null &&
    !Array.isArray(result) &&
    MCP_CONTENT_KEY in result
  ) {
    const blocks = (result as Record<string, unknown>)[MCP_CONTENT_KEY];
    if (Array.isArray(blocks)) {
      const sanitized = blocks
        .map(sanitizeContentBlock)
        .filter((block): block is McpContentBlock => block !== null);
      if (sanitized.length > 0) return sanitized;
      // A $mcpContent array with no well-formed block: answer a fixed safe
      // text instead of serializing the raw result (which could carry
      // base64 image data into a text block).
      return [{ type: "text", text: "muzzle: tool returned no valid content blocks" }];
    }
  }
  const text = typeof result === "string" ? result : JSON.stringify(result, null, 2);
  return [{ type: "text", text }];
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
export function createMcpHandler(deps: {
  tools: Tool[];
  log: (msg: string) => void;
  /** Product version for `serverInfo`; the build-embedded one by default. */
  version?: string;
  /**
   * Conversation state inherited from the image this process was exec'd from
   * (a self-update). Absent on a normal start: an unknown era, not initialized.
   */
  initialState?: Partial<McpHandlerState>;
}): McpHandler {
  const state: McpHandlerState = {
    era: deps.initialState?.era ?? "unknown",
    legacyInitialized: deps.initialState?.legacyInitialized ?? false,
  };
  const version = deps.version ?? BUILD_VERSION;

  // In-flight `tools/call` requests by id, so `notifications/cancelled` and
  // `abortAll` can reach the running tool's AbortSignal. An entry lives until
  // the execution settles, whatever the answer: cancelling aborts the tool
  // but frees the slot (and the id) only when the run actually ends.
  const inFlight = new Map<JsonRpcId, AbortController>();

  // `tools/call` requests waiting for a free slot, in arrival order. Every
  // entry resolves exactly once — on dequeue, on `notifications/cancelled` or
  // on `abortAll` — so the queue cannot leak.
  const queuedCalls: QueuedToolCall[] = [];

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

  /** Runs one tool execution and shapes its answer: result, tool-error result, or none. */
  async function runToolCall(params: {
    id: JsonRpcId | undefined;
    tool: Tool;
    args: Record<string, unknown>;
    controller: AbortController | undefined;
    modern: boolean;
  }): Promise<McpResponse | undefined> {
    const { id, tool, args, controller, modern } = params;
    try {
      const result = await tool.execute(args, controller?.signal);
      // Per the MCP spec a cancelled request must not send a result.
      if (controller?.signal.aborted) return undefined;

      // Tools can return native MCP content blocks (e.g. image content for
      // screenshots) by returning { $mcpContent: [...] }. Everything else is
      // serialized as JSON text, exactly as before.
      const content = resolveContent(result);
      return { id, result: formatResult({ content }, modern) };
    } catch (error) {
      if (controller?.signal.aborted) return undefined;
      // A tool execution failure (the tool threw, or its result could not be
      // serialized) is an application-level failure, not a protocol error:
      // per the MCP spec it answers a standard tools/call result with
      // isError: true, never a JSON-RPC error. JSON-RPC errors stay reserved
      // for protocol-level failures (unknown tool, not initialized, duplicate
      // id, queue overflow, unknown method). Every id-bearing request gets an
      // answer: a thrown string must not escape as an unhandled rejection and
      // leave the client waiting. messageOf never throws itself — the
      // error-formatting path must not become a second crash (a null-prototype
      // thrown value would).
      const content: McpContentBlock[] = [{ type: "text", text: messageOf(error) }];
      return { id, result: formatResult({ content, isError: true }, modern) };
    }
  }

  /**
   * Runs one admitted `tools/call` in its slot. The in-flight entry lives
   * until the execution settles — whatever the answer — so the cap cannot be
   * bypassed and the id cannot be reused mid-flight; the freed slot then goes
   * to the next queued request.
   */
  function runSlot(
    id: JsonRpcId,
    tool: Tool,
    args: Record<string, unknown>,
    modern: boolean,
  ): Promise<McpResponse | undefined> {
    const controller = new AbortController();
    inFlight.set(id, controller);
    return runToolCall({ id, tool, args, controller, modern }).finally(() => {
      // `abortAll` may have cleared the map; only delete our own controller.
      if (inFlight.get(id) === controller) inFlight.delete(id);
      pumpQueue();
    });
  }

  /** Fills free slots from the queue, oldest arrival first. */
  function pumpQueue(): void {
    while (inFlight.size < MAX_CONCURRENT_TOOL_CALLS && queuedCalls.length > 0) {
      const entry = queuedCalls.shift();
      if (entry === undefined) break;
      // A queued call's slot run must never reject into the void: an
      // unhandled rejection here would kill the stdio process. A rejected
      // run still resolves the queued call exactly once — with no answer,
      // like a cancelled request.
      void runSlot(entry.id, entry.tool, entry.args, entry.modern).then(entry.resolve, (error) => {
        deps.log(`queued tools/call ${entry.id} failed: ${messageOf(error)}`);
        entry.resolve(undefined);
      });
    }
  }

  async function handle(request: JsonRpcRequest): Promise<McpResponse | undefined> {
    const { id, method, params } = request;
    const modern = isModern(params);

    switch (method) {
      case "server/discover":
        state.era = "modern";
        // 0.10.4 T8: a notification gets no answer, even a truthy one.
        if (id === undefined) return undefined;
        return {
          id,
          result: formatResult(
            {
              supportedVersions: [PROTOCOL_VERSION_MODERN],
              capabilities: { tools: {} },
              _meta: {
                [MODERN_SERVER_INFO_META]: { name: "muzzle", version },
              },
            },
            true,
          ),
        };

      case "initialize":
        state.era = "legacy";
        if (id === undefined) return undefined;
        return {
          id,
          result: {
            protocolVersion: PROTOCOL_VERSION_LEGACY,
            capabilities: { tools: {} },
            serverInfo: { name: "muzzle", version },
          },
        };

      case "notifications/initialized":
        state.legacyInitialized = true;
        deps.log("Server initialized");
        return undefined;

      case "tools/list":
        if (id === undefined) return undefined;
        return { id, result: formatListResult({ tools: deps.tools }, modern) };

      case "tools/call": {
        // 0.10.4 T8: a tools/call without an id is a protocol violation —
        // the method is a request, and running it fire-and-forget bypassed
        // every concurrency and abort limit (unbounded parallel tool
        // executions, invisible to abortAll). Reject it first, before any
        // other answer shape: no execution, no answer (a notification is
        // never answered), one log line.
        if (id === undefined) {
          deps.log(`refused id-less tools/call ${String(params?.name)}: requests must carry an id`);
          return undefined;
        }

        // Legacy clients must finish the initialize handshake first; the
        // stateless modern revision calls tools right after server/discover.
        if (!modern && !state.legacyInitialized) {
          return { id, error: { code: -32002, message: "Server not initialized" } };
        }

        const name = params?.name;
        const args = params?.arguments || {};

        const tool = deps.tools.find((t) => t.name === name);
        if (!tool) {
          return { id, error: { code: -32000, message: `Tool ${name} not found` } };
        }

        if (inFlight.has(id) || queuedCalls.some((entry) => entry.id === id)) {
          return { id, error: { code: -32600, message: "Duplicate request id" } };
        }

        if (inFlight.size >= MAX_CONCURRENT_TOOL_CALLS) {
          if (queuedCalls.length >= MAX_QUEUED_TOOL_CALLS) {
            return {
              id,
              error: { code: -32000, message: "Too many queued tool calls; retry later" },
            };
          }
          // No free slot: the call waits in the queue instead of being
          // rejected, and answers when a slot frees or it is cancelled.
          return new Promise<McpResponse | undefined>((resolve) => {
            queuedCalls.push({ id, tool, args, modern, resolve });
          });
        }

        return runSlot(id, tool, args, modern);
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
            // Abort the running tool, but keep the in-flight entry: `tools/call`
            // removes it when the execution settles, so the cap is not bypassed
            // and the id is not reused while the tool still owes an answer.
            controller.abort(params?.reason);
          } else {
            // Not running: it may still be queued. A cancelled request sends
            // no result, so drop the queue entry without spending a slot.
            const index = queuedCalls.findIndex((entry) => entry.id === requestId);
            if (index !== -1) queuedCalls.splice(index, 1)[0]?.resolve(undefined);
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
    // Queued calls never started: drop them silently, like a cancelled
    // request, so neither ids nor the queue outlive the handler.
    for (const entry of queuedCalls.splice(0)) {
      entry.resolve(undefined);
    }
  }

  return { handle, abortAll, state: () => ({ ...state }) };
}
