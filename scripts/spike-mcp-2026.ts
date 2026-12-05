/**
 * Spike MCP server for protocol revision 2026-07-28 (stateless), on plain Bun
 * with no dependencies. Used to verify that OpenCode `pool: true` shares one
 * local stdio process across directories: `whoami` returns the pid/cwd/
 * startedAt of the single shared process.
 *
 * Logs go to stderr; stdout is the JSON-RPC channel (newline-delimited JSON).
 */

export {};

const MODERN_PROTOCOL_VERSION = "2026-07-28";

const startedAt = new Date().toISOString();
console.error(`[spike-mcp] started pid=${process.pid} cwd=${process.cwd()}`);

interface JsonRpcRequest {
  id?: number | string;
  method?: string;
  params?: { name?: string } & Record<string, unknown>;
}

function respond(id: number | string | undefined, result: Record<string, unknown>): void {
  if (id === undefined) return;
  console.log(JSON.stringify({ jsonrpc: "2.0", id, result }));
}

function respondError(id: number | string | undefined, code: number, message: string): void {
  if (id === undefined) return;
  console.log(JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } }));
}

async function* readLines(stream: AsyncIterable<Uint8Array>): AsyncGenerator<string> {
  let buffer = "";
  for await (const chunk of stream) {
    buffer += Buffer.from(chunk).toString("utf8");
    let newline = buffer.indexOf("\n");
    while (newline !== -1) {
      yield buffer.slice(0, newline);
      buffer = buffer.slice(newline + 1);
      newline = buffer.indexOf("\n");
    }
  }
  if (buffer) yield buffer;
}

for await (const line of readLines(Bun.stdin.stream())) {
  let msg: JsonRpcRequest;
  try {
    msg = JSON.parse(line) as JsonRpcRequest;
  } catch {
    continue;
  }

  const { id, method, params } = msg;

  switch (method) {
    case "server/discover":
      respond(id, {
        resultType: "complete",
        supportedVersions: [MODERN_PROTOCOL_VERSION],
        capabilities: { tools: {} },
        _meta: {
          "io.modelcontextprotocol/serverInfo": { name: "spike-mcp-2026", version: "0.0.1" },
        },
      });
      break;

    case "tools/list":
      respond(id, {
        resultType: "complete",
        ttlMs: 60_000,
        cacheScope: "private",
        tools: [
          {
            name: "whoami",
            description: "Return server process PID and start time",
            inputSchema: { type: "object", properties: {} },
          },
        ],
      });
      break;

    case "tools/call": {
      if (params?.name !== "whoami") {
        respondError(id, -32000, `Tool ${String(params?.name)} not found`);
        break;
      }
      respond(id, {
        resultType: "complete",
        content: [
          {
            type: "text",
            text: JSON.stringify({ pid: process.pid, cwd: process.cwd(), startedAt }),
          },
        ],
      });
      break;
    }

    case "ping":
      respond(id, { resultType: "complete" });
      break;

    default:
      respondError(id, -32601, `Unknown method: ${String(method)}`);
  }
}
