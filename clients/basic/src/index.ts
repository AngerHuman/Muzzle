import type { Api } from "./api";
import { TcpApi } from "./api/tcp";
import { type Config, getConfig } from "./config";
import { createExclaveSession, type ExclaveSession } from "./exclave/session";
import { readLines } from "./framing";
import { Tool } from "./tools";
import { InjectSecretTool } from "./tools/inject";
import { ListSecretsTool } from "./tools/list";
import { GetPlainSecretTool } from "./tools/plain";
import { safeParse } from "./utils";

// Tool results are private: they may contain a plain secret, so nothing from a
// response is echoed to stderr. stdout stays the JSON-RPC channel.
function respond(id: number, result: unknown) {
  console.log(JSON.stringify({ jsonrpc: "2.0", id, result }));
}

function respondError(id: number, code: number, message: string) {
  console.log(JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } }));
}

function log(msg: string) {
  console.error(`[muzzle-mcp] ${msg}`);
}

interface State {
  api: Api;
  config: Config;
  session: ExclaveSession;
  tools: Tool[];
}

interface ToolCall {
  id: number;
  method: string;
  params?:
    | {
        name?: string;
        arguments?: Record<string, unknown>;
      }
    | Record<string, unknown>;
}

let initialized = false;

let state: State | undefined;

function getState() {
  if (!state) {
    const config = getConfig();
    const session = createExclaveSession({
      baseUrl: config.baseUrl,
      tcpPort: config.tcpPort,
      clientCert: config.clientCert,
      clientKey: config.clientKey,
      serverCert: config.serverCert,
      serverCerts: config.serverCerts,
      log,
    });
    const api = new TcpApi(config, session);
    const tools: Tool[] = [
      new GetPlainSecretTool(api),
      new ListSecretsTool(api),
      new InjectSecretTool(api),
    ];
    state = { api, config, session, tools };
  }

  return state;
}

// Bootstrap: the WS session connects (and retries) in the background while
// stdio stays free to answer initialize/tools immediately.
const { session } = getState();

for await (const line of readLines(Bun.stdin.stream(), {
  onOversized: (bytes) => log(`Incoming message exceeded ${bytes} bytes, discarding`),
})) {
  const msg = safeParse<ToolCall>(line, log);
  if (!msg) continue;

  const { id, method, params } = msg;

  switch (method) {
    case "initialize":
      respond(id, {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "muzzle", version: "1.0.0" },
      });
      break;

    case "notifications/initialized":
      initialized = true;
      log("Server initialized");
      break;

    case "tools/list":
      respond(id, { tools: getState().tools });
      break;

    case "tools/call": {
      if (!initialized) {
        respondError(id, -32002, "Server not initialized");
        break;
      }

      const name = params?.name;
      const args = params?.arguments || {};

      const tool = getState().tools.find((t) => t.name === name);

      try {
        if (!tool) throw new Error(`Tool ${name} not found`);
        // TODO: add tool abort logic with pending tool calls
        const result = await tool.execute(args);
        const text = typeof result === "string" ? result : JSON.stringify(result, null, 2);
        respond(id, { content: [{ type: "text", text }] });
      } catch (error) {
        if (!(error instanceof Error)) throw error;
        respondError(id, -32000, error.message);
      }

      break;
    }

    case "ping":
      if (id !== undefined) respond(id, {});
      break;

    case "resources/list":
      if (id !== undefined) respond(id, { resources: [] });
      break;

    case "prompts/list":
      if (id !== undefined) respond(id, { prompts: [] });
      break;

    case "notifications/cancelled": {
      if (id !== undefined) respond(id, {});
      break;
    }

    default:
      if (id !== undefined) {
        respondError(id, -32601, `Unknown method: ${method}`);
      }
  }
}

// stdin closed: the agent is gone. Stop the session so its timers and sockets
// do not keep the process alive.
session.stop();
process.exit(0);
