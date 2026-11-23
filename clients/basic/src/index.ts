import type { Api } from "./api";
import { HttpApi } from "./api/http";
import { type Config, getConfig } from "./config";
import { readLines } from "./framing";
import { Tool } from "./tools";
import { InjectSecretTool } from "./tools/inject";
import { ListSecretsTool } from "./tools/list";
import { GetPlainSecretTool } from "./tools/plain";
import { RestRequestTool } from "./tools/rest";
import { safeParse } from "./utils";

function respond(id: number, result: unknown) {
  const out = JSON.stringify({ jsonrpc: "2.0", id, result });
  log(`>>> ${out.slice(0, 300)}`);
  console.log(out);
}

function respondError(id: number, code: number, message: string) {
  const out = JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } });
  log(`>>> ${out.slice(0, 300)}`);
  console.log(out);
}

function log(msg: string) {
  console.error(`[muzzle-mcp] ${msg}`);
}

interface State {
  api: Api;
  config: Config;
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
    const api = new HttpApi(config);
    const tools: Tool[] = [
      new GetPlainSecretTool(api),
      new ListSecretsTool(api),
      new InjectSecretTool(api),
      new RestRequestTool(api),
    ];
    state = { api, config, tools };
  }

  return state;
}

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
