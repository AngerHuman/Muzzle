import type { Api } from "./api";
import { TcpApi } from "./api/tcp";
import { type Config, getConfig } from "./config";
import { createExclaveSession, type ExclaveSession } from "./exclave/session";
import { readLines } from "./framing";
import { createMcpHandler, type JsonRpcRequest } from "./mcp";
import { Tool } from "./tools";
import { InjectSecretTool } from "./tools/inject";
import { ListSecretsTool } from "./tools/list";
import { GetPlainSecretTool } from "./tools/plain";
import { safeParse } from "./utils";

// Tool results are private: they may contain a plain secret, so nothing from a
// response is echoed to stderr. stdout stays the JSON-RPC channel.
function log(msg: string) {
  console.error(`[muzzle-mcp] ${msg}`);
}

interface State {
  api: Api;
  config: Config;
  session: ExclaveSession;
  tools: Tool[];
}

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
const { session, tools } = getState();
const handler = createMcpHandler({ tools, log });

for await (const line of readLines(Bun.stdin.stream(), {
  onOversized: (bytes) => log(`Incoming message exceeded ${bytes} bytes, discarding`),
})) {
  const msg = safeParse<JsonRpcRequest>(line, log);
  if (!msg) continue;

  const response = await handler.handle(msg);
  if (response) console.log(JSON.stringify({ jsonrpc: "2.0", ...response }));
}

// stdin closed: the agent is gone. Stop the session so its timers and sockets
// do not keep the process alive, and wait for the closing BYE to leave the
// kernel before exiting.
await session.stop();
process.exit(0);
