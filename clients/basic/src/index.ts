import type { Api } from "./api";
import { TcpApi } from "./api/tcp";
import { type Config, getConfig } from "./config";
import { collectPosture } from "./exclave/posture";
import { createExclaveSession, type ExclaveSession } from "./exclave/session";
import { createExecdClient } from "./execd/client";
import { readLines } from "./framing";
import { createMcpHandler, type JsonRpcRequest } from "./mcp";
import { isSudoGateInvocation, runSudoGate } from "./sudo-gate";
import { Tool } from "./tools";
import { InjectSecretTool } from "./tools/inject";
import { ListSecretsTool } from "./tools/list";
import { GetPlainSecretTool } from "./tools/plain";
import { SudoExecTool } from "./tools/sudo";
import { safeParse } from "./utils";
import { BUILD_VERSION, isVersionInvocation } from "./version";

// Tool results are private: they may contain a plain secret, so nothing from a
// response is echoed to stderr. stdout stays the JSON-RPC channel.
function log(msg: string) {
  console.error(`[muzzle-mcp] ${msg}`);
}

// `--version` prints the product version this binary was built with and exits,
// before the state exists: no config read, no mTLS session, no stdin. It is the
// only way to ask a compiled binary what it is — the repository-root
// `version.txt` is not next to it.
if (isVersionInvocation(process.argv.slice(2))) {
  console.log(BUILD_VERSION);
  process.exit(0);
}

// `--sudo-gate` is the installer, not the agent: it runs before the state (and
// therefore before any config read, mTLS session or stdin handling) and exits
// with its own code. Keeping it first also means the one-command flow never
// needs a working BASE_URL/certificate pair to install the host.
if (isSudoGateInvocation(process.argv.slice(2))) {
  process.exit(await runSudoGate(process.argv.slice(2)));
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
    // The execd client is a pure UDS façade (one short-lived connection per
    // call, no timers), so it needs no home in `State`: it lives as long as
    // the tools that hold it.
    const execd = createExecdClient({ socketPath: config.execdSocketPath });
    const session = createExclaveSession({
      baseUrl: config.baseUrl,
      tcpPort: config.tcpPort,
      clientCert: config.clientCert,
      clientKey: config.clientKey,
      serverCert: config.serverCert,
      serverCerts: config.serverCerts,
      log,
      identity: {
        // The version this binary was built with (ATTEST `binaryVersion`).
        binaryVersion: config.version,
        // Lazy posture: re-probed on every handshake, so a SIGHUP (grant-key
        // rotation, policy change) or a reconnect attests with fresh
        // `pinnedGrantKids`/`policyHash`. The spread satisfies the
        // `Record<string, unknown>` identity type without touching the channel
        // contract.
        posture: async () => ({
          ...(await collectPosture(
            execd,
            process.platform,
            process.arch,
            undefined,
            config.execdVersionAllowed,
          )),
        }),
      },
    });
    const api = new TcpApi(config, session);
    const tools: Tool[] = [
      new GetPlainSecretTool(api),
      new ListSecretsTool(api),
      new InjectSecretTool(api),
    ];
    // Linux-only v1: every other platform has no executor socket, so the tool
    // is absent from `tools/list` entirely and the catalog stays static.
    if (process.platform === "linux") tools.push(new SudoExecTool(api, execd));
    state = { api, config, session, tools };
  }

  return state;
}

// Bootstrap: the WS session connects (and retries) in the background while
// stdio stays free to answer initialize/tools immediately.
const { config, session, tools } = getState();
const handler = createMcpHandler({ tools, log, version: config.version });

// Concurrent tools/call tasks, awaited (with a grace period) on stdin EOF.
const pendingCalls = new Set<Promise<void>>();

for await (const line of readLines(Bun.stdin.stream(), {
  onOversized: (bytes) => log(`Incoming message exceeded ${bytes} bytes, discarding`),
})) {
  const msg = safeParse<JsonRpcRequest>(line, log);
  if (!msg) continue;

  // tools/call runs the tool concurrently: a slow command must not freeze
  // ping, tools/list or other calls behind it. Everything else — including
  // the initialize handshake — stays awaited in stdin order, so
  // notifications/initialized can never race the tools/call that follows it.
  if (msg.method === "tools/call") {
    const task = handler
      .handle(msg)
      .then((response) => {
        if (response) console.log(JSON.stringify({ jsonrpc: "2.0", ...response }));
      })
      .catch((error) => {
        log(
          `Unhandled tools/call error: ${error instanceof Error ? error.message : String(error)}`,
        );
      })
      .finally(() => {
        pendingCalls.delete(task);
      });
    pendingCalls.add(task);
    continue;
  }

  const response = await handler.handle(msg);
  if (response) console.log(JSON.stringify({ jsonrpc: "2.0", ...response }));
}

// stdin closed: the agent is gone. Abort the in-flight tools/call and give
// them a grace period to wind down, then stop the session so its timers and
// sockets do not keep the process alive, and wait for the closing BYE to
// leave the kernel before exiting.
handler.abortAll("stdin_closed");
// The grace matches the executor's own SIGTERM→SIGKILL window plus the
// abort backstop, so a cancelled sudo_exec can still be reaped (and its
// final result reported) before the process exits.
// F29: `sudo.report` rows are fire-and-forget and outlive the tools/call
// tasks that spawned them; drain them inside the same window, or the audit
// row dies with the process while its op is still waiting for the Hub.
const reportDrains = tools
  .filter((tool): tool is SudoExecTool => tool instanceof SudoExecTool)
  .map((tool) => tool.drainPendingReports());
await Promise.race([
  Promise.allSettled([Promise.allSettled(pendingCalls), ...reportDrains]),
  Bun.sleep(6_000),
]);
await session.stop();
process.exit(0);
