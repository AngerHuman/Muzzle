import { existsSync } from "node:fs";
import { BROWSER_DIRECT_MEDIA_CAPABILITY } from "@muzzle/protocol/egress-policy";
import { OPERATIONS_CAPABILITY } from "@muzzle/protocol/operations";
import { DEFAULT_DEAD_WINDOW_MS, DEFAULT_HEARTBEAT_MS } from "@muzzle/tunnel";
import type { Api } from "./api";
import { TcpApi } from "./api/tcp";
import { resolveClientIdentity } from "./channel/enroll";
import { type Config, getConfig, trafficTagCapabilityFromEnv } from "./config";
import { EgressIdentityWorker, egressIdentityModeFromEnv } from "./egress/egress-identity";
import { egressOptionsFromEnv } from "./egress/manager";
import { dialTarget } from "./egress/policy-dialer";
import { messageOf } from "./egress/utils";
import { collectPosture } from "./exclave/posture";
import { createExclaveSession, type ExclaveSession } from "./exclave/session";
import { createExecdClient } from "./execd/client";
import { readLines } from "./framing";
import {
  createMcpHandler,
  decodeMcpState,
  encodeMcpState,
  type JsonRpcRequest,
  MCP_STATE_ENV,
  type McpHandler,
} from "./mcp";
import { isSudoGateInvocation, runSudoGate } from "./sudo-gate";
import { Tool } from "./tools";
import { BROWSER_TOOLS, BrowserFillSecretTool } from "./tools/browser";
import { InjectSecretTool } from "./tools/inject";
import { ListSecretsTool } from "./tools/list";
import {
  CancelOperationTool,
  OperationContinuationRegistry,
  WaitForOperationTool,
} from "./tools/operations";
import { GetPlainSecretTool } from "./tools/plain";
import { SudoExecTool } from "./tools/sudo";
import {
  activate,
  activationEnv,
  bumpMarker,
  bunExecve,
  clearMarker,
  nodeActivationFs,
  planRecovery,
  prepareActivation,
  readMarker,
  restorePrevious,
  runActivation,
} from "./update/activation";
import { nodeUpdateFs } from "./update/install";
import { runtimePaths } from "./update/paths";
import { isSelfCheckInvocation, runSelfCheckInvocation } from "./update/self-check";
import { createSelfUpdater, type SelfUpdater } from "./update/updater";
import { safeParse } from "./utils";
import { BUILD_VERSION, isVersionInvocation } from "./version";

// Tool results are private: they may contain a plain secret, so nothing from a
// response is echoed to stderr. stdout stays the JSON-RPC channel.
function log(msg: string) {
  console.error(`[muzzle-mcp] ${msg}`);
}

// Last-resort crash diagnostics for the stdio server. Reported symptom
// (Hermes v0.7.2, session bs_55d025af-c262-4aff-b55b-31bae3eb997e):
// browser_close on a challenge page killed the whole muzzle-mcp process.
// The Hub/op error path itself is contained (every tool failure becomes an
// isError tools/call result, never a process kill); the plausible kill vector
// is a fire-and-forget async in
// the local egress teardown that browser_close triggers (EgressManager
// refill/serveConnect) rejecting into the void — with no process-level
// handler, one unhandled rejection terminates the process.
//
// - unhandledRejection: log and SURVIVE. A wedged teardown must not kill
//   the MCP process mid-conversation; the rejection is diagnosable in the
//   log instead of being silent death.
// - uncaughtException: log, then exit non-zero — continuing after an
//   uncaught exception is not safe, so the default semantics are preserved
//   while leaving a diagnosable trace.
process.on("unhandledRejection", (reason) => {
  log(`unhandled rejection (survived): ${messageOf(reason)}`);
});
process.on("uncaughtException", (error) => {
  log(`uncaught exception: ${messageOf(error)}`);
  process.exit(1);
});

// `--version` prints the product version this binary was built with and exits,
// before the state exists: no config read, no mTLS session, no stdin. It is the
// only way to ask a compiled binary what it is — the repository-root
// `version.txt` is not next to it.
if (isVersionInvocation(process.argv.slice(2))) {
  console.log(BUILD_VERSION);
  process.exit(0);
}

// `--self-check` is the updater's question to a binary it downloaded but has not
// run: one JSON line with the version and the binary's own sha256, and nothing
// else (no config, no certificate, no stdin). See `update/self-check.ts`.
if (isSelfCheckInvocation(process.argv.slice(2))) {
  process.exit(await runSelfCheckInvocation());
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
  /** 0.9.18: the background egress-identity worker (browser locale/timezone). */
  egressIdentity: EgressIdentityWorker;
  /** Present only when the binary carries an exclave id (a self-updating build). */
  updater?: SelfUpdater;
  /** Runtime layout of the user-owned binary, same condition. */
  runtime?: ReturnType<typeof runtimePaths>;
}

let state: State | undefined;

/**
 * Crash-loop guard, run before anything connects (`update/activation.ts`):
 *
 * - a marker from the image that exec'd this one means this version has not
 *   proven itself yet — count the start;
 * - after {@link MAX_ACTIVATION_ATTEMPTS} fast deaths, the release that was
 *   replaced is put back and exec'd, so a broken build cannot outlive one bad
 *   update;
 * - a marker that names a version OTHER than the one running is foreign (a
 *   swap that never completed, or a leftover from an older release): fail
 *   closed — clear it without counting a start or rolling back (0.10.5 T2).
 *
 * Every branch fails open: a marker that cannot be read is not a reason to
 * refuse to start.
 */
function recoverFromActivation(
  runtime: ReturnType<typeof runtimePaths>,
  runningVersion: string,
): void {
  const marker = readMarker(nodeActivationFs, runtime.marker);
  const plan = planRecovery(marker, existsSync(runtime.previous), runningVersion);
  if (marker === null || plan === "none") return;

  if (plan === "foreign") {
    log(
      `update — ignoring a crash-loop marker for v${marker.version} while running ` +
        `v${runningVersion}; clearing it`,
    );
    clearMarker(nodeActivationFs, runtime.marker);
    return;
  }

  if (plan === "watch") {
    bumpMarker(nodeActivationFs, runtime.marker, marker);
    return;
  }

  log(
    `update — v${marker.version} started ${marker.attempts} times without reaching the Hub; ` +
      "restoring the previous release",
  );
  clearMarker(nodeActivationFs, runtime.marker);
  if (!restorePrevious(runtime, nodeActivationFs)) {
    log("update — no previous release on disk; staying on the installed one");
    return;
  }
  try {
    bunExecve(
      runtime.binary,
      [runtime.binary],
      activationEnv(process.env, { markerPath: runtime.marker }),
    );
  } catch (error) {
    // The restored binary could not be exec'd: keep running this image rather
    // than leaving the agent with no server at all.
    log(
      `update — could not start the restored release: ` +
        (error instanceof Error ? error.message : String(error)),
    );
  }
}

async function getState(): Promise<State> {
  if (!state) {
    const config = getConfig();
    // 0.10.10: the mTLS identity is resolved before the session exists —
    // embedded legacy credentials, a stored enrollment from a previous run,
    // or a fresh CSR enrollment against the Hub (channel/enroll.ts). The
    // resolved identity — not the raw config fields — is what the session
    // dials with.
    const identity = await resolveClientIdentity(config, { log });
    // The execd client is a pure UDS façade (one short-lived connection per
    // call, no timers), so it needs no home in `State`: it lives as long as
    // the tools that hold it.
    const execd = createExecdClient({ socketPath: config.execdSocketPath });
    // A binary built without an exclave id cannot name its own runtime
    // directory (and cannot be updated at all): the updater simply stays off.
    const runtime = config.exclaveId === "" ? undefined : runtimePaths(config.exclaveId);
    if (runtime) recoverFromActivation(runtime, config.version);

    // HELLO capabilities (static per binary, like the tool catalog): advertise
    // `browser_direct_media_v1` only when the local egress tunnel is usable —
    // the browser tools are statically listed and fail closed against a Hub
    // without browser.*, and a Hub that sees the capability answers
    // browser.screenshot with an artifact descriptor the client fetches over
    // the direct :9444 media path via its EgressManager. 0.10.0 PR 1:
    // `operations.v1` is always advertised — the operations tools are
    // statically listed and fail closed against a Hub without them.
    const helloCapabilities: string[] = [OPERATIONS_CAPABILITY];
    try {
      egressOptionsFromEnv();
      helloCapabilities.push(BROWSER_DIRECT_MEDIA_CAPABILITY);
    } catch {
      // Egress misconfigured: advertise nothing browser-related — the TcpApi
      // constructor below fails loudly on the same env anyway.
    }
    // 0.9.13: an optional MUZZLE_TRAFFIC_TAG marks harness/test traffic so the
    // Hub tags its ops_log rows (traffic_tag) without overloading source_id;
    // an absent, blank or unknown env advertises no token at all.
    const trafficTagCapability = trafficTagCapabilityFromEnv();
    if (trafficTagCapability !== null) helloCapabilities.push(trafficTagCapability);
    const session = createExclaveSession({
      baseUrl: config.baseUrl,
      tcpPort: config.tcpPort,
      clientCert: identity.clientCert,
      clientKey: identity.clientKey,
      serverCert: config.serverCert,
      serverCerts: config.serverCerts,
      // Explicit kernel fallback, aligned with the Hub defaults: until the
      // welcome arrives (and re-arms the kernel with the negotiated
      // heartbeatMs) the keepalive runs on these, so the pre-welcome window
      // never drifts from what the Hub expects.
      heartbeatMs: DEFAULT_HEARTBEAT_MS,
      deadWindowMs: DEFAULT_DEAD_WINDOW_MS,
      log,
      identity: {
        // The version this binary was built with (ATTEST `binaryVersion`).
        binaryVersion: config.version,
        capabilities: helloCapabilities,
        // Lazy posture: re-probed on every handshake, so a SIGHUP (grant-key
        // rotation, policy change) or a reconnect attests with fresh
        // `pinnedGrantKids` and the current update state. The
        // spread satisfies the `Record<string, unknown>` identity type without
        // touching the channel contract.
        posture: async () => ({
          ...(await collectPosture(
            execd,
            process.platform,
            process.arch,
            undefined,
            config.execdVersionAllowed,
            () => state?.updater?.posture() ?? {},
          )),
        }),
      },
    });
    // 0.9.18 egress-identity worker: resolves this exclave's own egress
    // region (locale/timezone) so browser.open can carry a per-session
    // identity matching the region the exclave actually dials from.
    // 0.10.5 T12b: LAZY/OPT-IN — the probe dials third-party geo endpoints,
    // which necessarily see the exclave's source IP, so it must not run
    // unless browser.* actually needs an identity or the operator opts in:
    // - MUZZLE_EGRESS_IDENTITY absent/blank -> lazy: the worker starts
    //   itself on the first browser.open that waits for an identity;
    // - set to any value but "off" -> eager opt-in: start() runs HERE,
    //   inside getState() after the --version / --self-check / --sudo-gate
    //   early exits, so the initial probe overlaps the MCP initialize and
    //   the tunnel handshake;
    // - "off" -> never started; browser.open falls back with the structured
    //   egressIdentityWarning.
    // Zero-config and in-memory only: the probe dials the fixed built-in
    // HTTPS geo-JSON endpoints through the policy dialer (allowedPorts
    // [443], per-attempt dial timeout override); the raw public IP is never
    // logged, never returned to callers and never placed in a payload. A
    // probe failure never blocks or breaks any other tool — browser_open
    // falls back with a structured warning.
    const egressIdentityMode = egressIdentityModeFromEnv();
    const egressIdentity = new EgressIdentityWorker({
      dial: (host, port, dialTimeoutMs) =>
        dialTarget({ allowedPorts: [443], dialTimeoutMs }, host, port),
      log,
      lazy: egressIdentityMode === "lazy",
    });
    if (egressIdentityMode === "eager") egressIdentity.start();
    const api = new TcpApi(config, session, { egressIdentity });
    // 0.10.0 PR 2: the shared continuation registry — the approval-gated
    // tools (sudo_exec, get_plain_secret, inject_secret) register their
    // adapters here so the wait_for_operation ready path claims through
    // them (fail-closed pre-claim hooks included).
    const continuations = new OperationContinuationRegistry();
    const plainSecretTool = new GetPlainSecretTool(api);
    const injectSecretTool = new InjectSecretTool(api);
    continuations.register(plainSecretTool.continuation);
    continuations.register(injectSecretTool.continuation);
    // Browser tools are always listed (static catalog, like the secrets
    // tools), instantiated from the shared BROWSER_TOOLS catalog so the
    // listed set cannot drift from the tool definitions. A Hub without the
    // browser.* capabilities rejects the calls locally; a disabled feature
    // answers browser_disabled. Fail-closed.
    const browserTools = BROWSER_TOOLS.map((BrowserTool) => new BrowserTool(api));
    // 0.10.0 PR 3: the browser_fill_secret adapter registers its continuation
    // so wait_for_operation claims a ready secret.browser operation through
    // it — the claim result is value-free (field names and fill status only).
    for (const tool of browserTools) {
      if (tool instanceof BrowserFillSecretTool) {
        continuations.register(tool.continuation);
      }
    }
    const tools: Tool[] = [
      plainSecretTool,
      new ListSecretsTool(api),
      injectSecretTool,
      ...browserTools,
      // 0.10.0 PR 1: the unified-operations tools, statically listed like the
      // secrets tools; a Hub without operations.* rejects the calls locally.
      // The PR 2 adapters above register their continuations, so a ready
      // operation of a known kind claims through them; an unregistered kind
      // still fails closed without being claimed.
      new WaitForOperationTool(api, continuations),
      new CancelOperationTool(api),
    ];
    // Linux-only: every other platform has no executor socket, so the tool
    // is absent from `tools/list` entirely and the catalog stays static.
    if (process.platform === "linux") {
      const sudoExecTool = new SudoExecTool(api, execd);
      continuations.register(sudoExecTool.continuation);
      tools.push(sudoExecTool);
    }
    const updater =
      runtime === undefined
        ? undefined
        : createSelfUpdater({
            version: config.version,
            paths: runtime,
            transport: api,
            isReady: () => session.isReady(),
            log,
          });
    state = {
      api,
      config,
      session,
      tools,
      egressIdentity,
      updater,
      ...(runtime ? { runtime } : {}),
    };
  }

  return state;
}

// Bootstrap: the WS session connects (and retries) in the background while
// stdio stays free to answer initialize/tools immediately. A startup failure
// (unreadable config, identity resolution or enrollment) is fatal and must be
// diagnosable: log the message and exit non-zero rather than limp on with no
// session — the gateway restarts the binary and the error stays in the log.
const boot = await getState().catch((error: unknown) => {
  log(`startup failed: ${messageOf(error)}`);
  process.exit(1);
});
const { api, config, session, tools, updater, runtime, egressIdentity } = boot;
const handler: McpHandler = createMcpHandler({
  tools,
  log,
  version: config.version,
  // A self-update exec'd this image into the pid and the pipes the client is
  // still talking to: the conversation it already opened must keep working
  // without a second `initialize`.
  initialState: decodeMcpState(process.env[MCP_STATE_ENV]),
});

// The new image proved itself the moment it reaches the Hub: drop the
// crash-loop marker (a marker that survives means the release is in trouble).
let activationMarkerCleared = false;
updater?.start();
if (runtime !== undefined) {
  session.onStateChange((change) => {
    if (change.state !== "ready" || activationMarkerCleared) return;
    activationMarkerCleared = true;
    clearMarker(nodeActivationFs, runtime.marker);
  });
}

// Concurrent tools/call tasks, awaited (with a grace period) on stdin EOF.
const pendingCalls = new Set<Promise<void>>();

/**
 * Activation. The sequence lives in `update/activation.ts` (`runActivation`)
 * because the ordering is the safety property, and it is the part tests can
 * pin down: the idle check is repeated after every await, and a `tools/call`
 * that arrives while the tunnel is closing is cancelled and waited for instead
 * of being replaced by the exec.
 *
 * Since 0.10.5 T2 the staged update sits at `muzzle-mcp.staged` (pinned by
 * `staged.json`) until this moment: `prepare` verifies the pin and swaps it
 * into the live path BEFORE `session.stop()`, so a failed preparation keeps
 * the tunnel, the egress managers, the pending calls and the disk untouched.
 * Every failure after `prepare` implies the swap completed, which is what
 * makes the rollback-on-exit below correct.
 *
 * `session.stop()` is terminal — the façade never reopens the tunnel — so a
 * failure after it cannot be recovered from inside this image. The process then
 * leaves the host runnable (previous release back on disk, no marker claiming a
 * start that never happened) and exits for a fresh start; staying alive would
 * be a server nothing can talk to.
 */
let activating = false;

async function tryActivate(): Promise<void> {
  if (activating) return;
  // No runtime dir means no updater, and the crash-loop marker has nowhere to
  // live; there is nothing to activate either way.
  if (runtime === undefined) return;

  activating = true;
  const result = await runActivation({
    staged: () => updater?.staged(),
    pendingCalls: () => pendingCalls.size,
    // Verify the pin and swap the staged file into the live path BEFORE the
    // tunnel is closed: a failure here keeps the tunnel up, the egress
    // managers and the pending calls untouched, and the disk consistent
    // (0.10.5 T2). Every failure after this point implies the swap completed.
    prepare: (next) =>
      prepareActivation({
        paths: runtime,
        version: next.version,
        sha256: next.sha256,
        fs: nodeActivationFs,
        updateFs: nodeUpdateFs,
      }),
    drainReports: () =>
      tools
        .filter((tool): tool is SudoExecTool => tool instanceof SudoExecTool)
        .map((tool) => tool.drainPendingReports()),
    stopSession: () => {
      // Self-update: no egress tunnel may outlive this image, and the
      // egress-identity worker stops too (clear timer + abort the in-flight
      // probe socket; no probe starts after this).
      egressIdentity.stop("self-update");
      api.stopAllEgress?.("self-update");
      return session.stop();
    },
    abortPending: (reason) => handler.abortAll(reason),
    // Polls rather than awaits one snapshot: a call that arrives after the
    // abort is still a call the exec must not replace, and it fails fast on the
    // closed tunnel. The deadline bounds a child that ignores the abort.
    settlePending: async (timeoutMs) => {
      const until = Date.now() + timeoutMs;
      while (pendingCalls.size > 0 && Date.now() < until) {
        await Promise.race([Promise.allSettled([...pendingCalls]), Bun.sleep(100)]);
      }
    },
    exec: () => {
      const env = activationEnv(process.env, {
        mcpState: encodeMcpState(handler.state()),
        markerPath: runtime.marker,
      });
      // The swap already moved the staged file to the live path; exec that.
      // The crash-loop marker was written by `prepare` before the swap.
      activate({
        binary: runtime.binary,
        argv: [runtime.binary],
        env,
        execve: bunExecve,
      });
    },
  });

  if (result.kind === "idle") {
    activating = false;
    return;
  }
  if (result.kind === "failed" && !result.stopped) {
    // The tunnel is still up: this image can keep serving, and the updater's
    // own backoff decides when to try the staged release again.
    log(`update — activation failed: ${result.error.message}`);
    updater?.activationFailed(result.error.message);
    activating = false;
    return;
  }

  if (result.kind === "failed") {
    log(`update — activation failed: ${result.error.message}`);
    updater?.activationFailed(result.error.message);
  } else {
    // `activate()` came back, so the exec did not replace the image. The tunnel
    // is closed already: the same dead end as a failed exec.
    log("update — the exec returned without replacing the image");
  }

  // The tunnel is gone for good. Do not linger as a process no client can
  // reach: put the release this one replaced back on disk, leave no marker
  // behind (a start that never happened must not count towards a rollback) and
  // exit so the gateway starts a fresh image.
  clearMarker(nodeActivationFs, runtime.marker);
  updater?.stop();
  if (restorePrevious(runtime, nodeActivationFs)) {
    log("update — restored the previous release on disk; exiting for a restart");
  } else {
    log("update — no previous release on disk; exiting for a restart");
  }
  process.exit(1);
}

// A timer, not a check after every message: the exec has to happen while the
// read loop is suspended on stdin, because anything Bun has already buffered
// from the client would not survive the image swap.
const activationTimer = setInterval(() => {
  // Fire-and-forget with a caught rejection: an activation failure must
  // never become an unhandled rejection that kills the stdio process.
  void tryActivate().catch((error) => {
    log(`activation timer error: ${messageOf(error)}`);
  });
}, 500);
activationTimer.unref?.();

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
        // 0.10.4 T8: stdio never prints a response without an id — a JSON-RPC
        // answer must echo its request id, and a notification is never
        // answered. The handler already withholds id-less answers; this guard
        // keeps the write boundary fail-closed against any future path that
        // returns a truthy id-less response.
        if (response && response.id !== undefined) {
          console.log(JSON.stringify({ jsonrpc: "2.0", ...response }));
        }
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

  // The in-order branch is guarded per message: a handler bug or a
  // stdout failure (EPIPE on a disconnected client) answers an error (when
  // the request carries an id) instead of killing the process.
  try {
    const response = await handler.handle(msg);
    // Same write-boundary guard as the concurrent branch (0.10.4 T8).
    if (response && response.id !== undefined) {
      console.log(JSON.stringify({ jsonrpc: "2.0", ...response }));
    }
  } catch (error) {
    log(`request handling failed: ${messageOf(error)}`);
    if (msg.id !== undefined) {
      try {
        console.log(
          JSON.stringify({
            jsonrpc: "2.0",
            id: msg.id,
            error: { code: -32000, message: "internal error" },
          }),
        );
      } catch {
        // stdout is gone — nothing left to answer into.
      }
    }
  }
}

// stdin closed: the agent is gone. Abort the in-flight tools/call and give
// them a grace period to wind down, then stop the session so its timers and
// sockets do not keep the process alive, and wait for the closing BYE to
// leave the kernel before exiting. The whole sequence is guarded: a failure
// on the way out must not skip the exit (a hung shutdown is worse than a
// noisy one) — the process always leaves with code 0 on stdin EOF.
try {
  clearInterval(activationTimer);
  updater?.stop();
  egressIdentity.stop("stdin_closed");
  api.stopAllEgress?.("stdin_closed");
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
} catch (error) {
  log(`shutdown error: ${messageOf(error)}`);
} finally {
  process.exit(0);
}
