import { chmodSync, chownSync, readFileSync, statSync, unlinkSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import type { SudoGrantEnvelope } from "@muzzle/protocol/sudo";
import type { AuditSink } from "./audit";
import type { ExecdConfig, GrantKeySet } from "./config";
import { type PeerCred, peerCredSupported, readPeerCred } from "./peercred";
import type { LoadedPolicy, SudoProfile } from "./policy";
import {
  EXECD_IDLE_TIMEOUT_MS,
  EXECD_PROTOCOL_VERSION,
  type ExecdExecResult,
  type ExecdPrepareResult,
  type ExecdProbeResult,
  ExecdProtocolError,
  encodeExecdError,
  encodeExecdOk,
  MAX_UDS_REQUEST_BYTES,
  MAX_UDS_RESPONSE_BYTES,
  parseExecdRequest,
} from "./protocol";
import { RunnerError } from "./runner";

/**
 * The local UDS server: NDJSON over `/run/muzzle/exec.sock`, with the kernel's
 * `SO_PEERCRED` as the only caller identity. It is deliberately a thin
 * dispatcher — all policy, verification and spawning live in `Executor` — so
 * the trust boundary is one short file: read the credentials, refuse unknown
 * uids, route `probe|prepare|exec|cancel`, and never let a frame from one
 * connection run in another's name.
 *
 * `node:net` (not `Bun.listen`) because Bun exposes no socket fd, and the fd
 * is exactly what `getsockopt(SO_PEERCRED)` needs.
 */

/** What the server needs from the executor; `Executor` satisfies it structurally. */
export interface ExecdExecutorPort {
  prepare(
    request: { command: string; args?: string[]; cwd?: string; profile?: string },
    callerUid: number,
  ): Promise<ExecdPrepareResult>;
  exec(
    envelope: SudoGrantEnvelope,
    caller: { uid: number; pid?: number },
  ): Promise<ExecdExecResult>;
  cancel(jti: string, callerUid: number): boolean;
  shutdown(): Promise<void>;
  readonly inFlight: number;
}

export interface ExecdServerOptions {
  config: ExecdConfig;
  keys: GrantKeySet;
  policy: LoadedPolicy;
  executor: ExecdExecutorPort;
  audit: AuditSink;
  /** Overrides `config.socketPath` (tests use a temp path). */
  socketPath?: string;
  /** Skip the chown/chmod dance (non-root tests); production never sets it. */
  skipSocketOwnership?: boolean;
}

/** The live server handle; `reload` swaps the key set and policy atomically. */
export interface ExecdServer {
  readonly socketPath: string;
  reload(keys: GrantKeySet, policy: LoadedPolicy): void;
  close(): Promise<void>;
}

/** Group id from `/etc/group`, or `null` when the group does not exist. */
function lookupGroupGid(name: string): number | null {
  try {
    for (const line of readFileSync("/etc/group", "utf8").split("\n")) {
      const fields = line.split(":");
      if (fields[0] === name && fields[2] !== undefined) {
        const gid = Number.parseInt(fields[2], 10);
        if (Number.isSafeInteger(gid) && gid >= 0) return gid;
      }
    }
  } catch {
    // Fall through: the caller only warns, never fails closed on group lookup.
  }
  return null;
}

/** One accepted connection: line framing, peer identity and serialized writes. */
class Connection {
  private buffer = Buffer.alloc(0);
  private pending = 0;
  private idleTimer: ReturnType<typeof setTimeout> | undefined;
  private closed = false;
  private readonly cred: PeerCred;

  constructor(
    private readonly socket: Socket,
    private readonly server: RunningServer,
    private readonly serverOptions: ExecdServerOptions,
  ) {
    const fd = (socket as unknown as { _handle?: { fd?: number } })._handle?.fd;
    const cred = typeof fd === "number" ? readPeerCred(fd) : null;
    if (cred === null) {
      // No credentials means no identity; never fall back to "the socket mode
      // is the auth". Journal the refusal and drop the connection silently.
      this.closed = true;
      this.auditRefused("SO_PEERCRED unavailable");
      socket.destroy();
      // `cred` is only used after this guard; the property initializer needs a
      // value, so the dead branch stores a sentinel that is never read.
      this.cred = { pid: -1, uid: -1, gid: -1 };
      return;
    }
    this.cred = cred;
    if (!serverOptions.config.allowedUids.includes(cred.uid)) {
      this.closed = true;
      this.auditRefused(`uid ${cred.uid} is not in allowedUids`);
      socket.destroy();
      return;
    }

    socket.setNoDelay(true);
    socket.on("data", (chunk: Buffer) => this.onData(chunk));
    socket.on("error", () => this.destroy());
    socket.on("close", () => this.destroy());
    this.armIdle();
  }

  private auditRefused(reason: string): void {
    this.serverOptions.audit.write({
      ts: new Date().toISOString(),
      event: "refused",
      hostId: this.serverOptions.config.hostId,
      status: "error",
      reason,
    });
  }

  destroy(): void {
    this.closed = true;
    if (this.idleTimer !== undefined) clearTimeout(this.idleTimer);
    this.idleTimer = undefined;
    if (!this.socket.destroyed) this.socket.destroy();
  }

  private armIdle(): void {
    if (this.closed) return;
    if (this.idleTimer !== undefined) clearTimeout(this.idleTimer);
    // An in-flight `exec` may legitimately outlive the idle window; re-arm when
    // it settles instead of cutting a running command's socket.
    if (this.pending > 0) return;
    this.idleTimer = setTimeout(() => this.destroy(), EXECD_IDLE_TIMEOUT_MS);
    this.idleTimer.unref?.();
  }

  private onData(chunk: Buffer): void {
    if (this.closed) return;
    this.buffer = Buffer.concat([this.buffer, chunk]);

    while (true) {
      const newline = this.buffer.indexOf(0x0a);
      if (newline === -1) {
        // A partial line past the cap can never become a valid request.
        if (this.buffer.length > MAX_UDS_REQUEST_BYTES) this.failOversize(null);
        return;
      }
      const lineBuffer = this.buffer.subarray(0, newline);
      this.buffer = this.buffer.subarray(newline + 1);
      if (lineBuffer.length > MAX_UDS_REQUEST_BYTES) {
        this.failOversize(null);
        return;
      }
      this.pending += 1;
      this.armIdle();
      const line = lineBuffer.toString("utf8");
      void this.handle(line).finally(() => {
        this.pending -= 1;
        this.armIdle();
      });
    }
  }

  private failOversize(id: number | null): void {
    this.send(encodeExecdError(id, "bad_request", "Request frame exceeds the 64 KiB cap."));
    this.destroy();
  }

  /** Writes one frame, substituting a `too_large` error when it cannot fit. */
  private send(line: string, id?: number): void {
    if (this.closed || this.socket.destroyed) return;
    if (Buffer.byteLength(line, "utf8") > MAX_UDS_RESPONSE_BYTES) {
      this.socket.write(encodeExecdError(id ?? 0, "too_large", "Response exceeds the 4 MiB cap."));
      return;
    }
    this.socket.write(line);
  }

  private async handle(line: string): Promise<void> {
    let request: ReturnType<typeof parseExecdRequest>;
    try {
      request = parseExecdRequest(line);
    } catch (error) {
      if (error instanceof ExecdProtocolError) {
        this.send(encodeExecdError(error.id, error.code, error.message));
      } else {
        this.send(encodeExecdError(null, "internal_error", "Unexpected parser failure."));
      }
      return;
    }

    try {
      const result = await this.dispatch(request.op, request.params);
      this.send(encodeExecdOk(request.id, result), request.id);
    } catch (error) {
      this.sendError(request.id, error);
    }
  }

  private sendError(id: number, error: unknown): void {
    if (error instanceof RunnerError) {
      this.send(encodeExecdError(id, error.code, error.message, error.details), id);
      return;
    }
    if (error instanceof ExecdProtocolError) {
      this.send(encodeExecdError(id, error.code, error.message), id);
      return;
    }
    this.send(encodeExecdError(id, "internal_error", "Internal executor error."), id);
  }

  private dispatch(op: string, params: Record<string, unknown>): Promise<unknown> | unknown {
    switch (op) {
      case "probe":
        return this.probe();
      case "prepare":
        return this.prepare(params);
      case "exec":
        return this.exec(params);
      case "cancel":
        return this.cancel(params);
      default:
        throw new ExecdProtocolError("bad_request", "Unknown operation.");
    }
  }

  private probe(): ExecdProbeResult {
    const config = this.serverOptions.config;
    const keys = this.server.currentKeys();
    const policy = this.server.currentPolicy();
    return {
      available: true,
      version: EXECD_PROTOCOL_VERSION,
      os: process.platform,
      arch: process.arch,
      hostId: config.hostId,
      policyHash: policy.policyHash,
      pinnedGrantKids: keys.keys.map((key) => key.kid),
      callerUid: this.cred.uid,
      profiles: policy.profiles.map((profile: SudoProfile) => profile.name),
    };
  }

  private async prepare(params: Record<string, unknown>): Promise<ExecdPrepareResult> {
    const command = params.command;
    if (typeof command !== "string" || command.length === 0) {
      throw new ExecdProtocolError("bad_request", "`command` must be a non-empty string.");
    }
    const args = params.args;
    if (args !== undefined && (!Array.isArray(args) || args.some((a) => typeof a !== "string"))) {
      throw new ExecdProtocolError("bad_request", "`args` must be an array of strings.");
    }
    const cwd = params.cwd;
    if (cwd !== undefined && typeof cwd !== "string") {
      throw new ExecdProtocolError("bad_request", "`cwd` must be a string.");
    }
    const profile = params.profile;
    if (profile !== undefined && typeof profile !== "string") {
      throw new ExecdProtocolError("bad_request", "`profile` must be a string.");
    }
    return this.serverOptions.executor.prepare(
      {
        command,
        ...(args === undefined ? {} : { args: args as string[] }),
        ...(cwd === undefined ? {} : { cwd }),
        ...(profile === undefined ? {} : { profile }),
      },
      this.cred.uid,
    );
  }

  private async exec(params: Record<string, unknown>): Promise<ExecdExecResult> {
    const grant = params.grant;
    if (typeof grant !== "object" || grant === null) {
      throw new ExecdProtocolError("bad_request", "`grant` must be an envelope object.");
    }
    const envelope = grant as SudoGrantEnvelope;
    if (typeof envelope.payloadB64 !== "string" || typeof envelope.sigB64 !== "string") {
      throw new ExecdProtocolError("bad_request", "`grant` must carry payloadB64 and sigB64.");
    }
    return this.serverOptions.executor.exec(envelope, {
      uid: this.cred.uid,
      pid: this.cred.pid,
    });
  }

  private cancel(params: Record<string, unknown>): { cancelled: boolean } {
    const jti = params.jti;
    if (typeof jti !== "string" || jti.length === 0) {
      throw new ExecdProtocolError("bad_request", "`jti` must be a non-empty string.");
    }
    return { cancelled: this.serverOptions.executor.cancel(jti, this.cred.uid) };
  }
}

/** The mutable half of the server: keys/policy swapped by SIGHUP, connections tracked. */
class RunningServer implements ExecdServer {
  private keys: GrantKeySet;
  private policy: LoadedPolicy;
  private readonly connections = new Set<Connection>();
  private readonly net: Server;
  closed = false;

  constructor(
    readonly socketPath: string,
    keys: GrantKeySet,
    policy: LoadedPolicy,
    net: Server,
  ) {
    this.keys = keys;
    this.policy = policy;
    this.net = net;
  }

  /** The policy `probe` and `Executor` see; reload swaps it under one reference. */
  currentPolicy(): LoadedPolicy {
    return this.policy;
  }

  currentKeys(): GrantKeySet {
    return this.keys;
  }

  reload(keys: GrantKeySet, policy: LoadedPolicy): void {
    // Two assignments, each atomic; a connection either sees both new values
    // or neither, and an in-flight grant still verifies against the old set
    // only if it already read it.
    this.keys = keys;
    this.policy = policy;
  }

  attach(socket: Socket, options: ExecdServerOptions): void {
    const connection = new Connection(socket, this, options);
    this.connections.add(connection);
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    // Destroy connections BEFORE awaiting `net.close`: Node only calls the
    // close callback after every accepted socket has ended, so the other
    // order deadlocks a shutdown that has a live client attached.
    for (const connection of this.connections) connection.destroy();
    this.connections.clear();
    await new Promise<void>((resolve) => this.net.close(() => resolve()));
    try {
      statSync(this.socketPath);
      unlinkSync(this.socketPath);
    } catch {
      // Already gone; nothing to clean up.
    }
  }
}

/**
 * Starts the executor's UDS listener. Refuses to start when `SO_PEERCRED` is
 * unavailable (non-Linux or missing libc): without it there is no caller
 * identity and every `allowedUids` check would be theatre.
 */
export async function startExecdServer(options: ExecdServerOptions): Promise<ExecdServer> {
  if (!peerCredSupported()) {
    throw new Error("[muzzle-execd] SO_PEERCRED is unavailable; refusing to start.");
  }

  const socketPath = options.socketPath ?? options.config.socketPath;
  const net = createServer({ allowHalfOpen: false });
  const server = new RunningServer(socketPath, options.keys, options.policy, net);
  net.on("connection", (socket: Socket) => {
    server.attach(socket, {
      ...options,
      policy: server.currentPolicy(),
    });
  });

  await new Promise<void>((resolve, reject) => {
    net.once("error", reject);
    net.listen(socketPath, () => {
      net.removeListener("error", reject);
      resolve();
    });
  });

  if (!options.skipSocketOwnership) {
    try {
      chmodSync(socketPath, 0o660);
      const gid = lookupGroupGid(options.config.socketGroup);
      if (gid === null) {
        options.audit.write({
          ts: new Date().toISOString(),
          event: "refused",
          hostId: options.config.hostId,
          status: "error",
          reason: `socket group ${options.config.socketGroup} not found; socket left root-owned`,
        });
      } else {
        chownSync(socketPath, 0, gid);
      }
    } catch (error) {
      options.audit.write({
        ts: new Date().toISOString(),
        event: "refused",
        hostId: options.config.hostId,
        status: "error",
        reason: `socket ownership: ${error instanceof Error ? error.message : String(error)}`,
      });
    }
  }

  return server;
}

// Re-exported so `index.ts` and tests can detect support without importing FFI.
export { peerCredSupported } from "./peercred";
