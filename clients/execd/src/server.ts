import { chmodSync, chownSync, lstatSync, readFileSync, statSync, unlinkSync } from "node:fs";
import { connect, createServer, type Server, type Socket } from "node:net";
import {
  EXECD_IDLE_TIMEOUT_MS,
  type ExecdExecResult,
  type ExecdPrepareResult,
  type ExecdProbeResult,
  ExecdProtocolError,
  encodeExecdError,
  encodeExecdOk,
  MAX_UDS_REQUEST_BYTES,
  MAX_UDS_RESPONSE_BYTES,
  parseExecdRequest,
} from "@muzzle/protocol/execd";
import type { SudoGrantEnvelope } from "@muzzle/protocol/sudo";
import {
  IsArrayOf,
  IsOptional,
  IsString,
  MinLength,
  Type,
  ValidateNested,
  Validator,
  type ValidatorClass,
} from "@muzzle/validator";
import type { AuditSink } from "./audit";
import { RunnerError } from "./errors";
import type { HostSnapshot } from "./host-snapshot";
import { type PeerCred, peerCredSupported, readSocketPeerCred } from "./peercred";
import { EXECD_VERSION } from "./version";
import { ARGS_SHAPE_MESSAGE, CWD_SHAPE_MESSAGE } from "./wire-messages";

/** Per-connection in-flight cap: a pipelining client cannot exhaust root's heap. */
const MAX_PENDING_PER_CONN = 16;

/**
 * The local UDS server: NDJSON over `/run/muzzle/exec.sock`, with the kernel's
 * `SO_PEERCRED` as the only caller identity. It is deliberately a thin
 * dispatcher — verification and spawning live in `Executor` — so the trust
 * boundary is one short file: read the credentials, refuse unknown uids, route
 * `probe|prepare|exec|cancel`, and never let a frame from one connection run in
 * another's name.
 *
 * The uid gate and `probe` read the CURRENT `HostSnapshot` through the options
 * getter, one atomic read per connect/probe, so a SIGHUP that admits a new
 * exclave (its uid and its exclave id) needs no restart and can never hand a
 * request a mix of two generations.
 *
 * `node:net` (not `Bun.listen`) because Bun exposes no socket fd, and the fd
 * is exactly what `getsockopt(SO_PEERCRED)` needs.
 */

/** What the server needs from the executor; `Executor` satisfies it structurally. */
export interface ExecdExecutorPort {
  prepare(
    request: { command: string; args?: string[]; cwd?: string },
    callerUid: number,
  ): Promise<ExecdPrepareResult>;
  exec(
    envelope: SudoGrantEnvelope,
    caller: { uid: number; pid?: number },
  ): Promise<ExecdExecResult>;
  cancel(jti: string, callerUid: number): boolean;
}

export interface ExecdServerOptions {
  /**
   * The CURRENT host snapshot: the uid gate, `probe` and the listener config
   * (socket path/group, connection cap) all read through this one getter, so
   * the snapshot lives in exactly one place (the holder in `index.ts`) instead
   * of a closure AND a `RunningServer` copy kept in sync by `reload()` (F07).
   */
  snapshot: () => HostSnapshot;
  executor: ExecdExecutorPort;
  audit: AuditSink;
  /** Overrides `snapshot().config.socketPath` (tests use a temp path). */
  socketPath?: string;
}

/**
 * The test-only seams (F05), kept out of `ExecdServerOptions` so the
 * production options carry no test DI: production calls
 * `startExecdServer(options)` without a second argument, unit tests pass the
 * literals here.
 */
export interface ExecdServerSeams {
  /** Skip the chown/chmod dance (non-root tests); production never sets it. */
  skipSocketOwnership?: boolean;
  /**
   * Simulate a platform without peer credentials: defaults to the real
   * `peerCredSupported()`, so production behaviour is untouched.
   */
  peerCredSupported?: () => boolean;
  /**
   * The stale-socket probe connect; defaults to `connect(socketPath)`.
   * A test can hand back a socket that never reports `connect` or `error`,
   * which is the only way to make the 2 s probe timer fire on a host where
   * every real connect either completes or refuses quickly.
   */
  probeConnect?: (socketPath: string) => Socket;
}

/** The live server handle; the snapshot is read through the options getter. */
export interface ExecdServer {
  readonly socketPath: string;
  /**
   * Admitted connections currently open (F23: an over-cap peer is tracked
   * for `close()` but never counted); `close()` removes them all.
   */
  readonly connectionCount: number;
  close(): Promise<void>;
}

// --- op param DTOs ---------------------------------------------------------------------
//
// AGENTS.md: DTO-shaped wire input is validated through `@muzzle/validator`,
// never handwritten typeof/length checks. These DTOs carry exactly the shape
// rules the handwritten checks enforced — no stricter, so no UDS error code
// changes: the executor re-validates everything it trusts (the grant envelope
// hardening stays in `verifyGrant`, the prepare rules in the runner's DTOs).

const COMMAND_SHAPE_MESSAGE = "`command` must be a non-empty string.";
const JTI_SHAPE_MESSAGE = "`jti` must be a non-empty string.";

class PrepareParamsDto extends Validator {
  @MinLength(1, { message: COMMAND_SHAPE_MESSAGE })
  @IsString({ message: COMMAND_SHAPE_MESSAGE })
  command: string;

  @IsArrayOf("string", { message: ARGS_SHAPE_MESSAGE, itemMessage: ARGS_SHAPE_MESSAGE })
  @IsOptional()
  args?: string[];

  @IsString({ message: CWD_SHAPE_MESSAGE })
  @IsOptional()
  cwd?: string;
}

const GRANT_ENVELOPE_MESSAGE = "`grant` must be an envelope object.";
const GRANT_CARRY_MESSAGE = "`grant` must carry payloadB64 and sigB64.";

/**
 * The grant envelope as a nested DTO (AGENTS.md: wire input is validated
 * through `@muzzle/validator`, never handwritten typeof checks). Both fields
 * carry the exact pre-refactor refusal message, so a grant with a missing or
 * wrong-typed `payloadB64`/`sigB64` keeps answering `` `grant` must carry
 * payloadB64 and sigB64. `` with `bad_request`, and a missing or non-object
 * grant keeps answering `` `grant` must be an envelope object. `` — in JSON
 * terms an array is not an object, so an array grant answers the envelope
 * message (the old JS `typeof [] === "object"` quirk let arrays reach the
 * field check; no wire caller can rely on that). The base64url alphabet, size
 * cap and signature check stay in `verifyGrant`, so an empty-but-stringy
 * envelope still answers `grant_invalid_signature` rather than `bad_request`.
 * Nested validation rebuilds the envelope from these two fields — the whole
 * `SudoGrantEnvelope` type — and strips unknown keys, which nothing reads (the
 * kid lives inside the signed payload).
 */
class GrantEnvelopeDto extends Validator {
  @IsString({ message: GRANT_CARRY_MESSAGE })
  payloadB64: string;

  @IsString({ message: GRANT_CARRY_MESSAGE })
  sigB64: string;
}

class ExecParamsDto extends Validator {
  @ValidateNested({ message: GRANT_ENVELOPE_MESSAGE })
  @Type(() => GrantEnvelopeDto)
  grant: SudoGrantEnvelope;
}

class CancelParamsDto extends Validator {
  @MinLength(1, { message: JTI_SHAPE_MESSAGE })
  @IsString({ message: JTI_SHAPE_MESSAGE })
  jti: string;
}

/**
 * Validates one op's params through its DTO and lifts the first issue into
 * the protocol error type, keeping the `bad_request` code the handwritten
 * checks used.
 */
function parseOpParams<T>(Dto: ValidatorClass<T>, params: Record<string, unknown>): T {
  const parsed = Dto.validate<T>(params);
  if (parsed.ok) return parsed.value;
  const issue = parsed.issues[0];
  throw new ExecdProtocolError("bad_request", issue?.message ?? "Invalid request params.");
}

/**
 * A SIGKILL or power loss leaves `/run/muzzle/exec.sock` behind; `listen`
 * would then fail with EADDRINUSE forever under `Restart=on-failure`. Before
 * binding, remove a socket nobody answers on and refuse to clobber a live one.
 */
async function clearStaleSocket(
  socketPath: string,
  probeConnect: (socketPath: string) => Socket,
): Promise<void> {
  try {
    if (!lstatSync(socketPath).isSocket()) {
      throw new Error(`[muzzle-execd] ${socketPath} exists and is not a socket.`);
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
    throw error;
  }

  const alive = await new Promise<boolean>((resolve) => {
    let settled = false;
    const probe = probeConnect(socketPath);
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      // A bare `destroy()` emits `close`, not `error`, so the timeout has to
      // resolve the probe itself or `startExecdServer()` hangs forever.
      probe.destroy();
      resolve(false);
    }, 2_000);
    timer.unref?.();
    probe.once("connect", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      probe.destroy();
      resolve(true);
    });
    probe.once("error", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      probe.destroy();
      resolve(false);
    });
  });
  if (alive) {
    throw new Error(`[muzzle-execd] another instance is listening on ${socketPath}.`);
  }
  unlinkSync(socketPath);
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
  /**
   * Oversize failure in flight: the refusal frame is being flushed via
   * `end()`; the connection stays tracked until the socket really closes
   * (F13), so `RunningServer.close()` can still reach it.
   */
  private ending = false;
  private readonly cred: PeerCred;

  /**
   * F23: the admission cap was saturated at connect time — this connection's
   * frames are answered with `executor_busy` instead of a dispatch slot, and
   * it never counts against the cap. Admission is decided once, here: a slot
   * that frees later belongs to the next connect, not to an already-queued
   * peer — that queueing is exactly what made the old overload silent.
   */
  readonly overCap: boolean;

  constructor(
    private readonly socket: Socket,
    private readonly server: RunningServer,
    private readonly serverOptions: ExecdServerOptions,
  ) {
    this.overCap = server.isOverCapacity();
    const cred = readSocketPeerCred(socket);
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
    // One snapshot read for the whole gate: a SIGHUP that adds an exclave's
    // uid to `host.json` admits it on the next connect without a restart, and
    // the uid list and the hostId always come from the same generation.
    const snap = serverOptions.snapshot();
    if (!snap.host.allowedUids.includes(cred.uid)) {
      this.closed = true;
      this.auditRefused(`uid ${cred.uid} is not in allowedUids`, cred, snap.host.hostId);
      socket.destroy();
      return;
    }

    socket.setNoDelay(true);
    socket.on("data", (chunk: Buffer) => this.onData(chunk));
    socket.on("error", () => this.destroy());
    socket.on("close", () => this.destroy());
    this.armIdle();
  }

  private auditRefused(reason: string, cred?: PeerCred, hostId?: string): void {
    this.serverOptions.audit.write({
      ts: new Date().toISOString(),
      event: "refused",
      hostId: hostId ?? this.serverOptions.snapshot().host.hostId,
      status: "error",
      // The constructor already read the peer credentials: a refusal that
      // knows them must name the caller instead of reporting an anonymous
      // refusal (F25). The `SO_PEERCRED unavailable` branch has no identity
      // to pass and stays anonymous by necessity.
      ...(cred !== undefined ? { callerUid: cred.uid, callerPid: cred.pid } : {}),
      reason,
    });
  }

  destroy(): void {
    if (this.closed) {
      if (!this.socket.destroyed) this.socket.destroy();
      return;
    }
    this.closed = true;
    this.server.detach(this);
    if (this.idleTimer !== undefined) clearTimeout(this.idleTimer);
    this.idleTimer = undefined;
    if (!this.socket.destroyed) this.socket.destroy();
  }

  private armIdle(): void {
    if (this.closed || this.ending) return;
    if (this.idleTimer !== undefined) clearTimeout(this.idleTimer);
    // An in-flight `exec` may legitimately outlive the idle window; re-arm when
    // it settles instead of cutting a running command's socket.
    if (this.pending > 0) return;
    this.idleTimer = setTimeout(() => this.destroy(), EXECD_IDLE_TIMEOUT_MS);
    this.idleTimer.unref?.();
  }

  private onData(chunk: Buffer): void {
    if (this.closed || this.ending) return;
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
      if (this.pending >= MAX_PENDING_PER_CONN) {
        this.send(encodeExecdError(null, "bad_request", "Too many in-flight requests."));
        continue;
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
    if (this.closed || this.ending || this.socket.destroyed) return;
    // `end()` flushes the refusal frame before the FIN — a bare `destroy()`
    // right after `write()` can drop it — but the connection stays TRACKED
    // until the socket really closes: `RunningServer.close()` only destroys
    // the tracked connections, and an `end()` that cannot flush (a client
    // that stopped reading with a full send buffer) would otherwise leave an
    // untracked socket hanging `net.close()` forever (F13). The `close`
    // event runs the normal detach path; the `end()` callback destroys once
    // the frame is out.
    this.ending = true;
    if (this.idleTimer !== undefined) clearTimeout(this.idleTimer);
    this.idleTimer = undefined;
    this.socket.end(
      encodeExecdError(id, "bad_request", "Request frame exceeds the 64 KiB cap."),
      () => this.socket.destroy(),
    );
  }

  /** True when the constructor refused the peer; such a connection is never tracked. */
  get isClosed(): boolean {
    return this.closed;
  }

  /** Writes one frame, substituting a `too_large` error when it cannot fit. */
  private send(line: string, id?: number): void {
    if (this.closed || this.ending || this.socket.destroyed) return;
    // A reader that stops draining must not grow root's socket buffer without
    // bound; one response is at most 4 MiB, so anything past that is a stuck
    // client, not a burst.
    if (this.socket.writableLength > MAX_UDS_RESPONSE_BYTES) {
      this.destroy();
      return;
    }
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

    // F23: an over-cap peer gets the saturation verdict per frame — a clear,
    // retryable `executor_busy` — instead of a dispatch slot it would never
    // run. Nothing here spawns or hashes; the client shows the frame.
    if (this.overCap) {
      this.send(
        encodeExecdError(
          request.id,
          "executor_busy",
          `All ${this.server.maxConnections} connection slots are busy.`,
        ),
        request.id,
      );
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
    // One snapshot read per probe: a SIGHUP reload rebinds the holder and the
    // next probe sees the new generation without any `server.reload()` (F07).
    const snap = this.serverOptions.snapshot();
    return {
      available: true,
      // The execd's own SemVer (embedded from clients/execd/version.txt), not a
      // wire protocol version — there is no protocol negotiation.
      version: EXECD_VERSION,
      os: process.platform,
      arch: process.arch,
      hostId: snap.host.hostId,
      pinnedGrantKids: snap.keys.keys.map((key) => key.kid),
      callerUid: this.cred.uid,
    };
  }

  private async prepare(params: Record<string, unknown>): Promise<ExecdPrepareResult> {
    const parsed = parseOpParams(PrepareParamsDto, params);
    return this.serverOptions.executor.prepare(
      {
        command: parsed.command,
        ...(parsed.args === undefined ? {} : { args: parsed.args }),
        ...(parsed.cwd === undefined ? {} : { cwd: parsed.cwd }),
      },
      this.cred.uid,
    );
  }

  private async exec(params: Record<string, unknown>): Promise<ExecdExecResult> {
    const parsed = parseOpParams(ExecParamsDto, params);
    // The gate proved the envelope shape; `parsed.grant` is the DTO-rebuilt
    // { payloadB64, sigB64 } envelope — unknown keys are stripped, which
    // nothing reads (the kid lives inside the signed payload). The base64url
    // alphabet, size cap and signature check stay in `verifyGrant`.
    return this.serverOptions.executor.exec(parsed.grant, {
      uid: this.cred.uid,
      pid: this.cred.pid,
    });
  }

  private cancel(params: Record<string, unknown>): { cancelled: boolean } {
    const parsed = parseOpParams(CancelParamsDto, params);
    return { cancelled: this.serverOptions.executor.cancel(parsed.jti, this.cred.uid) };
  }
}

/**
 * The mutable half of the server: accepted connections tracked for `close()`.
 * The snapshot is NOT stored here — the uid gate and `probe` read it through
 * the options getter the SIGHUP swap rebinds, so there is a single storage
 * (F07) and no `reload()` to keep in sync.
 */
class RunningServer implements ExecdServer {
  /** Every accepted connection, admitted or over-cap; `close()` drains them all. */
  private readonly connections = new Set<Connection>();
  private readonly net: Server;
  closed = false;

  constructor(
    readonly socketPath: string,
    net: Server,
    /** F23: the admission cap — `config.maxConnections`. */
    readonly maxConnections: number,
  ) {
    this.net = net;
  }

  /**
   * Admitted connections — what the cap limits and what `connectionCount`
   * reports. An over-cap peer is tracked so `close()` can drain it, but it
   * never counts (F23).
   */
  get connectionCount(): number {
    let admitted = 0;
    for (const connection of this.connections) {
      if (!connection.overCap) admitted += 1;
    }
    return admitted;
  }

  /** True when the admission cap is saturated: the next attach is over cap. */
  isOverCapacity(): boolean {
    return this.connectionCount >= this.maxConnections;
  }

  attach(socket: Socket, options: ExecdServerOptions): void {
    const connection = new Connection(socket, this, options);
    // A peer refused in the constructor has no identity to track (and already
    // had its socket destroyed); adding it would leak an entry that no close
    // event can ever remove.
    if (!connection.isClosed) this.connections.add(connection);
  }

  detach(connection: Connection): void {
    this.connections.delete(connection);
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
export async function startExecdServer(
  options: ExecdServerOptions,
  seams: ExecdServerSeams = {},
): Promise<ExecdServer> {
  const canReadPeerCred = seams.peerCredSupported ?? peerCredSupported;
  if (!canReadPeerCred()) {
    throw new Error("[muzzle-execd] SO_PEERCRED is unavailable; refusing to start.");
  }

  // The listener config rides in the same snapshot the requests read.
  const config = options.snapshot().config;
  const socketPath = options.socketPath ?? config.socketPath;
  await clearStaleSocket(socketPath, seams.probeConnect ?? connect);
  const net = createServer({ allowHalfOpen: false });
  // No `net.maxConnections` (F23): node rejects an over-cap socket with an
  // EPIPE before the client's frame can arrive, so the client reads the
  // saturation as "executor is not reachable" instead of "busy". The cap is
  // an admission cap served through frames — see `Connection.overCap`.
  const server = new RunningServer(socketPath, net, config.maxConnections);
  net.on("connection", (socket: Socket) => {
    server.attach(socket, options);
  });

  await new Promise<void>((resolve, reject) => {
    net.once("error", reject);
    net.listen(socketPath, () => {
      net.removeListener("error", reject);
      resolve();
    });
  });

  if (!seams.skipSocketOwnership) {
    try {
      const gid = lookupGroupGid(config.socketGroup);
      if (gid === null) {
        throw new Error(`socket group ${config.socketGroup} does not exist`);
      }
      chownSync(socketPath, 0, gid);
      chmodSync(socketPath, 0o660);
    } catch (error) {
      // Fail closed: a socket the agent group cannot reach is a silent outage,
      // so refuse to serve rather than run with an unreachable endpoint.
      await new Promise<void>((resolve) => net.close(() => resolve()));
      try {
        unlinkSync(socketPath);
      } catch {
        // Nothing to clean up.
      }
      throw new Error(
        `[muzzle-execd] cannot set socket ownership: ` +
          `${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  return server;
}

// Re-exported so `index.ts` and tests can detect support without importing FFI.
export { peerCredSupported } from "./peercred";
