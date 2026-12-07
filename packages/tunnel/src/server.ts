/**
 * Server listener/hub layer of `@muzzle/tunnel` (entrypoint `@muzzle/tunnel/server`).
 *
 * Step 0: types only. A `TunnelServer` owns listening (via `ServerListener`),
 * certificate/identity authentication (via `ServerAuthPort`), the registry
 * `Map<ExclaveId, ServerTunnel>` with slot arbitration (at most one live tunnel
 * per exclave) and the admin-bus notifications. It knows nothing about Bun,
 * SQLite or the admin bus itself: everything external is a port.
 */

import type {
  Attest,
  ByteSocket,
  CertNext,
  DrainAck,
  Enroll,
  EnrollResult,
  Hello,
  OpBody,
  Ready,
  Renew,
  ServerTunnel,
  SocketHooks,
  TunnelCloseCode,
  TunnelCloseInfo,
  Welcome,
  WriterOptions,
} from "./types";

export type ExclaveId = string;

/** Identity established by the listener (e.g. from an mTLS client certificate). */
export interface PeerIdentity {
  fingerprint: string;
  remoteAddress?: string;
}

/** One accepted connection: the socket plus the host-side way to attach kernel hooks. */
export interface ServerConnection {
  socket: ByteSocket;
  peer: PeerIdentity;
  attach(hooks: SocketHooks): void;
}

/** Transport listener port (Bun.listen adapter lands in Step 3). */
export interface ServerListener {
  listen(onConnection: (conn: ServerConnection) => void): Promise<{ close(): Promise<void> }>;
}

/** Auth/admission port: identity resolution plus handshake decisions. */
export interface ServerAuthPort {
  resolvePeer(
    peer: PeerIdentity,
  ): Promise<
    { ok: true; exclaveId: ExclaveId } | { ok: false; code: TunnelCloseCode; reason: string }
  >;
  onHello(
    exclaveId: ExclaveId,
    hello: Hello,
  ): Promise<
    | { ok: true; welcome: Welcome }
    | { ok: false; code: TunnelCloseCode; errorCode: string; reason: string; retryAfterMs?: number }
  >;
  onAttest(
    exclaveId: ExclaveId,
    attest: Attest,
  ): Promise<
    | { ok: true; ready: Ready }
    | { ok: false; code: TunnelCloseCode; reason: string; retryAfterMs?: number }
  >;
  onEnroll?(
    peer: PeerIdentity,
    enroll: Enroll,
  ): Promise<{ ok: true; result: EnrollResult } | { ok: false; errorCode: string; reason: string }>;
  onRenew?(
    exclaveId: ExclaveId,
    renew: Renew,
  ): Promise<{ ok: true; certNext: CertNext } | { ok: false; errorCode: string; reason: string }>;
}

/** Domain port for admitted tunnels: operations, event acks, drain acks. */
export interface ServerOpsPort {
  onOp(exclaveId: ExclaveId, tunnel: ServerTunnel, op: OpBody, corr: number): void;
  onEventAck?(exclaveId: ExclaveId, eventId: number): void;
  onDrainAck?(exclaveId: ExclaveId, body: DrainAck): void;
}

/** Admin-bus port: admission, slot eviction and close notifications. */
export interface ServerAdminPort {
  onAdmitted?(exclaveId: ExclaveId, tunnel: ServerTunnel, ready: Ready): void;
  onEvicted?(exclaveId: ExclaveId, oldTunnel: ServerTunnel, newTunnel: ServerTunnel): void;
  onClosed?(exclaveId: ExclaveId, tunnel: ServerTunnel, info: TunnelCloseInfo): void;
}

export interface TunnelServerOptions {
  listener: ServerListener;
  auth: ServerAuthPort;
  ops: ServerOpsPort;
  admin?: ServerAdminPort;
  /** What to do when a new tunnel competes with a live one for the same exclave. */
  slotPolicy?: "evict-old" | "reject-new";
  handshakeTimeoutMs?: number;
  closeTimeoutMs?: number;
  deadWindowMs?: number;
  writer?: WriterOptions;
}

/** One server-side host: N concurrent tunnels, at most one admitted per exclave. */
export interface TunnelServer {
  readonly tunnels: ReadonlyMap<ExclaveId, ServerTunnel>;
  getTunnel(exclaveId: ExclaveId): ServerTunnel | undefined;
  listen(): Promise<void>;
  close(code?: TunnelCloseCode, reason?: string): Promise<void>;
}

// Step 0 declares the factory ambiently: no runtime code exists yet.
export declare function createTunnelServer(options: TunnelServerOptions): TunnelServer;
