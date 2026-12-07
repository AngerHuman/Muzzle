/**
 * Hub listener layer of `@muzzle/tunnel` (entrypoint `@muzzle/tunnel/hub`).
 *
 * Hub-side exclave TCP channel only; the admin WS transport lives in the host
 * (`server/features/hub/transport-ws-admin.ts`).
 *
 * Step 0: types only. A `HubTunnelServer` owns listening (via `HubListener`),
 * certificate/identity authentication (via `HubAuthPort`), the registry
 * `Map<ExclaveId, HubTunnel>` with slot arbitration (at most one live tunnel
 * per exclave) and hub notifications (via `HubNotifyPort`). It knows nothing
 * about Bun, SQLite or the admin bus: everything external is a port.
 */

import type {
  Attest,
  ByteSocket,
  CertNext,
  DrainAck,
  Enroll,
  EnrollResult,
  Hello,
  HubTunnel,
  OpBody,
  Ready,
  Renew,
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
export interface HubConnection {
  socket: ByteSocket;
  peer: PeerIdentity;
  attach(hooks: SocketHooks): void;
}

/** Transport listener port (Bun.listen adapter lands in Step 3). */
export interface HubListener {
  listen(onConnection: (conn: HubConnection) => void): Promise<{ close(): Promise<void> }>;
}

/** Auth/admission port: identity resolution plus handshake decisions. */
export interface HubAuthPort {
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
export interface HubOpsPort {
  onOp(exclaveId: ExclaveId, tunnel: HubTunnel, op: OpBody, corr: number): void;
  onEventAck?(exclaveId: ExclaveId, eventId: number): void;
  onDrainAck?(exclaveId: ExclaveId, body: DrainAck): void;
}

/**
 * Hub notification port (NOT the admin WS): admission, slot eviction and close
 * notifications only. The admin WS transport lives in the host
 * (`server/features/hub/transport-ws-admin.ts`).
 */
export interface HubNotifyPort {
  onAdmitted?(exclaveId: ExclaveId, tunnel: HubTunnel, ready: Ready): void;
  onEvicted?(exclaveId: ExclaveId, oldTunnel: HubTunnel, newTunnel: HubTunnel): void;
  onClosed?(exclaveId: ExclaveId, tunnel: HubTunnel, info: TunnelCloseInfo): void;
}

export interface HubTunnelServerOptions {
  listener: HubListener;
  auth: HubAuthPort;
  ops: HubOpsPort;
  notify?: HubNotifyPort;
  /** What to do when a new tunnel competes with a live one for the same exclave. */
  slotPolicy?: "evict-old" | "reject-new";
  handshakeTimeoutMs?: number;
  closeTimeoutMs?: number;
  deadWindowMs?: number;
  writer?: WriterOptions;
}

/** One hub-side host: N concurrent tunnels, at most one admitted per exclave. */
export interface HubTunnelServer {
  readonly tunnels: ReadonlyMap<ExclaveId, HubTunnel>;
  getTunnel(exclaveId: ExclaveId): HubTunnel | undefined;
  listen(): Promise<void>;
  close(code?: TunnelCloseCode, reason?: string): Promise<void>;
}

// Step 0 declares the factory ambiently: no runtime code exists yet.
export declare function createHubTunnelServer(options: HubTunnelServerOptions): HubTunnelServer;
