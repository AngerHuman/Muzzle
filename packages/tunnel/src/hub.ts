/**
 * Hub listener layer of `@muzzle/tunnel` (entrypoint `@muzzle/tunnel/hub`).
 *
 * Hub-side exclave TCP channel only; the admin WS transport lives in the host
 * (`server/features/hub/transport-ws-admin.ts`).
 *
 * Step 0: types only. A `HubServer` owns listening (via `HubListener`),
 * certificate/identity authentication (via `HubAuthPort`), the registry
 * `Map<ExclaveId, Tunnel>` with slot arbitration (at most one admitted tunnel
 * per exclave) and hub notifications (via `HubNotifyPort`). It drives the hub
 * half of the protocol — it answers the handshake and dispatches inbound
 * messages to its ports — while every `Tunnel` it holds stays symmetric and
 * role-blind.
 *
 * It knows nothing about Bun, SQLite or the admin bus: everything external is
 * a port.
 */

import type {
  AttestMessage,
  ByteSocket,
  CertNextMessage,
  DrainAckMessage,
  EnrollMessage,
  EnrollResultMessage,
  EventAckMessage,
  HelloMessage,
  OpMessage,
  ReadyMessage,
  RenewMessage,
  SocketHooks,
  Tunnel,
  TunnelCloseCode,
  TunnelCloseInfo,
  TunnelTimingOptions,
  WelcomeMessage,
  WriterOptions,
} from "./types";

export type ExclaveId = string;

/** Identity established by the listener (e.g. from an mTLS client certificate). */
export interface PeerIdentity {
  fingerprint: string;
  remoteAddress?: string;
}

/** One accepted connection: the socket plus the host-side way to attach kernel hooks. */
export interface AcceptedSocket {
  socket: ByteSocket;
  peer: PeerIdentity;
  attach(hooks: SocketHooks): void;
}

/** Transport listener port (Bun.listen adapter lands in Step 3). */
export interface HubListener {
  listen(onAccepted: (accepted: AcceptedSocket) => void): Promise<{ close(): Promise<void> }>;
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
    hello: HelloMessage,
  ): Promise<
    | { ok: true; welcome: WelcomeMessage }
    | { ok: false; code: TunnelCloseCode; errorCode: string; reason: string; retryAfterMs?: number }
  >;
  onAttest(
    exclaveId: ExclaveId,
    attest: AttestMessage,
  ): Promise<
    | { ok: true; ready: ReadyMessage }
    | { ok: false; code: TunnelCloseCode; reason: string; retryAfterMs?: number }
  >;
  onEnroll?(
    peer: PeerIdentity,
    enroll: EnrollMessage,
  ): Promise<
    { ok: true; result: EnrollResultMessage } | { ok: false; errorCode: string; reason: string }
  >;
  onRenew?(
    exclaveId: ExclaveId,
    renew: RenewMessage,
  ): Promise<
    { ok: true; certNext: CertNextMessage } | { ok: false; errorCode: string; reason: string }
  >;
}

/** Domain port for admitted tunnels: operations, event acks, drain acks. */
export interface HubOpsPort {
  onOp(exclaveId: ExclaveId, tunnel: Tunnel, op: OpMessage): void;
  onEventAck?(exclaveId: ExclaveId, ack: EventAckMessage): void;
  onDrainAck?(exclaveId: ExclaveId, ack: DrainAckMessage): void;
}

/**
 * Hub notification port (NOT the admin WS): admission, slot eviction and close
 * notifications only. The admin WS transport lives in the host
 * (`server/features/hub/transport-ws-admin.ts`).
 */
export interface HubNotifyPort {
  onAdmitted?(exclaveId: ExclaveId, tunnel: Tunnel, ready: ReadyMessage): void;
  onEvicted?(exclaveId: ExclaveId, oldTunnel: Tunnel, newTunnel: Tunnel): void;
  onClosed?(exclaveId: ExclaveId, tunnel: Tunnel, info: TunnelCloseInfo): void;
}

export interface HubServerOptions extends TunnelTimingOptions {
  /** Host-owned handshake deadline: the kernel has no protocol-phase knowledge. */
  handshakeTimeoutMs?: number;
  listener: HubListener;
  auth: HubAuthPort;
  ops: HubOpsPort;
  notify?: HubNotifyPort;
  /** What to do when a new tunnel competes with a live one for the same exclave. */
  slotPolicy?: "evict-old" | "reject-new";
  writer?: WriterOptions;
}

/** One hub-side host: N concurrent tunnels, at most one admitted per exclave. */
export interface HubServer {
  readonly tunnels: ReadonlyMap<ExclaveId, Tunnel>;
  getTunnel(exclaveId: ExclaveId): Tunnel | undefined;
  listen(): Promise<void>;
  close(code?: TunnelCloseCode, reason?: string): Promise<void>;
}

// Step 0 declares the factory ambiently: no runtime code exists yet.
export declare function createHubServer(options: HubServerOptions): HubServer;
