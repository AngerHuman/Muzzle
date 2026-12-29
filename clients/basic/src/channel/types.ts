import type { ExclaveOutboundMessage } from "@muzzle/tunnel/exclave";
import type { ErrorMessage, OpResult } from "@muzzle/wire";

/**
 * Exclave session over the Muzzle TCP contract (`docs/design/muzzle-tunnel.md`,
 * `muzzle-tcp-v2`): a direct TLS connection to the server's dedicated exclave
 * port with mutual authentication — the binary presents its embedded
 * self-signed client certificate, and the server certificate is pinned
 * (embedded as the only trust anchor): a MITM/rogue server fails the dialer's
 * fingerprint/SPKI check and lands in terminal `4402`.
 *
 * Server identity is deliberately name-agnostic: the anchor is the certificate
 * itself, not the hostname it is dialed by, so a binary works unchanged over
 * `http://muzzle`, a MagicDNS name or a bare IP. Chain/hostname verification
 * is off — the pin is stricter than CA+hostname verification.
 *
 * The transport (dial, TLS pin, framing, keepalive, reconnect) is the v2
 * tunnel kernel (`@muzzle/tunnel`); this module holds the façade contract,
 * the HELLO/ATTEST identity knobs and the close-code vocabulary only. The
 * assembly lives in `assemble.ts`.
 */

export type ExclaveSessionState = "connecting" | "ready" | "backoff" | "terminal" | "closed";

export interface ExclaveSessionStateChange {
  state: ExclaveSessionState;
  /** The observed close code for close-driven transitions. */
  closeCode?: number;
}

/**
 * Server-advertised ops limits (`welcome.limits`), mapped from the v2 names
 * (`maxBody`/`maxInflight`); defaults mirror the server. The rate limit is
 * server-side, so no window fields are carried.
 */
export interface ExclaveLimits {
  /** `welcome.limits.maxBody`: the largest op body the hub accepts. */
  maxOpFrameBytes: number;
  /** `welcome.limits.maxInflight`: concurrent ops the hub dispatches at once. */
  maxConcurrentOps: number;
}

/** The op answers delivered to `onMessage` subscribers: a RESULT or an ERROR. */
export type ExclaveOpAnswer = OpResult | ErrorMessage;

/**
 * A host-facing push from the hub (the `Event` of `@muzzle/wire`): the
 * façade shape mirrors the wire message so subscribers never import the
 * transport types.
 */
export interface ExclaveEvent {
  eventId: number;
  kind: string;
  payload: unknown;
}

/** v2 HELLO/ATTEST identity; every field has a sensible default in `assemble.ts`. */
export interface ExclaveIdentityOptions {
  /** HELLO `tenant`; the hub ignores it today. */
  tenant?: string;
  /** HELLO `agentId`; defaults to the client certificate's CN (the exclave id). */
  agentId?: string;
  /** HELLO `instanceId`; a fresh UUID per session by default. */
  instanceId?: string;
  /** HELLO `bootId`; a fresh UUID per session by default. */
  bootId?: string;
  /** ATTEST `binaryVersion`; the MCP serverInfo version by default. */
  binaryVersion?: string;
  /** HELLO `capabilities`; empty by default (the hub ignores them). */
  capabilities?: string[];
  /**
   * ATTEST `posture` — static snapshot or per-attempt probe (re-run on
   * reconnect); empty by default. A throwing probe falls back to `{}`: an
   * unreachable local source (e.g. the `execd` socket) never breaks the
   * handshake.
   */
  posture?:
    | Record<string, unknown>
    | (() => Record<string, unknown> | Promise<Record<string, unknown>>);
  /** ATTEST `inventory`; absent by default. */
  inventory?: unknown;
}

export interface ExclaveSessionOptions {
  baseUrl: string;
  /** Exclave mTLS TCP port on the server host. */
  tcpPort: number;
  /** Self-signed client certificate (PEM). */
  clientCert: string;
  /** Private key (PEM) matching `clientCert`. */
  clientKey: string;
  /** Primary server TLS certificate (PEM), pinned as a trust anchor. */
  serverCert: string;
  /** All trusted server certs (PEM); any fingerprint/SPKI match is accepted. Defaults to `[serverCert]`. */
  serverCerts?: string[];
  /** Called before every transient reconnect; defaults to 1 s doubling, capped at 30 s. */
  backoff?: () => number;
  /**
   * Wait applied after a `4409` before reconnecting. Wins over the bye's
   * `retryAfterMs` and the stale-window fallbacks.
   */
  staleDelayMs?: number;
  /**
   * The attempt deadline: from dialing until the handshake completes
   * (HELLO → WELCOME → ATTEST → READY). A stalled dial or handshake is
   * retried with a diagnostic instead of hanging in `connecting` forever.
   * Defaults to 15 s.
   */
  welcomeTimeoutMs?: number;
  /** Diagnostics sink; defaults to stderr. */
  log?: (message: string) => void;
  /** v2 HELLO/ATTEST identity overrides. */
  identity?: ExclaveIdentityOptions;
  /**
   * Kernel keepalive interval; the kernel's own ping/pong plane. Fallback
   * until the welcome arrives — the negotiated `welcome.heartbeatMs` then
   * re-arms the kernel (`Tunnel.reconfigureTiming`). Default 30 s
   * (`DEFAULT_HEARTBEAT_MS` from `@muzzle/tunnel`, aligned with the Hub).
   */
  heartbeatMs?: number;
  /** Kernel graceful-close grace period (kernel default 5 s). */
  closeTimeoutMs?: number;
  /**
   * Kernel no-inbound-bytes window (4408 liveness). Must stay strictly above
   * the heartbeat; defaults to 3x the heartbeat (`deriveDeadWindowMs`). This
   * is distinct from the 4409 duplicate-session stale pacing in
   * `channel/reconnect.ts` (`DEFAULT_STALE_WINDOW_MS`) — never share one
   * value between the two.
   */
  deadWindowMs?: number;
  /** Kernel inbound queue cap (kernel default ~8 MiB). */
  inboundQueueBytes?: number;
}

export interface ExclaveSession {
  state(): ExclaveSessionState;
  /** `sessionId` from the last `welcome`; null before the first one. */
  sessionId(): string | null;
  isReady(): boolean;
  /** Methods advertised by `welcome.capabilities`; empty before the first one. */
  capabilities(): string[];
  /**
   * 0.10.0 PR 1: whether the Hub advertised one capability token in
   * `welcome.capabilities` (e.g. `operations.v1`). False before the first
   * welcome — fail-closed feature gating for handlers and tools.
   */
  hasCapability(capability: string): boolean;
  /** Limits from the last `welcome`, or the server defaults before one arrives. */
  limits(): ExclaveLimits;
  /** `Ready.sudoEnabled` of the live tunnel; false before READY and after a drop. */
  sudoEnabled(): boolean;
  /**
   * Sends one v2 outbound message on the live tunnel; false when there is none.
   * `encoded` (SpeedUp Phase 1): optional pre-encoded wire bytes for THIS
   * message (from encodeWireMessage(message)), skipping the kernel's own
   * encode so the same message is never encoded twice.
   */
  send(message: ExclaveOutboundMessage, encoded?: Uint8Array): boolean;
  /** Calls `callback` for every op answer (RESULT/ERROR) from the server. */
  onMessage(callback: (message: ExclaveOpAnswer) => void): void;
  /** Calls `callback` for every hub `Event`; returns the unsubscribe function. */
  onEvent(callback: (event: ExclaveEvent) => void): () => void;
  /** Calls `callback` on every state transition. */
  onStateChange(callback: (change: ExclaveSessionStateChange) => void): void;
  /**
   * Stops retries and closes the current tunnel (BYE first, then FIN);
   * the returned promise resolves once the close has settled. Final state
   * "closed".
   */
  stop(): Promise<void>;
}

export type CloseAction = "terminal" | "duplicate" | "transient";

export interface CloseVerdict {
  action: CloseAction;
  terminalCode?: number;
  message?: string;
}
