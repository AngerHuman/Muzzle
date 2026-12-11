import { pinsOfPem } from "@muzzle/protocol/x509";
import type { TunnelCloseInfo } from "@muzzle/tunnel";
import { type BunTlsOptions, createBunDialer } from "@muzzle/tunnel/bun";
import {
  createExclaveSession as createTunnelSession,
  type ExclaveOutboundMessage,
  type ExclaveSession as TunnelSession,
  type ExclaveSessionState as TunnelSessionState,
} from "@muzzle/tunnel/exclave";
import type { Drain, Event, Welcome } from "@muzzle/wire";
import { Attest, Hello } from "@muzzle/wire";
import {
  caBundle,
  clientCertCn,
  serverCertFingerprints,
  serverSpkiPins,
  sigalgs,
} from "./identity";
import { DEFAULT_LIMITS, parseLimits } from "./limits";
import { createDefaultBackoff, createReconnectPolicy } from "./reconnect";
import type {
  ExclaveLimits,
  ExclaveOpAnswer,
  ExclaveSession,
  ExclaveSessionOptions,
  ExclaveSessionState,
  ExclaveSessionStateChange,
} from "./types";

/**
 * Assembles the v2 exclave session: a `createBunDialer` (mTLS, fingerprint +
 * SPKI pin, ML-DSA sigalgs) and a `@muzzle/tunnel` `ExclaveSession` (dial,
 * HELLO → WELCOME → ATTEST → READY, reconnect policy, keepalive), wrapped in
 * the façade contract every call site already imports from
 * `exclave/session.ts`. The immutable identity material is resolved once here
 * (one X509Certificate parse per pinned cert — fingerprint, SPKI pin, sigalgs
 * and the ATTEST pins all derive from it), and the first dial is kicked off
 * before returning.
 */

/** Default for the `welcomeTimeoutMs` attempt deadline (see `ExclaveSessionOptions`). */
export const DEFAULT_WELCOME_TIMEOUT_MS = 15_000;

/** The binary version reported in ATTEST; the MCP serverInfo advertises the same. */
export const BINARY_VERSION = "1.0.0";

/** HELLO min/max: the ops protocol the client speaks (`welcome.version` is 1). */
const HELLO_MIN_PROTOCOL = 1;
const HELLO_MAX_PROTOCOL = 1;
/** HELLO tenant default; the hub ignores it today. */
const DEFAULT_TENANT = "default";
/** HELLO agentId fallback when the client certificate carries no CN. */
const FALLBACK_AGENT_ID = "muzzle-exclave";

export function createExclaveSession(options: ExclaveSessionOptions): ExclaveSession {
  const url = new URL(options.baseUrl);
  const host = url.hostname;
  const serverCerts = options.serverCerts ?? [options.serverCert];

  const pins = serverCerts.map((pem) => pinsOfPem(pem));
  const fingerprints = serverCertFingerprints(pins);
  const spkiPins = serverSpkiPins(pins);
  const tlsSigalgs = sigalgs([...serverCerts, options.clientCert]);

  // ---- façade state ---------------------------------------------------------

  let state: ExclaveSessionState = "connecting";
  let sessionId: string | null = null;
  let protocolVersion: number | null = null;
  let capabilities: string[] = [];
  let limits: ExclaveLimits = { ...DEFAULT_LIMITS };
  let stopRequested = false;
  /** Set by the terminal decision of the reconnect policy; drives "terminal" vs "closed". */
  let terminalCode: number | undefined;
  /**
   * True while a retry after a planned shutdown BYE is pending: the façade
   * masks the "connecting" transition until the retry's outcome, keeping the
   * session's state stable across a graceful server restart.
   */
  let deferredRetry = false;
  /** True once the current attempt saw any server message (the welcome or later). */
  let sawServerBytes = false;

  const messageCallbacks: Array<(message: ExclaveOpAnswer) => void> = [];
  const eventCallbacks: Array<(event: Event) => void> = [];
  const drainCallbacks: Array<(drain: Drain) => void> = [];
  const stateCallbacks: Array<(change: ExclaveSessionStateChange) => void> = [];

  const log = options.log ?? ((message: string) => console.error(message));

  function setState(next: ExclaveSessionState, closeCode?: number): void {
    if (state === next) return;
    state = next;
    for (const callback of stateCallbacks) {
      try {
        callback({ state: next, closeCode });
      } catch {
        // A subscriber defect must not break the session's retry machinery.
      }
    }
  }

  /** Fans one op answer out to the subscribers; a throwing one must not take the session down. */
  function deliverMessage(message: ExclaveOpAnswer): void {
    for (const callback of messageCallbacks) {
      try {
        callback(message);
      } catch {
        // Subscribers (the api) own their errors; ops fail by timeout instead.
      }
    }
  }

  // ---- HELLO/ATTEST identity -------------------------------------------------

  const identity = options.identity ?? {};
  const instanceId = identity.instanceId ?? crypto.randomUUID();
  const bootId = identity.bootId ?? crypto.randomUUID();
  const agentId = identity.agentId ?? clientCertCn(options.clientCert) ?? FALLBACK_AGENT_ID;
  const tenant = identity.tenant ?? DEFAULT_TENANT;
  const binaryVersion = identity.binaryVersion ?? BINARY_VERSION;
  const helloCapabilities = identity.capabilities ?? [];
  const posture = identity.posture ?? {};
  const inventory = identity.inventory;

  // ---- reconnect policy (the v1 close-code semantics) ------------------------

  const policy = createReconnectPolicy({
    backoff: options.backoff ?? createDefaultBackoff(),
    staleDelayMs: options.staleDelayMs,
    onRetry(code, delay, gracefulPeer) {
      if (gracefulPeer) {
        // A planned shutdown BYE: the v1 client only left "ready" once its
        // socket close event fired, so the session keeps its state through
        // the retry instead of flapping through "backoff"/"connecting" for a
        // server that is merely going away. The retry's outcome (ready,
        // terminal or an abrupt close) ends the masked cycle.
        deferredRetry = true;
      } else {
        setState("backoff", code);
      }
      log(`exclave channel closed (${code}); reconnecting in ${delay}ms`);
    },
    onTerminal(code, message) {
      terminalCode = code;
      deferredRetry = false;
      setState("terminal", code);
      log(message);
    },
  });

  // ---- dialer: mTLS with the per-connection pin check ------------------------

  const tls: BunTlsOptions = {
    cert: options.clientCert,
    key: options.clientKey,
    // Kept for handshake compatibility: BoringSSL only completes the
    // handshake against a known anchor when the embedded cert is offered.
    // All pinned certs go into the bundle joined with a newline plus a
    // trailing newline — fused PEM blocks parse as a single anchor.
    ca: caBundle(serverCerts),
    // The pin is the identity, not the name: Bun's SAN verdict is ignored by
    // the dialer when a pin is configured, so the configured host is kept.
    serverName: host,
    // Bun 1.4.5 does not offer mldsa65 unless asked — see `sigalgs`.
    ...(tlsSigalgs !== undefined ? { sigalgs: tlsSigalgs } : {}),
  };
  const dialer = createBunDialer({
    hostname: host,
    port: options.tcpPort,
    tls,
    // Bun 1.4.x does not reliably enforce `ca` pinning on the client, so the
    // pinned server certificate is verified by fingerprint AND SPKI pin in
    // the dialer's handshake check; a mismatch throws `ExclavePinError`,
    // which the session maps to terminal 4402.
    pins: [...fingerprints],
    spkiPins: [...spkiPins],
  });

  // ---- the v2 session ---------------------------------------------------------

  const welcomeTimeoutMs = options.welcomeTimeoutMs ?? DEFAULT_WELCOME_TIMEOUT_MS;
  const session: TunnelSession = createTunnelSession({
    dialer,
    // The host-owned attempt deadline covers dial + HELLO..READY — exactly
    // the window the v1 welcome watchdog covered; a stalled dial or handshake
    // is retried with a diagnostic instead of hanging in `connecting` forever.
    handshakeTimeoutMs: welcomeTimeoutMs,
    heartbeatMs: options.heartbeatMs,
    closeTimeoutMs: options.closeTimeoutMs,
    deadWindowMs: options.deadWindowMs,
    inboundQueueBytes: options.inboundQueueBytes,
    reconnect: policy,
    buildHello: () =>
      Hello.build({
        min: HELLO_MIN_PROTOCOL,
        max: HELLO_MAX_PROTOCOL,
        tenant,
        agentId,
        instanceId,
        bootId,
        nonce: crypto.randomUUID(),
        resume: null,
        capabilities: [...helloCapabilities],
        clientTime: new Date().toISOString(),
      }),
    buildAttest: () =>
      Attest.build({
        // The rotation-gate attestation: the fingerprints of the server-pin
        // set baked into this binary; the hub hashes them like the v1
        // `pins` frame hash was hashed.
        pins: [...fingerprints],
        posture,
        binaryVersion,
        ...(inventory === undefined ? {} : { inventory }),
      }),
    handlers: {
      onStateChange(tunnelState: TunnelSessionState): void {
        if (stopRequested) return;
        if (tunnelState === "connecting") {
          // A fresh attempt: the no-data diagnostics start over (the v1
          // `receivedAny` reset on every connect).
          sawServerBytes = false;
          // A retry after a planned shutdown BYE keeps the session's state
          // until its outcome (see `deferredRetry`).
          if (deferredRetry) return;
          setState("connecting");
        } else if (tunnelState === "connected") {
          deferredRetry = false;
          setState("ready");
        } else if (tunnelState === "stopped") {
          // A stopped session with no stop() call is the policy's terminal
          // decision (already announced with its code); without one it is a
          // plain close.
          setState(terminalCode !== undefined ? "terminal" : "closed");
        }
      },

      onWelcome(welcome: Welcome): void {
        sessionId = welcome.sessionId;
        protocolVersion = welcome.version;
        capabilities = [...welcome.capabilities];
        limits = parseLimits(welcome.limits);
        sawServerBytes = true;
        // The rotation gate: a fresh welcome means a fresh host, not a
        // duplicate binary (v1 reset the duplicate counter on `welcome`).
        policy.resetDuplicates();
      },

      onDisconnected(info: TunnelCloseInfo): void {
        // The masked retry cycle ends here: whatever the policy decides next
        // (backoff, terminal) is announced with full state.
        deferredRetry = false;
        // Diagnostics only; the reconnect policy owns the retry decision.
        if (sawServerBytes) return;
        if (info.code === 4408) {
          log(
            `exclave channel stalled: no server response from ${host}:${options.tcpPort} ` +
              `within ${welcomeTimeoutMs}ms — the TLS handshake did not complete ` +
              `(wrong address, silent drop, or a server-side failure); retrying`,
          );
        } else if (info.code === 1006 && info.initiatedBy === "transport") {
          // A dial that never completed the handshake, or a socket that died
          // before the server spoke: same class as the v1 silent failure.
          log(
            `exclave channel: ${host}:${options.tcpPort} produced no server data before ` +
              `closing (${info.reason}) — usually a failed TLS handshake; check the dial ` +
              `address and the server logs (server identity is the pinned certificate, ` +
              `not the hostname)`,
          );
        }
      },

      onResult(result) {
        deliverMessage(result);
      },

      onOpError(error) {
        deliverMessage(error);
      },

      onEvent(event) {
        for (const callback of eventCallbacks) {
          try {
            callback(event);
          } catch {
            // Subscribers own their errors; the EVENT_ACK still goes out.
          }
        }
      },

      onDrain(drain) {
        for (const callback of drainCallbacks) {
          try {
            callback(drain);
          } catch {
            // Subscribers own their errors; the DRAIN_ACK still goes out.
          }
        }
      },
    },
  });

  session.start();

  return {
    state: () => state,
    sessionId: () => sessionId,
    isReady: () => state === "ready",
    protocolVersion: () => protocolVersion,
    capabilities: () => [...capabilities],
    limits: () => ({ ...limits }),
    hasSecretsProtocol: () => protocolVersion !== null && protocolVersion >= 1,

    send(message: ExclaveOutboundMessage): boolean {
      return session.send(message);
    },

    onMessage(callback) {
      messageCallbacks.push(callback);
    },
    onEvent(callback) {
      eventCallbacks.push(callback);
    },
    onDrain(callback) {
      drainCallbacks.push(callback);
    },
    onStateChange(callback) {
      stateCallbacks.push(callback);
    },

    stop(): Promise<void> {
      stopRequested = true;
      setState("closed");
      // The closing BYE goes through the kernel's graceful close: the FIN
      // follows the last queued byte, and the promise resolves on the
      // terminal transition of the tunnel.
      return session.stop(1000, "client_shutdown");
    },
  };
}
