import { encodeFrame, FRAME_BYE } from "@muzzle/protocol/frame";
import { pinsOfPem } from "@muzzle/protocol/x509";
import { clearPingTimer, clearWelcomeTimer, DEFAULT_WELCOME_TIMEOUT_MS } from "./heartbeat";
import { caBundle, pinsHash, serverCertFingerprints, serverSpkiPins, sigalgs } from "./identity";
import { endSocket, sendFrame, sendWire, writeWire } from "./mailbox";
import { clearReconnectTimer, createDefaultBackoff } from "./reconnect";
import { connect } from "./socket";
import { clearWriter, createSessionState, setState } from "./state";
import type { ExclaveSession, ExclaveSessionOptions, SessionRuntime, SessionState } from "./types";

/**
 * Assembles one session from the channel modules: the immutable runtime is
 * resolved once here (one X509Certificate parse per pinned cert — fingerprint,
 * SPKI pin, sigalgs and the pins hash all derive from it), the mutable state
 * starts blank, and the first dial is kicked off before returning.
 */
export function createExclaveSession(options: ExclaveSessionOptions): ExclaveSession {
  const url = new URL(options.baseUrl);
  const serverCerts = options.serverCerts ?? [options.serverCert];
  const pins = serverCerts.map((pem) => pinsOfPem(pem));
  const fingerprints = pins.map((entry) => entry.fingerprint);
  const runtime: SessionRuntime = {
    host: url.hostname,
    tcpPort: options.tcpPort,
    clientCert: options.clientCert,
    clientKey: options.clientKey,
    serverCerts,
    caBundle: caBundle(serverCerts),
    serverCertFingerprints: serverCertFingerprints(pins),
    serverSpkiPins: serverSpkiPins(pins),
    pinsHash: pinsHash(fingerprints),
    sigalgs: sigalgs([...serverCerts, options.clientCert]),
    backoff: options.backoff ?? createDefaultBackoff(),
    log: options.log ?? ((message: string) => console.error(message)),
    staleDelayMs: options.staleDelayMs,
    welcomeTimeoutMs: options.welcomeTimeoutMs ?? DEFAULT_WELCOME_TIMEOUT_MS,
  };
  const state: SessionState = createSessionState();
  state.connect = () => {
    void connect(state, runtime);
  };

  state.connect();

  return {
    state: () => state.state,
    sessionId: () => state.sessionId,
    isReady: () => state.state === "ready",
    protocolVersion: () => state.protocolVersion,
    capabilities: () => [...state.capabilities],
    limits: () => ({ ...state.limits }),
    hasSecretsProtocol: () => state.protocolVersion !== null && state.protocolVersion >= 1,
    send(payload) {
      return sendFrame(state, payload);
    },
    sendWire(wire) {
      return sendWire(state, wire);
    },
    onMessage(callback) {
      state.messageCallbacks.push(callback);
    },
    onStateChange(callback) {
      state.stateCallbacks.push(callback);
    },
    stop() {
      if (state.stopped) return;
      state.stopped = true;
      clearPingTimer(state);
      clearReconnectTimer(state);
      clearWelcomeTimer(state);
      setState(state, "closed");
      // The closing bye goes through the writer (a partial write must not be
      // dropped); the FIN follows the last queued byte, and the socket is
      // released by its own close handler.
      writeWire(state, encodeFrame(FRAME_BYE, { code: 1000, reason: "client_shutdown" }));
      endSocket(state);
      if (state.writer?.busy !== true) {
        state.socket = undefined;
        clearWriter(state);
      }
    },
  };
}
