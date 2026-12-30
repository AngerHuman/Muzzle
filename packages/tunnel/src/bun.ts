/**
 * Bun transport adapters for the exclave channel.
 *
 * This entrypoint is the only place that knows about `Bun.listen`/`Bun.connect`.
 * It implements both transport ports with the same buffering rule: a socket may
 * receive bytes before the host has built its `Tunnel`, so the adapter holds
 * them until `attach(hooks)` and replays in order.
 *
 * TLS specifics (Step 5b):
 * - The listener publishes an `AcceptedSocket` from the TLS `handshake` event,
 *   not `open`: Bun exposes the peer certificate only after the handshake, and
 *   the hub needs the fingerprint before it resolves the peer identity.
 * - The dialer supports certificate pinning. A mismatch terminates the socket
 *   and throws `ExclavePinError`, which the session maps to 4402.
 */

import { createHash, type X509Certificate } from "node:crypto";
import { type ConnectedSocket, type ExclaveDialer, ExclavePinError } from "./exclave";
import type { AcceptedSocket, HubListener, PeerIdentity } from "./hub";
import type { ByteSocket, SocketHooks } from "./types";

const DEFAULT_HOSTNAME = "127.0.0.1";
/** Cap on bytes held before `attach`; a peer cannot make the adapter buffer forever. */
const MAX_PRE_ATTACH_BYTES = 1 << 20;
/** Default `preTlsTimeoutMs`: 10 s for the TLS handshake before publishing. */
const DEFAULT_PRE_TLS_TIMEOUT_MS = 10_000;

/**
 * Bun's TLS options plus `sigalgs`. Bun 1.4.5 accepts `sigalgs` at runtime but
 * omits it from the type; ML-DSA-65 is not offered without it.
 */
export type BunTlsOptions = Bun.TLSOptions & { sigalgs?: string };

/** Lowercase hex, no colons — the form hosts embed as a pin. */
function normalizeFingerprint(fingerprint: string): string {
  return fingerprint.replace(/:/g, "").toLowerCase();
}

function peerCertificate(socket: Bun.Socket<undefined>): X509Certificate | null {
  try {
    return socket.getPeerX509Certificate() ?? null;
  } catch {
    return null;
  }
}

function spkiPinOf(certificate: X509Certificate): string {
  const spki = certificate.publicKey.export({ type: "spki", format: "der" });
  return `sha256/${createHash("sha256").update(spki).digest("base64")}`;
}

function matchesPins(
  socket: Bun.Socket<undefined>,
  fingerprints: ReadonlySet<string>,
  spkiPins: ReadonlySet<string>,
): boolean {
  const certificate = peerCertificate(socket);
  if (certificate === null) return false;
  if (fingerprints.has(normalizeFingerprint(certificate.fingerprint256))) return true;
  return spkiPins.has(spkiPinOf(certificate));
}

/**
 * A `Bun.Socket` behind the kernel's `ByteSocket` seam. `write` forwards Bun's
 * byte count (it may be partial; the kernel queues the rest and waits for
 * `onDrain`), and inbound data/error/close are buffered until `attach`.
 */
class BunByteSocket implements ByteSocket {
  private target: SocketHooks | null = null;
  private readonly buffered: Uint8Array[] = [];
  private bufferedBytes = 0;
  private bufferedError: Error | null = null;
  private bufferedClose: { hadError: boolean } | null = null;
  private closed = false;

  constructor(private readonly socket: Bun.Socket<undefined>) {}

  write(chunk: Uint8Array): number | boolean {
    // Let the exception travel: `BoundedWriter.socketWrite` catches it and
    // kills the writer, so a dead socket is a transport failure, never a
    // backpressure signal.
    return this.socket.write(chunk);
  }

  end(): void {
    try {
      this.socket.end();
    } catch {
      // The socket is already gone; the kernel will see the close.
    }
  }

  terminate(): void {
    try {
      this.socket.terminate();
    } catch {
      // Same as end(): nothing left to terminate.
    }
  }

  attach(hooks: SocketHooks): void {
    if (this.target !== null) throw new Error("socket hooks already attached");
    this.target = hooks;
    for (const chunk of this.buffered) hooks.onData(chunk);
    this.buffered.length = 0;
    this.bufferedBytes = 0;
    if (this.bufferedError !== null) {
      const err = this.bufferedError;
      this.bufferedError = null;
      hooks.onError(err);
    }
    if (this.bufferedClose !== null) {
      const { hadError } = this.bufferedClose;
      this.bufferedClose = null;
      hooks.onClose(hadError);
    }
  }

  receive(data: Uint8Array): void {
    if (this.target !== null) {
      this.target.onData(data);
      return;
    }
    // Bun may reuse the underlying buffer after the callback; a chunk that
    // waits for `attach` must own its bytes.
    if (this.bufferedBytes + data.length > MAX_PRE_ATTACH_BYTES) {
      this.buffered.length = 0;
      this.bufferedBytes = 0;
      this.closed = true;
      this.bufferedClose = { hadError: true };
      try {
        this.socket.terminate();
      } catch {
        // Already gone.
      }
      return;
    }
    this.buffered.push(data.slice());
    this.bufferedBytes += data.length;
  }

  drained(): void {
    this.target?.onDrain();
  }

  closedByPeer(hadError: boolean): void {
    if (this.closed) return;
    this.closed = true;
    if (this.target !== null) this.target.onClose(hadError);
    else this.bufferedClose = { hadError };
  }

  errored(err: Error): void {
    if (this.target !== null) this.target.onError(err);
    else this.bufferedError = err;
  }
}

/**
 * One accepted socket's pre-handshake peer record. The listener constructs
 * exactly ONE object per accepted socket and passes that same reference to
 * `onAccept` (at `open`) and to `onClosed` (at `close`), so a host can key
 * its admission bookkeeping on object identity (e.g. a Set of peers)
 * instead of re-matching freshly built literals.
 */
export interface AcceptedPeer {
  remoteAddress: string;
}

export interface BunListenerOptions {
  /** Interface to bind; defaults to 127.0.0.1. */
  hostname?: string;
  /** Port to bind; 0 asks the OS for a free one. */
  port?: number;
  /**
   * TLS settings passed to `Bun.listen`. mTLS needs `ca`, `cert`, `key`,
   * `requestCert: true` and `rejectUnauthorized: true`.
   */
  tls?: BunTlsOptions;
  /**
   * Pre-handshake gate, called on `open` before the TLS handshake. Returning
   * false terminates the connection without it ever reaching `onAccepted`;
   * this is where a host keeps connection/per-IP caps.
   */
  onAccept?: (peer: AcceptedPeer) => boolean;
  /** Called when a connection that passed `onAccept` closes; same peer reference. */
  onClosed?: (peer: AcceptedPeer) => void;
  /**
   * Timeout on the TLS handshake before the socket is published; `<= 0`
   * disables it. A client that connects but never handshakes (slowloris)
   * must not hold a connection slot forever. Plain TCP listeners ignore it.
   * Default 10 000.
   */
  preTlsTimeoutMs?: number;
}

/** A bound listener: `port` is only known after `HubServer.listen()` resolved. */
export interface BunListener extends HubListener {
  readonly hostname: string | null;
  readonly port: number | null;
}

/** `HubListener` backed by `Bun.listen`. */
export function createBunListener(options: BunListenerOptions = {}): BunListener {
  const hostname = options.hostname ?? DEFAULT_HOSTNAME;
  const requestedPort = options.port ?? 0;
  const useTls = options.tls !== undefined;
  const preTlsTimeoutMs = options.preTlsTimeoutMs ?? DEFAULT_PRE_TLS_TIMEOUT_MS;
  let server: Bun.TCPSocketListener<undefined> | null = null;
  const connections = new Map<Bun.Socket<undefined>, BunByteSocket>();
  const published = new Set<Bun.Socket<undefined>>();
  /**
   * The canonical admitted-peer set: one stored peer record per socket that
   * passed `onAccept`. Doubles as the counted-set guard in `close` — a
   * refused socket never stored a peer, so its close reports nothing.
   */
  const peers = new Map<Bun.Socket<undefined>, AcceptedPeer>();
  /** Slowloris guard: one pending TLS-handshake deadline per open socket. */
  const preTlsTimers = new Map<Bun.Socket<undefined>, ReturnType<typeof setTimeout>>();

  function peerOf(socket: Bun.Socket<undefined>): PeerIdentity {
    const certificate = peerCertificate(socket);
    return {
      fingerprint: certificate === null ? "" : normalizeFingerprint(certificate.fingerprint256),
      remoteAddress: socket.remoteAddress,
    };
  }

  function clearPreTlsTimer(socket: Bun.Socket<undefined>): void {
    const timer = preTlsTimers.get(socket);
    if (timer !== undefined) {
      clearTimeout(timer);
      preTlsTimers.delete(socket);
    }
  }

  return {
    get hostname(): string | null {
      return server?.hostname ?? null;
    },
    get port(): number | null {
      return server?.port ?? null;
    },
    async listen(onAccepted) {
      // The server default is to verify client certificates; a host that
      // deliberately sets `rejectUnauthorized: false` (the ENROLL path with an
      // as-yet-unknown self-signed client cert) keeps the peer, error and all.
      const enforceClientChain = options.tls?.rejectUnauthorized !== false;

      function publish(socket: Bun.Socket<undefined>, adapter: BunByteSocket): void {
        if (published.has(socket)) return;
        published.add(socket);
        const accepted: AcceptedSocket = {
          socket: adapter,
          peer: peerOf(socket),
          attach(hooks) {
            adapter.attach(hooks);
          },
        };
        // T3: the host's accept handler may be async — a rejected promise
        // must not surface as an unhandled rejection nor leave a
        // half-published socket open.
        try {
          const result = onAccepted(accepted);
          if (result instanceof Promise) {
            result.catch(() => {
              try {
                adapter.terminate();
              } catch {
                // Already gone.
              }
            });
          }
        } catch {
          try {
            adapter.terminate();
          } catch {
            // Already gone.
          }
        }
      }

      server = Bun.listen({
        hostname,
        port: requestedPort,
        tls: options.tls,
        socket: {
          open(socket) {
            // One peer record per accepted socket: the exact reference
            // handed to `onAccept` here is the one `close` hands back to
            // `onClosed`.
            const peer: AcceptedPeer = { remoteAddress: socket.remoteAddress ?? "" };
            if (options.onAccept !== undefined) {
              let allowed: boolean;
              try {
                allowed = options.onAccept(peer);
              } catch {
                allowed = false;
              }
              if (!allowed) {
                socket.terminate();
                return;
              }
            }
            peers.set(socket, peer);
            const adapter = new BunByteSocket(socket);
            connections.set(socket, adapter);
            // Slowloris guard: a client that connects but never completes the
            // TLS handshake must not hold the slot forever. Disarmed by
            // `handshake` (success or failure) and by the socket's `close`.
            if (useTls && preTlsTimeoutMs > 0) {
              preTlsTimers.set(
                socket,
                setTimeout(() => {
                  try {
                    socket.terminate();
                  } catch {
                    // Already gone; the close path owns the rest.
                  }
                }, preTlsTimeoutMs),
              );
            }
            // For plain TCP `handshake` never fires; TLS sockets are only
            // published once the peer certificate is available.
            if (!useTls) publish(socket, adapter);
          },
          handshake(socket, success, authorizationError) {
            clearPreTlsTimer(socket);
            const adapter = connections.get(socket);
            if (adapter === undefined) return;
            // Bun can report `success: true` together with a non-null
            // authorization error (for example an untrusted client cert).
            // With verification enabled that must never be published; with
            // `rejectUnauthorized: false` the hub's auth port decides.
            if (!success || (enforceClientChain && authorizationError !== null)) {
              socket.terminate();
              return;
            }
            publish(socket, adapter);
          },
          data(socket, data) {
            connections.get(socket)?.receive(data);
          },
          drain(socket) {
            connections.get(socket)?.drained();
          },
          close(socket, error) {
            clearPreTlsTimer(socket);
            const adapter = connections.get(socket);
            connections.delete(socket);
            published.delete(socket);
            // The stored record is the exact reference `onAccept` received;
            // a socket refused at the gate never stored one, so its close
            // reports nothing (exactly once per admitted socket).
            const peer = peers.get(socket);
            if (peer !== undefined) {
              peers.delete(socket);
              try {
                options.onClosed?.(peer);
              } catch {
                // Host bookkeeping must not break the listener.
              }
            }
            adapter?.closedByPeer(error !== undefined);
          },
          error(socket, error) {
            connections.get(socket)?.errored(error);
          },
        },
      });
      return {
        close: async () => {
          for (const timer of preTlsTimers.values()) clearTimeout(timer);
          preTlsTimers.clear();
          server?.stop(true);
          server = null;
        },
      };
    },
  };
}

export interface BunDialerOptions {
  /** Interface to connect to; defaults to 127.0.0.1. */
  hostname?: string;
  port: number;
  /**
   * TLS settings passed to `Bun.connect`. When `pins`/`spkiPins` are set and
   * `rejectUnauthorized` is not explicit, chain/hostname verification is
   * disabled: the exact certificate is the identity.
   */
  tls?: BunTlsOptions;
  /** Normalized sha256 certificate fingerprints (hex, no colons). */
  pins?: readonly string[];
  /** RFC 7469 SPKI pins (`sha256/<base64>`). */
  spkiPins?: readonly string[];
}

/** `ExclaveDialer` backed by `Bun.connect`. */
export function createBunDialer(options: BunDialerOptions): ExclaveDialer {
  const hostname = options.hostname ?? DEFAULT_HOSTNAME;
  const port = options.port;
  const fingerprints = new Set((options.pins ?? []).map(normalizeFingerprint));
  const spkiPins = new Set(options.spkiPins ?? []);
  const pinning = fingerprints.size > 0 || spkiPins.size > 0;
  const useTls = options.tls !== undefined;
  const tls =
    options.tls === undefined
      ? undefined
      : {
          ...options.tls,
          // A pin is an exact-certificate identity; leave the chain/hostname
          // check off unless the host explicitly asked for it.
          ...(pinning && options.tls.rejectUnauthorized === undefined
            ? { rejectUnauthorized: false }
            : {}),
        };
  // A pin replaces chain verification only when the host did not ask for it.
  const enforceChain = tls?.rejectUnauthorized !== false;

  return {
    async dial(signal: AbortSignal): Promise<ConnectedSocket> {
      if (signal.aborted) throw new Error("dial aborted");
      let adapter: BunByteSocket | null = null;
      let socketRef: Bun.Socket<undefined> | null = null;
      let aborted = false;
      /** Positive proof: the peer certificate matched a pin. */
      let pinVerified = false;
      let pinMismatch = false;
      let handshakeSettled = false;
      let handshakeOk = false;
      let handshakeError: Error | null = null;
      let settleHandshake: (() => void) | null = null;
      let rejectAbort: ((err: Error) => void) | null = null;

      const handshakePromise = new Promise<void>((resolve) => {
        settleHandshake = resolve;
      });
      const abort = (): void => {
        aborted = true;
        // Assigned in `open`, which control-flow analysis cannot see.
        (socketRef as Bun.Socket<undefined> | null)?.terminate();
        rejectAbort?.(new Error("dial aborted"));
        settleHandshake?.();
      };
      signal.addEventListener("abort", abort, { once: true });
      const abortPromise = new Promise<never>((_, reject) => {
        rejectAbort = reject;
      });

      /** A socket that dies mid-handshake must not hang the handshake wait. */
      const failHandshake = (error: Error): void => {
        if (!useTls || handshakeSettled) return;
        handshakeSettled = true;
        handshakeOk = false;
        handshakeError = error;
        settleHandshake?.();
      };

      try {
        const connecting = Bun.connect({
          hostname,
          port,
          tls,
          socket: {
            open(socket) {
              socketRef = socket;
              if (aborted) {
                socket.terminate();
                return;
              }
              // `open` fires before the connect promise resolves; the adapter
              // exists from here so no early byte is dropped.
              adapter = new BunByteSocket(socket);
            },
            handshake(socket, success, error) {
              handshakeSettled = true;
              handshakeOk = success;
              handshakeError = error;
              // The pin is the identity: check it even when Bun reports a
              // hostname/SAN verdict, because that verdict is irrelevant under
              // `rejectUnauthorized: false` + pins. A wrong pin is a mismatch
              // even when Bun already failed the handshake (a SAN verdict can
              // come back as `success: false` while the certificate is still
              // available): the certificate is the identity we compare. With
              // no certificate at all the handshake error owns the outcome.
              if (pinning) {
                const certificate = peerCertificate(socket);
                if (certificate !== null) {
                  if (matchesPins(socket, fingerprints, spkiPins)) {
                    pinVerified = true;
                  } else {
                    pinMismatch = true;
                    socket.terminate();
                  }
                }
                // No certificate at all: the handshake error owns the outcome.
              }
              settleHandshake?.();
            },
            data(_socket, data) {
              adapter?.receive(data);
            },
            drain() {
              adapter?.drained();
            },
            close(_socket, error) {
              failHandshake(error ?? new Error("socket closed during TLS handshake"));
              adapter?.closedByPeer(error !== undefined);
            },
            error(_socket, error) {
              failHandshake(error);
              adapter?.errored(error);
            },
          },
        });

        // T21: when the abort wins the race below, `connecting` can still
        // settle later (the terminated socket fails the connect). Observe the
        // outcome explicitly so a late rejection is never unhandled,
        // independent of the race wiring.
        void connecting.catch(() => {});
        await Promise.race([connecting, abortPromise]);
        if (useTls && !handshakeSettled) {
          // Bun resolves the connect promise after the handshake on current
          // versions; waiting here keeps the pin check ordered even if that
          // changes.
          await Promise.race([handshakePromise, abortPromise]);
        }
        if (aborted || signal.aborted) throw new Error("dial aborted");
        // The pin is the identity and it is mandatory under `pinning`: a
        // handshake that never produced a matching certificate is an error,
        // not a "connected" dead socket. Chain/hostname verification applies
        // when the host explicitly asked for it (`enforceChain`); Bun can
        // report `success: true` together with an authorization error, so the
        // error is checked alongside the boolean. Every failure terminates the
        // socket before the throw — a rejected dial must not leak it.
        const terminateFailedTls = (): void => {
          // Assigned in `open`, which control-flow analysis cannot see.
          (socketRef as Bun.Socket<undefined> | null)?.terminate();
        };
        if (useTls) {
          if (pinning) {
            if (!pinVerified) {
              terminateFailedTls();
              throw pinMismatch
                ? new ExclavePinError("TLS certificate pin mismatch")
                : (handshakeError ?? new Error("TLS handshake failed"));
            }
            if (enforceChain && handshakeError !== null) {
              terminateFailedTls();
              throw handshakeError;
            }
          } else if (!handshakeOk || (enforceChain && handshakeError !== null)) {
            terminateFailedTls();
            throw handshakeError ?? new Error("TLS handshake failed");
          }
        }

        // `open` assigned it in a callback, which control-flow analysis does
        // not track; the cast keeps the null check honest.
        const bound = adapter as BunByteSocket | null;
        if (bound === null) throw new Error("Bun.connect resolved without opening a socket");
        return { socket: bound, attach: (hooks) => bound.attach(hooks) };
      } finally {
        signal.removeEventListener("abort", abort);
      }
    },
  };
}
