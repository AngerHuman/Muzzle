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
  private bufferedError: Error | null = null;
  private bufferedClose = false;
  private closed = false;

  constructor(private readonly socket: Bun.Socket<undefined>) {}

  write(chunk: Uint8Array): number | boolean {
    try {
      return this.socket.write(chunk);
    } catch {
      return false;
    }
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
    if (this.bufferedError !== null) {
      const err = this.bufferedError;
      this.bufferedError = null;
      hooks.onError(err);
    }
    if (this.bufferedClose) {
      this.bufferedClose = false;
      hooks.onClose(false);
    }
  }

  receive(data: Uint8Array): void {
    if (this.target !== null) this.target.onData(data);
    // Bun may reuse the underlying buffer after the callback; a chunk that
    // waits for `attach` must own its bytes.
    else this.buffered.push(data.slice());
  }

  drained(): void {
    this.target?.onDrain();
  }

  closedByPeer(hadError: boolean): void {
    if (this.closed) return;
    this.closed = true;
    if (this.target !== null) this.target.onClose(hadError);
    else this.bufferedClose = true;
  }

  errored(err: Error): void {
    if (this.target !== null) this.target.onError(err);
    else this.bufferedError = err;
  }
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
  tls?: Bun.TLSOptions;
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
  let server: Bun.TCPSocketListener<undefined> | null = null;
  const connections = new Map<Bun.Socket<undefined>, BunByteSocket>();
  const published = new Set<Bun.Socket<undefined>>();

  function peerOf(socket: Bun.Socket<undefined>): PeerIdentity {
    const certificate = peerCertificate(socket);
    return {
      fingerprint: certificate === null ? "" : normalizeFingerprint(certificate.fingerprint256),
      remoteAddress: socket.remoteAddress,
    };
  }

  return {
    get hostname(): string | null {
      return server?.hostname ?? null;
    },
    get port(): number | null {
      return server?.port ?? null;
    },
    async listen(onAccepted) {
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
        onAccepted(accepted);
      }

      server = Bun.listen({
        hostname,
        port: requestedPort,
        tls: options.tls,
        socket: {
          open(socket) {
            const adapter = new BunByteSocket(socket);
            connections.set(socket, adapter);
            // For plain TCP `handshake` never fires; TLS sockets are only
            // published once the peer certificate is available.
            if (!useTls) publish(socket, adapter);
          },
          handshake(socket, success, authorizationError) {
            const adapter = connections.get(socket);
            if (adapter === undefined) return;
            // Bun can report `success: true` together with a non-null
            // authorization error (for example an untrusted client cert);
            // mTLS must not publish such a peer.
            if (!success || authorizationError !== null) {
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
          close(socket) {
            const adapter = connections.get(socket);
            connections.delete(socket);
            published.delete(socket);
            adapter?.closedByPeer(false);
          },
          error(socket, error) {
            connections.get(socket)?.errored(error);
          },
        },
      });
      return {
        close: async () => {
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
   * disabled: the exact certificate is the identity, as in the v1 client.
   */
  tls?: Bun.TLSOptions;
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

  return {
    async dial(signal: AbortSignal): Promise<ConnectedSocket> {
      if (signal.aborted) throw new Error("dial aborted");
      let adapter: BunByteSocket | null = null;
      let socketRef: Bun.Socket<undefined> | null = null;
      let aborted = false;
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
              if (success && pinning && !matchesPins(socket, fingerprints, spkiPins)) {
                pinMismatch = true;
                socket.terminate();
              }
              settleHandshake?.();
            },
            data(_socket, data) {
              adapter?.receive(data);
            },
            drain() {
              adapter?.drained();
            },
            close() {
              adapter?.closedByPeer(false);
            },
            error(_socket, error) {
              adapter?.errored(error);
            },
          },
        });

        await Promise.race([connecting, abortPromise]);
        if (useTls && !handshakeSettled) {
          // Bun resolves the connect promise after the handshake on current
          // versions; waiting here keeps the pin check ordered even if that
          // changes.
          await Promise.race([handshakePromise, abortPromise]);
        }
        if (aborted || signal.aborted) throw new Error("dial aborted");
        if (useTls && !handshakeOk) {
          throw handshakeError ?? new Error("TLS handshake failed");
        }
        if (pinMismatch) {
          throw new ExclavePinError("TLS certificate pin mismatch");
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
