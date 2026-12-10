/**
 * Bun transport adapters for the exclave channel (plain TCP).
 *
 * This entrypoint is the only place that knows about `Bun.listen`/`Bun.connect`.
 * It implements both transport ports with the same buffering rule: a socket may
 * receive bytes before the host has built its `Tunnel`, so the adapter holds
 * them until `attach(hooks)` and replays in order. TLS, mTLS identities and
 * certificate pinning land in Step 5b; plain TCP has no peer identity, so the
 * accepted socket carries an empty fingerprint for now.
 */

import type { ConnectedSocket, ExclaveDialer } from "./exclave";
import type { AcceptedSocket, HubListener, PeerIdentity } from "./hub";
import type { ByteSocket, SocketHooks } from "./types";

const DEFAULT_HOSTNAME = "127.0.0.1";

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
  let server: Bun.TCPSocketListener<undefined> | null = null;
  const connections = new Map<Bun.Socket<undefined>, BunByteSocket>();

  function peerOf(socket: Bun.Socket<undefined>): PeerIdentity {
    // Plain TCP has no certificate; mTLS will fill the fingerprint in Step 5b.
    return { fingerprint: "", remoteAddress: socket.remoteAddress };
  }

  return {
    get hostname(): string | null {
      return server?.hostname ?? null;
    },
    get port(): number | null {
      return server?.port ?? null;
    },
    async listen(onAccepted) {
      server = Bun.listen({
        hostname,
        port: requestedPort,
        socket: {
          open(socket) {
            const adapter = new BunByteSocket(socket);
            connections.set(socket, adapter);
            const accepted: AcceptedSocket = {
              socket: adapter,
              peer: peerOf(socket),
              attach(hooks) {
                adapter.attach(hooks);
              },
            };
            onAccepted(accepted);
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
}

/** `ExclaveDialer` backed by `Bun.connect`. */
export function createBunDialer(options: BunDialerOptions): ExclaveDialer {
  const hostname = options.hostname ?? DEFAULT_HOSTNAME;
  const port = options.port;

  return {
    async dial(signal: AbortSignal): Promise<ConnectedSocket> {
      if (signal.aborted) throw new Error("dial aborted");
      let adapter: BunByteSocket | null = null;
      let socketRef: Bun.Socket<undefined> | null = null;
      let aborted = false;
      let rejectAbort: ((err: Error) => void) | null = null;

      const abort = (): void => {
        aborted = true;
        // Assigned in `open`, which control-flow analysis cannot see.
        (socketRef as Bun.Socket<undefined> | null)?.terminate();
        rejectAbort?.(new Error("dial aborted"));
      };
      signal.addEventListener("abort", abort, { once: true });
      const abortPromise = new Promise<never>((_, reject) => {
        rejectAbort = reject;
      });

      try {
        const connecting = Bun.connect({
          hostname,
          port,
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
        if (aborted || signal.aborted) {
          // Assigned in `open`, which control-flow analysis cannot see.
          (socketRef as Bun.Socket<undefined> | null)?.terminate();
          throw new Error("dial aborted");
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
