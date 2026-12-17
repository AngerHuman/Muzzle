/**
 * Owner-side UDS listener for the unprivileged MCP multiplexer
 * (design: docs/design/mcp-multiplexer.md §2, §3.3, Task 4).
 *
 * The owner accepts many proxy connections; every connection gets its own
 * `McpHandler` (era/legacyInitialized are per agent), its own `LineSplitter`
 * and its own `BoundedSocketWriter`, so one slow or misbehaving proxy is
 * terminated without touching the others. Half-close is honoured: a proxy
 * that ends its write side right after its last request keeps the connection
 * open until every in-flight answer has been written.
 *
 * Not their layer: `session`, `TcpApi`, `peercred`, uid/gid and `sudo` — the
 * multiplexer is a coordination mechanism, not a security boundary.
 */

import { chmodSync, unlinkSync } from "node:fs";

import { LineSplitter, MAX_MESSAGE_BYTES } from "../framing";
import type { JsonRpcRequest, McpHandler } from "../mcp";
import { safeParse } from "../utils";
import { BoundedSocketWriter } from "./socket-writer";
import type { ListenResult } from "./types";

export interface MuxServerOptions {
  createHandler: () => McpHandler;
  log: (msg: string) => void;
  /** Test hook; defaults to MAX_MESSAGE_BYTES (16 MiB). */
  maxMessageBytes?: number;
}

export interface MuxServer {
  listen(socketPath: string): ListenResult;
  connections(): number;
  onEmpty(cb: () => void): void;
  stop(): Promise<void>;
}

interface ConnState {
  splitter: LineSplitter;
  /** Per-connection MCP handler — era/legacyInitialized are per proxy. */
  handler: McpHandler;
  /** Bounded writer: partial writes are queued and flushed on `drain`. */
  writer: BoundedSocketWriter;
  closed: boolean;
  /** Requests still being answered on this connection. */
  pending: number;
  /** The proxy half-closed its write side; close once nothing is pending. */
  peerEnded: boolean;
}

type Conn = Bun.Socket<ConnState>;

export function createMuxServer(options: MuxServerOptions): MuxServer {
  const { createHandler, log } = options;
  const maxMessageBytes = options.maxMessageBytes ?? MAX_MESSAGE_BYTES;

  const connections = new Map<Conn, ConnState>();
  let listener: Bun.UnixSocketListener<ConnState> | undefined;
  let boundPath: string | undefined;
  let stopping = false;
  let stopPromise: Promise<void> | undefined;
  let onEmptyCallback: (() => void) | undefined;

  /**
   * A proxy may half-close right after its last request (`echo … | binary`),
   * so the socket stays open until every in-flight answer is written —
   * including the backlog the kernel has not accepted yet — and only then
   * closes; otherwise the last tool result is silently lost.
   */
  const maybeClose = (socket: Conn, state: ConnState): void => {
    if (state.closed || !state.peerEnded || state.pending > 0 || state.writer.busy) return;
    try {
      socket.end();
    } catch {
      // Already gone; the close handler cleans up.
    }
  };

  const handleLine = async (socket: Conn, state: ConnState, line: string): Promise<void> => {
    if (state.closed || line.trim() === "") return;

    const message = safeParse<JsonRpcRequest>(line, log);
    if (!message) return;

    state.pending += 1;
    try {
      const response = await state.handler.handle(message);
      if (response && !state.closed) {
        state.writer.writeText(`${JSON.stringify({ jsonrpc: "2.0", ...response })}\n`);
      }
    } finally {
      state.pending -= 1;
      maybeClose(socket, state);
    }
  };

  const describeError = (error: unknown): string =>
    error instanceof Error ? error.message : String(error);

  return {
    listen(socketPath) {
      try {
        listener = Bun.listen<ConnState>({
          unix: socketPath,
          allowHalfOpen: true,
          socket: {
            open(socket) {
              let handler: McpHandler;
              try {
                handler = createHandler();
              } catch (error) {
                log(`mux connection rejected: ${describeError(error)}`);
                socket.terminate();
                return;
              }

              const state: ConnState = {
                splitter: new LineSplitter({
                  maxBytes: maxMessageBytes,
                  onLine: (line) => {
                    // A non-Error throw from the handler must not become an
                    // unhandled rejection on the socket's callback path.
                    void handleLine(socket, state, line).catch((error) => {
                      log(`mux request failed: ${describeError(error)}`);
                    });
                  },
                  onOversized: (bytes) => log(`mux message exceeded ${bytes} bytes, discarded`),
                }),
                handler,
                writer: new BoundedSocketWriter(socket),
                closed: false,
                pending: 0,
                peerEnded: false,
              };
              socket.data = state;
              connections.set(socket, state);
            },
            data(socket, chunk) {
              socket.data?.splitter.push(chunk);
            },
            drain(socket) {
              const state = connections.get(socket);
              if (!state) return;
              state.writer.drain();
              maybeClose(socket, state);
            },
            end(socket) {
              const state = connections.get(socket);
              if (!state) return;
              state.peerEnded = true;
              // A trailing partial line (no newline before EOF) is a real
              // message — route it through the same handleLine path.
              const tail = state.splitter.flush();
              if (tail !== undefined && tail.trim() !== "") {
                void handleLine(socket, state, tail).catch((error) => {
                  log(`mux request failed: ${describeError(error)}`);
                });
              }
              maybeClose(socket, state);
            },
            close(socket) {
              const state = connections.get(socket);
              if (state) {
                state.closed = true;
                state.splitter.reset();
                state.writer.reset();
              }
              connections.delete(socket);
              if (connections.size === 0 && !stopping) onEmptyCallback?.();
            },
            error(_socket, error) {
              log(`mux socket error: ${error.message}`);
            },
          },
        });
      } catch (error) {
        const code = (error as { code?: string })?.code ?? "unknown";
        return { ok: false, code: String(code), error: String(error) };
      }

      boundPath = socketPath;

      // The mode is set after bind: the umask would otherwise decide it. A
      // failure here must not leave a live listener and a stale socket file.
      try {
        chmodSync(socketPath, 0o600);
      } catch (error) {
        listener?.stop(true);
        listener = undefined;
        try {
          unlinkSync(socketPath);
        } catch {
          // Best effort.
        }
        const code = (error as { code?: string })?.code ?? "unknown";
        return { ok: false, code: String(code), error: String(error) };
      }

      return { ok: true };
    },

    connections: () => connections.size,

    onEmpty(cb) {
      onEmptyCallback = cb;
    },

    stop(): Promise<void> {
      // Idempotent: a second stop() must resolve with the first one, and
      // `stopping` keeps the close handlers from firing onEmpty during
      // shutdown.
      stopPromise ??= (async () => {
        stopping = true;
        for (const socket of Array.from(connections.keys())) {
          try {
            socket.end();
          } catch {
            // Already gone.
          }
        }
        connections.clear();
        listener?.stop(true);
        listener = undefined;
        if (boundPath !== undefined) {
          try {
            unlinkSync(boundPath);
          } catch {
            // Best effort: a leftover socket is removed by the next start.
          }
          boundPath = undefined;
        }
      })();
      return stopPromise;
    },
  };
}
