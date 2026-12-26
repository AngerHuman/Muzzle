/**
 * Integration tests for the Bun transport adapters over real loopback TCP.
 *
 * These cover the parts that cannot be faked with `MemorySocketPair`: Bun's
 * partial `write` return, `drain` timing, and the fact that `open`/`data` can
 * fire before the host has built its `Tunnel` (the adapter must buffer).
 */

import { describe, expect, test } from "bun:test";
import { type BunListener, createBunDialer, createBunListener } from "./bun";
import type { ByteSocket, SocketHooks } from "./types";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

async function waitFor(label: string, predicate: () => boolean, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error(`waitFor: ${label} timed out`);
    await sleep(2);
  }
}

interface Recorder {
  readonly hooks: SocketHooks;
  readonly chunks: Uint8Array[];
  readonly errors: Error[];
  bytes(): number;
  text(): string;
  closed(): boolean;
  drains(): number;
}

function recorder(onDrain?: () => void): Recorder {
  const chunks: Uint8Array[] = [];
  const errors: Error[] = [];
  let closed = false;
  let drains = 0;
  return {
    chunks,
    errors,
    hooks: {
      onData(chunk) {
        chunks.push(chunk);
      },
      onDrain() {
        drains++;
        onDrain?.();
      },
      onClose() {
        closed = true;
      },
      onError(err) {
        errors.push(err);
      },
    },
    bytes() {
      return chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    },
    text() {
      return decoder.decode(Buffer.concat(chunks));
    },
    closed() {
      return closed;
    },
    drains() {
      return drains;
    },
  };
}

async function bind(onAccepted: (socket: ByteSocket) => SocketHooks): Promise<{
  listener: BunListener;
  handle: { close(): Promise<void> };
  accepted: ByteSocket[];
}> {
  const listener = createBunListener({ port: 0 });
  const accepted: ByteSocket[] = [];
  const handle = await listener.listen((connection) => {
    accepted.push(connection.socket);
    connection.attach(onAccepted(connection.socket));
  });
  return { listener, handle, accepted };
}

describe("Bun adapters", () => {
  test("round-trips bytes in both directions over loopback", async () => {
    const serverRec = recorder();
    const { listener, handle, accepted } = await bind(() => serverRec.hooks);
    expect(listener.port).not.toBeNull();

    const dialer = createBunDialer({ port: listener.port as number });
    const clientRec = recorder();
    const connection = await dialer.dial(new AbortController().signal);
    connection.attach(clientRec.hooks);

    connection.socket.write(encoder.encode("ping"));
    await waitFor("server sees ping", () => serverRec.text() === "ping");

    const serverSocket = accepted[0];
    if (serverSocket === undefined) throw new Error("no accepted socket");
    serverSocket.write(encoder.encode("pong"));
    await waitFor("client sees pong", () => clientRec.text() === "pong");

    connection.socket.end();
    await waitFor("the server sees the close", () => serverRec.closed());
    await handle.close();
  });

  test("buffers inbound bytes until the host attaches", async () => {
    const serverRec = recorder();
    // The server writes immediately on accept, before the client has built a
    // Tunnel; the client adapter must hold the chunk until attach.
    const { listener, handle } = await bind((socket) => {
      socket.write(encoder.encode("early"));
      return serverRec.hooks;
    });

    const dialer = createBunDialer({ port: listener.port as number });
    const connection = await dialer.dial(new AbortController().signal);
    await sleep(20);

    const clientRec = recorder();
    connection.attach(clientRec.hooks);
    await waitFor("the buffered chunk is replayed", () => clientRec.text() === "early");

    connection.socket.end();
    await handle.close();
  });

  test("honours Bun's partial write and the drain callback", async () => {
    const total = 16 * 1024 * 1024;
    const payload = new Uint8Array(total).fill(7);

    let drainResolve: (() => void) | null = null;
    const serverRec = recorder();
    const { listener, handle } = await bind(() => serverRec.hooks);

    const clientRec = recorder(() => {
      const resolve = drainResolve;
      drainResolve = null;
      resolve?.();
    });
    const dialer = createBunDialer({ port: listener.port as number });
    const connection = await dialer.dial(new AbortController().signal);
    connection.attach(clientRec.hooks);

    let offset = 0;
    let sawPartial = false;
    while (offset < total) {
      const written = connection.socket.write(payload.subarray(offset));
      if (typeof written !== "number") throw new Error("write failed");
      if (written < total - offset) sawPartial = true;
      offset += written;
      if (offset < total) {
        await new Promise<void>((resolve) => {
          drainResolve = resolve;
        });
      }
    }

    await waitFor("the server received every byte", () => serverRec.bytes() === total, 10_000);
    expect(sawPartial).toBe(true);

    connection.socket.end();
    await handle.close();
  });

  test("rejects a dial on an already-aborted signal", async () => {
    const dialer = createBunDialer({ port: 1 });
    await expect(dialer.dial(AbortSignal.abort())).rejects.toThrow("dial aborted");
  });

  test("end() delivers the close to the peer", async () => {
    const serverRec = recorder();
    const { listener, handle } = await bind(() => serverRec.hooks);
    const dialer = createBunDialer({ port: listener.port as number });
    const connection = await dialer.dial(new AbortController().signal);
    connection.attach(recorder().hooks);

    connection.socket.end();
    await waitFor("the server sees the close", () => serverRec.closed());
    await handle.close();
  });

  test("onAccept gates publishing and onClosed counts accepted peers", async () => {
    let acceptCalls = 0;
    let accepted = 0;
    let closed = 0;
    const listener = createBunListener({
      port: 0,
      onAccept: () => acceptCalls++ === 0,
      onClosed: () => {
        closed++;
      },
    });
    const handle = await listener.listen(() => {
      accepted++;
    });
    const dialer = createBunDialer({ port: listener.port as number });

    const first = await dialer.dial(new AbortController().signal);
    first.attach(recorder().hooks);
    await waitFor("the first peer is published", () => accepted === 1);

    // The gate refuses the second connection before it is published.
    await dialer.dial(new AbortController().signal).catch(() => undefined);
    await waitFor("the second connection was gated", () => acceptCalls === 2);
    expect(accepted).toBe(1);
    expect(closed).toBe(0);

    first.socket.end();
    await waitFor("the accepted peer is counted out", () => closed === 1);
    await handle.close();
  });

  test("onAccept and onClosed share one peer reference per socket, reported exactly once", async () => {
    const acceptedPeers: Array<{ remoteAddress: string }> = [];
    const closedPeers: Array<{ remoteAddress: string }> = [];
    const listener = createBunListener({
      port: 0,
      onAccept: (peer) => {
        acceptedPeers.push(peer);
        return true;
      },
      onClosed: (peer) => {
        closedPeers.push(peer);
      },
    });
    const handle = await listener.listen(() => {});
    const dialer = createBunDialer({ port: listener.port as number });

    const first = await dialer.dial(new AbortController().signal);
    first.attach(recorder().hooks);
    const second = await dialer.dial(new AbortController().signal);
    second.attach(recorder().hooks);
    await waitFor("both peers are accepted", () => acceptedPeers.length === 2);

    first.socket.end();
    await waitFor("the first peer close is reported", () => closedPeers.length === 1);
    // The exact reference admitted at accept is the one reported at close —
    // a host keying a Set on peer identity can delete on close.
    expect(closedPeers[0]).toBe(acceptedPeers[0]);

    second.socket.end();
    await waitFor("the second peer close is reported", () => closedPeers.length === 2);
    expect(closedPeers[1]).toBe(acceptedPeers[1]);

    // Exactly once per admitted socket: no duplicate close reports.
    await sleep(50);
    expect(closedPeers).toHaveLength(2);
    await handle.close();
  });
});
