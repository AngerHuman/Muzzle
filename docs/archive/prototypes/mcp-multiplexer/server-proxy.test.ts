import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { LineSplitter } from "../framing";
import { createMcpHandler } from "../mcp";
import type { Tool } from "../tools";
import { runProxy } from "./proxy";
import { createMuxServer, type MuxServer } from "./server";

/** One stateless echo tool; enough to exercise the whole relay path. */
const tools = [
  {
    name: "echo",
    description: "echo",
    inputSchema: {},
    execute: async (input: unknown) => ({ echo: input }),
    toJSON: () => ({ name: "echo", description: "echo", inputSchema: {} }),
  },
] as unknown as Tool[];

const createHandler = () => createMcpHandler({ tools, log: () => {} });

/** Modern-revision marker: makes tools/call work without the handshake. */
const MODERN_META = { "io.modelcontextprotocol/protocolVersion": "2026-07-28" };

const tempDirs: string[] = [];
const servers: MuxServer[] = [];
const clients: Bun.Socket<undefined>[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-mux-"));
  tempDirs.push(dir);
  return dir;
}

function startServer(options?: { maxMessageBytes?: number }): {
  server: MuxServer;
  socketPath: string;
} {
  const dir = makeTempDir();
  const socketPath = join(dir, "mux.sock");
  const server = createMuxServer({ createHandler, log: () => {}, ...options });
  servers.push(server);
  return { server, socketPath };
}

afterEach(async () => {
  for (const socket of clients.splice(0)) {
    try {
      socket.end();
    } catch {
      // Already gone.
    }
  }
  for (const server of servers.splice(0)) {
    await server.stop();
  }
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

interface ParsedMessage {
  id?: number | string;
  method?: string;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

interface TestClient {
  send(message: unknown): void;
  sendRaw(text: string): void;
  next(): Promise<ParsedMessage>;
  readonly closed: Promise<void>;
  end(): void;
  shutdown(): void;
}

/**
 * A raw UDS client with a queue of parsed NDJSON messages: `next()` resolves
 * with the next answer regardless of when it arrives, so tests never race the
 * socket against the assertions.
 */
async function connectClient(socketPath: string): Promise<TestClient> {
  const queued: ParsedMessage[] = [];
  const waiters: ((message: ParsedMessage) => void)[] = [];
  let resolveClosed: () => void = () => {};
  const closed = new Promise<void>((resolve) => {
    resolveClosed = () => resolve();
  });

  const splitter = new LineSplitter({
    onLine: (line) => {
      const message = JSON.parse(line) as ParsedMessage;
      const waiter = waiters.shift();
      if (waiter) waiter(message);
      else queued.push(message);
    },
  });

  const socket = await Bun.connect<undefined>({
    unix: socketPath,
    socket: {
      data(_socket, chunk) {
        splitter.push(chunk);
      },
      close() {
        resolveClosed();
      },
    },
  });
  clients.push(socket);

  return {
    send(message) {
      void socket.write(`${JSON.stringify(message)}\n`);
    },
    sendRaw(text) {
      void socket.write(text);
    },
    next() {
      const message = queued.shift();
      if (message !== undefined) return Promise.resolve(message);
      return new Promise<ParsedMessage>((resolve) => {
        waiters.push(resolve);
      });
    },
    closed,
    end() {
      socket.end();
    },
    shutdown() {
      socket.shutdown();
    },
  };
}

/** The `echo` tool's answer text, parsed back into `{ echo: input }`. */
function echoedText(message: ParsedMessage): unknown {
  const content = message.result?.content as Array<{ type: string; text: string }> | undefined;
  return JSON.parse(content?.[0]?.text ?? "null");
}

async function waitFor(predicate: () => boolean, timeoutMs = 2_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error("waitFor timed out");
    await Bun.sleep(5);
  }
}

const encoder = new TextEncoder();
const jsonLine = (message: unknown): Uint8Array => encoder.encode(`${JSON.stringify(message)}\n`);

describe("createMuxServer", () => {
  test("each connection keeps its own MCP state (legacy handshake vs modern discover)", async () => {
    const { server, socketPath } = startServer();
    expect(server.listen(socketPath)).toEqual({ ok: true });

    const legacy = await connectClient(socketPath);
    const modern = await connectClient(socketPath);

    // Legacy agent: initialize, then tools/call BEFORE notifications/initialized.
    legacy.send({ jsonrpc: "2.0", id: 1, method: "initialize" });
    const initialized = await legacy.next();
    expect(initialized.error).toBeUndefined();
    legacy.send({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "echo", arguments: { x: 1 } },
    });

    // Modern agent: server/discover, then tools/call immediately — both at
    // the same time as the legacy agent's handshake.
    modern.send({ jsonrpc: "2.0", id: 1, method: "server/discover" });
    const discovered = await modern.next();
    expect(discovered.result?.resultType).toBe("complete");
    modern.send({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "echo", arguments: { y: 2 } },
    });

    const rejected = await legacy.next();
    expect(rejected.id).toBe(2);
    expect(rejected.error?.code).toBe(-32002);

    const modernCall = await modern.next();
    expect(modernCall.id).toBe(2);
    expect(modernCall.error).toBeUndefined();

    // Finish the legacy handshake; the same call now succeeds on that
    // connection — and only there, the handlers are per-connection.
    legacy.send({ jsonrpc: "2.0", method: "notifications/initialized" });
    legacy.send({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "echo", arguments: { x: 1 } },
    });
    const legacyCall = await legacy.next();
    expect(legacyCall.id).toBe(3);
    expect(legacyCall.error).toBeUndefined();
    expect(echoedText(legacyCall)).toEqual({ echo: { x: 1 } });
  });

  test("parallel tools/call from two clients each get their own answer", async () => {
    const { server, socketPath } = startServer();
    server.listen(socketPath);

    const a = await connectClient(socketPath);
    const b = await connectClient(socketPath);

    a.send({
      jsonrpc: "2.0",
      id: "a",
      method: "tools/call",
      params: { name: "echo", arguments: { who: "a" }, _meta: MODERN_META },
    });
    b.send({
      jsonrpc: "2.0",
      id: "b",
      method: "tools/call",
      params: { name: "echo", arguments: { who: "b" }, _meta: MODERN_META },
    });

    const [responseA, responseB] = await Promise.all([a.next(), b.next()]);
    expect(responseA.id).toBe("a");
    expect(responseB.id).toBe("b");
    expect(responseA.error).toBeUndefined();
    expect(responseB.error).toBeUndefined();
    expect(echoedText(responseA)).toEqual({ echo: { who: "a" } });
    expect(echoedText(responseB)).toEqual({ echo: { who: "b" } });
  });

  test("half-close: the answer to a request sent right before shutdown is not lost", async () => {
    const { server, socketPath } = startServer();
    server.listen(socketPath);

    const client = await connectClient(socketPath);
    client.send({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "echo", arguments: { x: 7 }, _meta: MODERN_META },
    });
    client.shutdown();

    const response = await client.next();
    expect(response.id).toBe(1);
    expect(response.error).toBeUndefined();
    expect(echoedText(response)).toEqual({ echo: { x: 7 } });

    // The owner closes its side once the last answer is out.
    await client.closed;
  });

  test("an oversized line is discarded and the next line still passes", async () => {
    const { server, socketPath } = startServer({ maxMessageBytes: 8 });
    server.listen(socketPath);

    const client = await connectClient(socketPath);
    // 10 bytes > the 8-byte cap: dropped, with a resync to the next newline.
    client.sendRaw("0123456789\n");
    // The cap also bounds what passes: a minimal valid request fits in 8
    // bytes and proves the splitter kept working (unknown method → -32601).
    client.sendRaw(`{"id":1}\n`);

    const response = await client.next();
    expect(response.id).toBe(1);
    expect(response.error?.code).toBe(-32601);
  });

  test("connections() and onEmpty track the connection lifecycle", async () => {
    const { server, socketPath } = startServer();
    server.listen(socketPath);
    expect(server.connections()).toBe(0);

    let emptyFired = false;
    let resolveEmpty: () => void = () => {};
    const empty = new Promise<void>((resolve) => {
      resolveEmpty = resolve;
    });
    server.onEmpty(() => {
      emptyFired = true;
      resolveEmpty();
    });

    const client = await connectClient(socketPath);
    await waitFor(() => server.connections() === 1);
    expect(server.connections()).toBe(1);

    client.end();
    await empty;
    await client.closed;
    expect(emptyFired).toBe(true);
    expect(server.connections()).toBe(0);
  });

  test("EADDRINUSE: a second server cannot listen on the same path", async () => {
    const dir = makeTempDir();
    const socketPath = join(dir, "mux.sock");

    const first = createMuxServer({ createHandler, log: () => {} });
    const second = createMuxServer({ createHandler, log: () => {} });
    servers.push(first, second);

    expect(first.listen(socketPath)).toEqual({ ok: true });
    expect(second.listen(socketPath)).toMatchObject({ ok: false, code: "EADDRINUSE" });
  });

  test("stop removes the socket and is idempotent", async () => {
    const { server, socketPath } = startServer();
    server.listen(socketPath);
    expect(existsSync(socketPath)).toBe(true);

    await server.stop();
    expect(existsSync(socketPath)).toBe(false);

    await server.stop(); // must not throw
    expect(existsSync(socketPath)).toBe(false);
  });
});

describe("runProxy", () => {
  test("owner stop closes the proxy with closedBy: socket", async () => {
    const { server, socketPath } = startServer();
    server.listen(socketPath);

    const output: string[] = [];
    async function* hangingInput(): AsyncGenerator<Uint8Array> {
      yield jsonLine({ jsonrpc: "2.0", id: 1, method: "ping" });
      await new Promise<void>(() => {}); // stdin never ends
    }

    const stopTimer = setTimeout(() => {
      void server.stop();
    }, 50);
    const result = await runProxy({
      socketPath,
      log: () => {},
      input: hangingInput(),
      output: (text) => output.push(text),
    });
    clearTimeout(stopTimer);

    expect(result).toEqual({ closedBy: "socket" });
  });

  test("proxy waits for the in-flight answer after stdin EOF", async () => {
    const { server, socketPath } = startServer();
    server.listen(socketPath);

    const output: string[] = [];
    async function* hostFlow(): AsyncGenerator<Uint8Array> {
      // A real MCP host flow: initialize, the initialized notification (no
      // answer), then the tool call — and EOF with the answer still owed.
      yield jsonLine({ jsonrpc: "2.0", id: 1, method: "initialize" });
      yield jsonLine({ jsonrpc: "2.0", method: "notifications/initialized" });
      yield jsonLine({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "echo", arguments: { x: 42 } },
      });
    }

    const result = await runProxy({
      socketPath,
      log: () => {},
      input: hostFlow(),
      output: (text) => output.push(text),
    });

    expect(result).toEqual({ closedBy: "stdin" });
    // The notification produced no answer; the two requests did, in order.
    expect(output).toHaveLength(2);
    const initializeResponse = JSON.parse(output[0] ?? "null") as ParsedMessage;
    expect(initializeResponse.id).toBe(1);
    const callResponse = JSON.parse(output[1] ?? "null") as ParsedMessage;
    expect(callResponse.id).toBe(3);
    expect(callResponse.error).toBeUndefined();
    expect(echoedText(callResponse)).toEqual({ echo: { x: 42 } });
  });

  test("proxy relays exactly the answer to the request", async () => {
    const { server, socketPath } = startServer();
    server.listen(socketPath);

    const output: string[] = [];
    async function* ping(): AsyncGenerator<Uint8Array> {
      yield jsonLine({ jsonrpc: "2.0", id: 7, method: "ping" });
    }

    const result = await runProxy({
      socketPath,
      log: () => {},
      input: ping(),
      output: (text) => output.push(text),
    });

    expect(result).toEqual({ closedBy: "stdin" });
    expect(output).toHaveLength(1);
    expect(JSON.parse(output[0] ?? "null")).toEqual({ jsonrpc: "2.0", id: 7, result: {} });
  });
});
