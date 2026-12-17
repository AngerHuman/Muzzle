/**
 * Proxy role of the unprivileged MCP multiplexer (design: docs/design/
 * mcp-multiplexer.md §2, §3.3, Task 4): relays NDJSON MCP JSON-RPC between
 * this process's stdio and the owner's Unix socket.
 *
 * The proxy is deliberately not a second MCP server — it never parses the
 * protocol beyond the JSON-RPC envelope's `id`, never holds a session and
 * never needs the mTLS key. It opens the socket itself, because `Bun.connect`
 * fixes its handlers at connect time (the election only inspects the result).
 *
 * On stdin EOF it half-closes the write side, then waits for the answers to
 * the requests already sent — a long tool call must not be cut at the EOF —
 * bounded by a generous ceiling so a wedged owner is abandoned eventually.
 */

import { LineSplitter, MAX_MESSAGE_BYTES } from "../framing";
import { BoundedSocketWriter } from "./socket-writer";

const CONNECT_ATTEMPTS = 3;
const CONNECT_RETRY_DELAY_MS = 200;
/**
 * Ceiling for waiting on answers that are still outstanding when stdin ends.
 * Deliberately far above any tool budget — the point is to finish a long
 * one-shot call, not to cut it short — while still letting a wedged owner be
 * abandoned eventually.
 */
const DEFAULT_MAX_INFLIGHT_WAIT_MS = 300_000;
/**
 * Idle grace after stdin ends: with nothing outstanding the owner closes as
 * soon as its own backlog is flushed, so this only covers a slow close.
 */
const DEFAULT_EOF_DRAIN_MS = 5_000;

export interface RunProxyOptions {
  socketPath: string;
  log: (msg: string) => void;
  /** Defaults to `Bun.stdin.stream()`. */
  input?: AsyncIterable<Uint8Array>;
  /** Defaults to `process.stdout.write`. */
  output?: (text: string) => void;
  /** Test hooks; defaults: 16 MiB, 300_000 ms, 5_000 ms. */
  maxMessageBytes?: number;
  maxInflightWaitMs?: number;
  eofDrainMs?: number;
}

interface OpenedSocket {
  socket: Bun.Socket<undefined>;
  /** Resolves when the owner closes the socket. */
  closed: Promise<"socket">;
  /** Bounded writer: partial socket writes are queued and flushed on drain. */
  writer: BoundedSocketWriter;
  /**
   * Half-closes our write side — but only once the writer's backlog reached
   * the kernel. With bytes still queued a FIN would arrive at the owner
   * before the last request, and it would answer a truncated line.
   */
  closeWriteSide(): void;
}

/**
 * `onChunk` is handed to `Bun.connect` BEFORE the socket opens: every inbound
 * chunk goes straight into the line splitter, so no early-chunk replay
 * exists. The drain handler reaches the writer through the holder because
 * the socket's handlers are fixed at connect time.
 */
async function connectOnce(
  socketPath: string,
  onChunk: (chunk: Uint8Array) => void,
  log: (msg: string) => void,
): Promise<OpenedSocket> {
  let resolveClosed: () => void = () => {};
  const closed = new Promise<"socket">((resolve) => {
    resolveClosed = () => resolve("socket");
  });
  const holder: { writer?: BoundedSocketWriter; afterDrain?: () => void } = {};

  const socket = await Bun.connect({
    unix: socketPath,
    // Half-open on purpose: after stdin ends we shut our write side but keep
    // reading, so the last tool response is not lost.
    allowHalfOpen: true,
    socket: {
      data(_socket, chunk) {
        onChunk(chunk);
      },
      drain() {
        holder.writer?.drain();
        holder.afterDrain?.();
      },
      close() {
        holder.writer?.reset();
        resolveClosed();
      },
      error(_socket, error) {
        log(`proxy socket error: ${error.message}`);
      },
    },
  });
  holder.writer = new BoundedSocketWriter(socket);
  const writer = holder.writer;

  let shutdownPending = false;
  const shutdownNow = (): void => {
    shutdownPending = false;
    try {
      socket.shutdown();
    } catch {
      // The owner is already gone; the close handler owns the outcome.
    }
  };
  holder.afterDrain = () => {
    if (shutdownPending && !writer.busy) shutdownNow();
  };

  return {
    socket,
    closed,
    writer,
    closeWriteSide() {
      if (writer.busy) {
        shutdownPending = true;
        return;
      }
      shutdownNow();
    },
  };
}

export async function runProxy(
  options: RunProxyOptions,
): Promise<{ closedBy: "stdin" | "socket" }> {
  const { socketPath, log } = options;
  const maxMessageBytes = options.maxMessageBytes ?? MAX_MESSAGE_BYTES;
  const maxInflightWaitMs = options.maxInflightWaitMs ?? DEFAULT_MAX_INFLIGHT_WAIT_MS;
  const eofDrainMs = options.eofDrainMs ?? DEFAULT_EOF_DRAIN_MS;
  const output = options.output ?? ((text: string) => void process.stdout.write(text));

  /**
   * Request ids still waiting for an answer. The proxy never interprets the
   * protocol, but it does read the JSON-RPC envelope's `id`: a run whose
   * stdin ends right after the last request must not cut a tool call whose
   * answer is still coming, and the only honest signal for that is a request
   * without its response.
   */
  const awaitingAnswers = new Set<string>();
  /**
   * Waiters for "no request outstanding". A ONE-SHOT promise here resolved on
   * the first answer and made every later long call look finished: the wait
   * is re-created per idle transition instead.
   */
  const answerWaiters = new Set<() => void>();
  const notifyAnswered = (): void => {
    if (awaitingAnswers.size > 0) return;
    for (const resolve of Array.from(answerWaiters)) {
      answerWaiters.delete(resolve);
      resolve();
    }
  };
  const whenAnswered = (): Promise<void> => {
    if (awaitingAnswers.size === 0) return Promise.resolve();
    return new Promise<void>((resolve) => {
      answerWaiters.add(resolve);
    });
  };

  const downstream = new LineSplitter({
    maxBytes: maxMessageBytes,
    onLine: (line) => {
      const envelope = readEnvelope(line);
      if (envelope?.request === false) {
        awaitingAnswers.delete(envelope.id);
        notifyAnswered();
      }
      output(`${line}\n`);
    },
    onOversized: (bytes) => log(`owner message exceeded ${bytes} bytes, discarded`),
  });

  // Stale-socket retries: the path may exist but nobody accepts on it yet
  // (the owner is restarting). Without a socket file at all a retry loop
  // would only delay the caller's fallback, so the attempts are few and fast.
  let opened: OpenedSocket | undefined;
  let lastError = "connection failed";
  for (let attempt = 0; attempt < CONNECT_ATTEMPTS; attempt += 1) {
    try {
      opened = await connectOnce(socketPath, (chunk) => downstream.push(chunk), log);
      break;
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
      if (attempt < CONNECT_ATTEMPTS - 1) await Bun.sleep(CONNECT_RETRY_DELAY_MS);
    }
  }

  if (!opened) {
    log(`could not connect to the owner at ${socketPath} (${lastError})`);
    return { closedBy: "socket" };
  }

  const { closed, writer } = opened;

  // One path for every stdin line, whether it arrived as a full line or as
  // the flush() tail at EOF: awaitingAnswers always sees it.
  const handleUpstreamLine = (line: string): void => {
    const envelope = readEnvelope(line);
    if (envelope?.request === true) awaitingAnswers.add(envelope.id);
    writer.writeText(`${line}\n`);
  };

  const upstream = new LineSplitter({
    maxBytes: maxMessageBytes,
    onLine: handleUpstreamLine,
    onOversized: (bytes) => log(`stdin message exceeded ${bytes} bytes, discarded`),
  });

  let stdinEnded = false;
  const pump = (async () => {
    try {
      for await (const chunk of options.input ?? Bun.stdin.stream()) upstream.push(chunk);
      const tail = upstream.flush();
      if (tail !== undefined) handleUpstreamLine(tail);
      // Half-close: the owner keeps its side open until the last response is out.
      stdinEnded = true;
      opened?.closeWriteSide();
    } catch (error) {
      // The race below may already have won (the owner closed the socket);
      // a failed write/shutdown here must not surface as an unhandled
      // rejection.
      log(
        `proxy input ended with an error: ${error instanceof Error ? error.message : String(error)}`,
      );
      stdinEnded = true;
    }
  })();

  const closedBy = await Promise.race([
    pump.then(() => "stdin" as const),
    closed.then(() => (stdinEnded ? ("stdin" as const) : ("socket" as const))),
  ]);

  if (closedBy === "socket") {
    // The agent is still there but the owner is gone; report it rather than
    // pretending the tool call simply returned nothing.
    log(`owner at ${socketPath} closed the connection`);
    return { closedBy };
  }

  // Stdin ended: the answers to the requests already sent are still owed.
  // Wait for them (or for the owner to close) while anything is outstanding —
  // a tool call may legally run for minutes — and only then apply the idle
  // grace, which covers an owner that closes slowly rather than a slow answer.
  if (awaitingAnswers.size === 0) {
    await withDeadline(closed, eofDrainMs);
    return { closedBy };
  }

  await withDeadline(Promise.race([whenAnswered(), closed]), maxInflightWaitMs);
  if (awaitingAnswers.size > 0) {
    log(
      `gave up waiting for ${awaitingAnswers.size} answer(s) from ${socketPath} ` +
        `after ${Math.round(maxInflightWaitMs / 1000)}s`,
    );
  }
  // Nothing is owed any more (or the owner is gone): the idle grace covers a
  // slow close, and its timer is cleared instead of leaking.
  await withDeadline(closed, eofDrainMs);
  return { closedBy };
}

/**
 * Awaits `work` for at most `ms`; resolves either way. The timer is cleared
 * in `finally` — a bare `Bun.sleep` in `Promise.race` stays armed after the
 * losing side of the race, keeping the event loop alive for the whole timeout.
 */
async function withDeadline(work: Promise<unknown>, ms: number): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, ms);
  });
  try {
    await Promise.race([work, deadline]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * The JSON-RPC envelope's `id` and whether the line is a request (has a
 * `method`) or a response (anything else carrying an id). Notifications —
 * the owner's pushes — carry no id and are ignored, which is exactly why this
 * cannot be mistaken for protocol parsing.
 */
function readEnvelope(line: string): { id: string; request: boolean } | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null) return undefined;
  const frame = parsed as Record<string, unknown>;
  const id = frame.id;
  if (typeof id !== "number" && typeof id !== "string") return undefined;
  return { id: String(id), request: typeof frame.method === "string" };
}
