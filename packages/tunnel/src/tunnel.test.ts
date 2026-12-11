/**
 * Integration tests of the tunnel kernel against the frozen `BoundedWriter` /
 * `InboundQueue` seams and the in-memory socket pair.
 *
 * Timing is wall-clock (10–100 ms): every wait polls with a deadline instead
 * of sleeping a fixed amount.
 */

import { describe, expect, test } from "bun:test";
import {
  decodeFrame,
  encodeWireMessage,
  MESSAGE_TYPE,
  WireFrameReader,
  type WireMessage as WireFrameUnion,
} from "@muzzle/wire";
import { MemorySocketPair } from "./test-socket";
import { createTunnel } from "./tunnel";
import type { Op, SocketHooks, TunnelHandle, WireMessage } from "./types";

// Captured before any patching so the polling helpers never inflate counters.
const realSetTimeout = globalThis.setTimeout;

const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    realSetTimeout(resolve, ms);
  });

async function waitFor(label: string, predicate: () => boolean, timeoutMs = 2000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error(`waitFor: ${label} timed out`);
    await sleep(2);
  }
}

function makeOp(opId: number, method = "test.method"): Op {
  return { type: MESSAGE_TYPE.OP, opId, method, params: { i: opId }, deadlineMs: 5000 };
}

function makeResult(opId: number): WireMessage {
  return { type: MESSAGE_TYPE.RESULT, opId, result: { ok: true }, durationMs: 1 };
}

function noopHooks(): SocketHooks {
  return { onData: () => {}, onDrain: () => {}, onClose: () => {}, onError: () => {} };
}

/** Hard-closes every tunnel so no consumer loop or timer outlives a test. */
function teardown(...handles: TunnelHandle[]): void {
  for (const handle of handles) handle.tunnel.close(1000, "test done", { hard: true });
}

/** Collects everything a tunnel delivers on `listen()`. */
function collect(tunnel: TunnelHandle["tunnel"]): WireMessage[] {
  const seen: WireMessage[] = [];
  void (async () => {
    for await (const message of tunnel.listen()) seen.push(message);
  })();
  return seen;
}

/** Hooks that decode every delivered frame and record its type byte. */
function capturingHooks(onFrame: (type: number) => void): SocketHooks {
  const reader = new WireFrameReader();
  return {
    onData: (chunk) => {
      for (const frame of reader.push(chunk)) onFrame(frame.type);
    },
    onDrain: () => {},
    onClose: () => {},
    onError: () => {},
  };
}

interface TimerCounts {
  created: number;
  cleared: number;
}

/**
 * Wraps the global timer factories so a test can assert the kernel disarms
 * every timer it started. Only the two-argument form the kernel uses is
 * forwarded; everything else in the run captured the originals up front.
 */
function patchTimers(): { counts: TimerCounts; restore: () => void } {
  const counts: TimerCounts = { created: 0, cleared: 0 };
  const origST = globalThis.setTimeout;
  const origSI = globalThis.setInterval;
  const origCT = globalThis.clearTimeout;
  const origCI = globalThis.clearInterval;
  globalThis.setTimeout = ((handler: Bun.TimerHandler, ms?: number) => {
    counts.created++;
    return origST(handler, ms);
  }) as unknown as typeof globalThis.setTimeout;
  globalThis.setInterval = ((handler: Bun.TimerHandler, ms?: number) => {
    counts.created++;
    return origSI(handler, ms);
  }) as unknown as typeof globalThis.setInterval;
  globalThis.clearTimeout = ((handle?: number | Timer) => {
    if (handle !== undefined) counts.cleared++;
    origCT(handle);
  }) as unknown as typeof globalThis.clearTimeout;
  globalThis.clearInterval = ((handle?: number | Timer) => {
    if (handle !== undefined) counts.cleared++;
    origCI(handle);
  }) as unknown as typeof globalThis.clearInterval;
  return {
    counts,
    restore: () => {
      globalThis.setTimeout = origST;
      globalThis.setInterval = origSI;
      globalThis.clearTimeout = origCT;
      globalThis.clearInterval = origCI;
    },
  };
}

describe("createTunnel", () => {
  test("round-trip: send reaches the peer's listen() and back", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA });
    const b = createTunnel({ socket: pair.socketB });
    pair.connect(a.hooks, b.hooks);
    a.tunnel.start();
    b.tunnel.start();

    const seenA = collect(a.tunnel);
    const seenB = collect(b.tunnel);

    expect(a.tunnel.send(makeOp(1))).toBe(true);
    expect(b.tunnel.send(makeResult(1))).toBe(true);

    await waitFor("B receives the op", () => seenB.length === 1);
    await waitFor("A receives the result", () => seenA.length === 1);

    expect(seenB[0]).toMatchObject({ type: MESSAGE_TYPE.OP, opId: 1, method: "test.method" });
    expect(seenA[0]).toMatchObject({ type: MESSAGE_TYPE.RESULT, opId: 1 });

    teardown(a, b);
  });

  test("partial writes keep frames intact and ordered", async () => {
    // An 8-byte window forces every frame through many drain rounds.
    const pair = new MemorySocketPair({ maxWindowBytes: 8 });
    const a = createTunnel({ socket: pair.socketA });
    const b = createTunnel({ socket: pair.socketB });
    pair.connect(a.hooks, b.hooks);
    a.tunnel.start();
    b.tunnel.start();

    const seen = collect(b.tunnel);

    for (const opId of [1, 2, 3]) expect(a.tunnel.send(makeOp(opId))).toBe(true);

    await waitFor("all three ops arrive", () => seen.length === 3);
    expect(seen.map((m) => (m as Op).opId)).toEqual([1, 2, 3]);
    for (const message of seen) {
      expect(message.type).toBe(MESSAGE_TYPE.OP);
      expect((message as Op).params).toEqual({ i: (message as Op).opId });
    }
    expect(a.tunnel.state).toBe("open");
    expect(b.tunnel.state).toBe("open");

    teardown(a, b);
  });

  test("a dead socket is 1006, not an overflow 1009", async () => {
    const socket = {
      write: (): number | boolean => {
        throw new Error("gone");
      },
      end: (): void => {},
      terminate: (): void => {},
    };
    const a = createTunnel({ socket });
    a.tunnel.start();

    expect(a.tunnel.send(makeOp(1))).toBe(false);
    const info = await a.tunnel.closed;
    expect(info.code).toBe(1006);
    expect(info.reason).toBe("socket gone");
    expect(info.initiatedBy).toBe("local");
  });

  test("outbound overflow: small backlog closes with 1009", async () => {
    const pair = new MemorySocketPair({ maxWindowBytes: 4 });
    const a = createTunnel({ socket: pair.socketA, writer: { maxBacklogBytes: 64 } });
    const b = createTunnel({ socket: pair.socketB });
    pair.connect(a.hooks, b.hooks);
    a.tunnel.start();
    b.tunnel.start();

    let firstFailure: boolean | undefined;
    for (let opId = 1; opId <= 100; opId++) {
      if (!a.tunnel.send(makeOp(opId))) {
        firstFailure = false;
        break;
      }
    }

    expect(firstFailure).toBe(false);
    const info = await a.tunnel.closed;
    expect(info.code).toBe(1009);
    expect(info.reason).toBe("outbound_overflow");
    expect(info.initiatedBy).toBe("local");
    expect(a.tunnel.state).toBe("closed");

    teardown(a, b);
  });

  test("inbound overflow: unread consumer closes with 1009", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA });
    // B never reads listen(): the queue fills and must reject, not grow.
    const b = createTunnel({ socket: pair.socketB, inboundQueueBytes: 200 });
    pair.connect(a.hooks, b.hooks);
    a.tunnel.start();
    b.tunnel.start();

    let sent = 0;
    while (sent < 30 && a.tunnel.send(makeOp(sent + 1))) sent++;
    expect(sent).toBeGreaterThan(2);

    await waitFor("B overflows", () => b.tunnel.state === "closed");
    const info = await b.tunnel.closed;
    expect(info.code).toBe(1009);
    expect(info.reason).toBe("inbound_overflow");
    expect(info.initiatedBy).toBe("local");

    // B terminated, so A's transport dies without a bye: 1006.
    await waitFor("A follows", () => a.tunnel.state === "closed");
    const infoA = await a.tunnel.closed;
    expect(infoA.code).toBe(1006);
    expect(infoA.initiatedBy).toBe("transport");

    teardown(a, b);
  });

  test("bad magic closes with 1002", async () => {
    const pair = new MemorySocketPair();
    const b = createTunnel({ socket: pair.socketB });
    pair.connect(noopHooks(), b.hooks);
    b.tunnel.start();

    const frame = encodeWireMessage(makeOp(1));
    const corrupted = new Uint8Array(frame);
    corrupted[0] = 0x00; // magic is 4D 5A 32 00
    pair.socketA.write(corrupted);

    await waitFor("bad magic closes", () => b.tunnel.state === "closed");
    const info = await b.tunnel.closed;
    expect(info.code).toBe(1002);
    expect(info.reason).toBe("bad_frame");
    expect(info.initiatedBy).toBe("local");

    teardown(b);
  });

  test("keepalive: heartbeat keeps the pair alive, ping/pong stay off listen()", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA, heartbeatMs: 10, deadWindowMs: 60 });
    const b = createTunnel({ socket: pair.socketB, heartbeatMs: 10, deadWindowMs: 60 });
    pair.connect(a.hooks, b.hooks);
    a.tunnel.start();
    b.tunnel.start();

    const seenB = collect(b.tunnel);
    expect(a.tunnel.send(makeOp(1))).toBe(true);

    await sleep(150); // ~15 ping/pong rounds each way

    expect(a.tunnel.state).toBe("open");
    expect(b.tunnel.state).toBe("open");
    // Only the domain message ever surfaces; kernel frames do not.
    expect(seenB).toHaveLength(1);
    expect(seenB[0]?.type).toBe(MESSAGE_TYPE.OP);

    teardown(a, b);
  });

  test("a pong answers a ping with its own clock and the ping's ts echoed", async () => {
    const pair = new MemorySocketPair();
    const b = createTunnel({ socket: pair.socketB });
    const pongs: WireFrameUnion[] = [];
    const reader = new WireFrameReader();
    pair.connect(
      {
        onData: (chunk) => {
          for (const frame of reader.push(chunk)) pongs.push(decodeFrame(frame));
        },
        onDrain: () => {},
        onClose: () => {},
        onError: () => {},
      },
      b.hooks,
    );

    const before = Date.now();
    pair.socketA.write(encodeWireMessage({ type: MESSAGE_TYPE.PING, ts: 777 }));
    await waitFor("pong arrives", () => pongs.length > 0);

    const pong = pongs[0];
    if (pong?.type !== MESSAGE_TYPE.PONG) throw new Error("expected a pong");
    expect(pong.echo).toBe(777);
    expect(pong.ts).toBeGreaterThanOrEqual(before);

    teardown(b);
  });

  test("dead window: a silent peer closes with 4408", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA, heartbeatMs: 10, deadWindowMs: 60 });
    const b = createTunnel({ socket: pair.socketB });
    // B's hooks are inert: pings land nowhere, so A hears nothing back.
    pair.connect(a.hooks, noopHooks());
    a.tunnel.start();

    await waitFor("dead window fires", () => a.tunnel.state === "closed", 1000);
    const info = await a.tunnel.closed;
    expect(info.code).toBe(4408);
    expect(info.initiatedBy).toBe("local");
    // B was never started and never heard from: still idle.
    expect(b.tunnel.state).toBe("idle");

    teardown(a, b);
  });

  test("graceful close: initiator is local, receiver is peer", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA });
    const b = createTunnel({ socket: pair.socketB });
    pair.connect(a.hooks, b.hooks);
    a.tunnel.start();
    b.tunnel.start();

    a.tunnel.close(1001, "going away");

    await waitFor("B closes", () => b.tunnel.state === "closed");
    await waitFor("A closes", () => a.tunnel.state === "closed");

    const infoA = await a.tunnel.closed;
    expect(infoA.code).toBe(1001);
    expect(infoA.reason).toBe("going away");
    expect(infoA.initiatedBy).toBe("local");

    const infoB = await b.tunnel.closed;
    expect(infoB.code).toBe(1001);
    expect(infoB.reason).toBe("going away");
    expect(infoB.initiatedBy).toBe("peer");

    teardown(a, b);
  });

  test("an over-long close reason is clamped to 1024 UTF-8 bytes on the BYE", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA });
    const b = createTunnel({ socket: pair.socketB });
    pair.connect(a.hooks, b.hooks);
    a.tunnel.start();
    b.tunnel.start();

    // 2000 characters; the 1024-byte cut lands inside a 3-byte code point, so
    // a naive byte slice would split it.
    const reason = "€".repeat(342) + "x".repeat(2000 - 342);
    a.tunnel.close(1001, reason);

    await waitFor("B closes", () => b.tunnel.state === "closed");
    const infoB = await b.tunnel.closed;
    expect(infoB.code).toBe(1001);
    expect(infoB.initiatedBy).toBe("peer");
    // 341 whole € (1023 bytes): the split 342nd one is dropped, not replaced.
    expect(infoB.reason).toBe("€".repeat(341));
    expect(new TextEncoder().encode(infoB.reason).length).toBe(1023);

    // The local side keeps the full reason: only the wire frame is clamped.
    const infoA = await a.tunnel.closed;
    expect(infoA.reason).toBe(reason);

    teardown(a, b);
  });

  test("a 4-byte code point split at the BYE cap is dropped, not replaced", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA });
    const b = createTunnel({ socket: pair.socketB });
    pair.connect(a.hooks, b.hooks);
    a.tunnel.start();
    b.tunnel.start();

    // 1021 ASCII + 4-byte emoji: the 1024-byte cut lands inside the emoji.
    const reason = "x".repeat(1021) + "😀" + "y".repeat(100);
    a.tunnel.close(1001, reason);

    await waitFor("B closes", () => b.tunnel.state === "closed");
    const infoB = await b.tunnel.closed;
    expect(infoB.reason).toBe("x".repeat(1021));
    expect(new TextEncoder().encode(infoB.reason).length).toBe(1021);

    teardown(a, b);
  });

  test("close timeout: a non-responsive peer closes via closeTimeoutMs", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA, closeTimeoutMs: 30 });
    const b = createTunnel({ socket: pair.socketB });
    pair.connect(a.hooks, noopHooks()); // B answers nothing
    a.tunnel.start();

    const startedAt = Date.now();
    a.tunnel.close(1000, "shutdown");

    await waitFor("close timeout fires", () => a.tunnel.state === "closed", 1000);
    const info = await a.tunnel.closed;
    expect(info.code).toBe(1000);
    expect(info.reason).toBe("shutdown");
    expect(info.initiatedBy).toBe("local");
    expect(Date.now() - startedAt).toBeGreaterThanOrEqual(30);
    expect(b.tunnel.state).toBe("idle");

    teardown(a, b);
  });

  test("hard close writes no BYE", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA });
    const frameTypes: number[] = [];
    pair.connect(
      a.hooks,
      capturingHooks((type) => frameTypes.push(type)),
    );
    a.tunnel.start();

    expect(a.tunnel.send(makeOp(1))).toBe(true);
    await waitFor("the op frame lands", () => frameTypes.length === 1);

    a.tunnel.close(1000, "done", { hard: true });
    await sleep(20); // let anything else the kernel wrote arrive

    expect(frameTypes).toEqual([MESSAGE_TYPE.OP]); // no MESSAGE_TYPE.BYE

    const info = await a.tunnel.closed;
    expect(info.code).toBe(1000);
    expect(info.initiatedBy).toBe("local");
    expect(a.tunnel.state).toBe("closed");

    teardown(a);
  });

  test("lifecycle edges: double start, pre-start close/send, post-close send", async () => {
    // start() twice is a no-op; the tunnel stays open.
    const pairA = new MemorySocketPair();
    const a = createTunnel({ socket: pairA.socketA });
    pairA.connect(a.hooks, noopHooks());
    a.tunnel.start();
    expect(a.tunnel.state).toBe("open");
    a.tunnel.start();
    expect(a.tunnel.state).toBe("open");

    // send() before start(): the tunnel is not open yet → false.
    const pairB = new MemorySocketPair();
    const b = createTunnel({ socket: pairB.socketB });
    pairB.connect(noopHooks(), b.hooks);
    expect(b.tunnel.state).toBe("idle");
    expect(b.tunnel.send(makeOp(1))).toBe(false);

    // close() before start(): resolves immediately on a hard close.
    b.tunnel.close(1000, "never started", { hard: true });
    const infoB = await b.tunnel.closed;
    expect(infoB.code).toBe(1000);
    expect(b.tunnel.state).toBe("closed");

    // send()/close() after closed: false / no-op.
    expect(b.tunnel.send(makeOp(2))).toBe(false);
    b.tunnel.close(1001, "again");
    expect(b.tunnel.state).toBe("closed");
    const infoBAgain = await b.tunnel.closed;
    expect(infoBAgain.code).toBe(1000);

    teardown(a, b);
  });

  test("graceful close from idle still writes the BYE", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA, closeTimeoutMs: 30 });
    const frameTypes: number[] = [];
    pair.connect(
      a.hooks,
      capturingHooks((type) => frameTypes.push(type)),
    );

    a.tunnel.close(1000, "idle bye"); // never started

    await waitFor("the bye is written", () => frameTypes.includes(MESSAGE_TYPE.BYE), 500);
    await waitFor("and the tunnel closes", () => a.tunnel.state === "closed", 500);
    const info = await a.tunnel.closed;
    expect(info.code).toBe(1000);
    expect(info.initiatedBy).toBe("local");

    teardown(a);
  });

  test("listen() twice throws", () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA });
    pair.connect(a.hooks, noopHooks());
    a.tunnel.start();

    const first = a.tunnel.listen();
    expect(typeof first[Symbol.asyncIterator]).toBe("function");
    expect(() => a.tunnel.listen()).toThrow();

    teardown(a);
  });

  test("timers do not leak after closed", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA });
    const b = createTunnel({ socket: pair.socketB });
    pair.connect(a.hooks, b.hooks);

    const patch = patchTimers();
    try {
      a.tunnel.start();
      b.tunnel.start();
      a.tunnel.close(1000, "shutdown");
      await waitFor("A closes", () => a.tunnel.state === "closed");
      await waitFor("B closes", () => b.tunnel.state === "closed");

      // Two keepalive intervals per tunnel plus the close/bye-safety timers;
      // the terminal transition must have disarmed all of them.
      expect(patch.counts.created).toBeGreaterThanOrEqual(5);
      expect(patch.counts.cleared).toBe(patch.counts.created);

      const afterClose = { ...patch.counts };
      await sleep(50);
      expect(patch.counts.created).toBe(afterClose.created);
      expect(patch.counts.cleared).toBe(afterClose.cleared);
    } finally {
      patch.restore();
    }
  });

  test("kernel frames never surface through listen()", async () => {
    // A pings B and B answers; only domain messages may reach the consumer.
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA, heartbeatMs: 10 });
    const b = createTunnel({ socket: pair.socketB, heartbeatMs: 10 });
    pair.connect(a.hooks, b.hooks);
    a.tunnel.start();
    b.tunnel.start();

    const seenA = collect(a.tunnel);
    const seenB = collect(b.tunnel);
    expect(a.tunnel.send(makeOp(7))).toBe(true);

    await waitFor("the op arrives", () => seenB.length === 1);
    await sleep(60); // several ping/pong rounds

    const types: WireFrameUnion["type"][] = [...seenA, ...seenB].map((m) => m.type);
    expect(types).toContain(MESSAGE_TYPE.OP);
    expect(types).not.toContain(MESSAGE_TYPE.PING);
    expect(types).not.toContain(MESSAGE_TYPE.PONG);
    expect(types).not.toContain(MESSAGE_TYPE.BYE);

    teardown(a, b);
  });
  test("a hard close escalates an in-flight graceful close immediately", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA, closeTimeoutMs: 2000 });
    // No peer hooks: the BYE goes nowhere and no FIN comes back.
    a.tunnel.start();
    a.tunnel.close(1000, "shutdown");
    expect(a.tunnel.state).toBe("closing");

    const started = Date.now();
    a.tunnel.close(1002, "protocol error", { hard: true });
    const info = await a.tunnel.closed;
    expect(Date.now() - started).toBeLessThan(500);
    expect(info.code).toBe(1000); // the first close wins
    expect(a.tunnel.state).toBe("closed");
  });

  test("a full backlog does not trap close in the grace period", async () => {
    const socket = {
      write: (): number | boolean => 0, // accepts nothing: everything queues
      end: (): void => {},
      terminate: (): void => {},
    };
    // One OP fits; the BYE that follows does not.
    const a = createTunnel({ socket, writer: { maxBacklogBytes: 120 }, closeTimeoutMs: 2000 });
    a.tunnel.start();
    expect(a.tunnel.send(makeOp(1))).toBe(true);

    const started = Date.now();
    a.tunnel.close(1000, "shutdown");
    const info = await a.tunnel.closed;
    expect(Date.now() - started).toBeLessThan(500);
    expect(info.code).toBe(1000);
    expect(a.tunnel.state).toBe("closed");
  });

  test("a socket error closes with 1006 from the transport", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA });
    a.tunnel.start();

    a.hooks.onError(new Error("boom"));
    const info = await a.tunnel.closed;
    expect(info.code).toBe(1006);
    expect(info.initiatedBy).toBe("transport");
    expect(info.details).toEqual({ message: "boom" });
  });

  test("close(1006) is a hard close and never writes a BYE", async () => {
    const written: Uint8Array[] = [];
    const socket = {
      write: (chunk: Uint8Array): number | boolean => {
        written.push(chunk.slice());
        return true;
      },
      end: (): void => {},
      terminate: (): void => {},
    };
    const a = createTunnel({ socket });
    a.tunnel.start();
    a.tunnel.close(1006, "transport died");

    const info = await a.tunnel.closed;
    expect(written.length).toBe(0);
    expect(info.code).toBe(1006);
  });

  test("an abandoned listener closes with consumer_gone, not inbound_overflow", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA, inboundQueueBytes: 4096 });
    const b = createTunnel({ socket: pair.socketB });
    pair.connect(a.hooks, b.hooks);
    a.tunnel.start();
    b.tunnel.start();

    const iterator = a.tunnel.listen()[Symbol.asyncIterator]();
    await iterator.return?.();
    expect(b.tunnel.send(makeOp(1))).toBe(true);

    const info = await a.tunnel.closed;
    expect(info.code).toBe(1009);
    expect(info.reason).toBe("consumer_gone");
    teardown(b);
  });

  test("start after close is a no-op", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA });
    a.tunnel.close(1000, "done", { hard: true });
    await a.tunnel.closed;

    a.tunnel.start();
    expect(a.tunnel.state).toBe("closed");
  });

  test("lastActivityAt advances with inbound frames", async () => {
    const pair = new MemorySocketPair();
    const a = createTunnel({ socket: pair.socketA });
    const b = createTunnel({ socket: pair.socketB });
    pair.connect(a.hooks, b.hooks);
    a.tunnel.start();
    b.tunnel.start();

    const before = a.tunnel.lastActivityAt;
    await sleep(2);
    b.tunnel.send(makeOp(1));
    await waitFor("the op arrives", () => a.tunnel.lastActivityAt > before);
    expect(a.tunnel.lastActivityAt).toBeGreaterThan(before);

    teardown(a, b);
  });
});
