import { describe, expect, test } from "bun:test";
import { OP_CANCEL_CAPABILITY } from "@muzzle/protocol/vocabulary";
import type { ExclaveOutboundMessage } from "@muzzle/tunnel/exclave";
import type { Op } from "@muzzle/wire";
import { MESSAGE_TYPE, OpCancel, OpResult } from "@muzzle/wire";
import type { ExclaveOpAnswer, ExclaveSession } from "../exclave/session";
import { TcpOpsTransport } from "./tcp-ops-transport";

/**
 * T21 client transport cancellation: the caller's AbortSignal rejects the
 * local wait immediately, remembers the opId so the Hub's late answer is
 * dropped, and sends one OP_CANCEL frame ONLY when the Hub advertised the
 * `op_cancel.v1` capability (mixed-fleet 0.10.x safety).
 */

class FakeSession implements ExclaveSession {
  readonly sent: Array<{ message: ExclaveOutboundMessage; encoded?: Uint8Array }> = [];
  advertised: string[] = ["secrets.get", OP_CANCEL_CAPABILITY];
  private readonly messageCallbacks: Array<(answer: ExclaveOpAnswer) => void> = [];

  state(): "ready" {
    return "ready";
  }
  sessionId(): string | null {
    return "sess-fake";
  }
  isReady(): boolean {
    return true;
  }
  capabilities(): string[] {
    return this.advertised;
  }
  hasCapability(capability: string): boolean {
    return this.advertised.includes(capability);
  }
  limits(): { maxOpFrameBytes: number; maxConcurrentOps: number } {
    return { maxOpFrameBytes: 131_072, maxConcurrentOps: 4 };
  }
  sudoEnabled(): boolean {
    return false;
  }
  send(message: ExclaveOutboundMessage, encoded?: Uint8Array): boolean {
    this.sent.push({ message, encoded });
    return true;
  }
  onMessage(callback: (message: ExclaveOpAnswer) => void): void {
    this.messageCallbacks.push(callback);
  }
  onEvent(): () => void {
    return () => {};
  }
  onStateChange(): void {}
  stop(): Promise<void> {
    return Promise.resolve();
  }

  emit(answer: ExclaveOpAnswer): void {
    for (const callback of this.messageCallbacks) callback(answer);
  }
}

function makeTransport(session: FakeSession): TcpOpsTransport {
  const transport = new TcpOpsTransport(session, { onLateBrowserOpen: () => {} });
  // The facade normally wires this; the transport owns handleOpAnswer.
  session.onMessage((answer) => transport.handleOpAnswer(answer));
  return transport;
}

async function withCapturedWarnings(fn: () => Promise<void>): Promise<string[]> {
  const warnings: string[] = [];
  const original = console.warn;
  console.warn = (...args: unknown[]) => {
    warnings.push(args.map(String).join(" "));
  };
  try {
    await fn();
  } finally {
    console.warn = original;
  }
  return warnings;
}

describe("TcpOpsTransport cancellation (T21)", () => {
  test("an already-aborted signal rejects before any side effect", async () => {
    const session = new FakeSession();
    const transport = makeTransport(session);
    const controller = new AbortController();
    controller.abort();

    await expect(
      transport.request("secrets.get", { key: "k" }, { signal: controller.signal }),
    ).rejects.toThrow("aborted before send");
    // No opId allocated, no frame sent.
    expect(session.sent).toHaveLength(0);
  });

  test("an abort in flight rejects locally and sends OP_CANCEL when advertised", async () => {
    const session = new FakeSession();
    const transport = makeTransport(session);
    const controller = new AbortController();

    const pending = transport.request("secrets.get", { key: "k" }, { signal: controller.signal });
    expect(session.sent).toHaveLength(1);
    const op = session.sent[0]?.message as Op;

    controller.abort();
    await expect(pending).rejects.toThrow("aborted");

    // One OP_CANCEL frame for the same opId — the capability was advertised.
    expect(session.sent).toHaveLength(2);
    const cancel = session.sent[1]?.message as OpCancel;
    expect(cancel.type).toBe(MESSAGE_TYPE.OP_CANCEL);
    expect(cancel.opId).toBe(op.opId);

    // The Hub's late answer is dropped through the timed-out ring, with a
    // metadata-only diagnostic.
    const warnings = await withCapturedWarnings(async () => {
      session.emit(OpResult.build({ opId: op.opId, durationMs: 1, result: { value: "late" } }));
      await new Promise((resolve) => setTimeout(resolve, 5));
    });
    expect(warnings.some((line) => line.includes("late result for timed-out op"))).toBe(true);
  });

  test("no OP_CANCEL is sent when the Hub did not advertise the capability (mixed fleet)", async () => {
    const session = new FakeSession();
    // An old 0.10.x Hub: no op_cancel.v1 token.
    session.advertised = ["secrets.get"];
    const transport = makeTransport(session);
    const controller = new AbortController();

    const pending = transport.request("secrets.get", { key: "k" }, { signal: controller.signal });
    expect(session.sent).toHaveLength(1);

    controller.abort();
    await expect(pending).rejects.toThrow("aborted");
    // The local rejection stands; no cancel frame goes to a Hub that cannot
    // handle it (it would spend the unknown-frame budget for nothing).
    expect(session.sent).toHaveLength(1);
  });

  test("an abort after the op settled does nothing", async () => {
    const session = new FakeSession();
    const transport = makeTransport(session);
    const controller = new AbortController();

    const pending = transport.request("secrets.get", { key: "k" }, { signal: controller.signal });
    const op = session.sent[0]?.message as Op;
    session.emit(OpResult.build({ opId: op.opId, durationMs: 1, result: { value: "v" } }));
    await expect(pending).resolves.toEqual({ value: "v" });

    controller.abort();
    await new Promise((resolve) => setTimeout(resolve, 5));
    // No cancel frame, no late diagnostic: the op already settled.
    expect(session.sent).toHaveLength(1);
  });
});
