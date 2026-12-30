import { describe, expect, test } from "bun:test";
import { OP_CANCEL_CAPABILITY } from "@muzzle/protocol/vocabulary";
import type { ExclaveOutboundMessage } from "@muzzle/tunnel/exclave";
import { MESSAGE_TYPE, Op, OpCancel, OpResult } from "@muzzle/wire";
import type { Config } from "../config";
import type {
  ExclaveEvent,
  ExclaveLimits,
  ExclaveOpAnswer,
  ExclaveSession,
  ExclaveSessionState,
  ExclaveSessionStateChange,
} from "../exclave/session";
import { TcpApi } from "./tcp";

/**
 * T21 client-side cancellation at the `TcpApi` facade: an already-aborted
 * signal rejects every op method WITHOUT sending a frame, an in-flight abort
 * rejects the local wait (OP_CANCEL only when the Hub advertised
 * `op_cancel.v1`), and `browserOpen`'s signal covers the FULL open wait — the
 * op round-trip and the egress ready wait, not just the identity probe.
 */

const CONFIG: Config = {
  baseUrl: "http://muzzle.test",
  tcpPort: 8443,
  clientCert: "test-client-cert",
  clientKey: "test-client-key",
  serverCert: "test-server-cert",
  serverCerts: ["test-server-cert"],
  exclaveId: "ex_test",
  execdSocketPath: "/run/muzzle/exec.sock",
  execdVersionAllowed: "*",
  version: "0.2.0",
};

const OPERATION_ID = `op_${"0123456789abcdef".repeat(3)}`;

/** A valid browser.open grant result (the strict EgressGrantDto shape). */
const GRANT = {
  sessionId: "bs_1",
  exclaveId: "ex_test",
  token: "a".repeat(64),
  grantExpiresAt: 1_800_000_000_000,
  hubBootId: "123e4567-e89b-42d3-a456-426614174000",
  ingressHost: "navigator.example",
  ingressPort: 9444,
  ingressSpkiPins: ["sha256/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG="],
  allowedPorts: [443],
};

class FakeExclaveSession implements ExclaveSession {
  readonly sentMessages: ExclaveOutboundMessage[] = [];
  currentState: ExclaveSessionState = "ready";
  advertisedCapabilities: string[] = [];
  advertisedLimits: ExclaveLimits = { maxOpFrameBytes: 131_072, maxConcurrentOps: 4 };

  private readonly messageCallbacks: ((answer: ExclaveOpAnswer) => void)[] = [];
  private readonly eventCallbacks: ((event: ExclaveEvent) => void)[] = [];
  private readonly stateCallbacks: ((change: ExclaveSessionStateChange) => void)[] = [];

  state(): ExclaveSessionState {
    return this.currentState;
  }
  sessionId(): string | null {
    return "sess-fake";
  }
  isReady(): boolean {
    return this.currentState === "ready";
  }
  capabilities(): string[] {
    return this.advertisedCapabilities;
  }
  hasCapability(capability: string): boolean {
    return this.advertisedCapabilities.includes(capability);
  }
  limits(): ExclaveLimits {
    return this.advertisedLimits;
  }
  sudoEnabled(): boolean {
    return true;
  }
  send(message: ExclaveOutboundMessage, _encoded?: Uint8Array): boolean {
    this.sentMessages.push(message);
    return true;
  }
  onMessage(callback: (answer: ExclaveOpAnswer) => void): void {
    this.messageCallbacks.push(callback);
  }
  onEvent(callback: (event: ExclaveEvent) => void): () => void {
    this.eventCallbacks.push(callback);
    return () => {};
  }
  onStateChange(callback: (change: ExclaveSessionStateChange) => void): void {
    this.stateCallbacks.push(callback);
  }
  stop(): Promise<void> {
    return Promise.resolve();
  }

  /** The last message sent (throws when nothing was sent). */
  lastMessage(): ExclaveOutboundMessage {
    const message = this.sentMessages.at(-1);
    if (message === undefined) throw new Error("no message was sent");
    return message;
  }

  /** The last OP sent (throws when the last message was not an op). */
  lastOp(): Op {
    const message = this.lastMessage();
    if (message.type !== MESSAGE_TYPE.OP) throw new Error("the last message was not an op");
    return message as Op;
  }

  /** Delivers one op answer (RESULT/ERROR) to the TcpApi. */
  emitAnswer(answer: ExclaveOpAnswer): void {
    for (const callback of [...this.messageCallbacks]) callback(answer);
  }
}

describe("TcpApi abort signal (T21)", () => {
  test("an already-aborted signal rejects op methods without sending any frame", async () => {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = [
      "secrets.get",
      "secrets.list",
      "browser.screenshot",
      "operations.claim",
      "operations.cancel",
    ];
    const api = new TcpApi(CONFIG, session);
    const controller = new AbortController();
    controller.abort();

    await expect(api.get("my-key", undefined, controller.signal)).rejects.toThrow("aborted");
    await expect(api.list(undefined, controller.signal)).rejects.toThrow("aborted");
    await expect(api.browserScreenshot("sess-1", controller.signal)).rejects.toThrow("aborted");
    await expect(api.operationClaim(OPERATION_ID, controller.signal)).rejects.toThrow("aborted");
    await expect(api.operationCancel(OPERATION_ID, controller.signal)).rejects.toThrow("aborted");

    // Fail closed: not one op frame left the client.
    expect(session.sentMessages).toHaveLength(0);
  });

  test("an in-flight abort rejects the wait and sends OP_CANCEL when the Hub advertised op_cancel.v1", async () => {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = ["operations.wait", OP_CANCEL_CAPABILITY];
    const api = new TcpApi(CONFIG, session);
    const controller = new AbortController();

    const pending = api.operationWait(OPERATION_ID, 25_000, controller.signal);
    const op = session.lastOp();
    expect(op.method).toBe("operations.wait");

    controller.abort();
    await expect(pending).rejects.toThrow("aborted");

    // The op frame plus exactly one OP_CANCEL for the same opId.
    expect(session.sentMessages).toHaveLength(2);
    const cancel = session.sentMessages[1] as OpCancel;
    expect(cancel.type).toBe(MESSAGE_TYPE.OP_CANCEL);
    expect(cancel.opId).toBe(op.opId);
  });

  test("an in-flight abort sends no OP_CANCEL when the Hub did not advertise op_cancel.v1", async () => {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = ["operations.wait"];
    const api = new TcpApi(CONFIG, session);
    const controller = new AbortController();

    const pending = api.operationWait(OPERATION_ID, 25_000, controller.signal);
    const op = session.lastOp();
    expect(op.method).toBe("operations.wait");

    controller.abort();
    await expect(pending).rejects.toThrow("aborted");

    // Mixed-version fleet: only the op frame ever left the client.
    expect(session.sentMessages).toHaveLength(1);
  });

  test("browserOpen's signal covers the op round-trip of the full open wait", async () => {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = ["browser.open", "browser.close", OP_CANCEL_CAPABILITY];
    const api = new TcpApi(CONFIG, session);
    const controller = new AbortController();

    // The Hub never answers: the open wait (180 s client deadline) is cut by
    // the abort, not by the deadline.
    const pending = api.browserOpen({}, controller.signal);
    const op = session.lastOp();
    expect(op.method).toBe("browser.open");

    controller.abort();
    await expect(pending).rejects.toThrow("aborted");

    expect(session.sentMessages).toHaveLength(2);
    const cancel = session.sentMessages[1] as OpCancel;
    expect(cancel.type).toBe(MESSAGE_TYPE.OP_CANCEL);
    expect(cancel.opId).toBe(op.opId);
  });

  test("browserOpen's signal covers the egress ready wait and tears the tunnel down", async () => {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = ["browser.open", "browser.close"];

    class FakeManager {
      started = false;
      stoppedWith: string | null = null;
      signalSeen: AbortSignal | undefined;
      start(): void {
        this.started = true;
      }
      waitReady(_timeoutMs: number, signal?: AbortSignal): Promise<boolean> {
        this.signalSeen = signal;
        if (signal?.aborted === true) return Promise.resolve(false);
        return new Promise<boolean>((resolve) => {
          signal?.addEventListener("abort", () => resolve(false), { once: true });
        });
      }
      stop(reason?: string): void {
        this.stoppedWith = reason ?? "stopped";
      }
    }

    const manager = new FakeManager();
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 60_000 },
    });
    const controller = new AbortController();

    const pending = api.browserOpen({}, controller.signal);
    const op = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: op.opId,
        durationMs: 1,
        result: { sessionId: GRANT.sessionId, grant: GRANT },
      }),
    );
    // Let the open path reach the egress ready wait.
    await Bun.sleep(0);
    expect(manager.started).toBe(true);
    // The signal rode all the way into the manager's ready wait.
    expect(manager.signalSeen).toBe(controller.signal);

    controller.abort();
    await expect(pending).rejects.toThrow("aborted while the egress tunnel was starting");

    // The half-started tunnel is torn down and the Hub-side session closed
    // best-effort — no orphan browser context outlives the aborted open.
    expect(manager.stoppedWith).toBe("aborted");
    const closeOp = session.lastOp();
    expect(closeOp.method).toBe("browser.close");
  });

  test("a pre-aborted browserClose rejects without sending the op or stopping the tunnel", async () => {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = ["browser.open", "browser.close"];

    class FakeManager {
      stoppedWith: string | null = null;
      start(): void {}
      waitReady(): Promise<boolean> {
        return Promise.resolve(true);
      }
      stop(reason?: string): void {
        this.stoppedWith = reason ?? "stopped";
      }
    }

    const manager = new FakeManager();
    const api = new TcpApi(CONFIG, session, {
      egress: { createManager: () => manager, readyTimeoutMs: 1_000 },
    });

    // Open a session first so a live tunnel exists.
    const openPending = api.browserOpen({});
    const openOp = session.lastOp();
    session.emitAnswer(
      OpResult.build({
        opId: openOp.opId,
        durationMs: 1,
        result: { sessionId: GRANT.sessionId, grant: GRANT },
      }),
    );
    await openPending;

    const controller = new AbortController();
    controller.abort();
    await expect(api.browserClose(GRANT.sessionId, controller.signal)).rejects.toThrow("aborted");

    // Stop-on-sent coordination: a close that never left the client must not
    // stop the local tunnel (the Hub session may still be alive).
    expect(manager.stoppedWith).toBeNull();
    const methods = session.sentMessages.map((message) =>
      message.type === MESSAGE_TYPE.OP ? (message as Op).method : message.type,
    );
    expect(methods).toEqual(["browser.open"]);
  });
});
