/**
 * Shared WebSocket stub for live-path tests. It records every frame the client
 * sends (`sent`) so tests can assert what the page requested from the hub, and
 * it exposes `fireOpen`/`fireMessage`/`fireRaw`/`fireBinary`/`fireClose` so the
 * test can drive the socket the way the hub does. `binaryType` is a plain
 * property so a client under test can set `"arraybuffer"` and the test can
 * assert it; `fireBinary` delivers an ArrayBuffer frame (the browser-live
 * relay's binary JPEG frames).
 */
export class StubWebSocket {
  static instances: StubWebSocket[] = [];
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;

  readyState = StubWebSocket.CONNECTING;
  binaryType = "blob";
  /** Every payload passed to `send`, verbatim. */
  sent: string[] = [];
  /** The code/reason of the last `close()` call, when any. */
  closeCode: number | null = null;
  closeReason: string | null = null;
  onopen: (() => void) | null = null;
  onclose: ((event: { code: number; reason: string }) => void) | null = null;
  onmessage: ((event: { data: string | ArrayBuffer }) => void) | null = null;
  onerror: (() => void) | null = null;

  constructor(readonly url: string = "ws://localhost/ws/admin") {
    StubWebSocket.instances.push(this);
  }

  send(data: string): void {
    this.sent.push(data);
  }

  close(code = 1000, reason = ""): void {
    this.readyState = StubWebSocket.CLOSED;
    this.closeCode = code;
    this.closeReason = reason;
  }

  /** Drive the live path the way the hub does: open, then frames. */
  fireOpen(): void {
    this.readyState = StubWebSocket.OPEN;
    this.onopen?.();
  }

  fireClose(code = 1000, reason = ""): void {
    this.readyState = StubWebSocket.CLOSED;
    this.onclose?.({ code, reason });
  }

  fireMessage(event: unknown): void {
    this.onmessage?.({ data: JSON.stringify(event) });
  }

  fireRaw(data: string): void {
    this.onmessage?.({ data });
  }

  /** Delivers one binary frame (an ArrayBuffer, as with binaryType="arraybuffer"). */
  fireBinary(data: ArrayBuffer): void {
    this.onmessage?.({ data });
  }

  /** Frames this socket sent, parsed, as `{ type }` strings for assertions. */
  sentTypes(): string[] {
    return this.sent.map((frame) => {
      try {
        const payload = JSON.parse(frame) as { type?: unknown };
        return typeof payload?.type === "string" ? payload.type : "";
      } catch {
        return "";
      }
    });
  }

  /** Frames this socket sent, parsed as JSON (throws on a non-JSON frame). */
  sentJson(): unknown[] {
    return this.sent.map((frame) => JSON.parse(frame));
  }
}

export function lastSocket(): StubWebSocket {
  const ws = StubWebSocket.instances[StubWebSocket.instances.length - 1];
  if (!ws) throw new Error("no stub websocket was created");
  return ws;
}

export function resetStubSockets(): void {
  StubWebSocket.instances = [];
}

/** Swaps in the stub and restores it after the test via `restoreStubs()`. */
export function installStubWebSocket(): void {
  globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;
}

const realWebSocket = globalThis.WebSocket;

export function restoreStubs(): void {
  globalThis.WebSocket = realWebSocket;
  resetStubSockets();
}
