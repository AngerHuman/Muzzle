/**
 * Browser egress: shared wire for the Hub gateway <-> exclave-host connector
 * mux channel (used by `server/src/features/browser` and
 * `clients/egress-connector`).
 *
 * One authenticated mTLS/TCP channel per (exclaveId, browser session) carries
 * many logical streams. Frame layout (big-endian): u8 type | u32 streamId |
 * u32 length | payload. Stream 0 is the control plane (HELLO, PING/PONG,
 * REVOKE). Within one session channel, parallel CONNECT streams share that
 * session's TCP connection (residual within-session HOL, accepted for the
 * current scope; per-stream flow-control credits are a production item).
 *
 * Ported from the browser-egress spike; the wire layout is unchanged.
 */
import { EventEmitter } from "node:events";
import type { Socket } from "node:net";

export const FT = {
  HELLO: 0x01, // connector -> gateway, stream 0, JSON {exclaveId, sessionId, token, version}
  HELLO_OK: 0x02, // gateway -> connector, stream 0, JSON {sessionId, proxyPort}
  HELLO_ERR: 0x03, // gateway -> connector, stream 0, JSON {reason}
  OPEN: 0x04, // gateway -> connector, JSON {host, port}
  OPEN_OK: 0x05, // connector -> gateway
  OPEN_ERR: 0x06, // connector -> gateway, JSON {reason}
  DATA: 0x07, // both directions, raw bytes
  CLOSE: 0x08, // both directions, JSON {reason?}
  PING: 0x09, // both directions, stream 0
  PONG: 0x0a, // both directions, stream 0
  REVOKE: 0x0b, // gateway -> connector, stream 0, JSON {reason}
} as const;

export const MAX_FRAME = 1024 * 1024;

export interface Frame {
  type: number;
  streamId: number;
  payload: Uint8Array;
}

export function encodeFrame(
  type: number,
  streamId: number,
  payload: Uint8Array = new Uint8Array(0),
): Uint8Array {
  if (payload.length > MAX_FRAME) throw new Error("frame too large");
  const out = new Uint8Array(9 + payload.length);
  const dv = new DataView(out.buffer);
  out[0] = type;
  dv.setUint32(1, streamId);
  dv.setUint32(5, payload.length);
  out.set(payload, 9);
  return out;
}

export function jsonPayload(v: unknown): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(v));
}

/**
 * Handwritten JSON decode of a frame payload: low-level wire framing in
 * dependency-free protocol code — documented AGENTS.md exception. Returns
 * unknown; callers narrow the wire shape they expect.
 */
export function parseJson(payload: Uint8Array): unknown {
  return JSON.parse(new TextDecoder().decode(payload));
}

/**
 * Handwritten byte-cursor frame decoding: low-level wire framing in
 * dependency-free protocol code — documented AGENTS.md exception (not a
 * DTO-shaped input).
 */
export class FrameReader {
  private buf: Uint8Array = new Uint8Array(0);

  push(chunk: Uint8Array): Frame[] {
    const merged = new Uint8Array(this.buf.length + chunk.length);
    merged.set(this.buf);
    merged.set(chunk, this.buf.length);
    this.buf = merged;
    const frames: Frame[] = [];
    for (;;) {
      if (this.buf.length < 9) break;
      const dv = new DataView(this.buf.buffer, this.buf.byteOffset, this.buf.length);
      const len = dv.getUint32(5);
      if (len > MAX_FRAME) throw new Error("frame length cap exceeded");
      if (this.buf.length < 9 + len) break;
      const type = this.buf[0];
      const streamId = dv.getUint32(1);
      if (type === undefined) break; // length >= 9 guarantees it; keeps the index typed
      frames.push({
        type,
        streamId,
        payload: this.buf.subarray(9, 9 + len),
      });
      this.buf = this.buf.subarray(9 + len);
    }
    return frames;
  }
}

/** Wraps a byte socket with frame encode/decode. Events: "frame", "close", "error". */
export class MuxChannel extends EventEmitter {
  private reader = new FrameReader();
  closed = false;

  constructor(private socket: Socket) {
    super();
    socket.on("data", (chunk: Uint8Array) => {
      let frames: Frame[];
      try {
        frames = this.reader.push(chunk);
      } catch (e) {
        this.destroy(e as Error);
        return;
      }
      for (const f of frames) this.emit("frame", f);
    });
    socket.on("close", () => {
      this.closed = true;
      this.emit("close");
    });
    socket.on("error", (e: Error) => this.emit("error", e));
  }

  send(type: number, streamId: number, payload?: Uint8Array): boolean {
    if (this.closed) return true;
    return this.socket.write(encodeFrame(type, streamId, payload));
  }

  sendJson(type: number, streamId: number, v: unknown): boolean {
    return this.send(type, streamId, jsonPayload(v));
  }

  /** Backpressure seam: pause/resume reading frames from the channel socket. */
  pause(): void {
    this.socket.pause();
  }

  resume(): void {
    this.socket.resume();
  }

  /**
   * Backpressure drain hook. Uses `once` semantics: the callback fires at most
   * once per registration, so a long-lived stream that repeatedly pauses and
   * resumes cannot accumulate drain listeners on the socket (Node warns at 11
   * and leaks memory beyond that).
   */
  onDrain(cb: () => void): void {
    this.socket.once("drain", cb);
  }

  /** Peer address of the channel socket, for tests/admin introspection. */
  remoteInfo(): string {
    return `${this.socket.remoteAddress ?? "?"}:${this.socket.remotePort ?? "?"}`;
  }

  destroy(e?: Error): void {
    if (this.closed) return;
    this.closed = true;
    this.socket.destroy();
    if (e) this.emit("error", e);
    this.emit("close");
  }
}

/** Allowlist matching: exact host or "*.example.com" (subdomains only). */
export function hostAllowed(allowlist: string[], host: string): boolean {
  const h = host.toLowerCase();
  return allowlist.some((entry) => {
    const e = entry.toLowerCase().trim();
    if (e.startsWith("*.")) {
      const suffix = e.slice(1); // ".example.com"
      return h.endsWith(suffix) && h.length > suffix.length;
    }
    return h === e;
  });
}
