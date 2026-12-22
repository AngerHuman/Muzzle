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
  // P1-18: chunk queue with offset pointer instead of O(N²) concat on every
  // push. Chunks are consumed from the front; fully-consumed chunks are
  // dropped. The retained buffer is always a subarray of an original chunk,
  // never a copy.
  private chunks: Uint8Array[] = [];
  private offset = 0; // byte offset into chunks[0]
  private buffered = 0; // total buffered bytes

  private ensureContiguous(needed: number): Uint8Array | null {
    if (this.buffered < needed) return null;
    // If the first chunk has enough bytes from the current offset, use it.
    const first = this.chunks[0];
    if (first !== undefined && first.length - this.offset >= needed) {
      return first.subarray(this.offset, this.offset + needed);
    }
    // Otherwise, consolidate just enough chunks into one contiguous buffer.
    const merged = new Uint8Array(needed);
    let written = 0;
    while (written < needed) {
      const chunk = this.chunks[0];
      if (chunk === undefined) break;
      const available = chunk.length - this.offset;
      const take = Math.min(available, needed - written);
      merged.set(chunk.subarray(this.offset, this.offset + take), written);
      written += take;
      this.offset += take;
      this.buffered -= take;
      if (this.offset >= chunk.length) {
        this.chunks.shift();
        this.offset = 0;
      }
    }
    // Put back any unconsumed remainder as a new front chunk.
    if (this.buffered > 0) {
      const remainder = new Uint8Array(this.buffered);
      let rw = 0;
      while (rw < this.buffered) {
        const chunk = this.chunks[0];
        if (chunk === undefined) break;
        const available = chunk.length - this.offset;
        const take = Math.min(available, this.buffered - rw);
        remainder.set(chunk.subarray(this.offset, this.offset + take), rw);
        rw += take;
        this.offset += take;
        if (this.offset >= chunk.length) {
          this.chunks.shift();
          this.offset = 0;
        }
      }
      this.chunks.unshift(remainder);
      this.offset = 0;
    }
    return merged;
  }

  private consume(n: number): void {
    this.buffered -= n;
    while (n > 0) {
      const chunk = this.chunks[0];
      if (chunk === undefined) break;
      const available = chunk.length - this.offset;
      if (n < available) {
        this.offset += n;
        return;
      }
      n -= available;
      this.chunks.shift();
      this.offset = 0;
    }
  }

  push(chunk: Uint8Array): Frame[] {
    this.chunks.push(chunk);
    this.buffered += chunk.length;
    const frames: Frame[] = [];
    for (;;) {
      const header = this.ensureContiguous(9);
      if (header === null) break;
      const dv = new DataView(header.buffer, header.byteOffset, header.byteLength);
      const len = dv.getUint32(5);
      if (len > MAX_FRAME) throw new Error("frame length cap exceeded");
      const total = 9 + len;
      const frameBuf = this.ensureContiguous(total);
      if (frameBuf === null) break;
      const fdv = new DataView(frameBuf.buffer, frameBuf.byteOffset, frameBuf.byteLength);
      const type = frameBuf[0];
      const streamId = fdv.getUint32(1);
      if (type === undefined) break;
      frames.push({
        type,
        streamId,
        payload: frameBuf.subarray(9, total),
      });
      this.consume(total);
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
    // P1-18: a closed channel must report failure, not success — callers
    // rely on the return value for backpressure and error handling.
    if (this.closed) return false;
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
