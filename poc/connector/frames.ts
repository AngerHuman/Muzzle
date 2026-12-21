/**
 * POC documentation — egress channel mux framing (browser-worker egress path).
 *
 * One authenticated mTLS/TCP channel carries many logical streams between the
 * Hub-side gateway and one exclave-host connector session.
 * Frame layout (big-endian): u8 type | u32 streamId | u32 length | payload.
 * Stream 0 is the control plane (HELLO, PING/PONG, REVOKE).
 *
 * The wire protocol is FIXED: the gateway is an independent implementation
 * (direct port of the proven spike gateway), so FT.* type values, the frame
 * layout and every JSON payload shape below are a compatibility contract.
 *
 * This is deliberately minimal — production would want flow control per stream
 * (see POC README "risks"); here we rely on TCP backpressure of the single
 * channel plus the connector-side PAUSE_MAX_MS escape hatch.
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

// biome-ignore lint/suspicious/noExplicitAny: wire JSON payload — shape is fixed by the protocol contract and narrowed at each use site
export function parseJson(payload: Uint8Array): any {
  return JSON.parse(new TextDecoder().decode(payload));
}

// Handwritten parsing (AGENTS.md documented exception): low-level wire framing
// in dependency-free protocol code — byte-exact cursor work, not a DTO shape.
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
      frames.push({
        type: this.buf[0],
        streamId: dv.getUint32(1),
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

  onDrain(cb: () => void): void {
    this.socket.on("drain", cb);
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
