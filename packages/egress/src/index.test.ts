import { describe, expect, test } from "bun:test";
import net from "node:net";
import {
  encodeFrame,
  type Frame,
  FrameReader,
  FT,
  hostAllowed,
  jsonPayload,
  MAX_FRAME,
  MuxChannel,
  parseJson,
} from "./index";

describe("egress frame codec", () => {
  test("round-trips a single frame", () => {
    const payload = jsonPayload({ hello: "world" });
    const reader = new FrameReader();
    const frames = reader.push(encodeFrame(FT.HELLO, 0, payload));
    expect(frames).toHaveLength(1);
    expect(frames[0]?.type).toBe(FT.HELLO);
    expect(frames[0]?.streamId).toBe(0);
    expect(parseJson(frames[0]?.payload ?? new Uint8Array(0))).toEqual({ hello: "world" });
  });

  test("decodes several frames from one chunk", () => {
    const reader = new FrameReader();
    const chunk = new Uint8Array([
      ...encodeFrame(FT.OPEN, 7, jsonPayload({ host: "a.example", port: 443 })),
      ...encodeFrame(FT.DATA, 7, new Uint8Array([1, 2, 3])),
      ...encodeFrame(FT.CLOSE, 7),
    ]);
    const frames = reader.push(chunk);
    expect(frames.map((f) => f.type)).toEqual([FT.OPEN, FT.DATA, FT.CLOSE]);
    expect(frames[1]?.payload).toEqual(new Uint8Array([1, 2, 3]));
  });

  test("reassembles a frame split across chunks", () => {
    const reader = new FrameReader();
    const encoded = encodeFrame(FT.DATA, 42, new Uint8Array(100).fill(7));
    const half = Math.floor(encoded.length / 2);
    expect(reader.push(encoded.subarray(0, half))).toHaveLength(0);
    const frames = reader.push(encoded.subarray(half));
    expect(frames).toHaveLength(1);
    expect(frames[0]?.streamId).toBe(42);
    expect(frames[0]?.payload.length).toBe(100);
  });

  test("rejects oversized frames on encode and decode", () => {
    expect(() => encodeFrame(FT.DATA, 1, new Uint8Array(MAX_FRAME + 1))).toThrow("frame too large");
    const reader = new FrameReader();
    const bogus = new Uint8Array(9);
    new DataView(bogus.buffer).setUint32(5, MAX_FRAME + 1);
    expect(() => reader.push(bogus)).toThrow("frame length cap exceeded");
  });

  test("jsonPayload/parseJson round-trip", () => {
    expect(parseJson(jsonPayload({ a: [1, "b", null] }))).toEqual({ a: [1, "b", null] });
  });
});

describe("hostAllowed", () => {
  const list = ["Example.com", "*.example.org"];

  test("matches exact hosts case-insensitively", () => {
    expect(hostAllowed(list, "example.com")).toBe(true);
    expect(hostAllowed(list, "EXAMPLE.COM")).toBe(true);
    expect(hostAllowed(list, "www.example.com")).toBe(false);
  });

  test("wildcard matches subdomains only, not the bare domain", () => {
    expect(hostAllowed(list, "a.example.org")).toBe(true);
    expect(hostAllowed(list, "a.b.example.org")).toBe(true);
    expect(hostAllowed(list, "example.org")).toBe(false);
    expect(hostAllowed(list, "notexample.org")).toBe(false);
  });

  test("denies unlisted hosts", () => {
    expect(hostAllowed(list, "evil.example.net")).toBe(false);
    expect(hostAllowed([], "example.com")).toBe(false);
  });
});

describe("MuxChannel", () => {
  test("carries frames over a real socket pair and emits close on destroy", async () => {
    const received: Frame[] = [];
    let closed = false;
    const server = net.createServer((sock) => {
      const ch = new MuxChannel(sock);
      ch.on("frame", (f: Frame) => received.push(f));
      ch.on("close", () => {
        closed = true;
      });
    });
    await new Promise<void>((res) => server.listen(0, "127.0.0.1", res));
    const port = (server.address() as net.AddressInfo).port;

    const clientSock = net.connect(port, "127.0.0.1");
    await new Promise<void>((res) => clientSock.once("connect", res));
    const client = new MuxChannel(clientSock);
    client.sendJson(FT.HELLO, 0, { exclaveId: "e1", sessionId: "s1" });

    const deadline = Date.now() + 5000;
    while (received.length === 0 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 10));
    }
    expect(received).toHaveLength(1);
    expect(received[0]?.type).toBe(FT.HELLO);
    expect(parseJson(received[0]?.payload ?? new Uint8Array(0))).toEqual({
      exclaveId: "e1",
      sessionId: "s1",
    });
    expect(client.remoteInfo()).toContain("127.0.0.1");

    client.destroy();
    const closeDeadline = Date.now() + 5000;
    while (!closed && Date.now() < closeDeadline) {
      await new Promise((r) => setTimeout(r, 10));
    }
    expect(closed).toBe(true);
    expect(client.closed).toBe(true);
    server.close();
  });
});
