/**
 * Hub API + exclave wire client for the browser e2e suite.
 *
 * The wire client speaks the exclave mTLS TCP wire protocol (muzzle-tcp-v2) —
 * the same handshake and OP/RESULT contour the compiled exclave client uses —
 * so the suite drives the real agent->Hub ops path, not a shortcut.
 */
import fs from "node:fs";
import path from "node:path";
import { TLS_SIGALGS_WITH_MLDSA } from "@muzzle/protocol/x509";
import {
  decodeFrame,
  encodeWireMessage,
  isWireError,
  MESSAGE_TYPE,
  WireFrameReader,
  type WireMessage,
} from "@muzzle/wire";
import { HUB, HUB_PORT, HUB_TCP_PORT, repoRoot, sleep, TARGET_PASSWORD } from "./stack";

let token = "";

export function setHubToken(t: string): void {
  token = t;
}

export async function hubApi(p: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (token) headers.set("authorization", `Bearer ${token}`);
  if (init.body && !headers.has("content-type")) headers.set("content-type", "application/json");
  return fetch(`${HUB}${p}`, { ...init, headers });
}

export interface ExclaveCredentials {
  exclaveId: string;
  clientCert: string;
  clientKey: string;
  serverCert: string;
  tcpPort: number;
}

export async function mintExclave(name = "browser-e2e-driver"): Promise<ExclaveCredentials> {
  const build = await hubApi("/api/exclaves/build", {
    method: "POST",
    body: JSON.stringify({
      name,
      baseUrl: HUB,
      port: HUB_PORT,
      target: "bun-linux-x64",
    }),
  });
  if (build.status !== 201)
    throw new Error(`exclave build failed: ${build.status} ${await build.text()}`);
  const body = (await build.json()) as { exclave: { id: string } };
  const download = await hubApi(`/api/exclaves/${body.exclave.id}/download`);
  if (download.status !== 200) throw new Error(`exclave download failed: ${download.status}`);
  const artifact = (await download.json()) as {
    runtime: { clientCert: string; clientKey: string; serverCert: string; exclaveTcpPort: number };
  };
  return {
    exclaveId: body.exclave.id,
    clientCert: artifact.runtime.clientCert,
    clientKey: artifact.runtime.clientKey,
    serverCert: artifact.runtime.serverCert,
    tcpPort: HUB_TCP_PORT,
  };
}

export async function createLoginSecret(): Promise<void> {
  const res = await hubApi("/api/secrets", {
    method: "POST",
    body: JSON.stringify({
      key: "poc-login",
      type: "login",
      data: { type: "login", username: "alice", password: TARGET_PASSWORD },
    }),
  });
  if (res.status !== 201)
    throw new Error(`secret create failed: ${res.status} ${await res.text()}`);
}

/**
 * A login secret with a deliberately WRONG password, for the screenshot
 * disclosure e2e: submitting the /inline form with it produces a failed-login
 * inline error WITHOUT navigation (the page stays on the same document).
 */
export async function createWrongLoginSecret(): Promise<void> {
  const res = await hubApi("/api/secrets", {
    method: "POST",
    body: JSON.stringify({
      key: "poc-login-wrong",
      type: "login",
      data: { type: "login", username: "alice", password: "wrong-password-for-e2e" },
    }),
  });
  if (res.status !== 201)
    throw new Error(`secret create failed: ${res.status} ${await res.text()}`);
}

export interface WireConn {
  send(message: WireMessage): void;
  waitFor<T>(predicate: (m: unknown) => boolean, timeoutMs?: number): Promise<T>;
  close(): void;
  closed: Promise<unknown>;
}

export interface ExclaveConn {
  conn: WireConn;
  capabilities: string[];
}

/** The exclave mTLS TCP wire client (same handshake the exclave client uses). */
export async function connectExclave(
  creds: ExclaveCredentials,
  opts: { capabilities?: string[] } = {},
): Promise<ExclaveConn> {
  const messages: WireMessage[] = [];
  const reader = new WireFrameReader();
  let closedResolve!: (v: unknown) => void;
  const closed = new Promise((r) => (closedResolve = r));
  let handshakeSettled = false;
  let settleHandshake!: () => void;
  const handshakeDone = new Promise<void>((r) => (settleHandshake = r));
  const settleOnce = () => {
    if (handshakeSettled) return;
    handshakeSettled = true;
    settleHandshake();
  };

  const version = fs.readFileSync(path.join(repoRoot, "version.txt"), "utf8").trim();

  // @types/bun's TLSOptions lacks `sigalgs`; same extension the repo uses in
  // packages/tunnel/src/bun.ts (BunTlsOptions). Typed as a separate const so
  // the extra key passes the excess-property check.
  const tls: Bun.TLSOptions & { sigalgs?: string } = {
    cert: creds.clientCert,
    key: creds.clientKey,
    ca: creds.serverCert,
    serverName: "127.0.0.1",
    rejectUnauthorized: true,
    sigalgs: TLS_SIGALGS_WITH_MLDSA,
  };

  const socket = await Bun.connect({
    hostname: "127.0.0.1",
    port: creds.tcpPort,
    tls,
    socket: {
      open() {},
      handshake() {
        settleOnce();
      },
      data(s, chunk) {
        let frames: ReturnType<WireFrameReader["push"]>;
        try {
          frames = reader.push(chunk);
        } catch (error) {
          if (isWireError(error)) {
            closedResolve({ code: 1009, reason: "frame_too_large" });
            return;
          }
          throw error;
        }
        for (const frame of frames) {
          const message = decodeFrame(frame);
          if (message.type === MESSAGE_TYPE.BYE) {
            closedResolve(message);
            continue;
          }
          messages.push(message);
          if (message.type === MESSAGE_TYPE.DRAIN) {
            s.write(encodeWireMessage({ type: MESSAGE_TYPE.DRAIN_ACK, inFlight: 0 }));
          }
          if (message.type === MESSAGE_TYPE.EVENT) {
            s.write(encodeWireMessage({ type: MESSAGE_TYPE.EVENT_ACK, eventId: message.eventId }));
          }
        }
      },
      close() {
        settleOnce();
        closedResolve({ code: 1006, reason: "closed" });
      },
      error(_s, error) {
        settleOnce();
        closedResolve({ error: error.message });
      },
    },
  });
  if (!handshakeSettled) await handshakeDone;

  const conn: WireConn = {
    send: (message) => socket.write(encodeWireMessage(message)),
    async waitFor<T>(predicate: (m: unknown) => boolean, timeoutMs = 10_000): Promise<T> {
      const deadline = Date.now() + timeoutMs;
      for (;;) {
        const found = messages.find(predicate);
        if (found !== undefined) return found as T;
        if (Date.now() > deadline) {
          throw new Error(
            `timed out waiting for wire message; got ${JSON.stringify(messages).slice(0, 400)}`,
          );
        }
        await sleep(10);
      }
    },
    close: () => socket.end(),
    closed,
  };

  conn.send({
    type: MESSAGE_TYPE.HELLO,
    tenant: "browser-e2e",
    agentId: "browser-e2e-driver",
    instanceId: crypto.randomUUID(),
    bootId: crypto.randomUUID(),
    nonce: crypto.randomUUID(),
    resume: null,
    capabilities: [...(opts.capabilities ?? [])],
    clientTime: new Date().toISOString(),
  } as WireMessage);
  const welcome = await conn.waitFor<{ capabilities: string[]; sessionId: string }>(
    (m) => (m as { type?: number }).type === MESSAGE_TYPE.WELCOME,
  );
  conn.send({
    type: MESSAGE_TYPE.ATTEST,
    pins: [],
    posture: {},
    binaryVersion: version,
  } as WireMessage);
  await conn.waitFor((m) => (m as { type?: number }).type === MESSAGE_TYPE.READY);
  return { conn, capabilities: welcome.capabilities };
}

let opIdCounter = 1;

export interface OpReply {
  ok: boolean;
  result?: Record<string, unknown>;
  code?: string;
  message?: string;
  raw: string;
}

export async function callOp(
  conn: WireConn,
  method: string,
  params: Record<string, unknown> = {},
): Promise<OpReply> {
  const opId = opIdCounter++;
  conn.send({
    type: MESSAGE_TYPE.OP,
    opId,
    method,
    params,
    deadlineMs: 60_000,
  } as WireMessage);
  const frame = await conn.waitFor<Record<string, unknown>>(
    (m) =>
      ((m as { type?: number }).type === MESSAGE_TYPE.RESULT ||
        (m as { type?: number }).type === MESSAGE_TYPE.ERROR) &&
      (m as { opId?: number }).opId === opId,
    60_000,
  );
  const raw = JSON.stringify(frame);
  if (frame.type === MESSAGE_TYPE.RESULT) {
    return { ok: true, result: frame.result as Record<string, unknown>, raw };
  }
  return {
    ok: false,
    code: frame.code as string,
    message: frame.message as string,
    raw,
  };
}
