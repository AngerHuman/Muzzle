/**
 * Hub API + exclave wire client for the browser e2e suite.
 *
 * The wire client speaks the exclave mTLS TCP wire protocol (muzzle-tcp-v2) —
 * the same handshake and OP/RESULT contour the compiled exclave client uses —
 * so the suite drives the real agent->Hub ops path, not a shortcut.
 *
 * Every message this client sends is built with the PRODUCTION wire message
 * classes (Hello.build / Attest.build / Op.build / DrainAck.build /
 * EventAck.build from @muzzle/wire, F27) and every received message is
 * discriminated with typed `instanceof` guards — decodeFrame returns real
 * instances of the production classes, so no `(m as { ... })` casts and no
 * hand-rolled object literals ride the wire path. Deliberate negative wire
 * fixtures (e.g. the raw CONNECT probes in browser.e2e.ts) stay separate
 * and never weaken this encoding/decoding path.
 */
import fs from "node:fs";
import path from "node:path";
import { isRecord } from "@muzzle/protocol/guards";
import { opClientDeadlineMs } from "@muzzle/protocol/op-deadlines";
import { createCsr, TLS_SIGALGS_WITH_MLDSA } from "@muzzle/protocol/x509";
import {
  Attest,
  Bye,
  Drain,
  DrainAck,
  decodeFrame,
  ErrorMessage,
  Event,
  EventAck,
  encodeWireMessage,
  Hello,
  isWireError,
  Op,
  OpResult,
  Ready,
  Welcome,
  WireFrameReader,
  type WireMessage,
} from "@muzzle/wire";
import { HUB, HUB_PORT, HUB_TCP_PORT, repoRoot, sleep, TARGET_PASSWORD } from "./stack";

/** F05: re-exported so e2e cases classify retries without a second import. */
export { isRetryableOp, opClientDeadlineMs, opHubDeadlineMs } from "@muzzle/protocol/op-deadlines";

let token = "";

export function setHubToken(t: string): void {
  token = t;
}

/**
 * The admin token set via setHubToken. hubApi attaches it automatically; the
 * operator live-view WebSocket upgrade needs it raw for its Authorization
 * header (the ticket itself rides the first WS frame, never the URL).
 */
export function getHubToken(): string {
  return token;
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
    runtime: {
      clientCert?: string;
      clientKey?: string;
      enrollToken?: string;
      serverCert: string;
      exclaveTcpPort: number;
    };
  };
  let clientCert = artifact.runtime.clientCert;
  let clientKey = artifact.runtime.clientKey;
  if (clientCert === undefined || clientKey === undefined) {
    // 0.10.10 T24b: the default mock artifact carries no client key — only an
    // enrollment token. Enroll a freshly generated keypair through the real
    // enrollment endpoint, exactly like the compiled binary does at first run.
    if (artifact.runtime.enrollToken === undefined) {
      throw new Error("mock artifact carries neither client credentials nor an enrollment token");
    }
    const csr = createCsr({ cn: body.exclave.id, algorithm: "ml-dsa-65" });
    const enroll = await fetch(`${HUB}/api/exclaves/${body.exclave.id}/enroll`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${artifact.runtime.enrollToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ csr: csr.csrPem }),
    });
    if (enroll.status !== 200) {
      throw new Error(`exclave enrollment failed: ${enroll.status} ${await enroll.text()}`);
    }
    const issued = (await enroll.json()) as { certificate: string };
    clientCert = issued.certificate;
    clientKey = csr.keyPem;
  }
  return {
    exclaveId: body.exclave.id,
    clientCert,
    clientKey,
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
  waitFor<T extends WireMessage>(guard: (m: unknown) => m is T, timeoutMs?: number): Promise<T>;
  close(): void;
  closed: Promise<unknown>;
}

export interface ExclaveConn {
  conn: WireConn;
  capabilities: string[];
}

/**
 * Typed wire guards for received messages (F27): decodeFrame returns real
 * instances of the production message classes, so `instanceof` IS the
 * guard — no `(m as { type?: number })` casts. Exported for the focused
 * contract test (wire.test.ts).
 */
export const isWelcome = (m: unknown): m is Welcome => m instanceof Welcome;
export const isReady = (m: unknown): m is Ready => m instanceof Ready;
export const isOpAnswer = (m: unknown): m is OpResult | ErrorMessage =>
  m instanceof OpResult || m instanceof ErrorMessage;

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
          if (message instanceof Bye) {
            closedResolve(message);
            continue;
          }
          messages.push(message);
          if (message instanceof Drain) {
            s.write(encodeWireMessage(DrainAck.build({ inFlight: 0 })));
          }
          if (message instanceof Event) {
            s.write(encodeWireMessage(EventAck.build({ eventId: message.eventId })));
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
    async waitFor<T extends WireMessage>(
      guard: (m: unknown) => m is T,
      timeoutMs = 10_000,
    ): Promise<T> {
      const deadline = Date.now() + timeoutMs;
      for (;;) {
        const found = messages.find((m): m is T => guard(m));
        if (found !== undefined) return found;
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

  conn.send(
    Hello.build({
      tenant: "browser-e2e",
      agentId: "browser-e2e-driver",
      instanceId: crypto.randomUUID(),
      bootId: crypto.randomUUID(),
      nonce: crypto.randomUUID(),
      resume: null,
      capabilities: [...(opts.capabilities ?? [])],
      clientTime: new Date().toISOString(),
    }),
  );
  const welcome = await conn.waitFor(isWelcome);
  conn.send(Attest.build({ pins: [], posture: {}, binaryVersion: version }));
  await conn.waitFor(isReady);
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

/**
 * F05: small transport allowance added on top of an op's deadline when
 * waiting for its answer frame — the wire round-trip itself (encode, TLS,
 * Hub dispatch) must not eat into the op's own budget.
 */
const WIRE_TRANSPORT_ALLOWANCE_MS = 5_000;

export interface CallOpOptions {
  /**
   * F05: explicit op deadline override (ms). Absent → the per-method matrix
   * client deadline (`opClientDeadlineMs`). The Hub clamps it to its own
   * enforced cap server-side and answers one structured `op_timeout` error
   * when the deadline fires.
   */
  deadlineMs?: number;
  /**
   * F05: idempotency key riding the op — makes a safe retry of a read-only
   * op EXPLICIT (the Hub can dedupe it). Never makes a non-idempotent op
   * safe to retry.
   */
  idempotencyKey?: string;
}

/**
 * One op round-trip on the wire. F05: the op carries the per-method matrix
 * deadline (or the explicit override) and the wait for its answer derives
 * from that same deadline plus a small transport allowance — never a fixed
 * timeout that could cut off a long browser.open or hang on a short one.
 */
export async function callOp(
  conn: WireConn,
  method: string,
  params: Record<string, unknown> = {},
  options: CallOpOptions = {},
): Promise<OpReply> {
  const opId = opIdCounter++;
  const deadlineMs = options.deadlineMs ?? opClientDeadlineMs(method);
  conn.send(
    Op.build({
      opId,
      method,
      params,
      deadlineMs,
      ...(options.idempotencyKey !== undefined ? { idempotencyKey: options.idempotencyKey } : {}),
    }),
  );
  const frame = await conn.waitFor(
    (m): m is OpResult | ErrorMessage => isOpAnswer(m) && m.opId === opId,
    deadlineMs + WIRE_TRANSPORT_ALLOWANCE_MS,
  );
  const raw = JSON.stringify(frame);
  if (frame instanceof OpResult) {
    // The op result payload is opaque JSON on the wire; the production
    // TcpApi reads it through isRecord too (non-record answers read as {}).
    return { ok: true, result: isRecord(frame.result) ? frame.result : {}, raw };
  }
  return {
    ok: false,
    code: frame.code,
    message: frame.message,
    raw,
  };
}
