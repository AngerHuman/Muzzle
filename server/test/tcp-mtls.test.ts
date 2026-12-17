import { afterEach, describe, expect, test } from "bun:test";
import { encodeWireMessage, MESSAGE_TYPE } from "@muzzle/wire";
import { TcpApi } from "../../clients/basic/src/api/tcp";
import { createExclaveSession, type ExclaveSession } from "../../clients/basic/src/exclave/session";
import { generateSelfSignedCert } from "../src/core/tls";
import {
  closeCodeForExclave,
  closeTrackedConnections,
  isMessage,
  makeHello,
  openExclave,
  trackConnection,
  useTestServer,
  waitFor,
} from "./helpers";

// Classic Ed25519/Ed25519 path, pinned explicitly (default is now ml-dsa-65, see
// tcp-mtls-pqc.test.ts): this suite must keep proving plain Ed25519 works on Bun's defaults.
const ctx = useTestServer({ tlsCertAlg: "ed25519", exclaveCertAlg: "ed25519" });
const sessions: ExclaveSession[] = [];

afterEach(async () => {
  for (const session of sessions.splice(0)) session.stop();
  await closeTrackedConnections();
});

describe("exclave mTLS TCP channel (muzzle-tcp-v2)", () => {
  test("valid client certificate completes the session and serves ops", async () => {
    const built = await ctx.buildMockExclave();
    const { connection, welcome } = await trackConnection2(openExclave(ctx, built.credentials));

    expect(welcome.type).toBe(MESSAGE_TYPE.WELCOME);
    expect(typeof welcome.sessionId).toBe("string");

    connection.send({
      type: MESSAGE_TYPE.OP,
      opId: 7,
      method: "secrets.list",
      params: {},
      deadlineMs: 30_000,
    });
    const ok = await connection.waitFor<{ type: number; opId: number; result: unknown }>(
      (message) =>
        isMessage(message, MESSAGE_TYPE.RESULT) && (message as { opId?: unknown }).opId === 7,
    );
    expect(ok.type).toBe(MESSAGE_TYPE.RESULT);
    expect(Array.isArray((ok.result as { secrets?: unknown }).secrets)).toBe(true);
  });

  test("no client certificate is rejected with bye 4401", async () => {
    const built = await ctx.buildMockExclave();
    const closed = await closeCodeForExclave(ctx, built.credentials, { noClientCert: true });
    expect(closed.code).toBe(4401);
    expect(closed.reason).toBe("invalid_certificate");
  });

  test("a rogue client certificate is rejected with bye 4401", async () => {
    const built = await ctx.buildMockExclave();
    const rogue = generateSelfSignedCert({ cn: "ex_rogue", days: 1 });
    const closed = await closeCodeForExclave(ctx, built.credentials, {
      clientCert: rogue.certPem,
      clientKey: rogue.keyPem,
    });
    expect(closed.code).toBe(4401);
    expect(closed.reason).toBe("invalid_certificate");
  });

  test("a revoked exclave certificate is rejected with bye 4403", async () => {
    const built = await ctx.buildMockExclave();
    const revoke = await ctx.api(`/api/exclaves/${built.exclave.id}/revoke`, { method: "POST" });
    expect(revoke.status).toBe(200);

    const closed = await closeCodeForExclave(ctx, built.credentials);
    expect(closed.code).toBe(4403);
    expect(closed.reason).toBe("revoked");
  });

  test("a second concurrent connection gets bye 4409 with the stale window", async () => {
    const built = await ctx.buildMockExclave();
    const { connection: first } = await trackConnection2(openExclave(ctx, built.credentials));

    const second = await closeCodeForExclave(ctx, built.credentials);
    expect(second.code).toBe(4409);
    expect(second.reason).toBe("session_conflict");

    // The live session is untouched.
    first.send({ type: MESSAGE_TYPE.PING, ts: 3 });
    const pong = await first.waitFor<{ type: number; ts: number; echo: number }>((message) =>
      isMessage(message, MESSAGE_TYPE.PONG),
    );
    expect(pong.echo).toBe(3);
  });

  test("the wire carries binary v2 frames, not JSON text", async () => {
    const built = await ctx.buildMockExclave();
    // Raw TLS-level peek: send a HELLO and inspect the first bytes the server
    // answers — a 10-byte v2 frame header (`MZ2\0` magic, version, type,
    // bodyLen), never `{"type":...`.
    const firstChunk = await new Promise<Buffer>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("no data")), 2_000);
      Bun.connect({
        hostname: "127.0.0.1",
        port: ctx.tcpPort,
        tls: {
          cert: built.credentials.clientCert,
          key: built.credentials.clientKey,
          ca: built.credentials.serverCert,
          serverName: "127.0.0.1",
          rejectUnauthorized: true,
        },
        socket: {
          open(socket) {
            socket.write(encodeWireMessage(makeHello()));
          },
          data(socket, chunk) {
            clearTimeout(timer);
            resolve(chunk);
            socket.end();
          },
          error(_socket, error) {
            clearTimeout(timer);
            reject(error);
          },
        },
      }).catch(reject);
    });

    expect(firstChunk.length).toBeGreaterThanOrEqual(10);
    expect(firstChunk[0]).not.toBe(0x7b); // '{' would mean cleartext JSON
    expect([...firstChunk.subarray(0, 4)]).toEqual([0x4d, 0x5a, 0x32, 0x00]); // "MZ2\0" magic
    expect(firstChunk[4]).toBe(2); // wire version
    expect(firstChunk[5]).toBe(MESSAGE_TYPE.WELCOME);
    expect(firstChunk.readUInt32BE(6)).toBe(firstChunk.length - 10);
  });

  test("ExclaveSession + TcpApi complete ops over mTLS and a rogue server pin is terminal 4402", async () => {
    const built = await ctx.buildMockExclave();
    const rogueServer = generateSelfSignedCert({
      cn: "rogue-server",
      days: 1,
      sans: ["IP:127.0.0.1"],
    });

    const session = createExclaveSession({
      baseUrl: ctx.baseUrl,
      tcpPort: ctx.tcpPort,
      clientCert: built.credentials.clientCert,
      clientKey: built.credentials.clientKey,
      serverCert: built.credentials.serverCert,
      log: () => {},
    });
    sessions.push(session);
    const api = new TcpApi(
      {
        baseUrl: ctx.baseUrl,
        tcpPort: ctx.tcpPort,
        exclaveId: "ex_test",
        clientCert: built.credentials.clientCert,
        clientKey: built.credentials.clientKey,
        serverCert: built.credentials.serverCert,
        serverCerts: [built.credentials.serverCert],
        execdSocketPath: "/run/muzzle/exec.sock",
        execdVersionAllowed: "*",
        version: "0.2.0",
      },
      session,
    );

    await waitFor(() => session.isReady());
    const listed = await api.list();
    expect(Array.isArray(listed.secrets)).toBe(true);
    expect(listed.total).toBeGreaterThanOrEqual(listed.secrets.length);
    session.stop();

    // Rogue server certificate → pin mismatch → terminal 4402, no retry.
    const rogueSession = createExclaveSession({
      baseUrl: ctx.baseUrl,
      tcpPort: ctx.tcpPort,
      clientCert: built.credentials.clientCert,
      clientKey: built.credentials.clientKey,
      serverCert: rogueServer.certPem,
      backoff: () => 5,
      log: () => {},
    });
    sessions.push(rogueSession);
    await waitFor(() => rogueSession.state() === "terminal");
    expect(rogueSession.state()).toBe("terminal");
  });
});

/** openExclave + trackConnection combo used above. */
async function trackConnection2(
  promise: Promise<{ connection: ReturnType<typeof trackConnection>; welcome: unknown }>,
): Promise<{ connection: ReturnType<typeof trackConnection>; welcome: Record<string, unknown> }> {
  const result = await promise;
  trackConnection(result.connection);
  return result as {
    connection: ReturnType<typeof trackConnection>;
    welcome: Record<string, unknown>;
  };
}
