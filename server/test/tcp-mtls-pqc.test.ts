import { afterEach, describe, expect, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { TLS_SIGALGS_WITH_MLDSA } from "@muzzle/protocol/x509";
import { MESSAGE_TYPE } from "@muzzle/wire";
import { TcpApi } from "../../clients/basic/src/api/tcp";
import { createExclaveSession, type ExclaveSession } from "../../clients/basic/src/exclave/session";
import { generateSelfSignedCert } from "../src/core/tls";
import {
  closeCodeForExclave,
  closeTrackedConnections,
  connectExclaveTcp,
  isMessage,
  type MockExclaveCredentials,
  openExclave,
  type TestContext,
  trackConnection,
  useTestServer,
  waitFor,
} from "./helpers";

/**
 * PQC mTLS (ML-DSA-65 default since this branch, RFC 9881) over the unchanged
 * `muzzle-tcp-v2` wire. Bun 1.4.5 omits ML-DSA from its default sigalgs, so both
 * sides pass TLS_SIGALGS_WITH_MLDSA explicitly.
 */

const pqcServer = useTestServer({ tlsCertAlg: "ml-dsa-65", exclaveCertAlg: "ed25519" });
const pqcClient = useTestServer({ tlsCertAlg: "ed25519", exclaveCertAlg: "ml-dsa-65" });
const pqcBoth = useTestServer({ tlsCertAlg: "ml-dsa-65", exclaveCertAlg: "ml-dsa-65" });
// No overrides at all: must inherit the new ml-dsa-65 defaults on both sides.
const pqcDefault = useTestServer();
// Classic Ed25519/Ed25519 path, pinned explicitly (also used for multi-pin regression).
const ed = useTestServer({ tlsCertAlg: "ed25519", exclaveCertAlg: "ed25519" });

const sessions: ExclaveSession[] = [];

afterEach(async () => {
  for (const session of sessions.splice(0)) session.stop();
  await closeTrackedConnections();
});

type SessionExtra = { serverCert?: string; serverCerts?: string[]; backoff?: () => number };

function newSession(
  server: TestContext,
  credentials: MockExclaveCredentials,
  extra: SessionExtra = {},
): ExclaveSession {
  const session = createExclaveSession({
    baseUrl: server.baseUrl,
    tcpPort: server.tcpPort,
    clientCert: credentials.clientCert,
    clientKey: credentials.clientKey,
    serverCert: extra.serverCert ?? credentials.serverCert,
    ...(extra.serverCerts ? { serverCerts: extra.serverCerts } : {}),
    ...(extra.backoff ? { backoff: extra.backoff } : {}),
    log: () => {},
  });
  sessions.push(session);
  return session;
}

async function expectRawChannelServesOps(
  server: TestContext,
  credentials: MockExclaveCredentials,
  opId: number,
): Promise<void> {
  const { connection, welcome } = await openExclave(server, credentials, {
    sigalgs: TLS_SIGALGS_WITH_MLDSA,
  });
  trackConnection(connection);
  expect(welcome.type).toBe(MESSAGE_TYPE.WELCOME);
  expect(typeof welcome.sessionId).toBe("string");
  connection.send({
    type: MESSAGE_TYPE.OP,
    opId,
    method: "secrets.list",
    params: {},
    deadlineMs: 30_000,
  });
  const ok = await connection.waitFor<{ type: number; opId: number; result: unknown }>(
    (message) =>
      isMessage(message, MESSAGE_TYPE.RESULT) && (message as { opId?: unknown }).opId === opId,
  );
  expect(Array.isArray((ok.result as { secrets?: unknown }).secrets)).toBe(true);
}

async function expectSessionServesOps(
  server: TestContext,
  credentials: MockExclaveCredentials,
): Promise<void> {
  const session = newSession(server, credentials);
  const api = new TcpApi(
    {
      baseUrl: server.baseUrl,
      tcpPort: server.tcpPort,
      exclaveId: "ex_test",
      clientCert: credentials.clientCert,
      clientKey: credentials.clientKey,
      serverCert: credentials.serverCert,
      serverCerts: [credentials.serverCert],
      execdSocketPath: "/run/muzzle/exec.sock",
      execdVersionAllowed: "*",
      version: "0.2.0",
    },
    session,
  );
  await waitFor(() => session.isReady());
  expect(Array.isArray((await api.list()).secrets)).toBe(true);
}

/** [current, next] in both orders accepts the live cert; a wrong-only list is terminal (4402). */
async function expectPinListBehavior(
  server: TestContext,
  credentials: MockExclaveCredentials,
  otherPem: string,
  wrongPins: [string, ...string[]],
): Promise<void> {
  for (const serverCerts of [
    [credentials.serverCert, otherPem],
    [otherPem, credentials.serverCert],
  ]) {
    const session = newSession(server, credentials, { serverCerts });
    await waitFor(() => session.isReady());
    expect(session.isReady()).toBe(true);
    session.stop();
  }
  const rogue = newSession(server, credentials, {
    serverCert: wrongPins[0],
    serverCerts: wrongPins,
    backoff: () => 5,
  });
  await waitFor(() => rogue.state() === "terminal");
  expect(rogue.state()).toBe("terminal");
}

// All four algorithm combinations carry data when both sides pass sigalgs: Ed/Ed, Ed/PQC, PQC/Ed, PQC/PQC.
const combos = [
  { name: "Ed25519/Ed25519", server: ed },
  { name: "Ed25519/ML-DSA-65", server: pqcClient },
  { name: "ML-DSA-65/Ed25519", server: pqcServer },
  { name: "ML-DSA-65/ML-DSA-65", server: pqcBoth },
] as const;

describe("all four certificate algorithm combinations carry data", () => {
  for (const [index, { name, server }] of combos.entries()) {
    test(`raw channel and ExclaveSession serve ops (${name})`, async () => {
      // Separate builds: the raw channel holds the exclave session while open.
      const raw = await server.buildMockExclave();
      await expectRawChannelServesOps(server, raw.credentials, 100 + index);
      const sessionBuild = await server.buildMockExclave();
      await expectSessionServesOps(server, sessionBuild.credentials);
    });
  }
});

describe("mTLS with an ML-DSA-65 server certificate (Ed25519 exclave client)", () => {
  test("no client certificate against an ML-DSA server is still bye 4401", async () => {
    const built = await pqcServer.buildMockExclave();
    const closed = await closeCodeForExclave(pqcServer, built.credentials, {
      noClientCert: true,
      sigalgs: TLS_SIGALGS_WITH_MLDSA,
    });
    expect(closed).toEqual({ code: 4401, reason: "invalid_certificate" });
  });

  test("a client WITHOUT sigalgs never exchanges data with an ML-DSA server (TLS dies silently)", async () => {
    const built = await pqcServer.buildMockExclave();
    // sigalgs: null = no option, like a pre-PQC binary: handshake dies (tls_choose_sigalg,
    // no mldsa65 in Bun's default list) — close 1006, zero data.
    const connection = await connectExclaveTcp(pqcServer, built.credentials, { sigalgs: null });
    trackConnection(connection);
    try {
      connection.send({
        type: MESSAGE_TYPE.OP,
        opId: 31,
        method: "secrets.list",
        params: {},
        deadlineMs: 30_000,
      });
    } catch {
      // Socket may already be gone — either way no data may come back.
    }
    expect((await connection.closed).code).toBe(1006);
    expect(connection.messages).toEqual([]);
    await expect(
      connection.waitFor((message) => isMessage(message, MESSAGE_TYPE.WELCOME), 300),
    ).rejects.toThrow(/Timed out/);
  });

  test("multi-pin [Ed25519, ML-DSA-65] (rotation) accepts the server; a wrong-only list is terminal 4402", async () => {
    const built = await pqcServer.buildMockExclave();
    const edOnly = generateSelfSignedCert({ cn: "muzzle-server-ed", days: 1 });
    const rogue = generateSelfSignedCert({ cn: "rogue-server", days: 1 });
    await expectPinListBehavior(pqcServer, built.credentials, edOnly.certPem, [rogue.certPem]);
  });
});

describe("default certificate algorithm (no overrides)", () => {
  test("server and exclave client certificates are ML-DSA-65 and the session works", async () => {
    expect(new X509Certificate(pqcDefault.serverCert).publicKey.asymmetricKeyType).toBe(
      "ml-dsa-65",
    );
    const built = await pqcDefault.buildMockExclave();
    expect(new X509Certificate(built.credentials.clientCert).publicKey.asymmetricKeyType).toBe(
      "ml-dsa-65",
    );
    await expectRawChannelServesOps(pqcDefault, built.credentials, 200);
  });
});

describe("multi-pin against a live Ed25519 server (pinned classic path)", () => {
  test("ExclaveSession with [current, next] accepts the server; a wrong-only list is terminal 4402", async () => {
    const built = await ed.buildMockExclave();
    const next = generateSelfSignedCert({ cn: "muzzle-server-next", days: 1 });
    const rogue = generateSelfSignedCert({ cn: "rogue-server", days: 1 });
    await expectPinListBehavior(ed, built.credentials, next.certPem, [rogue.certPem, next.certPem]);
  });
});

describe("multi-pin PEM hygiene (pasted certificates)", () => {
  test("pins without a trailing newline connect — the ca bundle is newline-joined", async () => {
    // Pasted lists often drop the final newline; fused pins make BoringSSL reject the bundle.
    const built = await pqcServer.buildMockExclave();
    const next = generateSelfSignedCert({ cn: "muzzle-server-next", days: 1 });
    const pins = [pqcServer.serverCert.trimEnd(), next.certPem.trimEnd()];
    for (const pem of pins) expect(pem.endsWith("-----END CERTIFICATE-----")).toBe(true);
    const session = newSession(pqcServer, built.credentials, {
      serverCert: pins[0],
      serverCerts: pins,
    });
    await waitFor(() => session.isReady());
    expect(session.isReady()).toBe(true);
  });
});
