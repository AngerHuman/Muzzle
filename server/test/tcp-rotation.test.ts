import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createSelfSignedCert,
  fingerprintOfPem,
  pinsHashOfCerts,
  spkiPinOfPem,
} from "@muzzle/protocol/x509";
import { createExclaveSession, type ExclaveSession } from "../../clients/basic/src/exclave/session";
import { generateSelfSignedCert } from "../src/core/tls";
import {
  captureWarnings,
  closeCodeForExclave,
  closeTrackedConnections,
  type MockExclaveCredentials,
  makeTestServer,
  openExclave,
  type TestContext,
  trackConnection,
  waitFor,
} from "./helpers";

/**
 * Rotation-gate and pre-auth cap behavior on the exclave TCP listener:
 * `rotation-status` endpoint, `last_seen_at` stamping, connection caps, and a
 * full server-cert rotation lifecycle (A -> B with multi-pin, old-only pin
 * goes terminal 4402).
 */

const sessions: ExclaveSession[] = [];

afterEach(async () => {
  for (const session of sessions.splice(0)) session.stop();
  await closeTrackedConnections();
});

function newSession(
  server: TestContext,
  credentials: MockExclaveCredentials,
  serverCerts: string[],
): ExclaveSession {
  const session = createExclaveSession({
    baseUrl: server.baseUrl,
    tcpPort: server.tcpPort,
    clientCert: credentials.clientCert,
    clientKey: credentials.clientKey,
    serverCert: credentials.serverCert,
    serverCerts,
    backoff: () => 20,
    log: () => {},
  });
  sessions.push(session);
  return session;
}

/**
 * Test-only view of the transport's canonical accepted-peer set: the derived
 * open counts have no public getter (`capRefusals` covers refusals only), so
 * the reservation tests read the private set directly (same cast as
 * transport-tcp-exclave-v2.test.ts).
 */
function acceptedPeerCount(ctx: TestContext): number {
  const transport = ctx.instance.exclaveTransport as unknown as {
    acceptedPeers: Set<unknown>;
  };
  return transport.acceptedPeers.size;
}

describe("rotation gate: /api/exclaves/rotation-status", () => {
  test("a connected exclave is not stale and the fleet is safe to rotate; an unseen one blocks", async () => {
    const ctx = await makeTestServer();
    try {
      await ctx.login();
      const connected = await ctx.buildMockExclave("rot-connected");
      const { connection } = await openExclave(ctx, connected.credentials);
      trackConnection(connection);

      let status = (await (await ctx.api("/api/exclaves/rotation-status")).json()) as {
        safeToRotate: boolean;
        exclaves: Array<{ id: string; lastSeenAt: string | null; stale: boolean }>;
      };
      const seen = status.exclaves.find((entry) => entry.id === connected.exclave.id);
      expect(seen?.lastSeenAt).not.toBeNull();
      expect(seen?.stale).toBe(false);
      expect(status.safeToRotate).toBe(true);

      // A second exclave that never connected makes the fleet unsafe to rotate.
      await ctx.buildMockExclave("rot-unseen");
      status = (await (await ctx.api("/api/exclaves/rotation-status")).json()) as typeof status;
      const unseen = status.exclaves.find((entry) => entry.id !== connected.exclave.id);
      expect(unseen?.lastSeenAt).toBeNull();
      expect(unseen?.stale).toBe(true);
      expect(status.safeToRotate).toBe(false);
    } finally {
      await ctx.cleanup();
    }
  });

  test("a revoked exclave is rejected with 4403 and does not refresh last_seen_at", async () => {
    const ctx = await makeTestServer();
    try {
      await ctx.login();
      const built = await ctx.buildMockExclave("rot-revoked");
      const { connection } = await openExclave(ctx, built.credentials);
      trackConnection(connection);

      const stamp = () =>
        (
          ctx.instance.db
            .query("SELECT last_seen_at FROM exclaves WHERE id = ?")
            .get(built.exclave.id) as { last_seen_at: string | null } | null
        )?.last_seen_at ?? null;

      const first = stamp();
      expect(first).not.toBeNull();

      await ctx.api(`/api/exclaves/${built.exclave.id}/revoke`, { method: "POST" });
      connection.close();
      await connection.closed;

      // Cross a whole-second boundary so a second stamp would be visible.
      await Bun.sleep(1_100);
      const refused = await closeCodeForExclave(ctx, built.credentials);
      expect(refused.code).toBe(4403);
      // The revoked handshake must not move the stamp: `touchExclaveSeen` runs
      // after the revoked check, so "last seen" cannot lie about liveness.
      expect(stamp()).toBe(first);
    } finally {
      await ctx.cleanup();
    }
  });

  test("pinsHash turns the gate into an upgrade check, not just liveness", async () => {
    const ctx = await makeTestServer();
    try {
      await ctx.login();
      const certA = ctx.serverCert;
      const certB = generateSelfSignedCert({
        cn: "muzzle-server",
        days: 30,
        sans: ["DNS:muzzle-server", "DNS:localhost", "IP:127.0.0.1"],
        algorithm: "ml-dsa-65",
      });
      const built = await ctx.buildMockExclave("pins-gate");
      // A "new generation" binary embedding BOTH certificates: the ATTEST
      // carries their fingerprints as pins.
      const { connection } = await openExclave(ctx, built.credentials, {
        pins: [fingerprintOfPem(certA), fingerprintOfPem(certB.certPem)],
      });
      trackConnection(connection);

      const hashAB = pinsHashOfCerts([certA, certB.certPem]);
      const hashA = pinsHashOfCerts([certA]);
      const status = async (query: string) =>
        (await (await ctx.api(`/api/exclaves/rotation-status${query}`)).json()) as {
          safeToRotate: boolean;
          exclaves: Array<{
            id: string;
            lastPinsHash: string | null;
            stale: boolean;
            upgraded: boolean | null;
          }>;
        };
      const entry = async (query: string) =>
        (await status(query)).exclaves.find((e) => e.id === built.exclave.id);

      // Liveness-only mode (no pinsHash): a fresh connection is enough.
      expect((await status("")).safeToRotate).toBe(true);
      expect((await entry(""))?.upgraded).toBeNull();

      // Wait until the server has recorded the client's pins attestation.
      await waitFor(
        async () => (await entry(`?pinsHash=${hashAB}`))?.lastPinsHash === hashAB,
        5_000,
      );

      // The pin set of the new binaries: upgraded=true, gate green.
      const ok = await entry(`?pinsHash=${hashAB}`);
      expect(ok?.upgraded).toBe(true);
      expect((await status(`?pinsHash=${hashAB}`)).safeToRotate).toBe(true);

      // A pin set the running binary does NOT carry (old single-pin fleet):
      // still fresh, but upgraded=false and the gate stays red.
      const old = await entry(`?pinsHash=${hashA}`);
      expect(old?.stale).toBe(false);
      expect(old?.upgraded).toBe(false);
      expect((await status(`?pinsHash=${hashA}`)).safeToRotate).toBe(false);

      // Malformed pinsHash is a 400, not a silent pass.
      const bad = await ctx.api("/api/exclaves/rotation-status?pinsHash=zzz");
      expect(bad.status).toBe(400);
    } finally {
      await ctx.cleanup();
    }
  });
});

describe("pre-auth connection caps", () => {
  test("beyond MUZZLE_EXCLAVE_MAX_CONNECTIONS the next socket is terminated without a bye", async () => {
    const ctx = await makeTestServer({ exclaveMaxConnections: 1 });
    try {
      await ctx.login();
      const built = await ctx.buildMockExclave();
      const { connection } = await openExclave(ctx, built.credentials);
      trackConnection(connection);

      // The first socket holds the only slot; the second must be refused (1006, no bye).
      const refused = await closeCodeForExclave(ctx, built.credentials);
      expect(refused.code).toBe(1006);

      // After the first socket closes, a new one is admitted again.
      connection.close();
      await connection.closed;
      const { connection: again } = await openExclave(ctx, built.credentials);
      trackConnection(again);
    } finally {
      await ctx.cleanup();
    }
  });

  test("maxConnections refusals are counted and warned once per 10 s with the env name", async () => {
    const ctx = await makeTestServer({ exclaveMaxConnections: 1, exclaveMaxPerIp: 100 });
    try {
      await ctx.login();
      const built = await ctx.buildMockExclave();
      const { connection } = await openExclave(ctx, built.credentials);
      trackConnection(connection);

      const { warnings } = await captureWarnings(async () => {
        for (let i = 0; i < 3; i++) {
          const refused = await closeCodeForExclave(ctx, built.credentials);
          expect(refused.code).toBe(1006);
        }
      });
      // Incremental counter, by refusal class — checkable without reading logs.
      expect(ctx.instance.exclaveTransport.capRefusals).toEqual({
        maxConnections: 3,
        maxPerIp: 0,
      });
      // Throttled: 3 refusals in well under 10 s produce exactly one warning,
      // naming the limit, the current value and the env variable.
      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("MUZZLE_EXCLAVE_MAX_CONNECTIONS=1");
      expect(warnings[0]).toContain("current=1");
    } finally {
      await ctx.cleanup();
    }
  });

  test("maxPerIp refusals are counted separately and name MUZZLE_EXCLAVE_MAX_PER_IP", async () => {
    const ctx = await makeTestServer({ exclaveMaxConnections: 100, exclaveMaxPerIp: 1 });
    try {
      await ctx.login();
      const built = await ctx.buildMockExclave();
      const { connection } = await openExclave(ctx, built.credentials);
      trackConnection(connection);

      const { warnings } = await captureWarnings(async () => {
        const refused = await closeCodeForExclave(ctx, built.credentials);
        expect(refused.code).toBe(1006);
      });
      expect(ctx.instance.exclaveTransport.capRefusals).toEqual({
        maxConnections: 0,
        maxPerIp: 1,
      });
      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("MUZZLE_EXCLAVE_MAX_PER_IP=1");
    } finally {
      await ctx.cleanup();
    }
  });

  test("rejected sockets do not drain the per-IP counter (onClose must skip never-admitted sockets)", async () => {
    const ctx = await makeTestServer({ exclaveMaxPerIp: 1 });
    try {
      await ctx.login();
      const built = await ctx.buildMockExclave();
      const { connection } = await openExclave(ctx, built.credentials);
      trackConnection(connection);

      // The held socket occupies the only per-IP slot in the canonical
      // acceptedPeers set (per-IP counts are derived by scanning it). A
      // socket refused at the pre-auth gate never joined the set, and the
      // listener reports closes only for admitted peers, so a refused
      // attempt cannot free the held entry; the NEXT attempt must still be
      // refused while the held one is open.
      const refused = await closeCodeForExclave(ctx, built.credentials);
      expect(refused.code).toBe(1006);
      const refusedAgain = await Promise.race([
        closeCodeForExclave(ctx, built.credentials),
        Bun.sleep(3_000).then(() => null),
      ]);
      // null = no close within 3 s = the attempt was admitted (the bug).
      expect(refusedAgain).not.toBeNull();
      expect((refusedAgain as { code: number }).code).toBe(1006);

      // After the held socket closes, the slot is free again.
      connection.close();
      await connection.closed;
      const { connection: again } = await openExclave(ctx, built.credentials);
      trackConnection(again);
    } finally {
      await ctx.cleanup();
    }
  });

  test("a cap refusal never leaks a peer into the canonical accepted-peer set", async () => {
    const ctx = await makeTestServer({ exclaveMaxConnections: 1 });
    try {
      await ctx.login();
      const built = await ctx.buildMockExclave();
      const { connection } = await openExclave(ctx, built.credentials);
      trackConnection(connection);
      // The held socket is the single canonical entry; the open count is
      // derived from the set's size.
      await waitFor(() => acceptedPeerCount(ctx) === 1, 5_000);

      // A socket refused at the pre-auth gate never joins the set: the
      // reservation and the derived counts stay exact across the refusal.
      const refused = await closeCodeForExclave(ctx, built.credentials);
      expect(refused.code).toBe(1006);
      expect(acceptedPeerCount(ctx)).toBe(1);
      expect(ctx.instance.exclaveTransport.capRefusals).toEqual({
        maxConnections: 1,
        maxPerIp: 0,
      });

      // The held socket still owns the slot: closing it drops the count to
      // zero, and the next connection is admitted into exactly one entry.
      connection.close();
      await connection.closed;
      await waitFor(() => acceptedPeerCount(ctx) === 0, 5_000);
      const { connection: again } = await openExclave(ctx, built.credentials);
      trackConnection(again);
      await waitFor(() => acceptedPeerCount(ctx) === 1, 5_000);
    } finally {
      await ctx.cleanup();
    }
  });

  test("an auth rate-limit refusal never joins the canonical accepted-peer set", async () => {
    const ctx = await makeTestServer();
    try {
      await ctx.login();
      const built = await ctx.buildMockExclave();

      // Burn the per-IP credential budget (8 failures / 60 s); each failed
      // handshake was admitted at the gate and released on close.
      for (let attempt = 0; attempt < 8; attempt += 1) {
        const closed = await closeCodeForExclave(ctx, built.credentials, { noClientCert: true });
        expect(closed.code).toBe(4401);
      }
      await waitFor(() => acceptedPeerCount(ctx) === 0, 5_000);

      // Once limited, even a valid certificate is dropped at accept — before
      // joining the set — and the refusal is not counted as a cap refusal.
      const limited = await closeCodeForExclave(ctx, built.credentials);
      expect(limited.code).toBe(1006);
      expect(acceptedPeerCount(ctx)).toBe(0);
      expect(ctx.instance.exclaveTransport.capRefusals).toEqual({
        maxConnections: 0,
        maxPerIp: 0,
      });
    } finally {
      await ctx.cleanup();
    }
  });
});

describe("server certificate rotation lifecycle (multi-pin + SPKI)", () => {
  test("session with [A,B] pins reconnects to a restarted server on cert B; [A]-only goes terminal 4402", async () => {
    const first = await makeTestServer();
    const certA = first.serverCert;
    try {
      await first.login();
      const built = await first.buildMockExclave("rot-lifecycle");
      const credentials = built.credentials;

      // The next server certificate (new key — worst case; SPKI pin of A would also cover same-key reissue).
      const certB = generateSelfSignedCert({
        cn: "muzzle-server",
        days: 30,
        sans: ["DNS:muzzle-server", "DNS:localhost", "IP:127.0.0.1"],
        algorithm: "ml-dsa-65",
      });
      // Outside first.dir: first.cleanup() removes that directory on rotation.
      const certDir = mkdtempSync(join(tmpdir(), "muzzle-rot-cert-"));
      const certBPath = join(certDir, "server-cert-b.pem");
      const keyBPath = join(certDir, "server-key-b.pem");
      writeFileSync(certBPath, certB.certPem);
      writeFileSync(keyBPath, certB.keyPem, { mode: 0o600 });

      const session = newSession(first, credentials, [certA, certB.certPem]);
      await waitFor(() => session.isReady(), 5_000);
      expect(session.isReady()).toBe(true);

      // Rotate: stop the old server, start a new one on the same exclave port
      // with the same DB. `cleanup()` would delete the dir/DB, so stop the
      // instance and keep the files.
      const tcpPort = first.tcpPort;
      const dbPath = join(first.dir, "muzzle.db");
      await first.instance.stop();

      const second = await makeTestServer({
        tlsCertPath: certBPath,
        tlsKeyPath: keyBPath,
        exclaveTcpPort: tcpPort,
        dbPath,
        artifactDir: join(first.dir, "artifacts"),
      });
      try {
        await waitFor(() => session.isReady(), 8_000);
        expect(session.isReady()).toBe(true);

        // A client pinned only to the old certificate is terminal 4402 against the new server.
        const stale = newSession(second, credentials, [certA]);
        await waitFor(() => stale.state() === "terminal", 5_000);
        expect(stale.state()).toBe("terminal");
      } finally {
        await second.cleanup();
        rmSync(certDir, { recursive: true, force: true });
      }
    } finally {
      // The first server was stopped (not cleaned) inside the body so its DB
      // could be reused; remove its directory here.
      rmSync(first.dir, { recursive: true, force: true });
    }
  });

  test("same-key reissue: a client pinned only to certA becomes ready on certA2 (SPKI trust); a different key under the same CN is terminal 4402", async () => {
    const first = await makeTestServer();
    const certA = first.serverCert;
    const keyA = first.instance.serverCertificate.keyPem;
    const certDir = mkdtempSync(join(tmpdir(), "muzzle-rot-samekey-"));
    try {
      await first.login();
      const built = await first.buildMockExclave("rot-same-key");
      const credentials = built.credentials;

      // Reissue with the SAME key, different days/SAN: the SPKI pin of certA
      // still matches, the fingerprint does not.
      const certA2 = createSelfSignedCert({
        cn: "muzzle-server",
        days: 30,
        sans: ["DNS:muzzle-server", "DNS:localhost", "IP:127.0.0.1", "IP:::1"],
        algorithm: "ml-dsa-65",
        keyPem: keyA,
      });
      expect(spkiPinOfPem(certA2.certPem)).toBe(spkiPinOfPem(certA));
      // Negative: a DIFFERENT key under the same CN/SAN.
      const certC = generateSelfSignedCert({
        cn: "muzzle-server",
        days: 30,
        sans: ["DNS:muzzle-server", "DNS:localhost", "IP:127.0.0.1"],
        algorithm: "ml-dsa-65",
      });
      expect(spkiPinOfPem(certC.certPem)).not.toBe(spkiPinOfPem(certA));

      const certA2Path = join(certDir, "server-cert-a2.pem");
      const keyA2Path = join(certDir, "server-key-a2.pem");
      const certCPath = join(certDir, "server-cert-c.pem");
      const keyCPath = join(certDir, "server-key-c.pem");
      writeFileSync(certA2Path, certA2.certPem);
      writeFileSync(keyA2Path, certA2.keyPem, { mode: 0o600 });
      writeFileSync(certCPath, certC.certPem);
      writeFileSync(keyCPath, certC.keyPem, { mode: 0o600 });

      const tcpPort = first.tcpPort;
      const dbPath = join(first.dir, "muzzle.db");
      const artifactDir = join(first.dir, "artifacts");
      // Stop the listener but KEEP the dir: cleanup() would delete the DB and
      // the rotated server must see the same exclave rows.
      await first.instance.stop();

      // Rotate to the same-key reissue: a client pinned ONLY to certA must
      // become ready (trust by SPKI pin), not terminal 4402.
      const second = await makeTestServer({
        tlsCertPath: certA2Path,
        tlsKeyPath: keyA2Path,
        exclaveTcpPort: tcpPort,
        dbPath,
        artifactDir,
      });
      try {
        const session = newSession(second, credentials, [certA]);
        await waitFor(() => session.isReady(), 8_000);
        expect(session.isReady()).toBe(true);
      } finally {
        await second.cleanup();
      }

      // Negative: same CN/SAN but a different key — pin mismatch is terminal.
      const third = await makeTestServer({
        tlsCertPath: certCPath,
        tlsKeyPath: keyCPath,
        exclaveTcpPort: tcpPort,
        dbPath,
        artifactDir,
      });
      try {
        const stale = newSession(third, credentials, [certA]);
        let terminalCode: number | undefined;
        stale.onStateChange((event) => {
          if (event.state === "terminal") terminalCode = event.closeCode;
        });
        await waitFor(() => stale.state() === "terminal", 5_000);
        expect(stale.state()).toBe("terminal");
        expect(terminalCode).toBe(4402);
      } finally {
        await third.cleanup();
      }
    } finally {
      rmSync(first.dir, { recursive: true, force: true });
      rmSync(certDir, { recursive: true, force: true });
    }
  });
});
