/**
 * TLS/mTLS tests for the Bun adapters: the listener publishes the client
 * fingerprint only after the handshake, and the dialer enforces the server
 * pin (a mismatch is `ExclavePinError`, which the session maps to 4402).
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createTestCertificates, hasOpenssl, type TestCertificates } from "../test/test-certs";
import { createBunDialer, createBunListener } from "./bun";
import { ExclavePinError } from "./exclave";
import type { ByteSocket, SocketHooks } from "./types";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

async function waitFor(label: string, predicate: () => boolean, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error(`waitFor: ${label} timed out`);
    await sleep(2);
  }
}

function silentHooks(): SocketHooks {
  return { onData: () => {}, onDrain: () => {}, onClose: () => {}, onError: () => {} };
}

describe("Bun TLS adapters", () => {
  let certs: TestCertificates;

  beforeAll(() => {
    if (hasOpenssl) certs = createTestCertificates();
  });

  afterAll(() => {
    certs?.cleanup();
  });

  function serverTls() {
    return {
      cert: certs.serverCert,
      key: certs.serverKey,
      ca: certs.clientCert,
      requestCert: true,
      rejectUnauthorized: true,
    };
  }

  function clientTls(cert = certs.clientCert, key = certs.clientKey) {
    return {
      cert,
      key,
      ca: certs.serverCert,
      rejectUnauthorized: false,
    };
  }

  test.skipIf(!hasOpenssl)("mTLS round trip exposes the client fingerprint", async () => {
    const listener = createBunListener({ port: 0, tls: serverTls() });
    const serverSockets: ByteSocket[] = [];
    let peerFingerprint = "";
    const received: Uint8Array[] = [];
    const handle = await listener.listen((accepted) => {
      serverSockets.push(accepted.socket);
      peerFingerprint = accepted.peer.fingerprint;
      accepted.attach({
        onData: (chunk) => received.push(chunk),
        onDrain: () => {},
        onClose: () => {},
        onError: () => {},
      });
    });

    const dialer = createBunDialer({
      port: listener.port as number,
      tls: clientTls(),
      pins: [certs.serverPin],
    });
    const connection = await dialer.dial(new AbortController().signal);
    connection.attach(silentHooks());

    await waitFor("the server knows the peer fingerprint", () => peerFingerprint !== "");
    expect(peerFingerprint).toBe(certs.clientPin);

    connection.socket.write(encoder.encode("over-tls"));
    await waitFor(
      "the server receives the bytes",
      () => decoder.decode(Buffer.concat(received)) === "over-tls",
    );

    if (serverSockets.length === 0) throw new Error("no accepted socket");
    const serverSocket = serverSockets[0];
    if (serverSocket === undefined) throw new Error("no accepted socket");
    serverSocket.write(encoder.encode("back"));
    connection.socket.end();
    await handle.close();
  });

  test.skipIf(!hasOpenssl)("a wrong server pin throws ExclavePinError", async () => {
    const listener = createBunListener({ port: 0, tls: serverTls() });
    const handle = await listener.listen((accepted) => {
      accepted.attach(silentHooks());
    });

    const dialer = createBunDialer({
      port: listener.port as number,
      tls: clientTls(),
      pins: ["00".repeat(32)],
    });

    await expect(dialer.dial(new AbortController().signal)).rejects.toBeInstanceOf(ExclavePinError);
    await handle.close();
  });

  test.skipIf(!hasOpenssl)("a client without a certificate is never accepted", async () => {
    const listener = createBunListener({ port: 0, tls: serverTls() });
    let accepted = 0;
    const handle = await listener.listen(() => {
      accepted++;
    });

    const dialer = createBunDialer({
      port: listener.port as number,
      tls: { ca: certs.serverCert, rejectUnauthorized: false },
      pins: [certs.serverPin],
    });

    // Bun resolves the client connect before the server's alert arrives; the
    // session sees the error/close, and the hub never published a peer.
    const connection = await dialer.dial(new AbortController().signal);
    let failed = false;
    connection.attach({
      onData: () => {},
      onDrain: () => {},
      onClose: () => {
        failed = true;
      },
      onError: () => {
        failed = true;
      },
    });
    await waitFor("the server rejected the TLS session", () => failed);
    expect(accepted).toBe(0);
    await handle.close();
  });

  test.skipIf(!hasOpenssl)(
    "a client certificate outside the CA bundle is never accepted",
    async () => {
      const listener = createBunListener({ port: 0, tls: serverTls() });
      let accepted = 0;
      const handle = await listener.listen(() => {
        accepted++;
      });

      const dialer = createBunDialer({
        port: listener.port as number,
        tls: clientTls(certs.otherClientCert, certs.otherClientKey),
        pins: [certs.serverPin],
      });

      const connection = await dialer.dial(new AbortController().signal);
      let failed = false;
      connection.attach({
        onData: () => {},
        onDrain: () => {},
        onClose: () => {
          failed = true;
        },
        onError: () => {
          failed = true;
        },
      });
      await waitFor("the server rejected the TLS session", () => failed);
      expect(accepted).toBe(0);
      await handle.close();
    },
  );

  test.skipIf(!hasOpenssl)("SPKI pins match the key, not just the certificate", async () => {
    const listener = createBunListener({ port: 0, tls: serverTls() });
    const handle = await listener.listen(() => {});
    const port = listener.port as number;

    const good = createBunDialer({
      port,
      tls: clientTls(),
      spkiPins: [certs.serverSpkiPin],
    });
    const connection = await good.dial(new AbortController().signal);
    connection.attach(silentHooks());
    connection.socket.end();

    const bad = createBunDialer({
      port,
      tls: clientTls(),
      spkiPins: [`sha256/${"A".repeat(43)}`],
    });
    await expect(bad.dial(new AbortController().signal)).rejects.toBeInstanceOf(ExclavePinError);

    await handle.close();
  });

  test.skipIf(!hasOpenssl)(
    "chain verification without pins rejects an untrusted server",
    async () => {
      const listener = createBunListener({ port: 0, tls: serverTls() });
      const handle = await listener.listen(() => {});

      const dialer = createBunDialer({
        port: listener.port as number,
        tls: {
          cert: certs.clientCert,
          key: certs.clientKey,
          ca: certs.otherClientCert,
          rejectUnauthorized: true,
        },
      });

      await expect(dialer.dial(new AbortController().signal)).rejects.toBeDefined();
      await handle.close();
    },
  );

  test.skipIf(!hasOpenssl)("rejectUnauthorized: false publishes an untrusted peer", async () => {
    // The enrollment path deliberately accepts a not-yet-known client cert:
    // the adapter must hand it to the hub, which decides via resolvePeer.
    const listener = createBunListener({
      port: 0,
      tls: {
        cert: certs.serverCert,
        key: certs.serverKey,
        ca: certs.otherClientCert,
        requestCert: true,
        rejectUnauthorized: false,
      },
    });
    let peerFingerprint = "";
    const handle = await listener.listen((accepted) => {
      peerFingerprint = accepted.peer.fingerprint;
      accepted.attach(silentHooks());
    });

    const dialer = createBunDialer({
      port: listener.port as number,
      tls: clientTls(),
      pins: [certs.serverPin],
    });
    const connection = await dialer.dial(new AbortController().signal);
    connection.attach(silentHooks());

    await waitFor("the untrusted peer is published", () => peerFingerprint !== "");
    expect(peerFingerprint).toBe(certs.clientPin);

    connection.socket.end();
    await handle.close();
  });

  test.skipIf(!hasOpenssl)(
    "a socket that closes during the handshake rejects the dial",
    async () => {
      // A plain TCP listener that hangs up as soon as the ClientHello arrives:
      // the TLS handshake can never finish, and the dial must not wait forever.
      const raw = Bun.listen({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          open(socket) {
            socket.end();
          },
          data() {},
          drain() {},
          close() {},
          error() {},
        },
      });

      try {
        const dialer = createBunDialer({
          port: raw.port,
          tls: clientTls(),
          pins: [certs.serverPin],
        });
        const outcome = await Promise.race([
          dialer.dial(new AbortController().signal).then(
            () => "resolved",
            () => "rejected",
          ),
          sleep(500).then(() => "timeout"),
        ]);
        expect(outcome).toBe("rejected");
      } finally {
        raw.stop(true);
      }
    },
  );

  test("a pin with a dead TLS handshake rejects instead of resolving", async () => {
    // Plain TCP listener that hangs up once the ClientHello bytes arrive:
    // the handshake can never complete, so the pin is never positively
    // matched. With pins (and no explicit chain check) the dial must reject
    // instead of handing back a dead, unverified socket.
    const raw = Bun.listen({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        open(socket) {
          setTimeout(() => {
            socket.terminate();
          }, 75);
        },
        data() {},
        drain() {},
        close() {},
        error() {},
      },
    });

    try {
      const dialer = createBunDialer({
        port: raw.port,
        tls: { rejectUnauthorized: false },
        pins: ["00".repeat(32)],
      });
      const outcome = await Promise.race([
        dialer.dial(new AbortController().signal).then(
          () => "resolved",
          () => "rejected",
        ),
        sleep(2000).then(() => "timeout"),
      ]);
      expect(outcome).toBe("rejected");
    } finally {
      raw.stop(true);
    }
  });

  test.skipIf(!hasOpenssl)("a pinned certificate wins over a hostname/SAN mismatch", async () => {
    const listener = createBunListener({
      port: 0,
      tls: {
        cert: certs.mismatchServerCert,
        key: certs.mismatchServerKey,
        ca: certs.clientCert,
        requestCert: true,
        rejectUnauthorized: true,
      },
    });
    const handle = await listener.listen((accepted) => {
      accepted.attach(silentHooks());
    });

    // 127.0.0.1 is not in this certificate's SAN (DNS:localhost only). With a
    // pin, the exact certificate is the identity and Bun's SAN verdict is not.
    const dialer = createBunDialer({
      port: listener.port as number,
      tls: clientTls(),
      pins: [certs.mismatchServerPin],
    });
    const connection = await dialer.dial(new AbortController().signal);
    connection.attach(silentHooks());
    connection.socket.end();

    await handle.close();
  });

  test.skipIf(!hasOpenssl)(
    "a wrong pin on a SAN-mismatched certificate is ExclavePinError",
    async () => {
      const listener = createBunListener({
        port: 0,
        tls: { cert: certs.mismatchServerCert, key: certs.mismatchServerKey },
      });
      const handle = await listener.listen(() => {});

      // Bun reports this handshake with `success: false` (the SAN does not
      // include 127.0.0.1), but the peer certificate is still available. The
      // pin is the identity: a non-matching certificate is a pin mismatch, not
      // a generic TLS error, and the socket must not be handed back.
      const dialer = createBunDialer({
        port: listener.port as number,
        tls: { rejectUnauthorized: false },
        pins: ["00".repeat(32)],
      });
      await expect(dialer.dial(new AbortController().signal)).rejects.toBeInstanceOf(
        ExclavePinError,
      );

      await handle.close();
    },
  );

  test.skipIf(!hasOpenssl)(
    "preTlsTimeoutMs terminates a client that never handshakes",
    async () => {
      const listener = createBunListener({
        port: 0,
        tls: serverTls(),
        preTlsTimeoutMs: 100,
      });
      let published = 0;
      const handle = await listener.listen(() => {
        published++;
      });

      // A plain (non-TLS) client that sends nothing: the handshake can never
      // complete, so the slowloris timer must reclaim the socket, and the hub
      // must never see a peer on it.
      let clientClosed = false;
      const connecting = Bun.connect({
        hostname: "127.0.0.1",
        port: listener.port as number,
        socket: {
          open() {},
          data() {},
          drain() {},
          close() {
            clientClosed = true;
          },
          error() {},
        },
      });

      try {
        await Promise.race([connecting, sleep(2000)]);
        await waitFor("the silent client is terminated", () => clientClosed, 2000);
        expect(published).toBe(0);
      } finally {
        await handle.close();
      }
    },
  );
});
