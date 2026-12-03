import { afterEach, describe, expect, test } from "bun:test";
import { TLS_SIGALGS_WITH_MLDSA } from "@muzzle/protocol/x509";
import { generateSelfSignedCert } from "../src/core/tls";

/**
 * CI guard for the PQ key exchange: TLS 1.3 + X25519MLKEM768 must be negotiated
 * by default between Bun 1.4.5 peers. `ecdhCurve`/`sigalgs` work at runtime but
 * are missing from Bun's TLSOptions type, hence the intersection.
 */

type TlsOptions = Bun.TLSOptions & { sigalgs?: string; ecdhCurve?: string };

// Ed25519 certs on purpose: this suite isolates the key exchange, not sigalgs.
const serverCert = generateSelfSignedCert({
  cn: "muzzle-groups-test",
  days: 1,
  sans: ["IP:127.0.0.1"],
  algorithm: "ed25519",
});
const clientCert = generateSelfSignedCert({
  cn: "groups-test-client",
  days: 1,
  algorithm: "ed25519",
});

const listeners: Bun.TCPSocketListener<unknown>[] = [];

afterEach(() => {
  for (const listener of listeners.splice(0)) listener.stop(true);
});

function serverTls(ecdhCurve?: string): TlsOptions {
  return {
    cert: serverCert.certPem,
    key: serverCert.keyPem,
    requestCert: true,
    rejectUnauthorized: false,
    sigalgs: TLS_SIGALGS_WITH_MLDSA,
    ...(ecdhCurve ? { ecdhCurve } : {}),
  };
}

function listenOnce(tls: TlsOptions, echo: boolean): Bun.TCPSocketListener<unknown> {
  const listener = Bun.listen<unknown>({
    hostname: "127.0.0.1",
    port: 0,
    tls,
    socket: {
      data(socket, chunk) {
        if (echo) socket.write(chunk);
      },
    },
  });
  listeners.push(listener);
  return listener;
}

/** Connects (optionally with restricted client groups) and resolves with the first server bytes or failure. */
type DialResult = {
  outcome: "data" | "closed" | "error" | "timeout";
  payload?: string;
  error?: string;
};

function dial(port: number, send: string, groups?: string): Promise<DialResult> {
  return new Promise((resolve) => {
    const finish = (outcome: DialResult["outcome"], payload?: string, error?: string) =>
      resolve({ outcome, payload, error });
    const tls: TlsOptions = {
      cert: clientCert.certPem,
      key: clientCert.keyPem,
      ca: serverCert.certPem,
      serverName: "127.0.0.1",
      rejectUnauthorized: true,
      sigalgs: TLS_SIGALGS_WITH_MLDSA,
      ...(groups ? { ecdhCurve: groups } : {}),
    };
    Bun.connect({
      hostname: "127.0.0.1",
      port,
      tls,
      socket: {
        open(socket) {
          socket.write(send);
        },
        data: (_socket, chunk) => finish("data", chunk.toString()),
        close: () => finish("closed"),
        error: (_socket, error) => finish("error", undefined, error.message),
      },
    }).catch((error: Error) => finish("error", undefined, error.message));
    setTimeout(() => finish("timeout"), 4_000);
  });
}

describe("TLS key-exchange groups (PQ KEM guard)", () => {
  test("a server restricted to X25519MLKEM768 completes mTLS with a default Bun client and carries data", async () => {
    const listener = listenOnce(serverTls("X25519MLKEM768"), true);
    const result = await dial(listener.port, "pq-kem-ping");
    expect(result).toMatchObject({ outcome: "data", payload: "pq-kem-ping" });
  });

  test("an unknown group name fails listener creation explicitly instead of being ignored", () => {
    expect(() => listenOnce(serverTls("bogus123"), false)).toThrow(/Failed to set ECDH curve/);
  });

  test("a client restricted to X25519MLKEM768 completes mTLS against a default-group server", async () => {
    // Mirror of the first test: together the two pin both sides of the negotiation.
    const listener = listenOnce(serverTls(), true);

    const result = await dial(listener.port, "pq-kem-mirror", "X25519MLKEM768");
    expect(result).toMatchObject({ outcome: "data", payload: "pq-kem-mirror" });
  });

  test("disjoint group lists abort the handshake, so the guards above are not tautologies", async () => {
    // PQ-only server vs P-256-only client (verified on Bun 1.4.5): the socket
    // closes with zero application bytes.
    const listener = listenOnce(serverTls("X25519MLKEM768"), true);

    const result = await dial(listener.port, "no-overlap", "P-256");
    expect(result.outcome).toBe("closed");
    expect(result.payload).toBeUndefined();
  });
});
