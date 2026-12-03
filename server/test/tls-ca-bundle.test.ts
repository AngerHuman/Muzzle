import { afterEach, describe, expect, test } from "bun:test";
import { generateSelfSignedCert } from "../src/core/tls";

/**
 * The client passes every pinned server cert as one `ca` string; PEM blocks must
 * be newline-separated — fused blocks make BoringSSL reject the bundle (`Invalid CA`).
 */

// `sigalgs` works at runtime but is missing from Bun.TLSOptions (bun-types).
type TlsOptions = Bun.TLSOptions & { sigalgs?: string };

const SIGALGS =
  "mldsa65:ed25519:ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512";

const serverCert = generateSelfSignedCert({ cn: "muzzle-server", days: 1, sans: ["IP:127.0.0.1"] });
const nextCert = generateSelfSignedCert({ cn: "muzzle-server-next", days: 1 });
const clientCert = generateSelfSignedCert({ cn: "ca-bundle-client", days: 1 });

const listeners: Bun.TCPSocketListener<unknown>[] = [];

afterEach(() => {
  for (const listener of listeners.splice(0)) listener.stop(true);
});

function listenServer(): Bun.TCPSocketListener<unknown> {
  const tls: TlsOptions = {
    cert: serverCert.certPem,
    key: serverCert.keyPem,
    requestCert: true,
    rejectUnauthorized: false,
    sigalgs: SIGALGS,
  };
  const listener = Bun.listen<unknown>({
    hostname: "127.0.0.1",
    port: 0,
    tls,
    socket: {
      open(socket) {
        socket.write("S");
      },
      data(socket) {
        socket.end();
      },
    },
  });
  listeners.push(listener);
  return listener;
}

function clientTls(ca: string): TlsOptions {
  return {
    cert: clientCert.certPem,
    key: clientCert.keyPem,
    ca,
    serverName: "127.0.0.1",
    rejectUnauthorized: false,
    sigalgs: SIGALGS,
  };
}

/** Connects once; resolves with the first data chunk, close, error or timeout. */
function dial(port: number, ca: string): Promise<string> {
  return new Promise<string>((resolve) => {
    Bun.connect({
      hostname: "127.0.0.1",
      port,
      tls: clientTls(ca),
      socket: {
        open() {},
        data: (_socket, chunk) => resolve(chunk.toString()),
        close: () => resolve("closed"),
        error: (_socket, error) => resolve(`error: ${error.message}`),
      },
    }).catch((error: Error) => resolve(`connect-error: ${error.message}`));
    setTimeout(() => resolve("timeout"), 4_000);
  });
}

describe("pinned ca bundle (multi-pin rotation)", () => {
  test("PEM blocks without a trailing newline join into a bundle BoringSSL accepts", async () => {
    const listener = listenServer();
    const ca = `${[serverCert.certPem.trimEnd(), nextCert.certPem.trimEnd()].join("\n")}\n`;
    expect(ca).not.toContain("----------");

    expect(await dial(listener.port, ca)).toBe("S");
  });

  test("the same bundle joined without a separator is rejected as Invalid CA", () => {
    const listener = listenServer();
    const fused = [serverCert.certPem.trimEnd(), nextCert.certPem.trimEnd()].join("");
    expect(fused).toContain("----------");

    // Synchronous throw: no socket at all, so an exclave built with such a
    // bundle retries forever instead of losing one pin.
    expect(() =>
      Bun.connect({
        hostname: "127.0.0.1",
        port: listener.port,
        tls: clientTls(fused),
        socket: { data() {}, close() {}, error() {} },
      }),
    ).toThrow(/Invalid CA/);
  });
});
