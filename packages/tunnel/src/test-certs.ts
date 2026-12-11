/**
 * Throwaway TLS identities for the Bun adapter tests. Generated with the
 * system `openssl` (the protocol package's in-process builder only makes
 * self-signed certs, which is enough here but lives behind its own package).
 * Tests skip themselves when openssl is unavailable.
 */

import { createHash, X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const hasOpenssl = Bun.which("openssl") !== null;

export interface TestCertificates {
  serverCert: string;
  serverKey: string;
  /** Self-signed server cert with SAN `DNS:localhost` only (no IP), for pin-vs-SAN tests. */
  mismatchServerCert: string;
  mismatchServerKey: string;
  clientCert: string;
  clientKey: string;
  otherClientCert: string;
  otherClientKey: string;
  serverPin: string;
  mismatchServerPin: string;
  clientPin: string;
  serverSpkiPin: string;
  cleanup(): void;
}

function fingerprintOf(certPem: string): string {
  return new X509Certificate(certPem).fingerprint256.replace(/:/g, "").toLowerCase();
}

function spkiPinOf(certPem: string): string {
  const spki = new X509Certificate(certPem).publicKey.export({ type: "spki", format: "der" });
  return `sha256/${createHash("sha256").update(spki).digest("base64")}`;
}

export function createTestCertificates(): TestCertificates {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-tunnel-tls-"));
  const run = (args: string[]): void => {
    const result = Bun.spawnSync({
      cmd: ["openssl", ...args],
      cwd: dir,
      stdout: "pipe",
      stderr: "pipe",
    });
    if (result.exitCode !== 0) {
      throw new Error(`openssl ${args.join(" ")} failed: ${result.stderr.toString()}`);
    }
  };

  const selfSigned = (name: string, cn: string, san?: string): { cert: string; key: string } => {
    const args = [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-days",
      "2",
      "-keyout",
      `${name}.key`,
      "-out",
      `${name}.crt`,
      "-subj",
      `/CN=${cn}`,
    ];
    if (san !== undefined) args.push("-addext", `subjectAltName=${san}`);
    run(args);
    return {
      cert: readFileSync(join(dir, `${name}.crt`), "utf8"),
      key: readFileSync(join(dir, `${name}.key`), "utf8"),
    };
  };

  const server = selfSigned("server", "localhost", "IP:127.0.0.1,DNS:localhost");
  const mismatch = selfSigned("mismatch", "localhost", "DNS:localhost");
  const client = selfSigned("client", "client");
  const other = selfSigned("other", "other");

  return {
    serverCert: server.cert,
    serverKey: server.key,
    mismatchServerCert: mismatch.cert,
    mismatchServerKey: mismatch.key,
    clientCert: client.cert,
    clientKey: client.key,
    otherClientCert: other.cert,
    otherClientKey: other.key,
    serverPin: fingerprintOf(server.cert),
    mismatchServerPin: fingerprintOf(mismatch.cert),
    clientPin: fingerprintOf(client.cert),
    serverSpkiPin: spkiPinOf(server.cert),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}
