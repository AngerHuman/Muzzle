import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readdirSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ensureServerCertificate } from "./tls";

/**
 * 0.10.5 security batch (T11): for a `:memory:` database the TLS keypair must
 * be generated in RAM — the pre-0.10.5 fallback persisted server-cert.pem /
 * server-key.pem in the shared, world-readable tmpdir().
 */

const dirs: string[] = [];

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-tls-memory-test-"));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function tmpdirEntries(): string[] {
  return readdirSync(tmpdir()).sort();
}

describe("ensureServerCertificate with a :memory: database", () => {
  test("generates the keypair in RAM and writes nothing to the shared tmpdir", () => {
    const before = tmpdirEntries();
    const cert = ensureServerCertificate({ dbPath: ":memory:" });
    expect(cert.source).toBe("generated");
    expect(cert.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(cert.certPem).toContain("BEGIN CERTIFICATE");
    expect(cert.keyPem).toContain("PRIVATE KEY");
    expect(tmpdirEntries()).toEqual(before);
  });

  test("mints a fresh ephemeral identity per call instead of reusing a persisted pair", () => {
    // Pre-0.10.5 the pair was persisted in tmpdir() and re-read on the next
    // call, so two calls returned the same fingerprint.
    const first = ensureServerCertificate({ dbPath: ":memory:" });
    const second = ensureServerCertificate({ dbPath: ":memory:" });
    expect(second.fingerprint).not.toBe(first.fingerprint);
  });

  test("treats a missing dbPath the same way: RAM only, no tmpdir fallback", () => {
    const before = tmpdirEntries();
    const cert = ensureServerCertificate({});
    expect(cert.source).toBe("generated");
    expect(tmpdirEntries()).toEqual(before);
  });
});

describe("ensureServerCertificate with a file-backed database", () => {
  test("still persists the pair next to the DB with an owner-only key", () => {
    const dir = tempDir();
    const dbPath = join(dir, "muzzle.db");
    const first = ensureServerCertificate({ dbPath });
    const certPath = join(dir, "server-cert.pem");
    const keyPath = join(dir, "server-key.pem");
    expect(existsSync(certPath)).toBe(true);
    expect(existsSync(keyPath)).toBe(true);
    expect(statSync(keyPath).mode & 0o777).toBe(0o600);
    // Persisted identity: a restart keeps the fingerprint binaries pin.
    const second = ensureServerCertificate({ dbPath });
    expect(second.fingerprint).toBe(first.fingerprint);
  });
});
