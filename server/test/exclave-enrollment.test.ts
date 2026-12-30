import { describe, expect, test } from "bun:test";
import { createPublicKey, generateKeyPairSync, sign, X509Certificate } from "node:crypto";
import { createCsr, fingerprintOfPem } from "@muzzle/protocol/x509";
import type { ExclaveRecord } from "../src/features/exclaves";
import { buildExclaveWithArtifact } from "./build-exclave";
import {
  captureWarnings,
  closeCodeForExclave,
  type MockExclaveCredentials,
  makeTestServer,
  openExclave,
  type TestContext,
  useTestServer,
} from "./helpers";

/**
 * CSR enrollment lifecycle (0.10.10 T24b): the artifact carries no private
 * key — the binary generates its own keypair, sends a PKCS#10 CSR to
 * `POST /api/exclaves/:id/enroll` with the embedded enrollment token, and the
 * Hub issues the client certificate (signed with the Hub's TLS key). These
 * tests drive the real HTTP endpoint and the real mTLS admission.
 */

const ctx = useTestServer();

interface Manifest {
  runtime: {
    clientCert?: string;
    clientKey?: string;
    enrollToken?: string;
    serverCert: string;
    exclaveTcpPort: number;
  };
}

/** Builds a mock exclave WITHOUT the harness's auto-enrollment. */
async function buildRaw(
  server: TestContext,
  name = `enroll-${crypto.randomUUID().slice(0, 8)}`,
): Promise<{ id: string; manifest: Manifest; record: ExclaveRecord }> {
  const port = Number(new URL(server.baseUrl).port);
  const { response, artifact } = await buildExclaveWithArtifact(server.api, {
    name,
    baseUrl: "http://127.0.0.1",
    port,
    target: "bun-linux-x64",
  });
  const manifest = (await artifact.json()) as Manifest;
  return { id: response.exclave.id, manifest, record: response.exclave };
}

/** POSTs one CSR to the enrollment endpoint with the given Bearer token. */
async function enroll(
  server: TestContext,
  id: string,
  token: string,
  options: { cn?: string; algorithm?: "ed25519" | "ml-dsa-65"; csrPem?: string } = {},
): Promise<{ status: number; body: Record<string, unknown>; keyPem: string; csrPem: string }> {
  const csr = createCsr({ cn: options.cn ?? id, algorithm: options.algorithm ?? "ml-dsa-65" });
  const csrPem = options.csrPem ?? csr.csrPem;
  const response = await fetch(`${server.baseUrl}/api/exclaves/${id}/enroll`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ csr: csrPem }),
  });
  const body = (await response.json()) as Record<string, unknown>;
  return { status: response.status, body, keyPem: csr.keyPem, csrPem };
}

/** Credentials dialable with openExclave/closeCodeForExclave. */
function creds(
  server: TestContext,
  id: string,
  certPem: string,
  keyPem: string,
): MockExclaveCredentials {
  return {
    exclaveId: id,
    clientCert: certPem,
    clientKey: keyPem,
    serverCert: server.serverCert,
    tcpPort: server.tcpPort,
  };
}

// --- Minimal DER helpers for hand-crafting a non-allowlisted-algorithm CSR ---
// (review follow-up regression: an RSA CSR whose proof of possession verifies
// must still be refused by the subject-key algorithm allowlist).

function derLength(length: number): Buffer {
  if (length < 0x80) return Buffer.from([length]);
  const bytes: number[] = [];
  let value = length;
  while (value > 0) {
    bytes.unshift(value & 0xff);
    value >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

const derSeq = (...parts: Buffer[]): Buffer => tlv(0x30, Buffer.concat(parts));
const derSet = (...parts: Buffer[]): Buffer => tlv(0x31, Buffer.concat(parts));

function derOid(dotted: string): Buffer {
  const parts = dotted.split(".").map(Number);
  const bytes: number[] = [40 * (parts[0] ?? 0) + (parts[1] ?? 0)];
  for (const part of parts.slice(2)) {
    const stack: number[] = [part & 0x7f];
    let value = part >> 7;
    while (value > 0) {
      stack.unshift((value & 0x7f) | 0x80);
      value >>= 7;
    }
    bytes.push(...stack);
  }
  return tlv(0x06, Buffer.from(bytes));
}

/** A correctly-signed PKCS#10 CSR carrying an RSA subject key (not allow-listed). */
function rsaCsrPem(cn: string): string {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const spkiDer = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  const subject = derSeq(derSet(derSeq(derOid("2.5.4.3"), tlv(0x0c, Buffer.from(cn, "utf8")))));
  const cri = derSeq(
    tlv(0x02, Buffer.from([0])), // version 0
    subject,
    spkiDer, // subjectPublicKeyInfo, already a SEQUENCE TLV
    tlv(0xa0, Buffer.alloc(0)), // attributes [0], empty
  );
  const signatureAlgorithm = derSeq(derOid("1.2.840.113549.1.1.11")); // sha256WithRSAEncryption
  const signature = sign(null, cri, privateKey);
  const request = derSeq(
    cri,
    signatureAlgorithm,
    tlv(0x03, Buffer.concat([Buffer.from([0]), signature])),
  );
  const base64 = request.toString("base64");
  const lines = base64.match(/.{1,64}/gu) ?? [];
  return `-----BEGIN CERTIFICATE REQUEST-----\n${lines.join("\n")}\n-----END CERTIFICATE REQUEST-----\n`;
}

async function connectAndClose(
  server: TestContext,
  credentials: MockExclaveCredentials,
): Promise<void> {
  const { connection } = await openExclave(server, credentials);
  connection.close();
  await connection.closed;
}

describe("CSR enrollment", () => {
  test("the default artifact embeds no private key — only the enrollment token", async () => {
    const { manifest } = await buildRaw(ctx);
    expect(manifest.runtime.clientCert).toBeUndefined();
    expect(manifest.runtime.clientKey).toBeUndefined();
    expect(manifest.runtime.enrollToken?.startsWith("ex_live_")).toBe(true);
    // No key material anywhere in the artifact.
    expect(JSON.stringify(manifest)).not.toContain("PRIVATE KEY");
  });

  test("enrolls a fresh keypair: the Hub issues a certificate the pinned server key signed", async () => {
    const { id, manifest } = await buildRaw(ctx);
    const token = manifest.runtime.enrollToken;
    if (!token) throw new Error("manifest carries no enrollment token");

    const { status, body, keyPem } = await enroll(ctx, id, token);
    expect(status).toBe(200);
    expect(body.rotation).toBe(false);
    const certificate = body.certificate as string;
    const fingerprint = body.fingerprint as string;

    // The issued certificate: CN = exclave id, signed by the Hub's TLS key
    // (verifiable against the pinned server certificate), fingerprint recorded.
    const cert = new X509Certificate(certificate);
    expect(cert.subject).toContain(`CN=${id}`);
    expect(cert.verify(createPublicKey(ctx.serverCert))).toBe(true);
    expect(fingerprint).toBe(fingerprintOfPem(certificate));
    expect(fingerprint).toMatch(/^[0-9a-f]{64}$/);

    // Initial enrollment becomes the row's identity directly.
    const row = ctx.instance.db
      .query("SELECT cert_fingerprint, next_cert_fingerprint FROM exclaves WHERE id = ?")
      .get(id) as { cert_fingerprint: string | null; next_cert_fingerprint: string | null };
    expect(row.cert_fingerprint).toBe(fingerprint);
    expect(row.next_cert_fingerprint).toBeNull();

    // And the issued identity is admitted on the mTLS channel.
    await connectAndClose(ctx, creds(ctx, id, certificate, keyPem));
  });

  test("refuses a missing, wrong or foreign enrollment token with 401", async () => {
    const { id, manifest } = await buildRaw(ctx);
    const token = manifest.runtime.enrollToken;
    if (!token) throw new Error("manifest carries no enrollment token");

    // No Authorization header at all.
    const anonymous = await fetch(`${ctx.baseUrl}/api/exclaves/${id}/enroll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ csr: createCsr({ cn: id, algorithm: "ml-dsa-65" }).csrPem }),
    });
    expect(anonymous.status).toBe(401);

    // A guessed token.
    const guessed = await enroll(ctx, id, "ex_live_" + "0".repeat(48));
    expect(guessed.status).toBe(401);

    // A valid token presented for a different exclave id.
    const other = await buildRaw(ctx);
    const foreign = await enroll(ctx, other.id, token);
    expect(foreign.status).toBe(401);
  });

  test("refuses a malformed CSR, a bad proof-of-possession and a CN mismatch with 422", async () => {
    const { id, manifest } = await buildRaw(ctx);
    const token = manifest.runtime.enrollToken;
    if (!token) throw new Error("manifest carries no enrollment token");

    const garbage = await enroll(ctx, id, token, { csrPem: "not a pem at all" });
    expect(garbage.status).toBe(422);

    // Tampered proof-of-possession: flip a byte inside the DER body.
    const good = createCsr({ cn: id, algorithm: "ml-dsa-65" });
    const der = Buffer.from(good.csrPem.replace(/-----[^-]+-----|\s/g, ""), "base64");
    der[der.length - 1] = (der[der.length - 1] ?? 0) ^ 0xff;
    const tamperedPem = `-----BEGIN CERTIFICATE REQUEST-----\n${der.toString("base64")}\n-----END CERTIFICATE REQUEST-----\n`;
    const tampered = await enroll(ctx, id, token, { csrPem: tamperedPem });
    expect(tampered.status).toBe(422);

    // A well-formed CSR whose CN names a different exclave.
    const wrongCn = await enroll(ctx, id, token, { cn: "ex_foreign" });
    expect(wrongCn.status).toBe(422);
  });

  test("refuses a CSR whose subject key algorithm is not allow-listed (review follow-up)", async () => {
    const { id, manifest } = await buildRaw(ctx);
    const token = manifest.runtime.enrollToken;
    if (!token) throw new Error("manifest carries no enrollment token");

    // A correctly-signed RSA CSR: its proof of possession verifies (parseCsr
    // accepts it), but RSA is not a supported subject-key algorithm and must
    // never reach issuance.
    const res = await enroll(ctx, id, token, { csrPem: rsaCsrPem(id) });
    expect(res.status).toBe(422);
    expect(JSON.stringify(res.body)).toContain("key algorithm");

    // Nothing was staged: no identity exists for the row.
    const row = ctx.instance.db
      .query("SELECT cert_fingerprint, next_cert_fingerprint FROM exclaves WHERE id = ?")
      .get(id) as { cert_fingerprint: string | null; next_cert_fingerprint: string | null };
    expect(row.cert_fingerprint).toBeNull();
    expect(row.next_cert_fingerprint).toBeNull();
  });

  test("a revoked exclave cannot enroll (410) and its issued identity is refused at admission (4403)", async () => {
    const { id, manifest } = await buildRaw(ctx);
    const token = manifest.runtime.enrollToken;
    if (!token) throw new Error("manifest carries no enrollment token");

    const first = await enroll(ctx, id, token);
    expect(first.status).toBe(200);
    const certificate = first.body.certificate as string;

    const revoke = await ctx.api(`/api/exclaves/${id}/revoke`, { method: "POST" });
    expect(revoke.status).toBe(200);

    // Enrollment is closed for a revoked row.
    const again = await enroll(ctx, id, token);
    expect(again.status).toBe(410);

    // And the already-issued identity is refused at the handshake.
    const closed = await closeCodeForExclave(ctx, creds(ctx, id, certificate, first.keyPem));
    expect(closed.code).toBe(4403);
  });

  test("re-enrollment rotates the identity: next is staged, first handshake promotes, grace then expiry", async () => {
    const { id, manifest } = await buildRaw(ctx);
    const token = manifest.runtime.enrollToken;
    if (!token) throw new Error("manifest carries no enrollment token");

    const first = await enroll(ctx, id, token);
    expect(first.status).toBe(200);
    const certA = first.body.certificate as string;
    const fpA = first.body.fingerprint as string;

    // Rotation: a fresh keypair enrolls while cert A is current.
    const second = await enroll(ctx, id, token);
    expect(second.status).toBe(200);
    expect(second.body.rotation).toBe(true);
    const certB = second.body.certificate as string;
    const fpB = second.body.fingerprint as string;
    expect(fpB).not.toBe(fpA);

    const staged = ctx.instance.db
      .query("SELECT cert_fingerprint, next_cert_fingerprint FROM exclaves WHERE id = ?")
      .get(id) as { cert_fingerprint: string; next_cert_fingerprint: string | null };
    expect(staged.cert_fingerprint).toBe(fpA);
    expect(staged.next_cert_fingerprint).toBe(fpB);

    // Dual-accept during transition: BOTH identities connect.
    await connectAndClose(ctx, creds(ctx, id, certA, first.keyPem));
    await connectAndClose(ctx, creds(ctx, id, certB, second.keyPem));

    // Cert B's handshake promoted it; cert A retired into its grace window.
    const promoted = ctx.instance.db
      .query(
        "SELECT cert_fingerprint, next_cert_fingerprint, previous_cert_fingerprint, previous_cert_expires_at FROM exclaves WHERE id = ?",
      )
      .get(id) as {
      cert_fingerprint: string;
      next_cert_fingerprint: string | null;
      previous_cert_fingerprint: string | null;
      previous_cert_expires_at: string | null;
    };
    expect(promoted.cert_fingerprint).toBe(fpB);
    expect(promoted.next_cert_fingerprint).toBeNull();
    expect(promoted.previous_cert_fingerprint).toBe(fpA);
    expect(Date.parse(promoted.previous_cert_expires_at ?? "")).toBeGreaterThan(Date.now());

    // The replaced identity still connects inside the grace window.
    await connectAndClose(ctx, creds(ctx, id, certA, first.keyPem));

    // Once the grace window expires, the old identity is refused (4401).
    ctx.instance.db
      .query("UPDATE exclaves SET previous_cert_expires_at = ? WHERE id = ?")
      .run(new Date(Date.now() - 1_000).toISOString(), id);
    const closed = await closeCodeForExclave(ctx, creds(ctx, id, certA, first.keyPem));
    expect(closed.code).toBe(4401);
  });

  test("a legacy-embed build still embeds its client key and is admitted (opt-in path)", async () => {
    // The opt-in pre-0.10.10 behavior: the build mints the client cert/key
    // server-side, embeds them, and records the fingerprint at build time.
    const legacy = await makeTestServer({ exclaveLegacyEmbed: true });
    try {
      await legacy.login();
      const { id, manifest } = await buildRaw(legacy, "legacy-embed");
      const legacyCert = manifest.runtime.clientCert;
      const legacyKey = manifest.runtime.clientKey;
      expect(legacyCert).toBeDefined();
      expect(legacyKey).toBeDefined();
      // Legacy embed carries no enrollment token.
      expect(manifest.runtime.enrollToken).toBeUndefined();

      const row = legacy.instance.db
        .query("SELECT cert_fingerprint FROM exclaves WHERE id = ?")
        .get(id) as { cert_fingerprint: string };
      expect(row.cert_fingerprint).toBe(fingerprintOfPem(legacyCert ?? ""));

      // The embedded identity is admitted, exactly like pre-0.10.10 fleets.
      await connectAndClose(legacy, creds(legacy, id, legacyCert ?? "", legacyKey ?? ""));
    } finally {
      await legacy.cleanup();
    }
  });

  test("an enrollment-era rebuild migrates a running identity: coexist, promote, grace, expiry", async () => {
    const { id, manifest } = await buildRaw(ctx);
    const firstToken = manifest.runtime.enrollToken;
    if (!firstToken) throw new Error("manifest carries no enrollment token");

    // The running host enrolled identity A (initial enrollment).
    const first = await enroll(ctx, id, firstToken);
    expect(first.status).toBe(200);
    const certA = first.body.certificate as string;
    const fpA = first.body.fingerprint as string;

    // The operator rebuilds the exclave (enrollment-era): the rebuild rotates
    // the enrollment token and stages no fingerprint.
    const updated = await ctx.api(`/api/exclaves/${id}/update`, { method: "POST" });
    expect(updated.status).toBe(200);
    const download = await ctx.api(`/api/exclaves/${id}/download`);
    const rebuilt = (await download.json()) as Manifest;
    const secondToken = rebuilt.runtime.enrollToken;
    if (!secondToken) throw new Error("rebuilt manifest carries no enrollment token");
    expect(secondToken).not.toBe(firstToken);

    // The old token is dead: an artifact cloned before the rebuild can no
    // longer enroll.
    const cloned = await enroll(ctx, id, firstToken);
    expect(cloned.status).toBe(401);

    // The rebuilt binary enrolls its own keypair at first start (identity B).
    const second = await enroll(ctx, id, secondToken);
    expect(second.status).toBe(200);
    expect(second.body.rotation).toBe(true);
    const certB = second.body.certificate as string;
    const fpB = second.body.fingerprint as string;

    // Dual-accept during the transition: the not-yet-updated host (A) and the
    // rebuilt host (B) both connect.
    await connectAndClose(ctx, creds(ctx, id, certA, first.keyPem));
    await connectAndClose(ctx, creds(ctx, id, certB, second.keyPem));

    // B's handshake promoted it; A retired into its grace window, so a host
    // that fell back to the old binary keeps working.
    const promoted = ctx.instance.db
      .query(
        "SELECT cert_fingerprint, previous_cert_fingerprint, previous_cert_expires_at FROM exclaves WHERE id = ?",
      )
      .get(id) as {
      cert_fingerprint: string;
      previous_cert_fingerprint: string | null;
      previous_cert_expires_at: string | null;
    };
    expect(promoted.cert_fingerprint).toBe(fpB);
    expect(promoted.previous_cert_fingerprint).toBe(fpA);
    await connectAndClose(ctx, creds(ctx, id, certA, first.keyPem));

    // Once the grace window expires, the old identity is refused (4401) — the
    // explicit removal path for the migrated identity.
    ctx.instance.db
      .query("UPDATE exclaves SET previous_cert_expires_at = ? WHERE id = ?")
      .run(new Date(Date.now() - 1_000).toISOString(), id);
    const closed = await closeCodeForExclave(ctx, creds(ctx, id, certA, first.keyPem));
    expect(closed.code).toBe(4401);
  });

  test("enrollment attempts are rate-limited in their own domain", async () => {
    // A dedicated server: the per-IP budget is shared across tests otherwise.
    const limited = await makeTestServer();
    try {
      await limited.login();
      const { id } = await buildRaw(limited);
      // Burn the budget (8 failures / 60 s) with guessed tokens.
      for (let attempt = 0; attempt < 8; attempt += 1) {
        const res = await enroll(limited, id, `ex_live_${"0".repeat(48)}`);
        expect(res.status).toBe(401);
      }
      const refused = await enroll(limited, id, `ex_live_${"0".repeat(48)}`);
      expect(refused.status).toBe(429);

      // Review follow-up: the route gates the rate limit BEFORE the
      // missing-Bearer 401, so even an anonymous attempt is refused 429 once
      // the budget is spent.
      const anonymous = await fetch(`${limited.baseUrl}/api/exclaves/${id}/enroll`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ csr: createCsr({ cn: id, algorithm: "ml-dsa-65" }).csrPem }),
      });
      expect(anonymous.status).toBe(429);
    } finally {
      await limited.cleanup();
    }
  });

  test("enrollment logs name the exclave but never the token, CSR or key material", async () => {
    const { id, manifest } = await buildRaw(ctx);
    const token = manifest.runtime.enrollToken;
    if (!token) throw new Error("manifest carries no enrollment token");

    const { warnings } = await captureWarnings(async () => {
      const res = await enroll(ctx, id, token);
      expect(res.status).toBe(200);
    });
    const logged = warnings.join("\n");
    expect(logged).toContain(id);
    expect(logged).not.toContain(token);
    expect(logged).not.toContain("BEGIN CERTIFICATE REQUEST");
    expect(logged).not.toContain("PRIVATE KEY");
  });
});
