import { describe, expect, test } from "bun:test";
import {
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  generateKeyPairSync,
  type KeyObject,
  X509Certificate,
} from "node:crypto";
import {
  createCsr,
  createIssuedCert,
  createSelfSignedCert,
  fingerprintOfPem,
  parseCsr,
} from "./x509";

/**
 * The CSR enrollment contract (PKCS#10 create/parse + issuer-signed
 * certificates). Hand-crafted CSRs below are built with local copies of the
 * DER primitives so a defect can be injected at exactly one place (empty
 * subject, duplicate CN, foreign signature) while everything else stays
 * valid — the parser must reject the defect, not the crafting.
 */

// --- Local DER primitives (mirrors of the encoder in x509.ts) ---------------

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

const seq = (...parts: Buffer[]): Buffer => tlv(0x30, Buffer.concat(parts));
const setOf = (...parts: Buffer[]): Buffer => tlv(0x31, Buffer.concat(parts));
const oid = (dotted: string): Buffer => {
  const parts = dotted.split(".").map(Number);
  const first = parts[0] ?? 0;
  const second = parts[1] ?? 0;
  const bytes: number[] = [40 * first + second];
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
};
const utf8 = (value: string): Buffer => tlv(0x0c, Buffer.from(value, "utf8"));
const integer = (value: Buffer): Buffer => tlv(0x02, value);
const bitString = (value: Buffer): Buffer => tlv(0x03, Buffer.concat([Buffer.from([0]), value]));
const ctxConstructed = (n: number, content: Buffer): Buffer => tlv(0xa0 | n, content);

const OID_ED25519 = "1.3.101.112";
const OID_COMMON_NAME = "2.5.4.3";

const name = (cn: string): Buffer => seq(setOf(seq(oid(OID_COMMON_NAME), utf8(cn))));

function toPem(label: string, der: Buffer): string {
  const base64 = der.toString("base64");
  const lines: string[] = [];
  for (let i = 0; i < base64.length; i += 64) lines.push(base64.slice(i, i + 64));
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

function pemToDer(pem: string): Buffer {
  const base64 = pem
    .split("\n")
    .filter((line) => line && !line.startsWith("-----"))
    .join("");
  return Buffer.from(base64, "base64");
}

/** A CSR assembled by hand, so exactly one defect can be injected per test. */
function buildCsrPem(params: {
  subject: Buffer;
  spkiDer: Buffer;
  signingKey: KeyObject;
  algOid?: string;
  /** Force a non-zero unused-bits count in the signature BIT STRING. */
  signatureUnusedBits?: number;
}): string {
  const certificationRequestInfo = seq(
    integer(Buffer.from([0])),
    params.subject,
    params.spkiDer,
    ctxConstructed(0, Buffer.alloc(0)),
  );
  const signature = cryptoSign(null, certificationRequestInfo, params.signingKey);
  const signatureValue =
    params.signatureUnusedBits === undefined
      ? bitString(signature)
      : tlv(0x03, Buffer.concat([Buffer.from([params.signatureUnusedBits]), signature]));
  return toPem(
    "CERTIFICATE REQUEST",
    seq(certificationRequestInfo, seq(oid(params.algOid ?? OID_ED25519)), signatureValue),
  );
}

function spkiDerOf(publicKey: KeyObject): Buffer {
  return Buffer.from(publicKey.export({ type: "spki", format: "der" }));
}

function privateKeyPemOf(key: KeyObject): string {
  return key.export({ type: "pkcs8", format: "pem" }).toString();
}

function publicKeyPemOf(key: KeyObject): string {
  return key.export({ type: "spki", format: "pem" }).toString();
}

// --- createCsr / parseCsr round-trip ----------------------------------------

describe("createCsr → parseCsr round-trip", () => {
  for (const algorithm of ["ed25519", "ml-dsa-65"] as const) {
    test(`round-trips CN, key type and SPKI (${algorithm})`, () => {
      const cn = `device-${algorithm}`;
      const { csrPem, keyPem, publicKeyPem } = createCsr({ cn, algorithm });

      expect(csrPem.startsWith("-----BEGIN CERTIFICATE REQUEST-----\n")).toBe(true);
      expect(csrPem.endsWith("-----END CERTIFICATE REQUEST-----\n")).toBe(true);
      expect(keyPem).toContain("BEGIN PRIVATE KEY");
      expect(publicKeyPem).toContain("BEGIN PUBLIC KEY");

      const parsed = parseCsr(csrPem);
      expect(parsed.cn).toBe(cn);
      expect(parsed.keyType).toBe(algorithm);
      expect(parsed.publicKeyPem).toBe(publicKeyPem);
      // The parsed SPKI DER is the generated key's SPKI, byte for byte.
      const expectedSpki = spkiDerOf(createPublicKey({ key: publicKeyPem, format: "pem" }));
      expect(parsed.spkiDer.equals(expectedSpki)).toBe(true);
    });
  }

  test("createCsr with an explicit keyPem requests the same key (same-key enrollment)", () => {
    const first = createCsr({ cn: "same-key", algorithm: "ed25519" });
    const second = createCsr({ cn: "same-key", algorithm: "ed25519", keyPem: first.keyPem });
    expect(parseCsr(second.csrPem).spkiDer.equals(parseCsr(first.csrPem).spkiDer)).toBe(true);
    expect(parseCsr(second.csrPem).publicKeyPem).toBe(first.publicKeyPem);
  });

  test("createCsr refuses a keyPem whose type does not match the algorithm", () => {
    const edKey = generateKeyPairSync("ed25519");
    expect(() =>
      createCsr({
        cn: "mismatch",
        algorithm: "ml-dsa-65",
        keyPem: privateKeyPemOf(edKey.privateKey),
      }),
    ).toThrow(/"ed25519" key but algorithm is "ml-dsa-65"/);
    expect(() => createCsr({ cn: "mismatch", algorithm: "ed25519", keyPem: "not a key" })).toThrow(
      /not a parseable private key/,
    );
  });
});

// --- parseCsr rejection cases ------------------------------------------------

describe("parseCsr rejects tampered and malformed CSRs", () => {
  test("rejects a string that is not PEM armor at all", () => {
    expect(() => parseCsr("not a pem")).toThrow(/bad PEM armor/);
    expect(() => parseCsr("")).toThrow(/bad PEM armor/);
    // Right shape, wrong label.
    const cert = createSelfSignedCert({ cn: "x", days: 1, algorithm: "ed25519" });
    expect(() => parseCsr(cert.certPem)).toThrow(/bad PEM armor/);
  });

  test("rejects truncated DER", () => {
    const { csrPem } = createCsr({ cn: "truncated", algorithm: "ed25519" });
    const der = pemToDer(csrPem);
    const cut = der.subarray(0, der.length - 8);
    expect(() => parseCsr(toPem("CERTIFICATE REQUEST", cut))).toThrow(/malformed/);
  });

  test("rejects trailing bytes after the outer SEQUENCE", () => {
    const { csrPem } = createCsr({ cn: "trailing", algorithm: "ed25519" });
    const der = Buffer.concat([pemToDer(csrPem), Buffer.from([0x00, 0x00])]);
    expect(() => parseCsr(toPem("CERTIFICATE REQUEST", der))).toThrow(/trailing bytes/);
  });

  test("rejects a byte flipped inside the certificationRequestInfo", () => {
    const cn = "tamper-target-cn-7f3a";
    const { csrPem } = createCsr({ cn, algorithm: "ed25519" });
    const der = pemToDer(csrPem);
    const cnBytes = Buffer.from(cn, "utf8");
    const index = der.indexOf(cnBytes);
    expect(index).toBeGreaterThanOrEqual(0);
    const tampered = Buffer.from(der);
    tampered[index] = (tampered[index] ?? 0) ^ 0x01;
    expect(() => parseCsr(toPem("CERTIFICATE REQUEST", tampered))).toThrow(
      "CSR proof-of-possession signature does not verify",
    );
  });

  test("rejects a CSR signed by a different key than its embedded public key", () => {
    const subject = generateKeyPairSync("ed25519");
    const attacker = generateKeyPairSync("ed25519");
    // Everything is well-formed; only the signature comes from the wrong key.
    const csrPem = buildCsrPem({
      subject: name("mallory"),
      spkiDer: spkiDerOf(subject.publicKey),
      signingKey: attacker.privateKey,
    });
    expect(() => parseCsr(csrPem)).toThrow("CSR proof-of-possession signature does not verify");
  });

  test("rejects a signature BIT STRING with unused bits", () => {
    const key = generateKeyPairSync("ed25519");
    const csrPem = buildCsrPem({
      subject: name("unused-bits"),
      spkiDer: spkiDerOf(key.publicKey),
      signingKey: key.privateKey,
      signatureUnusedBits: 3,
    });
    expect(() => parseCsr(csrPem)).toThrow(/unused bits/);
  });

  test("rejects a subject with no CN attribute", () => {
    const key = generateKeyPairSync("ed25519");
    // Empty subject Name, correctly signed — the only defect is the missing CN.
    const csrPem = buildCsrPem({
      subject: seq(),
      spkiDer: spkiDerOf(key.publicKey),
      signingKey: key.privateKey,
    });
    expect(() => parseCsr(csrPem)).toThrow(/no CN attribute/);
  });

  test("rejects a subject with two CN attributes", () => {
    const key = generateKeyPairSync("ed25519");
    const subject = seq(
      setOf(seq(oid(OID_COMMON_NAME), utf8("first"))),
      setOf(seq(oid(OID_COMMON_NAME), utf8("second"))),
    );
    const csrPem = buildCsrPem({
      subject,
      spkiDer: spkiDerOf(key.publicKey),
      signingKey: key.privateKey,
    });
    expect(() => parseCsr(csrPem)).toThrow(/more than one CN attribute/);
  });

  test("rejects a structurally wrong request (outer element not a SEQUENCE)", () => {
    const key = generateKeyPairSync("ed25519");
    const cri = seq(
      integer(Buffer.from([0])),
      name("wrong-outer"),
      spkiDerOf(key.publicKey),
      ctxConstructed(0, Buffer.alloc(0)),
    );
    const signature = cryptoSign(null, cri, key.privateKey);
    // SET instead of SEQUENCE around the request.
    const der = setOf(cri, seq(oid(OID_ED25519)), bitString(signature));
    expect(() => parseCsr(toPem("CERTIFICATE REQUEST", der))).toThrow(/outer element/);
  });
});

// --- createIssuedCert --------------------------------------------------------

describe("createIssuedCert", () => {
  const subject = generateKeyPairSync("ed25519");
  const subjectPublicKeyPem = publicKeyPemOf(subject.publicKey);

  function issuerOf(algorithm: "ed25519" | "ml-dsa-65") {
    // Literal branches: generateKeyPairSync's overloads do not accept a union.
    const issuer =
      algorithm === "ed25519" ? generateKeyPairSync("ed25519") : generateKeyPairSync("ml-dsa-65");
    return {
      issuerCn: `muzzle-ca-${algorithm}`,
      issuerKeyPem: privateKeyPemOf(issuer.privateKey),
      issuerPublicKey: issuer.publicKey,
    };
  }

  test("issues a verifiable v3 certificate carrying the subject key and CN", () => {
    const issuer = issuerOf("ed25519");
    const { certPem, certDer } = createIssuedCert({
      cn: "device-1",
      days: 7,
      subjectPublicKeyPem,
      issuerCn: issuer.issuerCn,
      issuerKeyPem: issuer.issuerKeyPem,
    });

    const cert = new X509Certificate(certPem);
    expect(cert.verify(issuer.issuerPublicKey)).toBe(true);
    expect(cert.subject).toContain("CN=device-1");
    expect(cert.issuer).toContain(`CN=${issuer.issuerCn}`);
    expect(cert.issuer).not.toBe(cert.subject);
    // No SAN extensions: the CN is the only identity.
    expect(cert.subjectAltName).toBeUndefined();
    // The certificate carries the subject key, not the issuer key.
    expect(spkiDerOf(cert.publicKey).equals(spkiDerOf(subject.publicKey))).toBe(true);
    expect(new Uint8Array(cert.raw)).toEqual(new Uint8Array(certDer));
  });

  test("the signature algorithm follows the issuer key, including mixed pairs", () => {
    // ML-DSA-65 CA issuing an Ed25519 device certificate.
    const pqcIssuer = issuerOf("ml-dsa-65");
    const mixed = createIssuedCert({
      cn: "device-pqc-ca",
      days: 3,
      subjectPublicKeyPem,
      issuerCn: pqcIssuer.issuerCn,
      issuerKeyPem: pqcIssuer.issuerKeyPem,
    });
    const mixedCert = new X509Certificate(mixed.certPem);
    expect(mixedCert.verify(pqcIssuer.issuerPublicKey)).toBe(true);
    expect(mixedCert.publicKey.asymmetricKeyType).toBe("ed25519");

    // Ed25519 CA issuing an ML-DSA-65 device certificate.
    const pqcSubject = generateKeyPairSync("ml-dsa-65");
    const edIssuer = issuerOf("ed25519");
    const reverse = createIssuedCert({
      cn: "device-pqc",
      days: 3,
      subjectPublicKeyPem: publicKeyPemOf(pqcSubject.publicKey),
      issuerCn: edIssuer.issuerCn,
      issuerKeyPem: edIssuer.issuerKeyPem,
    });
    const reverseCert = new X509Certificate(reverse.certPem);
    expect(reverseCert.verify(edIssuer.issuerPublicKey)).toBe(true);
    expect(reverseCert.publicKey.asymmetricKeyType).toBe("ml-dsa-65");
  });

  test("sets the validity window from days (notBefore backdated by 60s)", () => {
    const issuer = issuerOf("ed25519");
    const before = Date.now();
    const { certPem } = createIssuedCert({
      cn: "device-validity",
      days: 7,
      subjectPublicKeyPem,
      issuerCn: issuer.issuerCn,
      issuerKeyPem: issuer.issuerKeyPem,
    });
    const cert = new X509Certificate(certPem);
    const validFrom = Date.parse(cert.validFrom);
    const validTo = Date.parse(cert.validTo);
    // notBefore = now - 60s, truncated to seconds by the time encoding.
    expect(before - validFrom).toBeGreaterThanOrEqual(60_000);
    expect(before - validFrom).toBeLessThan(62_000);
    // notAfter = notBefore + days, both truncated to seconds.
    const days = (validTo - validFrom) / 86_400_000;
    expect(days).toBeGreaterThan(6.99);
    expect(days).toBeLessThan(7.01);
  });

  test("two calls produce distinct certificates (random serial)", () => {
    const issuer = issuerOf("ed25519");
    const params = {
      cn: "device-serial",
      days: 1,
      subjectPublicKeyPem,
      issuerCn: issuer.issuerCn,
      issuerKeyPem: issuer.issuerKeyPem,
    };
    const a = createIssuedCert(params);
    const b = createIssuedCert(params);
    expect(fingerprintOfPem(a.certPem)).not.toBe(fingerprintOfPem(b.certPem));
    // ...but both carry the same subject key.
    expect(
      spkiDerOf(new X509Certificate(a.certPem).publicKey).equals(spkiDerOf(subject.publicKey)),
    ).toBe(true);
    expect(
      spkiDerOf(new X509Certificate(b.certPem).publicKey).equals(spkiDerOf(subject.publicKey)),
    ).toBe(true);
  });

  test("refuses an issuer key of an unsupported type", () => {
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    expect(() =>
      createIssuedCert({
        cn: "device-rsa-ca",
        days: 1,
        subjectPublicKeyPem,
        issuerCn: "rsa-ca",
        issuerKeyPem: privateKeyPemOf(rsa.privateKey),
      }),
    ).toThrow(/"rsa" key: only ed25519 and ml-dsa-65/);
  });

  test("refuses unparseable subject/issuer PEMs", () => {
    const issuer = issuerOf("ed25519");
    expect(() =>
      createIssuedCert({
        cn: "x",
        days: 1,
        subjectPublicKeyPem: "not a key",
        issuerCn: issuer.issuerCn,
        issuerKeyPem: issuer.issuerKeyPem,
      }),
    ).toThrow(/subjectPublicKeyPem is not a parseable public key/);
    expect(() =>
      createIssuedCert({
        cn: "x",
        days: 1,
        subjectPublicKeyPem,
        issuerCn: issuer.issuerCn,
        issuerKeyPem: "not a key",
      }),
    ).toThrow(/issuerKeyPem is not a parseable private key/);
  });

  test("an issued certificate does not verify against a different issuer key", () => {
    const issuer = issuerOf("ed25519");
    const other = generateKeyPairSync("ed25519");
    const { certPem } = createIssuedCert({
      cn: "device-wrong-issuer",
      days: 1,
      subjectPublicKeyPem,
      issuerCn: issuer.issuerCn,
      issuerKeyPem: issuer.issuerKeyPem,
    });
    expect(new X509Certificate(certPem).verify(other.publicKey)).toBe(false);
  });
});

// --- createSelfSignedCert regression (shared builder refactor) ---------------

describe("createSelfSignedCert regression after the buildCertificate refactor", () => {
  for (const algorithm of ["ed25519", "ml-dsa-65"] as const) {
    test(`still produces a verifiable self-signed v3 certificate with SANs (${algorithm})`, () => {
      const { certPem, keyPem, certDer } = createSelfSignedCert({
        cn: `self-${algorithm}`,
        days: 30,
        sans: ["DNS:localhost", "IP:127.0.0.1"],
        algorithm,
      });
      const cert = new X509Certificate(certPem);
      expect(cert.subject).toContain(`CN=self-${algorithm}`);
      expect(cert.issuer).toBe(cert.subject);
      expect(cert.subjectAltName).toContain("DNS:localhost");
      expect(cert.subjectAltName).toContain("IP Address:127.0.0.1");
      expect(cert.publicKey.asymmetricKeyType).toBe(algorithm);
      expect(cert.verify(cert.publicKey)).toBe(true);
      expect(new Uint8Array(cert.raw)).toEqual(new Uint8Array(certDer));
      // The exported key still matches the certificate.
      expect(
        spkiDerOf(createPublicKey(createPrivateKey(keyPem))).equals(spkiDerOf(cert.publicKey)),
      ).toBe(true);
    });
  }

  test("same-key reissue keeps the SPKI pin stable", () => {
    const first = createSelfSignedCert({ cn: "reissue", days: 1, algorithm: "ed25519" });
    const second = createSelfSignedCert({
      cn: "reissue",
      days: 1,
      algorithm: "ed25519",
      keyPem: first.keyPem,
    });
    expect(
      spkiDerOf(new X509Certificate(second.certPem).publicKey).equals(
        spkiDerOf(new X509Certificate(first.certPem).publicKey),
      ),
    ).toBe(true);
    expect(fingerprintOfPem(first.certPem)).not.toBe(fingerprintOfPem(second.certPem));
  });
});
