import { sign as cryptoSign, generateKeyPairSync, randomBytes } from "node:crypto";

/**
 * Minimal self-signed X.509 (v3) Ed25519 certificate generation in pure TS.
 *
 * Replaces the `openssl req -x509 -newkey ed25519` CLI call: the stock macOS
 * /usr/bin/openssl is LibreSSL (no Ed25519), and slim Docker images may have no
 * openssl at all. Only what mTLS pinning needs is encoded: CN, validity, SAN
 * (DNS/IP), self-signature. No CA, no CRL, no OCSP.
 */

// --- DER primitives -------------------------------------------------------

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
const integer = (value: Buffer): Buffer => {
  // DER INTEGER is signed: force positive.
  let body = value;
  while (body.length > 1 && body[0] === 0 && ((body[1] ?? 0) & 0x80) === 0) body = body.subarray(1);
  if (((body[0] ?? 0) & 0x80) !== 0) body = Buffer.concat([Buffer.from([0]), body]);
  return tlv(0x02, body);
};
const bitString = (value: Buffer): Buffer => tlv(0x03, Buffer.concat([Buffer.from([0]), value]));
const octetString = (value: Buffer): Buffer => tlv(0x04, value);
const booleanTrue = (): Buffer => Buffer.from([0x01, 0x01, 0xff]);
const utcTime = (date: Date): Buffer => {
  const pad = (n: number) => String(n).padStart(2, "0");
  const text = `${String(date.getUTCFullYear()).slice(2)}${pad(date.getUTCMonth() + 1)}${pad(
    date.getUTCDate(),
  )}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return tlv(0x17, Buffer.from(text, "ascii"));
};
/** [n] EXPLICIT (constructed) */
const ctxConstructed = (n: number, content: Buffer): Buffer => tlv(0xa0 | n, content);
/** [n] IMPLICIT primitive */
const ctxPrimitive = (n: number, content: Buffer): Buffer => tlv(0x80 | n, content);

// --- OIDs -----------------------------------------------------------------

const OID_ED25519 = "1.3.101.112";
const OID_COMMON_NAME = "2.5.4.3";
const OID_SUBJECT_ALT_NAME = "2.5.29.17";

// --- Name / SAN -----------------------------------------------------------

function name(cn: string): Buffer {
  return seq(setOf(seq(oid(OID_COMMON_NAME), utf8(cn))));
}

function subjectAltName(sans: string[]): Buffer {
  const generalNames = sans.map((san) => {
    if (san.startsWith("DNS:")) return ctxPrimitive(2, Buffer.from(san.slice(4), "ascii"));
    if (san.startsWith("IP:")) {
      const ip = san.slice(3);
      const bytes = ip.includes(":")
        ? Buffer.from(
            ip
              .split(":")
              .flatMap((part) => [
                Number.parseInt(part.slice(0, 2), 16),
                Number.parseInt(part.slice(2, 4), 16),
              ]),
          )
        : Buffer.from(ip.split(".").map(Number));
      return ctxPrimitive(7, bytes);
    }
    throw new Error(`Unsupported SAN: ${san}`);
  });
  const extensionValue = octetString(seq(...generalNames));
  return seq(oid(OID_SUBJECT_ALT_NAME), booleanTrue(), extensionValue);
}

// --- Certificate ----------------------------------------------------------

export interface SelfSignedCertParams {
  cn: string;
  days: number;
  sans?: string[];
}

export interface SelfSignedCertResult {
  certPem: string;
  keyPem: string;
  /** DER-encoded certificate (for fingerprinting). */
  certDer: Buffer;
}

const SPKI_ED25519_PREFIX_LEN = 12; // 302a300506032b6570032100

/** base64 → 64-char lines, exactly one trailing newline (a blank line breaks strict PEM parsers). */
function toPemBody(base64: string): string {
  const lines: string[] = [];
  for (let i = 0; i < base64.length; i += 64) lines.push(base64.slice(i, i + 64));
  return lines.join("\n");
}

export function createSelfSignedEd25519Cert(params: SelfSignedCertParams): SelfSignedCertResult {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spkiDer = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  const rawPublic = spkiDer.subarray(SPKI_ED25519_PREFIX_LEN);
  if (rawPublic.length !== 32) throw new Error("Unexpected Ed25519 SPKI layout");

  const serial = randomBytes(16);
  serial[0] = (serial[0] ?? 0) & 0x7f;

  const notBefore = new Date(Date.now() - 60_000);
  const notAfter = new Date(notBefore.getTime() + params.days * 86_400_000);

  const signatureAlgorithm = seq(oid(OID_ED25519));
  const subjectPublicKeyInfo = seq(seq(oid(OID_ED25519)), bitString(rawPublic));

  const extensions: Buffer[] = [];
  if (params.sans && params.sans.length > 0) extensions.push(subjectAltName(params.sans));

  const tbsCertificate = seq(
    ctxConstructed(0, integer(Buffer.from([2]))), // version v3
    integer(serial),
    signatureAlgorithm,
    name(params.cn), // issuer
    seq(utcTime(notBefore), utcTime(notAfter)),
    name(params.cn), // subject
    subjectPublicKeyInfo,
    ...(extensions.length > 0 ? [ctxConstructed(3, seq(...extensions))] : []),
  );

  const signature = cryptoSign(null, tbsCertificate, privateKey);
  const certDer = seq(tbsCertificate, signatureAlgorithm, bitString(signature));

  const certPem = `-----BEGIN CERTIFICATE-----\n${toPemBody(certDer.toString("base64"))}\n-----END CERTIFICATE-----\n`;
  const keyPem = `-----BEGIN PRIVATE KEY-----\n${toPemBody(
    Buffer.from(privateKey.export({ type: "pkcs8", format: "der" })).toString("base64"),
  )}\n-----END PRIVATE KEY-----\n`;

  return { certPem, keyPem, certDer };
}
