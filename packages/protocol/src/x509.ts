import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
  generateKeyPairSync,
  type KeyObject,
  randomBytes,
  X509Certificate,
} from "node:crypto";
import { GRANT_KEYS_VERSION } from "./daemon-unit";
import { SUDO_GRANT_ALGS, type SudoGrantAlg } from "./sudo";
import { SPKI_PIN_RE } from "./wire-shapes";

/**
 * Minimal X.509 in pure TS — replaces the `openssl req -x509` / `openssl req`
 * CLI calls. Self-signed v3 certificates (createSelfSignedCert), PKCS#10
 * certification requests (createCsr / parseCsr) and issuer-signed v3
 * certificates (createIssuedCert). Encodes only what mTLS pinning and CSR
 * enrollment need: CN, validity, SAN (DNS/IP), signatures. Algorithm
 * (Ed25519/ML-DSA-65, RFC 9881) is explicit.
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
/** RFC 5280 §4.1.2.5.1: UTCTime for 1950–2049, GeneralizedTime (4-digit year) for >= 2050. */
const rfc5280Time = (date: Date): Buffer => {
  const pad = (n: number) => String(n).padStart(2, "0");
  const year = date.getUTCFullYear();
  const month = pad(date.getUTCMonth() + 1);
  const day = pad(date.getUTCDate());
  const time = `${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  if (year >= 1950 && year <= 2049) {
    return tlv(0x17, Buffer.from(`${String(year).slice(2)}${month}${day}${time}`, "ascii"));
  }
  return tlv(0x18, Buffer.from(`${year}${month}${day}${time}`, "ascii"));
};
/** [n] EXPLICIT (constructed) */
const ctxConstructed = (n: number, content: Buffer): Buffer => tlv(0xa0 | n, content);
/** [n] IMPLICIT primitive */
const ctxPrimitive = (n: number, content: Buffer): Buffer => tlv(0x80 | n, content);

// --- OIDs -----------------------------------------------------------------

const OID_ED25519 = "1.3.101.112";
/** id-ML-DSA-65, RFC 9881 — AlgorithmIdentifier carries no parameters. */
const OID_ML_DSA_65 = "2.16.840.1.101.3.4.3.18";
const OID_COMMON_NAME = "2.5.4.3";
const OID_SUBJECT_ALT_NAME = "2.5.29.17";

// --- Name / SAN -----------------------------------------------------------

function name(cn: string): Buffer {
  return seq(setOf(seq(oid(OID_COMMON_NAME), utf8(cn))));
}

/** Dotted-quad IPv4 → 4 bytes; anything that is not four octets is rejected. */
function ipv4Bytes(text: string): Buffer {
  const parts = text.split(".");
  if (parts.length !== 4) throw new Error(`Invalid IP SAN: IP:${text}`);
  for (const part of parts) {
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255 || String(n) !== part) {
      throw new Error(`Invalid IP SAN: IP:${text}`);
    }
  }
  return Buffer.from(parts.map(Number));
}

/**
 * IPv6 → 16 bytes: `::` compression, 1–4 hex digit groups, IPv4-mapped tail, `%zone`.
 * An embedded IPv4 is legal only as the last element (`x:x:…:d.d.d.d`, `::d.d.d.d`) and
 * `::` must cover at least one group — otherwise the encoded address is not the input.
 */
function ipv6Bytes(text: string): Buffer {
  const addr = (text.split("%")[0] ?? text).toLowerCase();
  const halves = addr.split("::");
  const compressed = halves.length === 2;
  if (halves.length > 2) throw new Error(`Invalid IP SAN: IP:${text}`);
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = compressed ? (halves[1] ? halves[1].split(":") : []) : [];

  const groups: number[] = [];
  const push = (piece: string, isLast: boolean) => {
    if (piece.includes(".")) {
      if (!isLast) throw new Error(`Invalid IP SAN: IP:${text}`);
      const v4 = ipv4Bytes(piece);
      groups.push(((v4[0] ?? 0) << 8) | (v4[1] ?? 0), ((v4[2] ?? 0) << 8) | (v4[3] ?? 0));
      return;
    }
    if (!/^[0-9a-f]{1,4}$/.test(piece)) throw new Error(`Invalid IP SAN: IP:${text}`);
    groups.push(Number.parseInt(piece, 16));
  };
  const pushAll = (pieces: string[], trailingBlock: boolean) => {
    pieces.forEach((piece, index) => {
      push(piece, trailingBlock && index === pieces.length - 1);
    });
  };
  // With `::` present the head is never the last block of the address.
  pushAll(head, !compressed);
  const headGroups = groups.length;
  pushAll(tail, true);

  if (compressed) {
    const fill = 8 - groups.length;
    if (fill < 1) throw new Error(`Invalid IP SAN: IP:${text}`);
    groups.splice(headGroups, 0, ...new Array<number>(fill).fill(0));
  }
  if (groups.length !== 8) throw new Error(`Invalid IP SAN: IP:${text}`);

  const bytes = Buffer.alloc(16);
  groups.forEach((group, index) => {
    bytes.writeUInt16BE(group, index * 2);
  });
  return bytes;
}

/** Printable ASCII without spaces: a DNS name that cannot be typed is a config bug, not a SAN. */
function dnsBytes(text: string): Buffer {
  if (!/^[\x21-\x7e]+$/.test(text)) throw new Error(`Invalid IP/DNS SAN: DNS:${text}`);
  return Buffer.from(text, "ascii");
}

function subjectAltName(sans: string[], subjectEmpty: boolean): Buffer {
  const generalNames = sans.map((san) => {
    if (san.startsWith("DNS:")) return ctxPrimitive(2, dnsBytes(san.slice(4)));
    if (san.startsWith("IP:")) {
      const ip = san.slice(3).trim();
      return ctxPrimitive(7, ip.includes(":") ? ipv6Bytes(ip) : ipv4Bytes(ip));
    }
    throw new Error(`Unsupported SAN: ${san}`);
  });
  const extensionValue = octetString(seq(...generalNames));
  // RFC 5280 §4.2.1.6: critical only when the subject is empty — every certificate
  // built here carries a CN, so the SAN is an alternative, not the identity.
  return subjectEmpty
    ? seq(oid(OID_SUBJECT_ALT_NAME), booleanTrue(), extensionValue)
    : seq(oid(OID_SUBJECT_ALT_NAME), extensionValue);
}

// --- Certificate ----------------------------------------------------------

/** Signature/public-key algorithm of a self-signed certificate. */
export type SelfSignedCertAlgorithm = "ed25519" | "ml-dsa-65";

export interface SelfSignedCertParams {
  cn: string;
  days: number;
  sans?: string[];
  /** Key algorithm, required — no policy here; product default lives in `server/src/core/tls.ts`. */
  algorithm: SelfSignedCertAlgorithm;
  /**
   * Optional PEM private key to reissue the certificate WITH (same-key
   * reissue): when set, the key pair is not generated but loaded from this
   * PEM, so the SPKI pin of existing pins keeps matching and rotation needs
   * no client redeploy. No policy here — a mismatched key/algorithm is the
   * caller's problem, exactly like `algorithm` itself.
   */
  keyPem?: string;
}

export interface SelfSignedCertResult {
  certPem: string;
  keyPem: string;
  /** DER-encoded certificate (for fingerprinting). */
  certDer: Buffer;
}

/** base64 → 64-char lines, exactly one trailing newline (a blank line breaks strict PEM parsers). */
function toPemBody(base64: string): string {
  const lines: string[] = [];
  for (let i = 0; i < base64.length; i += 64) lines.push(base64.slice(i, i + 64));
  return lines.join("\n");
}

// --- Algorithm registry ---------------------------------------------------

interface CertAlgorithmSpec {
  oid: string;
  generateKeyPair(): { publicKey: KeyObject; privateKey: KeyObject };
}

const ALGORITHMS: Record<SelfSignedCertAlgorithm, CertAlgorithmSpec> = {
  ed25519: {
    oid: OID_ED25519,
    generateKeyPair: () => generateKeyPairSync("ed25519"),
  },
  "ml-dsa-65": {
    oid: OID_ML_DSA_65,
    generateKeyPair: () => generateKeyPairSync("ml-dsa-65"),
  },
};

interface CertificateBuildParams {
  subjectCn: string;
  issuerCn: string;
  days: number;
  subjectPublicKeyInfo: Buffer;
  signingKey: KeyObject;
  signatureAlgorithmOid: string;
  /** Extension DER values; when empty no [3] extensions wrapper is emitted. */
  extensions?: Buffer[];
}

/**
 * Shared v3 certificate builder; the signature AlgorithmIdentifier is encoded
 * without parameters (correct for Ed25519 and ML-DSA-*). The SubjectPublicKeyInfo
 * is the key's exported SPKI DER for both algorithms (Ed25519's is the fixed
 * `302a300506032b6570032100` prefix plus the raw 32-byte key). Field order is
 * the RFC 5280 TBSCertificate sequence; self-signed and issuer-signed
 * certificates differ only in the issuer name, the extensions and the signing
 * key, so both go through here.
 */
function buildCertificate(params: CertificateBuildParams): { certPem: string; certDer: Buffer } {
  const serial = randomBytes(16);
  serial[0] = (serial[0] ?? 0) & 0x7f;

  const notBefore = new Date(Date.now() - 60_000);
  const notAfter = new Date(notBefore.getTime() + params.days * 86_400_000);

  const signatureAlgorithm = seq(oid(params.signatureAlgorithmOid));
  const extensions = params.extensions ?? [];

  const tbsCertificate = seq(
    ctxConstructed(0, integer(Buffer.from([2]))), // version v3
    integer(serial),
    signatureAlgorithm,
    name(params.issuerCn),
    seq(rfc5280Time(notBefore), rfc5280Time(notAfter)),
    name(params.subjectCn),
    params.subjectPublicKeyInfo,
    ...(extensions.length > 0 ? [ctxConstructed(3, seq(...extensions))] : []),
  );

  const signature = cryptoSign(null, tbsCertificate, params.signingKey);
  const certDer = seq(tbsCertificate, signatureAlgorithm, bitString(signature));

  const certPem = `-----BEGIN CERTIFICATE-----\n${toPemBody(certDer.toString("base64"))}\n-----END CERTIFICATE-----\n`;
  return { certPem, certDer };
}

/** Self-signed variant: issuer = subject, optional SAN extensions, plus the PKCS#8 key export. */
function buildSelfSignedCert(
  params: SelfSignedCertParams,
  signatureAlgorithmOid: string,
  subjectPublicKeyInfo: Buffer,
  privateKey: KeyObject,
): SelfSignedCertResult {
  const extensions: Buffer[] = [];
  if (params.sans && params.sans.length > 0) {
    extensions.push(subjectAltName(params.sans, params.cn.trim() === ""));
  }
  const { certPem, certDer } = buildCertificate({
    subjectCn: params.cn,
    issuerCn: params.cn,
    days: params.days,
    subjectPublicKeyInfo,
    signingKey: privateKey,
    signatureAlgorithmOid,
    extensions,
  });
  // ML-DSA keys export as a seed-only PKCS#8 — the only form BoringSSL accepts.
  // The PEM export is byte-identical to wrapping the DER export by hand.
  const keyPem = privateKey.export({ type: "pkcs8", format: "pem" });

  return { certPem, keyPem, certDer };
}

/** Self-signed certificate with the explicitly requested algorithm. */
export function createSelfSignedCert(params: SelfSignedCertParams): SelfSignedCertResult {
  // The registry keys are the union members, so an unknown algorithm is a type error.
  const spec = ALGORITHMS[params.algorithm];
  let publicKey: KeyObject;
  let privateKey: KeyObject;
  if (params.keyPem !== undefined) {
    // Same-key reissue: reuse the given private key instead of generating one.
    // `!== undefined` (not truthiness) so an empty string is an error, not a
    // silent new key that would rotate the SPKI pin behind the caller's back.
    try {
      privateKey = createPrivateKey({ key: params.keyPem, format: "pem" });
    } catch (error) {
      throw new Error(`keyPem is not a parseable private key (${(error as Error).message})`);
    }
    // A key of the wrong type still signs, but with the wrong signatureAlgorithm
    // OID: the result parses and fails verify(). Refuse instead of emitting it.
    const keyType = privateKey.asymmetricKeyType;
    if (keyType !== params.algorithm) {
      throw new Error(
        `keyPem is a "${keyType ?? "unknown"}" key but algorithm is "${params.algorithm}": ` +
          `a self-signed certificate must be signed by its own key of the declared algorithm`,
      );
    }
    publicKey = createPublicKey(privateKey);
  } else {
    ({ publicKey, privateKey } = spec.generateKeyPair());
  }
  const subjectPublicKeyInfo = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  return buildSelfSignedCert(params, spec.oid, subjectPublicKeyInfo, privateKey);
}

/** Self-signed Ed25519 certificate — the classic scheme, named explicitly. */
export function createSelfSignedEd25519Cert(
  params: Omit<SelfSignedCertParams, "algorithm">,
): SelfSignedCertResult {
  return createSelfSignedCert({ ...params, algorithm: "ed25519" });
}

/** Self-signed ML-DSA-65 certificate (PQC, RFC 9881) — named explicitly. */
export function createSelfSignedMlDsa65Cert(
  params: Omit<SelfSignedCertParams, "algorithm">,
): SelfSignedCertResult {
  return createSelfSignedCert({ ...params, algorithm: "ml-dsa-65" });
}

// --- CSR (PKCS#10) ---------------------------------------------------------

export interface CsrResult {
  csrPem: string;
  keyPem: string;
  publicKeyPem: string;
}

/**
 * PKCS#10 CertificationRequest (v1) for the requested algorithm: the subject
 * is the CN only, the attributes [0] is empty (no extensionRequest is
 * claimed), and the signature AlgorithmIdentifier carries no parameters.
 * When `keyPem` is given the key pair is loaded instead of generated
 * (same-key enrollment), and its type must match `algorithm` — a CSR signed
 * by a different key than its embedded SPKI proves nothing.
 */
export function createCsr(params: {
  cn: string;
  algorithm: SelfSignedCertAlgorithm;
  keyPem?: string;
}): CsrResult {
  // The registry keys are the union members, so an unknown algorithm is a type error.
  const spec = ALGORITHMS[params.algorithm];
  let publicKey: KeyObject;
  let privateKey: KeyObject;
  if (params.keyPem !== undefined) {
    // Same-key CSR: reuse the given private key instead of generating one.
    // `!== undefined` (not truthiness) so an empty string is an error, not a
    // silent new key that would change the requested identity behind the
    // caller's back.
    try {
      privateKey = createPrivateKey({ key: params.keyPem, format: "pem" });
    } catch (error) {
      throw new Error(`keyPem is not a parseable private key (${(error as Error).message})`);
    }
    const keyType = privateKey.asymmetricKeyType;
    if (keyType !== params.algorithm) {
      throw new Error(
        `keyPem is a "${keyType ?? "unknown"}" key but algorithm is "${params.algorithm}": ` +
          `a CSR must be signed by the very key it asks a certificate for`,
      );
    }
    publicKey = createPublicKey(privateKey);
  } else {
    ({ publicKey, privateKey } = spec.generateKeyPair());
  }
  const subjectPublicKeyInfo = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  const signatureAlgorithm = seq(oid(spec.oid));
  const certificationRequestInfo = seq(
    integer(Buffer.from([0])), // version v1
    name(params.cn),
    subjectPublicKeyInfo,
    ctxConstructed(0, Buffer.alloc(0)), // attributes: empty
  );
  // Ed25519/ML-DSA sign with a null algorithm; the DER bytes of the
  // certificationRequestInfo are signed verbatim.
  const signature = cryptoSign(null, certificationRequestInfo, privateKey);
  const csrDer = seq(certificationRequestInfo, signatureAlgorithm, bitString(signature));

  const csrPem = `-----BEGIN CERTIFICATE REQUEST-----\n${toPemBody(csrDer.toString("base64"))}\n-----END CERTIFICATE REQUEST-----\n`;
  const keyPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
  return { csrPem, keyPem, publicKeyPem };
}

// --- Minimal strict DER reader (parseCsr only) ------------------------------

interface DerTlv {
  tag: number;
  /** Content octets, without the tag/length header. */
  content: Buffer;
  /** The complete TLV encoding, verbatim from the input. */
  raw: Buffer;
  /** Offset of the next TLV. */
  next: number;
}

/**
 * Reads one TLV at `offset`. Strict on purpose: truncation, indefinite
 * lengths and non-minimal length encodings are rejected — a parser that
 * accepts what the encoder would never emit cannot verify a signature over
 * exact bytes.
 */
function readDerTlv(der: Buffer, offset: number): DerTlv {
  if (offset + 2 > der.length) {
    throw new Error("malformed DER: truncated element header");
  }
  const tag = der[offset] ?? 0;
  const firstLength = der[offset + 1] ?? 0;
  if (firstLength === 0x80) {
    throw new Error("malformed DER: indefinite length is not allowed");
  }
  let headerLength = 2;
  let length = firstLength;
  if ((firstLength & 0x80) !== 0) {
    const lengthBytes = firstLength & 0x7f;
    if (lengthBytes > 4 || offset + 2 + lengthBytes > der.length) {
      throw new Error("malformed DER: truncated or oversized length");
    }
    if (der[offset + 2] === 0) {
      throw new Error("malformed DER: non-minimal length encoding");
    }
    length = 0;
    for (let i = 0; i < lengthBytes; i++) {
      length = length * 256 + (der[offset + 2 + i] ?? 0);
    }
    if (length < 0x80) {
      throw new Error("malformed DER: non-minimal length encoding");
    }
    headerLength = 2 + lengthBytes;
  }
  const end = offset + headerLength + length;
  if (end > der.length) {
    throw new Error("malformed DER: truncated content");
  }
  return {
    tag,
    content: der.subarray(offset + headerLength, end),
    raw: der.subarray(offset, end),
    next: end,
  };
}

const CSR_PEM_RE =
  /^-----BEGIN CERTIFICATE REQUEST-----\s+([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE REQUEST-----\s*$/;

/** Strict PEM → DER: exactly one CERTIFICATE REQUEST block whose base64 body round-trips. */
function decodeCsrPem(csrPem: string): Buffer {
  const body = CSR_PEM_RE.exec(csrPem)?.[1];
  if (body === undefined) {
    throw new Error("bad PEM armor: expected one '-----BEGIN CERTIFICATE REQUEST-----' block");
  }
  const base64 = body.replace(/\s+/g, "");
  const der = Buffer.from(base64, "base64");
  // Buffer.from ignores non-base64 octets silently; re-encoding catches any
  // body that is not canonical base64 (misplaced padding, stray characters).
  if (der.toString("base64") !== base64) {
    throw new Error("bad PEM armor: the base64 body is not canonical");
  }
  return der;
}

/** The single CN of a subject Name; zero or several CN attributes are refused. */
function subjectCnOf(subjectContent: Buffer): string {
  const cnOid = oid(OID_COMMON_NAME);
  const cns: string[] = [];
  let rdnOffset = 0;
  while (rdnOffset < subjectContent.length) {
    const rdn = readDerTlv(subjectContent, rdnOffset);
    if (rdn.tag !== 0x31) {
      throw new Error("malformed CSR: subject Name element is not a SET");
    }
    let attributeOffset = 0;
    while (attributeOffset < rdn.content.length) {
      const attribute = readDerTlv(rdn.content, attributeOffset);
      if (attribute.tag !== 0x30) {
        throw new Error("malformed CSR: subject attribute is not a SEQUENCE");
      }
      const attributeOid = readDerTlv(attribute.content, 0);
      if (attributeOid.tag !== 0x06) {
        throw new Error("malformed CSR: subject attribute carries no OID");
      }
      const value = readDerTlv(attribute.content, attributeOid.next);
      if (value.next !== attribute.content.length) {
        throw new Error("malformed CSR: trailing data in a subject attribute");
      }
      // readDerTlv enforces minimal length encodings, so the raw TLV bytes
      // are a canonical form and compare equal byte-for-byte.
      if (attributeOid.raw.equals(cnOid)) {
        // DirectoryString: only UTF8String and PrintableString are accepted here.
        if (value.tag !== 0x0c && value.tag !== 0x13) {
          throw new Error("malformed CSR: the CN value is not a UTF8String/PrintableString");
        }
        cns.push(value.content.toString("utf8"));
      }
      attributeOffset = attribute.next;
    }
    rdnOffset = rdn.next;
  }
  if (cns.length === 0) {
    throw new Error("CSR subject carries no CN attribute");
  }
  if (cns.length > 1) {
    throw new Error("CSR subject carries more than one CN attribute");
  }
  return cns[0] ?? "";
}

export interface ParsedCsr {
  cn: string;
  publicKeyPem: string;
  keyType: string | null;
  spkiDer: Buffer;
}

/**
 * Parses a PKCS#10 CSR and verifies its proof of possession: the signature
 * must verify over the EXACT raw DER bytes of the certificationRequestInfo
 * against the embedded subjectPublicKeyInfo. Returns the CN, the SPKI (PEM
 * and raw DER) and the key type. Throws on bad armor, malformed DER, wrong
 * structure, a signature that does not verify, or a missing/duplicate CN.
 */
export function parseCsr(csrPem: string): ParsedCsr {
  const der = decodeCsrPem(csrPem);

  const request = readDerTlv(der, 0);
  if (request.tag !== 0x30) {
    throw new Error("malformed CSR: the outer element is not a SEQUENCE");
  }
  if (request.next !== der.length) {
    throw new Error("malformed CSR: trailing bytes after the outer SEQUENCE");
  }

  const certificationRequestInfo = readDerTlv(request.content, 0);
  if (certificationRequestInfo.tag !== 0x30) {
    throw new Error("malformed CSR: certificationRequestInfo is not a SEQUENCE");
  }
  const signatureAlgorithm = readDerTlv(request.content, certificationRequestInfo.next);
  if (signatureAlgorithm.tag !== 0x30 || readDerTlv(signatureAlgorithm.content, 0).tag !== 0x06) {
    throw new Error("malformed CSR: signatureAlgorithm is not an AlgorithmIdentifier");
  }
  const signatureValue = readDerTlv(request.content, signatureAlgorithm.next);
  if (signatureValue.tag !== 0x03) {
    throw new Error("malformed CSR: signature is not a BIT STRING");
  }
  if (signatureValue.next !== request.content.length) {
    throw new Error("malformed CSR: trailing elements after the signature");
  }

  const version = readDerTlv(certificationRequestInfo.content, 0);
  if (version.tag !== 0x02 || version.content.length !== 1 || version.content[0] !== 0) {
    throw new Error("malformed CSR: unsupported certificationRequestInfo version");
  }
  const subject = readDerTlv(certificationRequestInfo.content, version.next);
  if (subject.tag !== 0x30) {
    throw new Error("malformed CSR: subject is not a Name");
  }
  const subjectPublicKeyInfo = readDerTlv(certificationRequestInfo.content, subject.next);
  if (subjectPublicKeyInfo.tag !== 0x30) {
    throw new Error("malformed CSR: subjectPublicKeyInfo is not a SEQUENCE");
  }
  const attributes = readDerTlv(certificationRequestInfo.content, subjectPublicKeyInfo.next);
  if (attributes.tag !== 0xa0) {
    throw new Error("malformed CSR: attributes is not a [0] constructed element");
  }
  if (attributes.next !== certificationRequestInfo.content.length) {
    throw new Error("malformed CSR: trailing elements in certificationRequestInfo");
  }

  // Proof of possession, over the exact CRI bytes — not a re-encoding.
  const signatureContent = signatureValue.content;
  if (signatureContent.length === 0 || signatureContent[0] !== 0) {
    throw new Error("malformed CSR: the signature BIT STRING has unused bits");
  }
  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey({ key: subjectPublicKeyInfo.raw, format: "der", type: "spki" });
  } catch (error) {
    throw new Error(
      `malformed CSR: subjectPublicKeyInfo is not a parseable SPKI (${(error as Error).message})`,
    );
  }
  if (!cryptoVerify(null, certificationRequestInfo.raw, publicKey, signatureContent.subarray(1))) {
    throw new Error("CSR proof-of-possession signature does not verify");
  }

  return {
    cn: subjectCnOf(subject.content),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }),
    keyType: publicKey.asymmetricKeyType ?? null,
    spkiDer: Buffer.from(subjectPublicKeyInfo.raw),
  };
}

// --- Issued certificates ----------------------------------------------------

export interface IssuedCertParams {
  cn: string;
  days: number;
  subjectPublicKeyPem: string;
  issuerCn: string;
  issuerKeyPem: string;
}

export interface IssuedCertResult {
  certPem: string;
  certDer: Buffer;
}

/** Signature AlgorithmIdentifier OID per issuer key type — the issuer's algorithm signs. */
const ISSUER_SIGNATURE_OIDS: Record<string, string> = {
  ed25519: OID_ED25519,
  "ml-dsa-65": OID_ML_DSA_65,
};

/**
 * X.509 v3 certificate issued by `issuerCn` (holding `issuerKeyPem`) for the
 * subject key `subjectPublicKeyPem`, with the CN as the only identity: no SAN
 * extensions are emitted. The signature algorithm follows the ISSUER key type
 * (ed25519 / ml-dsa-65; anything else is refused), so a mixed-algorithm pair
 * — e.g. an ML-DSA-65 CA issuing an Ed25519 device certificate — is explicit
 * rather than accidental.
 */
export function createIssuedCert(params: IssuedCertParams): IssuedCertResult {
  let subjectPublicKey: KeyObject;
  try {
    subjectPublicKey = createPublicKey({ key: params.subjectPublicKeyPem, format: "pem" });
  } catch (error) {
    throw new Error(
      `subjectPublicKeyPem is not a parseable public key (${(error as Error).message})`,
    );
  }
  let issuerKey: KeyObject;
  try {
    issuerKey = createPrivateKey({ key: params.issuerKeyPem, format: "pem" });
  } catch (error) {
    throw new Error(`issuerKeyPem is not a parseable private key (${(error as Error).message})`);
  }
  const issuerKeyType = issuerKey.asymmetricKeyType ?? "unknown";
  const signatureAlgorithmOid = ISSUER_SIGNATURE_OIDS[issuerKeyType];
  if (signatureAlgorithmOid === undefined) {
    throw new Error(
      `issuerKeyPem is a "${issuerKeyType}" key: only ed25519 and ml-dsa-65 keys can issue certificates`,
    );
  }
  const subjectPublicKeyInfo = Buffer.from(
    subjectPublicKey.export({ type: "spki", format: "der" }),
  );
  return buildCertificate({
    subjectCn: params.cn,
    issuerCn: params.issuerCn,
    days: params.days,
    subjectPublicKeyInfo,
    signingKey: issuerKey,
    signatureAlgorithmOid,
  });
}

/**
 * TLS 1.3 `signature_algorithms` list including ML-DSA-65 (`mldsa65`). Bun 1.4.5 omits
 * ML-DSA from its default verify list on every `SSL_CTX`, so both mTLS sides must
 * pass this explicitly to offer/verify ML-DSA certificates.
 */
export const TLS_SIGALGS_WITH_MLDSA =
  "mldsa65:ed25519:ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:" +
  "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:" +
  "rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512";

/** Explicit `sigalgs` when any participant uses ML-DSA-65; undefined keeps Bun's default. */
export function tlsSigalgsForKeyTypes(
  keyTypes: Array<string | null | undefined>,
): string | undefined {
  return keyTypes.includes("ml-dsa-65") ? TLS_SIGALGS_WITH_MLDSA : undefined;
}

/** `tlsSigalgsForKeyTypes` for PEMs, for callers that have not parsed them yet. */
export function tlsSigalgsForCerts(certPems: Array<string | null | undefined>): string | undefined {
  const keyTypes: Array<string | null> = [];
  for (const pem of certPems) {
    if (!pem) continue;
    try {
      keyTypes.push(new X509Certificate(pem).publicKey.asymmetricKeyType ?? null);
    } catch {
      keyTypes.push(null);
    }
  }
  return tlsSigalgsForKeyTypes(keyTypes);
}

/**
 * Parses a multi-pin list (JSON array of PEM certificates) into pins; never reads env,
 * so each side keeps its own variable names. An entry that only looks like PEM is a
 * `problem`: stored as-is it fails later, inside the TLS session, as an ASN.1 error.
 */
export function parseServerCertPins(raw: string | undefined): {
  certs?: string[];
  problem?: string;
} {
  const trimmed = raw?.trim();
  if (!trimmed) return {};

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (error) {
    return { problem: `is not valid JSON (${(error as Error).message})` };
  }
  if (!Array.isArray(parsed)) return { problem: "is not a JSON array" };
  if (parsed.length === 0) return { problem: "is an empty array" };
  const badIndex = parsed.findIndex(
    (item) => typeof item !== "string" || !item.includes("BEGIN CERTIFICATE"),
  );
  if (badIndex >= 0) return { problem: `entry ${badIndex + 1} is not a PEM certificate` };

  const certs = parsed as string[];
  for (const [index, cert] of certs.entries()) {
    try {
      void new X509Certificate(cert);
    } catch (error) {
      const message = (error as Error).message;
      return { problem: `entry ${index + 1} is not a parseable X.509 certificate (${message})` };
    }
  }
  return { certs };
}

// --- Fingerprint / SPKI-pin helpers (shared by server and client) ---------

/** `AA:BB:…` → `aabb…` so fingerprints compare as plain strings. */
export function normalizeFingerprint(fingerprint: string): string {
  return fingerprint.replace(/:/g, "").toLowerCase();
}

/** Normalized sha256 fingerprint (lowercase hex, no colons) of a DER certificate. */
export function fingerprintOfDer(certDer: Buffer): string {
  return createHash("sha256").update(certDer).digest("hex");
}

/** Normalized sha256 fingerprint256 of a PEM certificate. */
export function fingerprintOfPem(certPem: string): string {
  return normalizeFingerprint(new X509Certificate(certPem).fingerprint256);
}

/**
 * RFC 7469-style SPKI pin: `sha256/<base64>` of the DER SubjectPublicKeyInfo.
 * Unlike a certificate fingerprint it survives reissuing the certificate with
 * the same key, so rotation does not require rebuilding every exclave binary.
 */
export function spkiPinOfCertificate(cert: X509Certificate): string {
  const spki = cert.publicKey.export({ type: "spki", format: "der" });
  return `sha256/${createHash("sha256").update(spki).digest("base64")}`;
}

/** SPKI pin of a PEM certificate. */
export function spkiPinOfPem(certPem: string): string {
  return spkiPinOfCertificate(new X509Certificate(certPem));
}

/** Everything a session needs from one pinned cert — parsed once, not per helper. */
export interface CertPins {
  /** Normalized sha256 fingerprint (lowercase hex, no colons). */
  fingerprint: string;
  /** RFC 7469 SPKI pin (`sha256/<base64>`). */
  spkiPin: string;
  /** `publicKey.asymmetricKeyType` as the parser reports it (e.g. "ed25519", "ml-dsa-65"). */
  keyType: string | null;
}

export function pinsOfPem(certPem: string): CertPins {
  const cert = new X509Certificate(certPem);
  return {
    fingerprint: normalizeFingerprint(cert.fingerprint256),
    spkiPin: spkiPinOfCertificate(cert),
    keyType: cert.publicKey.asymmetricKeyType ?? null,
  };
}

/**
 * Stable digest of a pinned-cert set: sha256 over the sorted normalized
 * fingerprints, one per line. The client reports it in `Attest.pins` during
 * the handshake; the rotation gate (`rotation-status?pinsHash=…`) compares it
 * against the pin set embedded in the newly built binaries, which lets the
 * server tell an upgraded binary from an old one that merely stays online.
 * Order-independent, so `[old, new]` and `[new, old]` hash identically.
 */
export function pinsHashOfFingerprints(fingerprints: string[]): string {
  return createHash("sha256")
    .update([...fingerprints].sort().join("\n"))
    .digest("hex");
}

/** `pinsHashOfFingerprints` for callers that hold PEMs rather than fingerprints. */
export function pinsHashOfCerts(certPems: string[]): string {
  return pinsHashOfFingerprints(certPems.map((pem) => fingerprintOfPem(pem)));
}

/**
 * Bun's runtime honours `sigalgs` (SSL_CTX_set1_sigalgs_list) but bun-types omits
 * it from TLSOptions — one shared intersection instead of a local copy per file.
 */
export type BunTlsOptionsWithSigalgs = Bun.TLSOptions & { sigalgs?: string };

// --- grant-keys.json validation (shared by the daemon loader and the installer) ---
//
// Like `host-state.ts` for `host.json`, the `grant-keys.json` contract is
// validated in ONE place so the writer (the `--sudo-gate` installer in
// clients/basic) and the reader (`muzzle-execd`'s startup loader in
// clients/execd) cannot drift: a key set the installer accepts is exactly one
// the daemon will load, and a malformed set is refused in the operator's
// terminal before anything is written, instead of surfacing as a journald
// startup failure after the next reload.
//
// It lives in this module rather than a pure protocol subpath because the
// kid/alg cross-checks must parse the PEM and hash the SPKI DER (node:crypto)
// — this is the module the runtime-purity rule already exempts for exactly
// those SPKI helpers.
//
// Documented exception to the AGENTS.md validator rule (same reason as the
// execd startup loaders, T15): root-owned operator configuration where every
// violation must name the field in one readable line, so the field checks
// stay handwritten next to the messages that report them.

/** `kid`: first 16 hex chars of `sha256(spkiDer)`, lowercase. */
export const GRANT_KEY_KID_RE = /^[0-9a-f]{16}$/;

/** The only keys `grant-keys.json` may carry at the top level. */
const GRANT_KEYS_TOP_LEVEL_KEYS: ReadonlySet<string> = new Set(["v", "keys"]);

/** The only keys one `grant-keys.json` entry may carry. */
const GRANT_KEY_ENTRY_KEYS: ReadonlySet<string> = new Set(["kid", "alg", "pubPem", "spkiSha256"]);

/** One validated grant-signing public key, derived from a `grant-keys.json` entry. */
export interface ValidatedGrantKey {
  /** First 16 hex chars of `sha256(spkiDer)` — what exclave postures pin. */
  kid: string;
  alg: SudoGrantAlg;
  /** SPKI PEM, kept verbatim so the operator can diff it against the Hub. */
  pubPem: string;
  /** Full 64-hex `sha256` of the SPKI DER. */
  spkiSha256: string;
  /** Parsed once at validation: verification must not re-parse a PEM per `exec`. */
  key: KeyObject;
}

/** The outcome of validating one candidate `grant-keys.json` content. */
export type GrantKeysValidation =
  | { ok: true; keys: ValidatedGrantKey[] }
  | { ok: false; message: string };

function invalidGrantKeys(message: string): GrantKeysValidation {
  return { ok: false, message };
}

/**
 * Validates one parsed `grant-keys.json` value — the same checks the daemon
 * applies at startup, so the installer that writes the file and the loader
 * that reads it agree on every field. Messages are locator-relative (no file
 * name): each caller prefixes its own (the daemon names the file for
 * journald; the installer names the source it refuses).
 *
 * Each entry is checked three ways: the `kid` shape and the `alg` membership
 * up front, then — after importing the PEM — that the key's actual algorithm
 * and `sha256(spkiDer)` agree with the declared `alg`/`kid`, so a copy-pasted
 * PEM cannot silently pin the wrong identity. An entry may also carry an
 * optional `spkiSha256` pin: when present it must be the CANONICAL RFC 7469
 * pin of this key's SPKI digest (the shared `SPKI_PIN_RE` shape) and must
 * agree with the PEM. Unknown keys — at the top level or inside an entry —
 * are refused (fail closed). An empty `keys` array is valid: a keyless
 * executor denies every grant (deny-all), which is a posture, not a
 * corruption.
 */
export function validateGrantKeysRecord(value: unknown): GrantKeysValidation {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return invalidGrantKeys("must contain a JSON object.");
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!GRANT_KEYS_TOP_LEVEL_KEYS.has(key)) {
      return invalidGrantKeys(`the top level carries an unknown key "${key}".`);
    }
  }
  if (record.v !== GRANT_KEYS_VERSION) {
    return invalidGrantKeys(`v must be ${GRANT_KEYS_VERSION}.`);
  }
  const rawKeys = record.keys;
  if (!Array.isArray(rawKeys)) {
    return invalidGrantKeys("keys must be an array.");
  }

  const keys: ValidatedGrantKey[] = [];
  const seenKids = new Set<string>();
  for (const [index, entry] of (rawKeys as unknown[]).entries()) {
    const where = `keys[${index}]`;
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      return invalidGrantKeys(`${where} must be an object.`);
    }
    const candidate = entry as Record<string, unknown>;
    for (const key of Object.keys(candidate)) {
      if (!GRANT_KEY_ENTRY_KEYS.has(key)) {
        return invalidGrantKeys(`${where} carries an unknown key "${key}".`);
      }
    }

    const kid = candidate.kid;
    if (typeof kid !== "string" || !GRANT_KEY_KID_RE.test(kid)) {
      return invalidGrantKeys(`${where}.kid must be 16 lowercase hex chars.`);
    }

    const algValue = candidate.alg;
    if (
      typeof algValue !== "string" ||
      !(SUDO_GRANT_ALGS as readonly string[]).includes(algValue)
    ) {
      return invalidGrantKeys(`${where}.alg must be one of: ${SUDO_GRANT_ALGS.join(", ")}.`);
    }
    const alg = algValue as SudoGrantAlg;

    const pubPem = candidate.pubPem;
    if (typeof pubPem !== "string" || pubPem.length === 0) {
      return invalidGrantKeys(`${where}.pubPem must be a non-empty PEM public key.`);
    }

    let publicKey: KeyObject;
    try {
      publicKey = createPublicKey({ key: pubPem, format: "pem" });
    } catch {
      return invalidGrantKeys(`${where}.pubPem is not a parseable PEM public key.`);
    }

    const keyType = publicKey.asymmetricKeyType;
    if (keyType !== alg) {
      return invalidGrantKeys(
        `${where} declares alg "${alg}" but the PEM carries a "${keyType ?? "unknown"}" key.`,
      );
    }

    const spkiDer = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
    const spkiSha256 = createHash("sha256").update(spkiDer).digest("hex");
    if (spkiSha256.slice(0, 16) !== kid) {
      return invalidGrantKeys(
        `${where}.kid "${kid}" does not match the PEM ("${spkiSha256.slice(0, 16)}").`,
      );
    }
    // The optional operator-supplied pin: when present it must be the
    // canonical RFC 7469 pin of THIS key's SPKI digest — shape-checked against
    // the shared SPKI_PIN_RE, then cross-checked against the PEM — so a
    // copy-pasted pin cannot silently pin the wrong identity (the same rule
    // the kid check applies).
    const declaredPin = candidate.spkiSha256;
    if (declaredPin !== undefined) {
      if (typeof declaredPin !== "string" || !SPKI_PIN_RE.test(declaredPin)) {
        return invalidGrantKeys(
          `${where}.spkiSha256 must be a canonical sha256/<base64> pin of exactly 32 bytes ` +
            "(43 base64 chars + one '=' pad).",
        );
      }
      const derivedPin = `sha256/${createHash("sha256").update(spkiDer).digest("base64")}`;
      if (declaredPin !== derivedPin) {
        return invalidGrantKeys(
          `${where}.spkiSha256 "${declaredPin}" does not match the PEM ("${derivedPin}").`,
        );
      }
    }
    if (seenKids.has(kid)) {
      return invalidGrantKeys(`duplicate grant key kid "${kid}".`);
    }
    seenKids.add(kid);

    keys.push({ kid, alg, pubPem, spkiSha256, key: publicKey });
  }

  return { ok: true, keys };
}
