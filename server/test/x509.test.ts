import { describe, expect, test } from "bun:test";
import { createPrivateKey, X509Certificate } from "node:crypto";
import { isIPv4, isIPv6 } from "node:net";
import {
  createSelfSignedCert,
  createSelfSignedEd25519Cert,
  createSelfSignedMlDsa65Cert,
  fingerprintOfDer,
  fingerprintOfPem,
  normalizeFingerprint,
  spkiPinOfPem,
} from "@muzzle/protocol/x509";
import fc from "fast-check";
import { certFingerprint, generateSelfSignedCert } from "../src/core/tls";

describe("in-process self-signed X.509 generation (no openssl)", () => {
  for (const algorithm of ["ed25519", "ml-dsa-65"] as const) {
    test(`produces a parseable v3 certificate (${algorithm}) with CN, SAN and a valid self-signature`, () => {
      const { certPem, keyPem, certDer } = createSelfSignedCert({
        cn: `muzzle-server-${algorithm}`,
        days: 30,
        sans: ["DNS:muzzle-server", "DNS:localhost", "IP:127.0.0.1"],
        algorithm,
      });

      const x509 = new X509Certificate(certPem);
      expect(x509.subject).toContain(`CN=muzzle-server-${algorithm}`);
      expect(x509.subjectAltName).toContain("DNS:muzzle-server");
      expect(x509.subjectAltName).toContain("IP Address:127.0.0.1");
      expect(x509.publicKey.asymmetricKeyType).toBe(algorithm);
      expect(x509.issuer).toBe(x509.subject); // self-signed
      expect(x509.verify(x509.publicKey)).toBe(true);
      const days = (Date.parse(x509.validTo) - Date.parse(x509.validFrom)) / 86_400_000;
      expect(days).toBeGreaterThan(29);
      expect(new Uint8Array(x509.raw)).toEqual(new Uint8Array(certDer)); // PEM round-trips
      expect(keyPem).toContain("BEGIN PRIVATE KEY");
    });
  }

  test("generateSelfSignedCert fingerprint matches the DER sha256", () => {
    const cert = generateSelfSignedCert({ cn: "ex_test0001", days: 1 });
    const viaPem = certFingerprint(cert.certPem);
    expect(cert.fingerprint).toBe(viaPem);
    expect(cert.fingerprint).toMatch(/^[0-9a-f]{64}$/);
  });

  test("two calls produce distinct serials/fingerprints", () => {
    const a = generateSelfSignedCert({ cn: "ex_a", days: 1 });
    const b = generateSelfSignedCert({ cn: "ex_a", days: 1 });
    expect(a.fingerprint).not.toBe(b.fingerprint);
  });
});

describe("in-process self-signed ML-DSA-65 X.509 generation (PQC)", () => {
  test("the ML-DSA-65 private key is seed-only PKCS#8 and matches the certificate", () => {
    const { certPem, keyPem } = createSelfSignedMlDsa65Cert({ cn: "ex_pqc", days: 1 });
    const key = createPrivateKey(keyPem);
    expect(key.asymmetricKeyType).toBe("ml-dsa-65");
    // Seed-only export: small PKCS#8 wrapper (the only form BoringSSL accepts for ML-DSA in TLS).
    const pkcs8 = Buffer.from(key.export({ type: "pkcs8", format: "der" }));
    expect(pkcs8.length).toBeLessThan(128);
    expect(new X509Certificate(certPem).verify(new X509Certificate(certPem).publicKey)).toBe(true);
  });

  test("createSelfSignedCert takes the algorithm explicitly and honours both values", () => {
    for (const algorithm of ["ed25519", "ml-dsa-65"] as const) {
      const cert = createSelfSignedCert({ cn: "ex", days: 1, algorithm });
      expect(new X509Certificate(cert.certPem).publicKey.asymmetricKeyType).toBe(algorithm);
    }
  });

  test("the named wrappers pick the algorithm their name promises", () => {
    const ed = createSelfSignedEd25519Cert({ cn: "w_ed", days: 1 });
    expect(new X509Certificate(ed.certPem).publicKey.asymmetricKeyType).toBe("ed25519");
    const pqc = createSelfSignedMlDsa65Cert({ cn: "w_pqc", days: 1 });
    expect(new X509Certificate(pqc.certPem).publicKey.asymmetricKeyType).toBe("ml-dsa-65");
  });

  test("generateSelfSignedCert supports ml-dsa-65 and the fingerprint matches DER sha256", () => {
    const cert = generateSelfSignedCert({ cn: "ex_pqc0001", days: 1, algorithm: "ml-dsa-65" });
    expect(new X509Certificate(cert.certPem).publicKey.asymmetricKeyType).toBe("ml-dsa-65");
    expect(cert.fingerprint).toBe(certFingerprint(cert.certPem));
    expect(cert.fingerprint).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("RFC 5280 validity time encoding", () => {
  /** True when the DER carries a time value with this tag and an all-digit/`Z` body. */
  function hasTimeTag(der: Buffer, tag: 0x17 | 0x18): boolean {
    const len = tag === 0x17 ? 13 : 15; // YYMMDDHHMMSSZ / YYYYMMDDHHMMSSZ
    for (let i = 0; i + 1 + len < der.length; i++) {
      if (der[i] === tag && der[i + 1] === len) {
        const slice = der.subarray(i + 2, i + 2 + len);
        if (slice.every((b) => (b >= 0x30 && b <= 0x39) || b === 0x5a)) return true;
      }
    }
    return false;
  }

  test("years 1950–2049 encode as UTCTime (0x17); notAfter beyond 2049 as GeneralizedTime (0x18)", () => {
    // Default 10y validity: both times UTCTime, no GeneralizedTime.
    const short = createSelfSignedCert({ cn: "t-short", days: 3650, algorithm: "ml-dsa-65" });
    const shortYear = new Date(new X509Certificate(short.certPem).validTo).getUTCFullYear();
    expect(shortYear).toBeLessThan(2050);
    expect(hasTimeTag(short.certDer, 0x17)).toBe(true);
    expect(hasTimeTag(short.certDer, 0x18)).toBe(false);

    // ~24.6 years: notAfter lands in 2050+, where UTCTime is illegal (RFC 5280).
    const long = createSelfSignedCert({ cn: "t-long", days: 9000, algorithm: "ml-dsa-65" });
    const x509 = new X509Certificate(long.certPem);
    expect(new Date(x509.validTo).getUTCFullYear()).toBeGreaterThanOrEqual(2050);
    expect(hasTimeTag(long.certDer, 0x18)).toBe(true);
    // notBefore (now) is still UTCTime; the cert stays parseable and self-consistent.
    expect(hasTimeTag(long.certDer, 0x17)).toBe(true);
    expect(x509.verify(x509.publicKey)).toBe(true);
  });
});

describe("IP SAN encoding", () => {
  /** Context tag 7 (iPAddress) with the exact payload length: 4 for v4, 16 for v6. */
  function hasIpBytes(der: Uint8Array, length: number): boolean {
    for (let i = 0; i + 1 < der.length; i += 1) {
      if (der[i] === 0x87 && der[i + 1] === length) return true;
    }
    return false;
  }

  function certWithIp(ip: string) {
    return createSelfSignedCert({
      cn: "ip-san",
      days: 1,
      sans: [`IP:${ip}`],
      algorithm: "ml-dsa-65",
    });
  }

  test("IP SANs encode with the right width and round-trip (v4, v6 ::, full form, mapped, %zone)", () => {
    // A parser assuming four hex digits per group and no `::` produced a short
    // address for `::1`; the zone id is not part of the address and must not reach the DER.
    for (const [ip, bytes, expected] of [
      ["192.0.2.10", 4, "IP Address:192.0.2.10"],
      ["::1", 16, "IP Address:0:0:0:0:0:0:0:1"],
      ["2001:db8::1", 16, "IP Address:2001:DB8:0:0:0:0:0:1"],
      ["2001:0db8:85a3:0000:0000:8a2e:0370:7334", 16, "IP Address:2001:DB8:85A3:0:0:8A2E:370:7334"],
      ["::ffff:127.0.0.1", 16, "FFFF:7F00:1"],
      ["fe80::1%eth0", 16, "FE80:0:0:0:0:0:0:1"],
    ] as const) {
      const cert = certWithIp(ip);
      expect(hasIpBytes(new Uint8Array(cert.certDer), bytes)).toBe(true);
      expect(new X509Certificate(cert.certPem).subjectAltName).toContain(expected);
    }
  });

  test("malformed addresses are rejected instead of encoded as garbage", () => {
    const accepted: string[] = [];
    const wrongError: string[] = [];
    // Representative rejects: IPv4 range, leading zeros, IPv6 garbage, `::` standing for
    // no group (8 explicit groups + `::`), and an embedded IPv4 anywhere but last.
    for (const ip of [
      "256.1.1.1",
      "127.0.0.01",
      "127.0.0.1.2",
      "12345::1",
      "gggg::1",
      "1:2:3:4::5:6:7:8",
      "127.0.0.1::1",
      "1.2.3.4::",
      "::ffff:1.2.3.4:5",
    ]) {
      try {
        certWithIp(ip);
        accepted.push(ip);
      } catch (error) {
        if (!/Invalid IP SAN/.test((error as Error).message)) wrongError.push(`${ip}: ${error}`);
      }
    }
    expect(accepted).toEqual([]);
    expect(wrongError).toEqual([]);
  });

  test("a DNS SAN must be printable ASCII and non-empty", () => {
    for (const dns of ["DNS:", "DNS:müzzle", "DNS:a b"]) {
      expect(() =>
        createSelfSignedCert({ cn: "bad-dns", days: 1, sans: [dns], algorithm: "ml-dsa-65" }),
      ).toThrow(/Invalid IP\/DNS SAN/);
    }
  });

  test("a non-IP, non-DNS SAN is rejected", () => {
    expect(() =>
      createSelfSignedCert({
        cn: "bad-san",
        days: 1,
        sans: ["URI:https://x"],
        algorithm: "ml-dsa-65",
      }),
    ).toThrow(/Unsupported SAN/);
  });
});

describe("subjectAltName criticality (RFC 5280 §4.2.1.6)", () => {
  /** The three bytes that make an extension critical, right after the SAN OID. */
  const CRITICAL = Buffer.from([0x55, 0x1d, 0x11, 0x01, 0x01, 0xff]);
  const SAN_OID = Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x11]);

  test("SAN is not critical when the subject carries a CN, and the cert still round-trips", () => {
    const { certPem, certDer } = createSelfSignedCert({
      cn: "muzzle-server",
      days: 1,
      sans: ["DNS:muzzle-server", "IP:127.0.0.1"],
      algorithm: "ml-dsa-65",
    });
    expect(certDer.includes(CRITICAL)).toBe(false);
    // OID is followed directly by the extension value (0x04 = OCTET STRING), not by critical.
    expect(certDer[certDer.indexOf(SAN_OID) + SAN_OID.length]).toBe(0x04);

    const x509 = new X509Certificate(certPem);
    expect(x509.subjectAltName).toBe("DNS:muzzle-server, IP Address:127.0.0.1");
    expect(new Uint8Array(x509.raw)).toEqual(new Uint8Array(certDer));
  });

  test("SAN stays critical when the subject is empty", () => {
    const { certDer } = createSelfSignedCert({
      cn: "",
      days: 1,
      sans: ["DNS:muzzle-server"],
      algorithm: "ml-dsa-65",
    });
    expect(certDer.includes(CRITICAL)).toBe(true);
  });
});

describe("property-based: DER encoder invariants (fast-check)", () => {
  const certWithIp = (ip: string) =>
    createSelfSignedCert({ cn: "ip-san", days: 1, sans: [`IP:${ip}`], algorithm: "ml-dsa-65" });

  // DNS names node renders verbatim in subjectAltName (no escaping needed).
  const dnsArb = fc.stringMatching(/^[A-Za-z0-9.-]{1,20}$/);
  const octet = fc.integer({ min: 0, max: 255 });
  const ipv4Arb = fc.tuple(octet, octet, octet, octet).map((o) => o.join("."));
  const hexGroup = fc.integer({ min: 0, max: 0xffff });
  const hexText = (g: number) => g.toString(16);
  // Canonical node render of an IPv6 address: 8 groups, uppercase hex, no padding.
  const canonicalGroups = (groups: number[]) =>
    groups.map((g) => g.toString(16).toUpperCase()).join(":");
  /** Full 8-group form (lowercase, unpadded hex). */
  const ipv6FullArb = fc.array(hexGroup, { minLength: 8, maxLength: 8 }).map((groups) => ({
    text: groups.map(hexText).join(":"),
    canonical: canonicalGroups(groups),
  }));
  /** `::`-compressed form; `::` must stand for at least one zero group. */
  const ipv6CompressedArb = fc
    .tuple(
      fc.array(hexGroup, { minLength: 0, maxLength: 7 }),
      fc.array(hexGroup, { minLength: 0, maxLength: 7 }),
    )
    .filter(([head, tail]) => head.length + tail.length <= 7)
    .map(([head, tail]) => {
      const groups = [
        ...head,
        ...new Array<number>(8 - head.length - tail.length).fill(0),
        ...tail,
      ];
      return {
        text: `${head.map(hexText).join(":")}::${tail.map(hexText).join(":")}`,
        canonical: canonicalGroups(groups),
      };
    });
  /** IPv4 tail in the last position only: full `x:x:x:x:x:x:d.d.d.d` or compressed `…::d.d.d.d`. */
  const ipv6V4TailArb = fc
    .tuple(
      fc.array(hexGroup, { minLength: 0, maxLength: 6 }),
      fc.tuple(octet, octet, octet, octet),
      fc.boolean(),
    )
    .filter(([head, _v4, compressed]) => (compressed ? head.length <= 5 : head.length === 6))
    .map(([head, v4, compressed]) => {
      const v4Groups = [((v4[0] ?? 0) << 8) | (v4[1] ?? 0), ((v4[2] ?? 0) << 8) | (v4[3] ?? 0)];
      const dotted = v4.join(".");
      if (compressed) {
        const groups = [...head, ...new Array<number>(8 - head.length - 2).fill(0), ...v4Groups];
        return {
          text: `${head.map(hexText).join(":")}::${dotted}`,
          canonical: canonicalGroups(groups),
        };
      }
      const groups = [...head, ...v4Groups];
      return { text: [...head.map(hexText), dotted].join(":"), canonical: canonicalGroups(groups) };
    });
  const zoneArb = fc.stringMatching(/^[0-9A-Za-z]{1,10}$/);
  const ipv6Arb = fc.oneof(ipv6FullArb, ipv6CompressedArb, ipv6V4TailArb).chain((addr) =>
    fc.tuple(fc.boolean(), zoneArb).map(([withZone, zone]) => ({
      ...addr,
      text: withZone ? `${addr.text}%${zone}` : addr.text,
    })),
  );
  const sanArb = fc.oneof(
    dnsArb.map((d) => ({ san: `DNS:${d}`, rendered: `DNS:${d}` })),
    ipv4Arb.map((ip) => ({ san: `IP:${ip}`, rendered: `IP Address:${ip}` })),
    ipv6Arb.map((addr) => ({ san: `IP:${addr.text}`, rendered: `IP Address:${addr.canonical}` })),
  );

  test("property: structurally valid SANs round-trip exactly (canonical IP render, verbatim DNS)", () => {
    fc.assert(
      fc.property(
        fc.array(sanArb, { minLength: 1, maxLength: 5 }),
        fc.integer({ min: 1, max: 3650 }),
        (sans, days) => {
          const { certPem, certDer } = createSelfSignedCert({
            cn: "pbt",
            days,
            sans: sans.map((s) => s.san),
            algorithm: "ed25519",
          });
          const x509 = new X509Certificate(certPem);
          expect(x509.verify(x509.publicKey)).toBe(true);
          expect(new Uint8Array(x509.raw)).toEqual(new Uint8Array(certDer));
          // Exact match of the whole SAN list, in order: node renders IPs
          // canonically (v6: uppercase hex, unpadded groups; v4: dotted)
          // and DNS names from this generator verbatim.
          expect(x509.subjectAltName).toBe(sans.map((s) => s.rendered).join(", "));
        },
      ),
      { numRuns: 60 },
    );
  });

  /**
   * Independent validity oracle + canonical form, based on node:net rather
   * than on the encoder under test: no colon → IPv4 (dotted render is the
   * input itself); otherwise strip `%zone`, require isIPv6, expand to groups.
   */
  function canonicalIp(text: string): string | null {
    if (!text.includes(":")) return isIPv4(text) ? text : null;
    const addr = text.split("%")[0] ?? text;
    if (!isIPv6(addr)) return null;
    const expand = (pieces: string[]): number[] => {
      const groups: number[] = [];
      for (const piece of pieces) {
        if (piece.includes(".")) {
          const [a, b, c, d] = piece.split(".").map(Number);
          groups.push(((a ?? 0) << 8) | (b ?? 0), ((c ?? 0) << 8) | (d ?? 0));
        } else {
          groups.push(Number.parseInt(piece, 16));
        }
      }
      return groups;
    };
    const halves = addr.split("::");
    const head = expand(halves[0] ? halves[0].split(":") : []);
    const tail = halves.length === 2 ? expand(halves[1] ? halves[1].split(":") : []) : [];
    const groups =
      halves.length === 2
        ? [...head, ...new Array<number>(8 - head.length - tail.length).fill(0), ...tail]
        : head;
    return canonicalGroups(groups);
  }

  test("property: arbitrary IP strings either throw Invalid IP SAN or encode exactly the canonical address", () => {
    const hexish = fc.stringMatching(/^[0-9a-fA-F]{1,4}$/);
    const v4piece = fc.tuple(octet, octet, octet, octet).map((o) => o.join("."));
    // IPv4-looking pieces in NON-last positions: an encoder wrongly accepting
    // an embedded IPv4 anywhere but last must fail HERE, not only in the
    // table test above. (A valid `1::1.2.3.4` is covered by ipv6V4TailArb.)
    const v4MisplacedArb = fc.oneof(
      v4piece.map((v4) => `${v4}::1`),
      fc.tuple(hexish, v4piece, hexish).map(([h, v4, t]) => `${h}:${v4}:${t}`),
      fc.tuple(v4piece, hexish).map(([v4, h]) => `${v4}:${h}:1`),
    );
    const ipWildArb = fc.oneof(fc.stringMatching(/^[0-9a-fA-F:.%]{0,45}$/), v4MisplacedArb);
    fc.assert(
      fc.property(ipWildArb, (ip) => {
        const canonical = canonicalIp(ip);
        if (canonical === null) {
          expect(() => certWithIp(ip)).toThrow(/Invalid IP SAN/);
        } else {
          const cert = certWithIp(ip);
          expect(new X509Certificate(cert.certPem).subjectAltName).toBe(`IP Address:${canonical}`);
        }
      }),
      { numRuns: 300 },
    );
  });

  test("property: cert validity spans the requested days for both time encodings", () => {
    fc.assert(
      fc.property(fc.integer({ min: 1, max: 20_000 }), (days) => {
        const { certPem } = createSelfSignedCert({ cn: "pbt", days, algorithm: "ed25519" });
        const x509 = new X509Certificate(certPem);
        const spanDays = (Date.parse(x509.validTo) - Date.parse(x509.validFrom)) / 86_400_000;
        expect(Math.abs(spanDays - days)).toBeLessThan(1);
      }),
      { numRuns: 40 },
    );
  });
});

describe("fingerprint / SPKI pin helpers (shared by server and client)", () => {
  test("normalizeFingerprint strips colons and lowercases", () => {
    expect(normalizeFingerprint("AA:BB:cc")).toBe("aabbcc");
  });

  test("fingerprintOfPem matches fingerprintOfDer of the same certificate", () => {
    const { certPem, certDer } = createSelfSignedCert({ cn: "fp", days: 1, algorithm: "ed25519" });
    expect(fingerprintOfPem(certPem)).toBe(fingerprintOfDer(certDer));
    expect(fingerprintOfPem(certPem)).toMatch(/^[0-9a-f]{64}$/);
  });

  test("keyPem reissues with the SAME key: SPKI pin unchanged, fingerprint and validity change", () => {
    const a = createSelfSignedCert({
      cn: "reissue",
      days: 10,
      sans: ["DNS:a"],
      algorithm: "ml-dsa-65",
    });
    const b = createSelfSignedCert({
      cn: "reissue",
      days: 30,
      sans: ["DNS:b", "IP:::1"],
      algorithm: "ml-dsa-65",
      keyPem: a.keyPem,
    });
    // Same SPKI (same key) — the whole point of same-key reissue; the
    // certificate itself is new, so the fingerprint differs.
    expect(spkiPinOfPem(b.certPem)).toBe(spkiPinOfPem(a.certPem));
    expect(fingerprintOfPem(b.certPem)).not.toBe(fingerprintOfPem(a.certPem));
    // The exported key is byte-identical, and the new cert verifies with it.
    const keyA = createPrivateKey(a.keyPem).export({ type: "pkcs8", format: "der" });
    const keyB = createPrivateKey(b.keyPem).export({ type: "pkcs8", format: "der" });
    expect(Buffer.from(keyB).equals(Buffer.from(keyA))).toBe(true);
    const x509b = new X509Certificate(b.certPem);
    expect(x509b.verify(x509b.publicKey)).toBe(true);
    expect(x509b.subjectAltName).toBe("DNS:b, IP Address:0:0:0:0:0:0:0:1");
  });

  test("keyPem of the wrong algorithm is refused, not emitted as an unverifiable cert", () => {
    const edKey = createSelfSignedEd25519Cert({ cn: "ed", days: 1 }).keyPem;
    // An ed25519 key with algorithm "ml-dsa-65" would sign under the wrong OID:
    // the certificate parses, but verify() is false. Fail at generation instead.
    expect(() =>
      createSelfSignedCert({ cn: "mismatch", days: 1, algorithm: "ml-dsa-65", keyPem: edKey }),
    ).toThrow(/keyPem is a "ed25519" key but algorithm is "ml-dsa-65"/);
    const mlDsaKey = createSelfSignedMlDsa65Cert({ cn: "pqc", days: 1 }).keyPem;
    expect(() =>
      createSelfSignedCert({ cn: "mismatch", days: 1, algorithm: "ed25519", keyPem: mlDsaKey }),
    ).toThrow(/keyPem is a "ml-dsa-65" key but algorithm is "ed25519"/);
  });

  test("an empty keyPem is an error, not a silent new key (the SPKI pin would move)", () => {
    expect(() =>
      createSelfSignedCert({ cn: "empty", days: 1, algorithm: "ed25519", keyPem: "" }),
    ).toThrow(/keyPem is not a parseable private key/);
    expect(() =>
      createSelfSignedCert({ cn: "junk", days: 1, algorithm: "ed25519", keyPem: "not a pem" }),
    ).toThrow(/keyPem is not a parseable private key/);
  });

  test("SPKI pin is stable per certificate and differs across certificates", () => {
    const a = createSelfSignedCert({ cn: "spki-a", days: 1, algorithm: "ed25519" });
    const a2 = createSelfSignedCert({ cn: "spki-a", days: 1, algorithm: "ed25519" });
    const b = createSelfSignedMlDsa65Cert({ cn: "spki-b", days: 1 });
    expect(spkiPinOfPem(a.certPem)).toBe(spkiPinOfPem(a.certPem));
    expect(spkiPinOfPem(a.certPem)).not.toBe(spkiPinOfPem(a2.certPem));
    expect(spkiPinOfPem(a.certPem)).not.toBe(spkiPinOfPem(b.certPem));
    expect(spkiPinOfPem(a.certPem)).toMatch(/^sha256\/[A-Za-z0-9+/]+=*$/);
  });
});
