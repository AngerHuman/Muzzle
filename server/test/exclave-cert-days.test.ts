import { describe, expect, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { DEFAULT_CERT_DAYS } from "../src/core/tls";
import { useTestServer } from "./helpers";

/** `MUZZLE_TLS_CERT_DAYS` reaches both the server cert and exclave client certs. */

const DAY_MS = 86_400_000;

function validityDays(certPem: string): number {
  const cert = new X509Certificate(certPem);
  // notBefore is backdated a minute for clock skew; compare whole days.
  return Math.round((Date.parse(cert.validTo) - Date.parse(cert.validFrom)) / DAY_MS);
}

describe("MUZZLE_TLS_CERT_DAYS", () => {
  for (const [label, tlsCertDays, expected] of [
    ["shortened validity", 7, 7],
    ["unset keeps the 10-year default", undefined, Math.round(DEFAULT_CERT_DAYS)],
  ] as const) {
    const ctx = useTestServer(tlsCertDays === undefined ? {} : { tlsCertDays });

    test(`the knob reaches client and server certificates (${label})`, async () => {
      const built = await ctx.buildMockExclave();

      expect(validityDays(built.credentials.clientCert)).toBe(expected);
      expect(validityDays(ctx.serverCert)).toBe(expected);
    });
  }
});
