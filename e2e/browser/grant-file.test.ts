/**
 * Contract test for the e2e exclave agent's grant-file parser
 * (e2e/browser/grant-file.ts, SSOT F04/F27).
 *
 * The agent parses every grant file with the SHARED production grant DTO
 * (@muzzle/protocol/egress-dto EgressGrantDto) — the same class the
 * production TcpApi validates the internal browser.open grant with. This
 * test pins the e2e side of the equivalence: parseGrantFile must
 * accept/reject exactly the shapes EgressGrantDto accepts/rejects. The
 * production side of the same equivalence (TcpApi's nested grant
 * validation vs EgressGrantDto) is pinned in
 * clients/basic/src/api/tcp.test.ts ("nested grant accept/reject parity").
 * Together the two tests prove production TcpApi and the e2e agent accept
 * and reject the same grant shapes.
 */
import { describe, expect, test } from "bun:test";
import { EgressGrantDto } from "@muzzle/protocol/egress-dto";
import { parseGrantFile } from "./grant-file";

const VALID_GRANT = {
  sessionId: "bs_e2e-1",
  exclaveId: "ex_e2e",
  token: "a".repeat(64),
  grantExpiresAt: 1_800_000_000_000,
  hubBootId: "123e4567-e89b-42d3-a456-426614174000",
  ingressHost: "127.0.0.1",
  ingressPort: 19444,
  ingressSpkiPins: ["sha256/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG="],
  allowedPorts: [443],
};

describe("e2e grant-file parser (shared production grant DTO, F04/F27)", () => {
  test("accepts a valid grant file (the shape the host-side driver writes)", () => {
    const grant = parseGrantFile(VALID_GRANT);
    expect(grant).not.toBeNull();
    expect(grant?.sessionId).toBe(VALID_GRANT.sessionId);
    expect(grant?.allowedPorts).toEqual([443]);
  });

  test("accepts DNS, IPv4 and bare-IPv6 ingress hosts", () => {
    for (const ingressHost of [
      "navigator.example",
      "127.0.0.1",
      "2001:4860:4860::8888",
      "::1",
      "::ffff:8.8.8.8",
    ]) {
      expect(parseGrantFile({ ...VALID_GRANT, ingressHost })).not.toBeNull();
    }
  });

  test("accept/reject parity with the shared EgressGrantDto on a shape battery", () => {
    const shapes: unknown[] = [
      VALID_GRANT,
      { ...VALID_GRANT, ingressHost: "navigator.example" },
      { ...VALID_GRANT, ingressHost: "2001:4860:4860::8888" },
      { ...VALID_GRANT, token: "short" },
      { ...VALID_GRANT, token: "A".repeat(64) },
      { ...VALID_GRANT, sessionId: "has space" },
      { ...VALID_GRANT, exclaveId: "" },
      { ...VALID_GRANT, hubBootId: "not-a-uuid" },
      { ...VALID_GRANT, grantExpiresAt: -1 },
      { ...VALID_GRANT, ingressPort: 0 },
      { ...VALID_GRANT, ingressPort: 65_536 },
      { ...VALID_GRANT, ingressPort: "19444" },
      { ...VALID_GRANT, ingressSpkiPins: [] },
      { ...VALID_GRANT, ingressSpkiPins: ["not-a-pin"] },
      { ...VALID_GRANT, ingressSpkiPins: "sha256/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG=" },
      { ...VALID_GRANT, allowedPorts: [] },
      { ...VALID_GRANT, allowedPorts: [80] },
      { ...VALID_GRANT, allowedPorts: [443, 80] },
      { ...VALID_GRANT, allowedPorts: ["443"] },
      { ...VALID_GRANT, ingressHost: "" },
      { ...VALID_GRANT, ingressHost: "a..b" },
      { ...VALID_GRANT, ingressHost: "exa mple.com" },
      { ...VALID_GRANT, ingressHost: "evil\r\nhost" },
      { ...VALID_GRANT, ingressHost: "[::1]" },
      { ...VALID_GRANT, ingressHost: "2001:4860:::8888" },
      { ...VALID_GRANT, ingressHost: "fe80::1%eth0" },
      { ...VALID_GRANT, ingressHost: "host:19444" },
      { ...VALID_GRANT, futureField: 1 },
      "not-an-object",
      null,
      42,
      [],
    ];
    for (const shape of shapes) {
      const shared = EgressGrantDto.validate(shape);
      expect(parseGrantFile(shape) !== null).toBe(shared.ok);
    }
  });

  test("rejects unknown keys (STRICT — same fail-closed rule as production)", () => {
    expect(parseGrantFile({ ...VALID_GRANT, futureField: 1 })).toBeNull();
  });

  test("rejects malformed JSON-shaped grants (non-object, wrong types)", () => {
    for (const bad of [null, "grant", 42, [], { ...VALID_GRANT, ingressPort: "19444" }]) {
      expect(parseGrantFile(bad)).toBeNull();
    }
  });
});
