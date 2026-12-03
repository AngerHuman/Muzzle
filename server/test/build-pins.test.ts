import { describe, expect, test } from "bun:test";
import { createSelfSignedEd25519Cert } from "@muzzle/protocol/x509";
import {
  checkForwardedServerCerts,
  parseEmbeddedServerCerts,
  readEmbeddedServerCerts,
} from "../src/features/exclaves/build";
import { captureWarnings } from "./helpers";

/** `MUZZLE_EMBED_SERVER_CERTS` multi-pin list: malformed values now name the problem instead of vanishing. */

// Real certificates: the list is validated by parsing each entry, not by substring.
const PEM_A = createSelfSignedEd25519Cert({ cn: "pin-a", days: 1 }).certPem;
const PEM_B = createSelfSignedEd25519Cert({ cn: "pin-b", days: 1 }).certPem.replace(/\n$/, "");
/** Well-formed PEM armor, body is not DER — passes the substring check, fails the parser. */
const PEM_BROKEN = "-----BEGIN CERTIFICATE-----\nQUJDRAo=\n-----END CERTIFICATE-----";

describe("parseEmbeddedServerCerts", () => {
  test("an absent value is not a problem: single pin is the documented default", () => {
    expect(parseEmbeddedServerCerts(undefined)).toEqual({});
    expect(parseEmbeddedServerCerts("   ")).toEqual({});
  });

  test("a valid list is returned verbatim, trailing newline or not", () => {
    const raw = JSON.stringify([PEM_A, PEM_B]);
    expect(parseEmbeddedServerCerts(raw)).toEqual({ certs: [PEM_A, PEM_B] });
  });

  test("malformed input says what is wrong instead of vanishing", () => {
    expect(parseEmbeddedServerCerts("{not json").problem).toContain("is not valid JSON");
    expect(parseEmbeddedServerCerts('{"a":1}').problem).toContain("is not a JSON array");
    expect(parseEmbeddedServerCerts("[]").problem).toContain("is an empty array");
    expect(parseEmbeddedServerCerts(`[${JSON.stringify(PEM_A)},"garbage"]`).problem).toContain(
      "entry 2 is not a PEM",
    );
    expect(parseEmbeddedServerCerts("[123]").problem).toContain("entry 1 is not a PEM");
  });

  test("a pin that only looks like PEM is rejected by the parser, naming the entry", () => {
    // Stored as-is, this entry would throw ASN.1 DECODE_ERROR only when the session starts.
    const problem = parseEmbeddedServerCerts(JSON.stringify([PEM_A, PEM_BROKEN])).problem;
    expect(problem).toContain("entry 2 is not a parseable X.509 certificate");
    expect(problem).not.toContain("entry 1");
  });
});

describe("readEmbeddedServerCerts / checkForwardedServerCerts warnings", () => {
  test("a malformed forwarded list warns once, naming the exclave and the consequence", async () => {
    const { warnings } = await captureWarnings(() =>
      checkForwardedServerCerts({ MUZZLE_EMBED_SERVER_CERTS: "[]; broken" }, "hermes-anime"),
    );
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("hermes-anime");
    expect(warnings[0]).toContain("is not valid JSON");
    expect(warnings[0]).toContain("4402");
  });

  test("a well-formed list is silent and forwarded", async () => {
    const { result, warnings } = await captureWarnings(() =>
      readEmbeddedServerCerts(
        { MUZZLE_EMBED_SERVER_CERTS: JSON.stringify([PEM_A, PEM_B]) },
        "ex_1",
      ),
    );
    expect(warnings).toEqual([]);
    expect(result).toEqual([PEM_A, PEM_B]);
  });

  test("an unset variable is silent", async () => {
    const { result, warnings } = await captureWarnings(() => readEmbeddedServerCerts({}, "ex_1"));
    expect(result).toBeUndefined();
    expect(warnings).toEqual([]);
  });
});
