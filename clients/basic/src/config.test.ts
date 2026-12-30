import { afterEach, describe, expect, test } from "bun:test";
import { createSelfSignedEd25519Cert } from "@muzzle/protocol/x509";
import {
  getConfig,
  inspectServerCertsEnv,
  normalizeExecdVersionAllowed,
  trafficTagCapabilityFromEnv,
} from "./config";

const ENV_KEYS = [
  "BASE_URL",
  "EXCLAVE_TCP_PORT",
  "CLIENT_CERT",
  "CLIENT_KEY",
  "SERVER_CERT",
  "MUZZLE_EMBED_BASE_URL",
  "MUZZLE_EMBED_EXCLAVE_TCP_PORT",
  "MUZZLE_EMBED_CLIENT_CERT",
  "MUZZLE_EMBED_CLIENT_KEY",
  "MUZZLE_EMBED_SERVER_CERT",
  "MUZZLE_EMBED_SERVER_CERTS",
  "SERVER_CERTS",
  "EXCLAVE_ID",
  "MUZZLE_EMBED_EXCLAVE_ID",
  "MUZZLE_EXECD_SOCKET",
  "MUZZLE_EXECD_VERSION_ALLOWED",
  "MUZZLE_EMBED_EXECD_VERSION_ALLOWED",
  "MUZZLE_EMBED_VERSION",
  "MUZZLE_VERSION",
  "MUZZLE_TRAFFIC_TAG",
  "MUZZLE_EMBED_ENROLL_TOKEN",
  "MUZZLE_ENROLL_TOKEN",
  "ENROLL_TOKEN",
  "MUZZLE_EMBED_ENROLL_ALLOW_HTTP",
  "MUZZLE_ENROLL_ALLOW_HTTP",
] as const;

const saved = new Map<string, string | undefined>(ENV_KEYS.map((key) => [key, process.env[key]]));

afterEach(() => {
  for (const key of ENV_KEYS) {
    const previous = saved.get(key);
    if (previous === undefined) delete process.env[key];
    else process.env[key] = previous;
  }
});

// Real pins: the list is validated by parsing each entry, not by the PEM substring.
const PIN_A = createSelfSignedEd25519Cert({ cn: "pin-a", days: 1 }).certPem;
const PIN_B = createSelfSignedEd25519Cert({ cn: "pin-b", days: 1 }).certPem;

const CREDS = {
  clientCert: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
  clientKey: "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n",
  serverCert: PIN_A,
};

describe("getConfig", () => {
  test("returns the explicit mTLS config", () => {
    delete process.env.MUZZLE_EXECD_SOCKET;
    expect(
      getConfig({ baseUrl: "http://explicit:8081", tcpPort: 9443, exclaveId: "ex_test", ...CREDS }),
    ).toEqual({
      baseUrl: "http://explicit:8081",
      exclaveId: "ex_test",
      tcpPort: 9443,
      ...CREDS,
      serverCerts: [CREDS.serverCert],
      execdSocketPath: "/run/muzzle/exec.sock",
      execdVersionAllowed: "*",
      version: "unknown",
      enrollAllowHttp: false,
    });
  });

  test("prefers embedded MUZZLE_EMBED_* credentials when configured", () => {
    delete process.env.MUZZLE_EXECD_SOCKET;
    process.env.MUZZLE_EMBED_BASE_URL = "http://gateway.example.com:8081";
    process.env.MUZZLE_EMBED_EXCLAVE_TCP_PORT = "8443";
    process.env.MUZZLE_EMBED_CLIENT_CERT = CREDS.clientCert;
    process.env.MUZZLE_EMBED_CLIENT_KEY = CREDS.clientKey;
    process.env.MUZZLE_EMBED_SERVER_CERT = CREDS.serverCert;

    expect(getConfig()).toEqual({
      baseUrl: "http://gateway.example.com:8081",
      exclaveId: "",
      tcpPort: 8443,
      ...CREDS,
      serverCerts: [CREDS.serverCert],
      execdSocketPath: "/run/muzzle/exec.sock",
      execdVersionAllowed: "*",
      version: "unknown",
      enrollAllowHttp: false,
    });
  });

  test("falls back to plain env names and the default TCP port", () => {
    delete process.env.MUZZLE_EXECD_SOCKET;
    process.env.BASE_URL = "http://env.example";
    process.env.CLIENT_CERT = CREDS.clientCert;
    process.env.CLIENT_KEY = CREDS.clientKey;
    process.env.SERVER_CERT = CREDS.serverCert;

    expect(getConfig()).toEqual({
      baseUrl: "http://env.example",
      exclaveId: "",
      tcpPort: 8443,
      ...CREDS,
      serverCerts: [CREDS.serverCert],
      execdSocketPath: "/run/muzzle/exec.sock",
      execdVersionAllowed: "*",
      version: "unknown",
      enrollAllowHttp: false,
    });
  });

  test("rejects exactly one legacy mTLS credential (both or neither since 0.10.10)", () => {
    process.env.BASE_URL = "http://env.example";
    process.env.SERVER_CERT = CREDS.serverCert;
    process.env.CLIENT_CERT = CREDS.clientCert;

    expect(() => getConfig()).toThrow(
      "Incomplete legacy mTLS credentials: CLIENT_CERT and CLIENT_KEY must be set together",
    );

    delete process.env.CLIENT_CERT;
    process.env.CLIENT_KEY = CREDS.clientKey;
    expect(() => getConfig()).toThrow(
      "Incomplete legacy mTLS credentials: CLIENT_CERT and CLIENT_KEY must be set together",
    );
  });

  test("accepts both legacy credentials absent (enrollment-era binary)", () => {
    process.env.BASE_URL = "http://env.example";
    process.env.SERVER_CERT = CREDS.serverCert;
    delete process.env.CLIENT_CERT;
    delete process.env.CLIENT_KEY;
    delete process.env.MUZZLE_EMBED_CLIENT_CERT;
    delete process.env.MUZZLE_EMBED_CLIENT_KEY;

    const config = getConfig();
    expect(config.clientCert).toBeUndefined();
    expect(config.clientKey).toBeUndefined();
  });

  test("a blank legacy credential reads as absent, not as half a pair", () => {
    process.env.BASE_URL = "http://env.example";
    process.env.SERVER_CERT = CREDS.serverCert;
    process.env.CLIENT_CERT = "";
    process.env.CLIENT_KEY = "";

    const config = getConfig();
    expect(config.clientCert).toBeUndefined();
    expect(config.clientKey).toBeUndefined();
  });

  test("rejects a missing BASE_URL", () => {
    delete process.env.BASE_URL;
    delete process.env.MUZZLE_EMBED_BASE_URL;
    process.env.CLIENT_CERT = CREDS.clientCert;
    process.env.CLIENT_KEY = CREDS.clientKey;
    process.env.SERVER_CERT = CREDS.serverCert;

    expect(() => getConfig()).toThrow("BASE_URL is required");
  });

  test("reads the multi-pin list from MUZZLE_EMBED_SERVER_CERTS (JSON array)", () => {
    const next = PIN_B;
    process.env.BASE_URL = "http://env.example";
    process.env.CLIENT_CERT = CREDS.clientCert;
    process.env.CLIENT_KEY = CREDS.clientKey;
    process.env.MUZZLE_EMBED_SERVER_CERTS = JSON.stringify([CREDS.serverCert, next]);

    const config = getConfig();
    expect(config.serverCert).toBe(CREDS.serverCert);
    expect(config.serverCerts).toEqual([CREDS.serverCert, next]);
  });

  test("a single MUZZLE_EMBED_SERVER_CERT stays a one-element pin list (backward compatible)", () => {
    process.env.BASE_URL = "http://env.example";
    process.env.CLIENT_CERT = CREDS.clientCert;
    process.env.CLIENT_KEY = CREDS.clientKey;
    process.env.MUZZLE_EMBED_SERVER_CERT = CREDS.serverCert;

    expect(getConfig().serverCerts).toEqual([CREDS.serverCert]);
  });

  test("the single pin is trusted alongside the list when both are set", () => {
    const next = PIN_B;
    process.env.BASE_URL = "http://env.example";
    process.env.CLIENT_CERT = CREDS.clientCert;
    process.env.CLIENT_KEY = CREDS.clientKey;
    process.env.MUZZLE_EMBED_SERVER_CERT = CREDS.serverCert;
    process.env.MUZZLE_EMBED_SERVER_CERTS = JSON.stringify([next]);

    const config = getConfig();
    expect(config.serverCert).toBe(CREDS.serverCert);
    expect(config.serverCerts).toEqual([CREDS.serverCert, next]);
  });

  test("a malformed MUZZLE_EMBED_SERVER_CERTS falls back to the single pin", () => {
    process.env.BASE_URL = "http://env.example";
    process.env.CLIENT_CERT = CREDS.clientCert;
    process.env.CLIENT_KEY = CREDS.clientKey;
    process.env.MUZZLE_EMBED_SERVER_CERT = CREDS.serverCert;
    process.env.MUZZLE_EMBED_SERVER_CERTS = "not-json";

    expect(getConfig().serverCerts).toEqual([CREDS.serverCert]);
  });

  test("a malformed pin list is reported, not swallowed", () => {
    const original = console.warn;
    const warnings: string[] = [];
    console.warn = (message?: unknown) => warnings.push(String(message));
    try {
      process.env.BASE_URL = "http://env.example";
      process.env.CLIENT_CERT = CREDS.clientCert;
      process.env.CLIENT_KEY = CREDS.clientKey;
      process.env.MUZZLE_EMBED_SERVER_CERT = CREDS.serverCert;
      process.env.MUZZLE_EMBED_SERVER_CERTS = "[]";

      expect(getConfig().serverCerts).toEqual([CREDS.serverCert]);
    } finally {
      console.warn = original;
    }

    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("is an empty array");
    expect(warnings[0]).toContain("4402");
  });

  test("a well-formed pin list is silent", () => {
    const original = console.warn;
    const warnings: string[] = [];
    console.warn = (message?: unknown) => warnings.push(String(message));
    try {
      process.env.BASE_URL = "http://env.example";
      process.env.CLIENT_CERT = CREDS.clientCert;
      process.env.CLIENT_KEY = CREDS.clientKey;
      process.env.MUZZLE_EMBED_SERVER_CERT = CREDS.serverCert;
      process.env.MUZZLE_EMBED_SERVER_CERTS = JSON.stringify([CREDS.serverCert]);
      getConfig();
    } finally {
      console.warn = original;
    }

    expect(warnings).toEqual([]);
  });
});

describe("getConfig enrollToken", () => {
  function withBaseEnv() {
    process.env.BASE_URL = "http://env.example";
    process.env.SERVER_CERT = CREDS.serverCert;
    delete process.env.CLIENT_CERT;
    delete process.env.CLIENT_KEY;
    delete process.env.MUZZLE_EMBED_CLIENT_CERT;
    delete process.env.MUZZLE_EMBED_CLIENT_KEY;
    delete process.env.MUZZLE_EMBED_ENROLL_TOKEN;
    delete process.env.MUZZLE_ENROLL_TOKEN;
    delete process.env.ENROLL_TOKEN;
  }

  test("is absent when nothing is set", () => {
    withBaseEnv();
    expect(getConfig().enrollToken).toBeUndefined();
  });

  test("precedence: input > MUZZLE_EMBED_ENROLL_TOKEN > MUZZLE_ENROLL_TOKEN > ENROLL_TOKEN", () => {
    withBaseEnv();
    process.env.ENROLL_TOKEN = "plain";
    expect(getConfig().enrollToken).toBe("plain");
    process.env.MUZZLE_ENROLL_TOKEN = "muzzle";
    expect(getConfig().enrollToken).toBe("muzzle");
    process.env.MUZZLE_EMBED_ENROLL_TOKEN = "embedded";
    expect(getConfig().enrollToken).toBe("embedded");
    expect(getConfig({ enrollToken: "explicit" }).enrollToken).toBe("explicit");
  });

  test("a blank token reads as absent", () => {
    withBaseEnv();
    process.env.MUZZLE_EMBED_ENROLL_TOKEN = "";
    expect(getConfig().enrollToken).toBeUndefined();
  });
});

describe("getConfig enrollAllowHttp (0.10.11 HTTP-enrollment opt-in)", () => {
  function withBaseEnv() {
    process.env.BASE_URL = "http://env.example";
    process.env.SERVER_CERT = CREDS.serverCert;
    delete process.env.CLIENT_CERT;
    delete process.env.CLIENT_KEY;
    delete process.env.MUZZLE_EMBED_CLIENT_CERT;
    delete process.env.MUZZLE_EMBED_CLIENT_KEY;
  }

  test("defaults to false (fail-closed)", () => {
    withBaseEnv();
    expect(getConfig().enrollAllowHttp).toBe(false);
  });

  test("the embedded build flag or the runtime env enables it; an explicit input wins", () => {
    withBaseEnv();
    process.env.MUZZLE_ENROLL_ALLOW_HTTP = "1";
    expect(getConfig().enrollAllowHttp).toBe(true);
    process.env.MUZZLE_EMBED_ENROLL_ALLOW_HTTP = "true";
    expect(getConfig().enrollAllowHttp).toBe(true);
    expect(getConfig({ enrollAllowHttp: false }).enrollAllowHttp).toBe(false);
    expect(getConfig({ enrollAllowHttp: true }).enrollAllowHttp).toBe(true);
  });

  test("strict parse: explicit falsy reads as false, junk warns and fails closed", () => {
    withBaseEnv();
    process.env.MUZZLE_EMBED_ENROLL_ALLOW_HTTP = "0";
    expect(getConfig().enrollAllowHttp).toBe(false);
    process.env.MUZZLE_EMBED_ENROLL_ALLOW_HTTP = "no";
    expect(getConfig().enrollAllowHttp).toBe(false);

    const warnings: string[] = [];
    const originalWarn = console.warn;
    console.warn = (message?: unknown) => warnings.push(String(message));
    try {
      process.env.MUZZLE_EMBED_ENROLL_ALLOW_HTTP = "yep";
      expect(getConfig().enrollAllowHttp).toBe(false);
    } finally {
      console.warn = originalWarn;
    }
    expect(warnings.some((line) => line.includes("yep"))).toBe(true);
  });
});

describe("getConfig execdSocketPath", () => {
  function withBaseEnv() {
    process.env.BASE_URL = "http://env.example";
    process.env.CLIENT_CERT = CREDS.clientCert;
    process.env.CLIENT_KEY = CREDS.clientKey;
    process.env.SERVER_CERT = CREDS.serverCert;
  }

  test("defaults to the system socket", () => {
    delete process.env.MUZZLE_EXECD_SOCKET;
    withBaseEnv();
    expect(getConfig().execdSocketPath).toBe("/run/muzzle/exec.sock");
  });

  test("reads MUZZLE_EXECD_SOCKET from the env, trimmed", () => {
    process.env.MUZZLE_EXECD_SOCKET = "  /tmp/muzzle/custom.sock  ";
    withBaseEnv();
    expect(getConfig().execdSocketPath).toBe("/tmp/muzzle/custom.sock");
  });

  test("an explicit input wins over the env", () => {
    process.env.MUZZLE_EXECD_SOCKET = "/tmp/muzzle/custom.sock";
    withBaseEnv();
    expect(getConfig({ execdSocketPath: "/override/exec.sock" }).execdSocketPath).toBe(
      "/override/exec.sock",
    );
  });

  test("an empty env value falls back to the default", () => {
    process.env.MUZZLE_EXECD_SOCKET = "   ";
    withBaseEnv();
    expect(getConfig().execdSocketPath).toBe("/run/muzzle/exec.sock");
  });
});

describe("getConfig version", () => {
  function withBaseEnv() {
    process.env.BASE_URL = "http://env.example";
    process.env.CLIENT_CERT = CREDS.clientCert;
    process.env.CLIENT_KEY = CREDS.clientKey;
    process.env.SERVER_CERT = CREDS.serverCert;
    delete process.env.MUZZLE_EMBED_VERSION;
    delete process.env.MUZZLE_VERSION;
  }

  test("reads the build-embedded MUZZLE_EMBED_VERSION", () => {
    withBaseEnv();
    process.env.MUZZLE_EMBED_VERSION = " 0.2.0 ";
    expect(getConfig().version).toBe("0.2.0");
  });

  test("falls back to the plain MUZZLE_VERSION (the image env name) for local builds", () => {
    withBaseEnv();
    process.env.MUZZLE_VERSION = "0.2.0";
    expect(getConfig().version).toBe("0.2.0");
  });

  test("an explicit input wins over the env", () => {
    withBaseEnv();
    process.env.MUZZLE_EMBED_VERSION = "0.1.5";
    expect(getConfig({ version: "0.3.0" }).version).toBe("0.3.0");
  });

  test("an unset version reads as unknown, never as an empty string", () => {
    withBaseEnv();
    expect(getConfig().version).toBe("unknown");
  });

  test("a value that is not a product SemVer reads as unknown, not as given", () => {
    withBaseEnv();
    process.env.MUZZLE_EMBED_VERSION = "v0.2.0";
    expect(getConfig().version).toBe("unknown");
  });

  test("an explicit invalid input reads as unknown instead of winning", () => {
    withBaseEnv();
    process.env.MUZZLE_EMBED_VERSION = "0.1.5";
    expect(getConfig({ version: "not-a-version" }).version).toBe("unknown");
  });
});

describe("getConfig execdVersionAllowed", () => {
  test('defaults to "*" when nothing is set', () => {
    delete process.env.MUZZLE_EXECD_VERSION_ALLOWED;
    delete process.env.MUZZLE_EMBED_EXECD_VERSION_ALLOWED;
    expect(getConfig({ baseUrl: "http://x", ...CREDS }).execdVersionAllowed).toBe("*");
  });

  test("reads the embedded value, then the plain env name; explicit input wins", () => {
    process.env.MUZZLE_EXECD_VERSION_ALLOWED = "^2.1.0";
    expect(getConfig({ baseUrl: "http://x", ...CREDS }).execdVersionAllowed).toBe("^2.1.0");
    process.env.MUZZLE_EMBED_EXECD_VERSION_ALLOWED = "2.1.0";
    expect(getConfig({ baseUrl: "http://x", ...CREDS }).execdVersionAllowed).toBe("2.1.0");
    expect(
      getConfig({ baseUrl: "http://x", ...CREDS, execdVersionAllowed: "*" }).execdVersionAllowed,
    ).toBe("*");
  });

  test('an invalid value falls back to "*" instead of reaching the wire', () => {
    expect(normalizeExecdVersionAllowed("~2.1.0")).toBe("*");
    expect(normalizeExecdVersionAllowed("2.1")).toBe("*");
    expect(normalizeExecdVersionAllowed("^2.1.0")).toBe("^2.1.0");
    expect(normalizeExecdVersionAllowed("v2.1.0")).toBe("v2.1.0");
    expect(normalizeExecdVersionAllowed("  ")).toBe("*");
    expect(normalizeExecdVersionAllowed(undefined)).toBe("*");
  });
});

describe("getConfig tcpPort / exclaveId / baseUrl borders", () => {
  function withBaseEnv() {
    process.env.BASE_URL = "http://env.example";
    process.env.CLIENT_CERT = CREDS.clientCert;
    process.env.CLIENT_KEY = CREDS.clientKey;
    process.env.SERVER_CERT = CREDS.serverCert;
    delete process.env.MUZZLE_EXCLAVE_TCP_PORT;
    delete process.env.EXCLAVE_TCP_PORT;
    delete process.env.MUZZLE_EMBED_EXCLAVE_TCP_PORT;
    delete process.env.EXCLAVE_ID;
    delete process.env.MUZZLE_EMBED_EXCLAVE_ID;
  }

  test("tcpPort env borders: junk, 0, negatives, floats and blanks fall back to the default", () => {
    withBaseEnv();
    for (const raw of ["abc", "0", "-1", "1.5", "  ", "", "9".repeat(30)]) {
      process.env.EXCLAVE_TCP_PORT = raw;
      expect(getConfig().tcpPort, `EXCLAVE_TCP_PORT=${JSON.stringify(raw)}`).toBe(8443);
    }
    // Number() quirks survive the coercion: padding, hex, exponent.
    for (const [raw, expected] of [
      [" 8444 ", 8444],
      ["0x20f0", 8432],
      ["1e4", 10_000],
    ] as const) {
      process.env.EXCLAVE_TCP_PORT = raw;
      expect(getConfig().tcpPort).toBe(expected);
    }
    // An explicit input wins; invalid explicit ports fall back too.
    process.env.EXCLAVE_TCP_PORT = "9999";
    expect(getConfig({ baseUrl: "http://x", ...CREDS, tcpPort: 7000 }).tcpPort).toBe(7000);
    expect(getConfig({ baseUrl: "http://x", ...CREDS, tcpPort: 0 }).tcpPort).toBe(8443);
    expect(getConfig({ baseUrl: "http://x", ...CREDS, tcpPort: 1.5 }).tcpPort).toBe(8443);
  });

  test("tcpPort is bounded to 1..65535 (F10): above the max falls back to the default", () => {
    withBaseEnv();
    for (const raw of ["65536", "99999", "70000"]) {
      process.env.EXCLAVE_TCP_PORT = raw;
      expect(getConfig().tcpPort, `EXCLAVE_TCP_PORT=${raw}`).toBe(8443);
    }
    process.env.EXCLAVE_TCP_PORT = "65535";
    expect(getConfig().tcpPort).toBe(65535);
    // Explicit inputs are bounded too.
    expect(getConfig({ baseUrl: "http://x", ...CREDS, tcpPort: 65535 }).tcpPort).toBe(65535);
    expect(getConfig({ baseUrl: "http://x", ...CREDS, tcpPort: 65536 }).tcpPort).toBe(8443);
    expect(getConfig({ baseUrl: "http://x", ...CREDS, tcpPort: 99999 }).tcpPort).toBe(8443);
  });

  test("the embedded MUZZLE_EMBED_EXCLAVE_TCP_PORT is read before the plain env name", () => {
    withBaseEnv();
    process.env.EXCLAVE_TCP_PORT = "9001";
    process.env.MUZZLE_EMBED_EXCLAVE_TCP_PORT = "9002";
    expect(getConfig().tcpPort).toBe(9002);
  });

  test("exclaveId is trimmed; an empty-after-trim value reads as empty", () => {
    withBaseEnv();
    process.env.EXCLAVE_ID = "  ex_test  ";
    expect(getConfig().exclaveId).toBe("ex_test");
    process.env.MUZZLE_EMBED_EXCLAVE_ID = "   ";
    expect(getConfig().exclaveId).toBe("");
    expect(getConfig({ baseUrl: "http://x", ...CREDS, exclaveId: " ex_in " }).exclaveId).toBe(
      "ex_in",
    );
  });

  test("baseUrl: empty or whitespace-only embedded values are rejected, padding is kept", () => {
    withBaseEnv();
    process.env.MUZZLE_EMBED_BASE_URL = "";
    expect(() => getConfig()).toThrow("BASE_URL is required");
    process.env.MUZZLE_EMBED_BASE_URL = "   ";
    // Not empty after the old falsy check — a padded URL was (and stays) accepted verbatim.
    expect(getConfig().baseUrl).toBe("   ");
    delete process.env.MUZZLE_EMBED_BASE_URL;
    process.env.BASE_URL = "";
    expect(() => getConfig()).toThrow("BASE_URL is required");
  });

  test("mTLS presence: a missing SERVER_CERT names the server-cert error; a non-string credential is rejected", () => {
    withBaseEnv();
    delete process.env.SERVER_CERT;
    delete process.env.MUZZLE_EMBED_SERVER_CERT;
    expect(() => getConfig()).toThrow("SERVER_CERT is required");
    // A non-string credential is rejected with the pair message (not coerced).
    expect(() =>
      getConfig({ ...CREDS, baseUrl: "http://x", clientCert: 42 as unknown as string }),
    ).toThrow(
      "Incomplete legacy mTLS credentials: CLIENT_CERT and CLIENT_KEY must be set together",
    );
  });
});

describe("inspectServerCertsEnv", () => {
  test("an absent value is not a problem", () => {
    expect(inspectServerCertsEnv(undefined)).toEqual({});
    expect(inspectServerCertsEnv("  ")).toEqual({});
  });

  test("a valid list is returned as certs", () => {
    const list = [CREDS.serverCert, PIN_B];
    expect(inspectServerCertsEnv(JSON.stringify(list))).toEqual({ certs: list });
  });

  test("each failure mode names itself", () => {
    expect(inspectServerCertsEnv("{oops").problem).toContain("is not valid JSON");
    expect(inspectServerCertsEnv('{"a":[]}').problem).toContain("is not a JSON array");
    expect(inspectServerCertsEnv("[]").problem).toContain("is an empty array");

    const badEntry = inspectServerCertsEnv(JSON.stringify([CREDS.serverCert, "not a certificate"]));
    expect(badEntry.problem).toContain("entry 2 is not a PEM");
  });

  test("a PEM that is not a certificate is a problem, naming the entry", () => {
    // Otherwise it is stored as a pin and the session throws ASN.1 DECODE_ERROR on start.
    const raw = JSON.stringify([
      CREDS.serverCert,
      "-----BEGIN CERTIFICATE-----\nQUJDRAo=\n-----END CERTIFICATE-----",
    ]);
    expect(inspectServerCertsEnv(raw).problem).toContain(
      "entry 2 is not a parseable X.509 certificate",
    );
    expect(inspectServerCertsEnv(raw).certs).toBeUndefined();
  });
});

describe("trafficTagCapabilityFromEnv", () => {
  test("every whitelisted value emits its HELLO capability token", () => {
    for (const tag of ["harness", "regression", "latency", "soak", "e2e", "test"]) {
      expect(trafficTagCapabilityFromEnv({ MUZZLE_TRAFFIC_TAG: tag })).toBe(`traffic_tag:${tag}`);
    }
  });

  test("absent, blank and unknown values emit no token (never smuggled onto the wire)", () => {
    expect(trafficTagCapabilityFromEnv({})).toBeNull();
    expect(trafficTagCapabilityFromEnv({ MUZZLE_TRAFFIC_TAG: "" })).toBeNull();
    expect(trafficTagCapabilityFromEnv({ MUZZLE_TRAFFIC_TAG: "   " })).toBeNull();
    expect(trafficTagCapabilityFromEnv({ MUZZLE_TRAFFIC_TAG: "bogus" })).toBeNull();
    // Case-sensitive whitelist: "Harness" is not "harness".
    expect(trafficTagCapabilityFromEnv({ MUZZLE_TRAFFIC_TAG: "Harness" })).toBeNull();
    // A token-shaped value is not a tag value.
    expect(trafficTagCapabilityFromEnv({ MUZZLE_TRAFFIC_TAG: "traffic_tag:harness" })).toBeNull();
  });

  test("a padded whitelisted value is trimmed before the whitelist check", () => {
    expect(trafficTagCapabilityFromEnv({ MUZZLE_TRAFFIC_TAG: " soak " })).toBe("traffic_tag:soak");
  });

  test("reads the process env by default", () => {
    process.env.MUZZLE_TRAFFIC_TAG = "e2e";
    expect(trafficTagCapabilityFromEnv()).toBe("traffic_tag:e2e");
    delete process.env.MUZZLE_TRAFFIC_TAG;
    expect(trafficTagCapabilityFromEnv()).toBeNull();
  });
});
