import { afterEach, describe, expect, test } from "bun:test";
import { createSelfSignedEd25519Cert } from "@muzzle/protocol/x509";
import { getConfig, inspectServerCertsEnv, normalizeExecdVersionAllowed } from "./config";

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
    });
  });

  test("rejects partial mTLS credentials", () => {
    process.env.BASE_URL = "http://env.example";
    process.env.CLIENT_CERT = CREDS.clientCert;

    expect(() => getConfig()).toThrow("Incomplete mTLS credentials");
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
