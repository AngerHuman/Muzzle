import { afterEach, describe, expect, test } from "bun:test";
import { getConfig } from "./config";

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
] as const;

const saved = new Map<string, string | undefined>(ENV_KEYS.map((key) => [key, process.env[key]]));

afterEach(() => {
  for (const key of ENV_KEYS) {
    const previous = saved.get(key);
    if (previous === undefined) delete process.env[key];
    else process.env[key] = previous;
  }
});

const CREDS = {
  clientCert: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
  clientKey: "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n",
  serverCert: "-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----\n",
};

describe("getConfig", () => {
  test("returns the explicit mTLS config", () => {
    expect(getConfig({ baseUrl: "http://explicit:8081", tcpPort: 9443, ...CREDS })).toEqual({
      baseUrl: "http://explicit:8081",
      tcpPort: 9443,
      ...CREDS,
    });
  });

  test("prefers embedded MUZZLE_EMBED_* credentials when configured", () => {
    process.env.MUZZLE_EMBED_BASE_URL = "http://gateway.example.com:8081";
    process.env.MUZZLE_EMBED_EXCLAVE_TCP_PORT = "8443";
    process.env.MUZZLE_EMBED_CLIENT_CERT = CREDS.clientCert;
    process.env.MUZZLE_EMBED_CLIENT_KEY = CREDS.clientKey;
    process.env.MUZZLE_EMBED_SERVER_CERT = CREDS.serverCert;

    expect(getConfig()).toEqual({
      baseUrl: "http://gateway.example.com:8081",
      tcpPort: 8443,
      ...CREDS,
    });
  });

  test("falls back to plain env names and the default TCP port", () => {
    process.env.BASE_URL = "http://env.example";
    process.env.CLIENT_CERT = CREDS.clientCert;
    process.env.CLIENT_KEY = CREDS.clientKey;
    process.env.SERVER_CERT = CREDS.serverCert;

    expect(getConfig()).toEqual({
      baseUrl: "http://env.example",
      tcpPort: 8443,
      ...CREDS,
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
});
