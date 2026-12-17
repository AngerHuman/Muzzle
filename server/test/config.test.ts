import { describe, expect, test } from "bun:test";
import { loadConfig } from "../src/core/config";

describe("configuration", () => {
  test("execd distribution env: defaults, valid overrides, invalid falls back with a warning", () => {
    const defaults = loadConfig({}, {});
    expect(defaults.execdGithubRepo).toBe("AngerHuman/Muzzle");
    expect(defaults.execdGithubApiBase).toBe("https://api.github.com");

    const valid = loadConfig(
      {},
      {
        MUZZLE_EXECD_GITHUB_REPO: " Example-Org/Muzzle-2 ",
        MUZZLE_EXECD_GITHUB_API_BASE: "https://ghe.example.com/api/v3",
      },
    );
    expect(valid.execdGithubRepo).toBe("Example-Org/Muzzle-2");
    expect(valid.execdGithubApiBase).toBe("https://ghe.example.com/api/v3");

    const warnings: string[] = [];
    const originalWarn = console.warn;
    console.warn = (message?: unknown) => warnings.push(String(message));
    try {
      const invalid = loadConfig(
        {},
        { MUZZLE_EXECD_GITHUB_REPO: "not a repo", MUZZLE_EXECD_GITHUB_API_BASE: "ftp://x" },
      );
      expect(invalid.execdGithubRepo).toBe("AngerHuman/Muzzle");
      expect(invalid.execdGithubApiBase).toBe("https://api.github.com");
    } finally {
      console.warn = originalWarn;
    }
    expect(warnings.some((line) => line.includes("MUZZLE_EXECD_GITHUB_REPO"))).toBe(true);
    expect(warnings.some((line) => line.includes("MUZZLE_EXECD_GITHUB_API_BASE"))).toBe(true);

    // Overrides still win over env.
    expect(
      loadConfig({ execdGithubRepo: "a/b" }, { MUZZLE_EXECD_GITHUB_REPO: "c/d" }).execdGithubRepo,
    ).toBe("a/b");
  });

  test("cert algorithms default to ML-DSA-65 and ed25519 stays a valid explicit value", () => {
    const defaults = loadConfig({}, {});
    expect(defaults.tlsCertAlg).toBe("ml-dsa-65");
    expect(defaults.tlsCertDays).toBe(3650);
    expect(defaults.exclaveCertAlg).toBe("ml-dsa-65");
    const ed = loadConfig(
      {},
      {
        MUZZLE_TLS_CERT_ALG: "ed25519",
        MUZZLE_EXCLAVE_CERT_ALG: "ed25519",
        MUZZLE_TLS_CERT_DAYS: "30",
      },
    );
    expect(ed.tlsCertAlg).toBe("ed25519");
    expect(ed.exclaveCertAlg).toBe("ed25519");
    expect(ed.tlsCertDays).toBe(30);
  });

  test("an unknown cert algorithm env value falls back to the default with a warning", () => {
    const warnings: string[] = [];
    const originalWarn = console.warn;
    console.warn = (message?: unknown) => warnings.push(String(message));
    try {
      const config = loadConfig(
        {},
        { MUZZLE_TLS_CERT_ALG: "rsa-2048", MUZZLE_EXCLAVE_CERT_ALG: "bogus" },
      );
      expect(config.tlsCertAlg).toBe("ml-dsa-65");
      expect(config.exclaveCertAlg).toBe("ml-dsa-65");
    } finally {
      console.warn = originalWarn;
    }
    const tlsWarn = warnings.find((line) => line.includes("MUZZLE_TLS_CERT_ALG"));
    expect(tlsWarn).toBeDefined();
    expect(tlsWarn).toContain('"rsa-2048"');
    expect(tlsWarn).toContain('"ml-dsa-65"');
    const exclaveWarn = warnings.find((line) => line.includes("MUZZLE_EXCLAVE_CERT_ALG"));
    expect(exclaveWarn).toBeDefined();
    expect(exclaveWarn).toContain('"bogus"');
  });

  test("MUZZLE_EXCLAVE_CERT_ALG=ml-dsa-65 is accepted (server advertises mldsa65 sigalgs)", () => {
    expect(loadConfig({}, { MUZZLE_EXCLAVE_CERT_ALG: "ml-dsa-65" }).exclaveCertAlg).toBe(
      "ml-dsa-65",
    );
    expect(loadConfig({ exclaveCertAlg: "ml-dsa-65" }, {}).exclaveCertAlg).toBe("ml-dsa-65");
  });

  test("development without a password uses the demo password", () => {
    const config = loadConfig({}, {});
    expect(config.password).toBe("muzzle");
    expect(config.passwordSource).toBe("demo");
    expect(config.port).toBe(8081);
    expect(config.username).toBe("operator");
    expect(config.dbPath).toBe("./data/muzzle.db");
    expect(config.artifactDir).toBe("./data/artifacts");
    expect(config.staticDir).toBe("web/dist");
    expect(config.heartbeatIntervalMs).toBe(30_000);
    expect(config.sessionTimeoutMs).toBe(90_000);
    expect(config.opsLimit).toBe(20);
    expect(config.opsWindowMs).toBe(10_000);
    expect(config.opsFrameBytes).toBe(131_072);
    expect(config.corsOrigins).toEqual(["http://localhost:3000", "http://localhost:5173"]);
  });

  test("env password and alias are respected", () => {
    const primary = loadConfig(
      {},
      {
        NODE_ENV: "production",
        MUZZLE_WEB_PASSWORD: "from-env",
        MUZZLE_WEB_USERNAME: "alice",
        API_PORT: "9090",
        MUZZLE_CORS_ORIGIN: "https://one.example, https://two.example",
      },
    );
    expect(primary.password).toBe("from-env");
    expect(primary.passwordSource).toBe("env");
    expect(primary.username).toBe("alice");
    expect(primary.port).toBe(9090);
    expect(primary.corsOrigins).toEqual(["https://one.example", "https://two.example"]);

    const alias = loadConfig({}, { NODE_ENV: "production", MUZZLE_SERVER_PASSWORD: "alias" });
    expect(alias.password).toBe("alias");
    expect(alias.passwordSource).toBe("env");
  });

  test("production without a password generates one", () => {
    const config = loadConfig({}, { NODE_ENV: "production" });
    expect(config.passwordSource).toBe("generated");
    expect(config.password.length).toBeGreaterThan(20);
    expect(config.password).not.toBe("muzzle");
    expect(config.corsOrigins).toEqual([]);
  });

  test("explicit overrides win over the environment", () => {
    const config = loadConfig(
      {
        port: 0,
        exclaveTcpPort: 0,
        password: "override",
        dbPath: ":memory:",
        staticDir: "/tmp/static",
        buildMock: true,
        seedDemo: true,
      },
      { NODE_ENV: "production", API_PORT: "9999", MUZZLE_WEB_PASSWORD: "env" },
    );
    expect(config.port).toBe(0);
    expect(config.password).toBe("override");
    expect(config.dbPath).toBe(":memory:");
    expect(config.staticDir).toBe("/tmp/static");
    expect(config.buildMock).toBe(true);
    expect(config.seedDemo).toBe(true);
  });

  test("sessionStaleMs defaults to twice the heartbeat interval", () => {
    const defaults = loadConfig({}, {});
    expect(defaults.heartbeatIntervalMs).toBe(30_000);
    expect(defaults.sessionStaleMs).toBe(60_000);

    const tinyHeartbeat = loadConfig({}, { MUZZLE_SESSION_HEARTBEAT_MS: "5000" });
    expect(tinyHeartbeat.sessionStaleMs).toBe(10_000);

    const explicit = loadConfig(
      {},
      { MUZZLE_SESSION_HEARTBEAT_MS: "5000", MUZZLE_SESSION_STALE_MS: "7000" },
    );
    expect(explicit.sessionStaleMs).toBe(7000);

    const override = loadConfig({ sessionStaleMs: 123 }, { MUZZLE_SESSION_STALE_MS: "9000" });
    expect(override.sessionStaleMs).toBe(123);

    const invalid = loadConfig({}, { MUZZLE_SESSION_STALE_MS: "nope" });
    expect(invalid.sessionStaleMs).toBe(60_000);
  });

  test("sessionStaleMs never drops below heartbeat + 1", () => {
    const below = loadConfig(
      {},
      { MUZZLE_SESSION_HEARTBEAT_MS: "5000", MUZZLE_SESSION_STALE_MS: "1000" },
    );
    expect(below.sessionStaleMs).toBe(5_001);

    const equal = loadConfig(
      {},
      { MUZZLE_SESSION_HEARTBEAT_MS: "5000", MUZZLE_SESSION_STALE_MS: "5000" },
    );
    expect(equal.sessionStaleMs).toBe(5_001);
  });

  test("opsMaxConcurrent defaults to 4 and reads MUZZLE_OPS_MAX_CONCURRENT", () => {
    expect(loadConfig({}, {}).opsMaxConcurrent).toBe(4);

    const configured = loadConfig({}, { MUZZLE_OPS_MAX_CONCURRENT: "8" });
    expect(configured.opsMaxConcurrent).toBe(8);

    const fallback = loadConfig({}, { MUZZLE_OPS_MAX_CONCURRENT: "nope" });
    expect(fallback.opsMaxConcurrent).toBe(4);

    const override = loadConfig({ opsMaxConcurrent: 2 }, { MUZZLE_OPS_MAX_CONCURRENT: "8" });
    expect(override.opsMaxConcurrent).toBe(2);
  });

  test("ops knobs read the environment and fall back on invalid values", () => {
    const configured = loadConfig(
      {},
      {
        MUZZLE_OPS_LIMIT: "5",
        MUZZLE_OPS_WINDOW_MS: "2500",
        MUZZLE_OPS_FRAME_BYTES: "4096",
      },
    );
    expect(configured.opsLimit).toBe(5);
    expect(configured.opsWindowMs).toBe(2500);
    expect(configured.opsFrameBytes).toBe(4096);

    const invalid = loadConfig(
      {},
      {
        MUZZLE_OPS_LIMIT: "nope",
        MUZZLE_OPS_WINDOW_MS: "-1",
        MUZZLE_OPS_FRAME_BYTES: "0",
      },
    );
    expect(invalid.opsLimit).toBe(20);
    expect(invalid.opsWindowMs).toBe(10_000);
    expect(invalid.opsFrameBytes).toBe(131_072);

    const override = loadConfig({ opsLimit: 3 }, { MUZZLE_OPS_LIMIT: "99" });
    expect(override.opsLimit).toBe(3);
  });

  test("legacy enclave TCP env names still work and warn", () => {
    const warnings: string[] = [];
    const originalWarn = console.warn;
    console.warn = (message?: unknown) => warnings.push(String(message));
    try {
      const legacy = loadConfig(
        {},
        { MUZZLE_ENCLAVE_TCP_PORT: "9443", MUZZLE_ENCLAVE_TCP_HOST: "127.0.0.1" },
      );
      expect(legacy.exclaveTcpPort).toBe(9443);
      expect(legacy.exclaveTcpHost).toBe("127.0.0.1");
    } finally {
      console.warn = originalWarn;
    }
    expect(warnings.some((line) => line.includes("MUZZLE_ENCLAVE_TCP_PORT"))).toBe(true);
    expect(warnings.some((line) => line.includes("MUZZLE_ENCLAVE_TCP_HOST"))).toBe(true);

    const current = loadConfig(
      {},
      {
        MUZZLE_EXCLAVE_TCP_PORT: "9444",
        MUZZLE_ENCLAVE_TCP_PORT: "9443",
        MUZZLE_EXCLAVE_TCP_HOST: "10.0.0.1",
        MUZZLE_ENCLAVE_TCP_HOST: "127.0.0.1",
      },
    );
    expect(current.exclaveTcpPort).toBe(9444);
    expect(current.exclaveTcpHost).toBe("10.0.0.1");
  });

  test("sudo knobs default to ed25519, a 60s grant TTL and a 60s request timeout", () => {
    const defaults = loadConfig({}, {});
    expect(defaults.sudoSigningAlg).toBe("ed25519");
    expect(defaults.sudoGrantTtlSec).toBe(60);
    expect(defaults.sudoDefaultTimeoutMs).toBe(60_000);
    expect(defaults.sudoSigningKeyPath).toBeUndefined();
    expect(defaults.sudoSigningPubPath).toBeUndefined();
    expect(defaults.sudoSigningKeyNextPath).toBeUndefined();
    expect(defaults.sudoSigningPubNextPath).toBeUndefined();
  });

  test("sudo signing paths are trimmed and the algorithm env accepts both algorithms", () => {
    const config = loadConfig(
      {},
      {
        MUZZLE_SUDO_SIGNING_KEY_PATH: "  /keys/grant.pem  ",
        MUZZLE_SUDO_SIGNING_PUB_PATH: "/keys/grant-pub.pem",
        MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH: "/keys/grant-next.pem",
        MUZZLE_SUDO_SIGNING_PUB_NEXT_PATH: "/keys/grant-next-pub.pem",
        MUZZLE_SUDO_SIGNING_ALG: " ML-DSA-65 ",
      },
    );
    expect(config.sudoSigningKeyPath).toBe("/keys/grant.pem");
    expect(config.sudoSigningPubPath).toBe("/keys/grant-pub.pem");
    expect(config.sudoSigningKeyNextPath).toBe("/keys/grant-next.pem");
    expect(config.sudoSigningPubNextPath).toBe("/keys/grant-next-pub.pem");
    expect(config.sudoSigningAlg).toBe("ml-dsa-65");

    expect(loadConfig({}, { MUZZLE_SUDO_SIGNING_ALG: "ed25519" }).sudoSigningAlg).toBe("ed25519");
    expect(loadConfig({ sudoSigningAlg: "ml-dsa-65" }, {}).sudoSigningAlg).toBe("ml-dsa-65");
  });

  test("a whitespace-only sudo signing path env reads as unset, not as an empty string", () => {
    const config = loadConfig(
      {},
      {
        MUZZLE_SUDO_SIGNING_KEY_PATH: "   ",
        MUZZLE_SUDO_SIGNING_PUB_PATH: "\t",
        MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH: " ",
        MUZZLE_SUDO_SIGNING_PUB_NEXT_PATH: "",
      },
    );
    expect(config.sudoSigningKeyPath).toBeUndefined();
    expect(config.sudoSigningPubPath).toBeUndefined();
    expect(config.sudoSigningKeyNextPath).toBeUndefined();
    expect(config.sudoSigningPubNextPath).toBeUndefined();
  });

  test("an unknown sudo signing algorithm falls back to ed25519 with a warning", () => {
    const warnings: string[] = [];
    const originalWarn = console.warn;
    console.warn = (message?: unknown) => warnings.push(String(message));
    try {
      const config = loadConfig({}, { MUZZLE_SUDO_SIGNING_ALG: "rsa-2048" });
      expect(config.sudoSigningAlg).toBe("ed25519");
    } finally {
      console.warn = originalWarn;
    }
    const warning = warnings.find((line) => line.includes("MUZZLE_SUDO_SIGNING_ALG"));
    expect(warning).toBeDefined();
    expect(warning).toContain('"rsa-2048"');
    expect(warning).toContain('"ed25519"');
  });

  test("sudo TTL and default timeout clamp into their contract bounds", () => {
    // Grant TTL: default 60, clamped to 5..60; junk falls back to the default.
    expect(loadConfig({}, { MUZZLE_SUDO_GRANT_TTL_SEC: "30" }).sudoGrantTtlSec).toBe(30);
    expect(loadConfig({}, { MUZZLE_SUDO_GRANT_TTL_SEC: "500" }).sudoGrantTtlSec).toBe(60);
    expect(loadConfig({}, { MUZZLE_SUDO_GRANT_TTL_SEC: "1" }).sudoGrantTtlSec).toBe(5);
    expect(loadConfig({}, { MUZZLE_SUDO_GRANT_TTL_SEC: "nope" }).sudoGrantTtlSec).toBe(60);

    // Request timeout: default 60_000, clamped to 1_000..600_000.
    expect(loadConfig({}, { MUZZLE_SUDO_DEFAULT_TIMEOUT_MS: "5000" }).sudoDefaultTimeoutMs).toBe(
      5_000,
    );
    expect(loadConfig({}, { MUZZLE_SUDO_DEFAULT_TIMEOUT_MS: "9999999" }).sudoDefaultTimeoutMs).toBe(
      600_000,
    );
    expect(loadConfig({}, { MUZZLE_SUDO_DEFAULT_TIMEOUT_MS: "10" }).sudoDefaultTimeoutMs).toBe(
      1_000,
    );
    expect(loadConfig({}, { MUZZLE_SUDO_DEFAULT_TIMEOUT_MS: "nope" }).sudoDefaultTimeoutMs).toBe(
      60_000,
    );

    const override = loadConfig(
      { sudoGrantTtlSec: 10, sudoDefaultTimeoutMs: 7_500 },
      { MUZZLE_SUDO_GRANT_TTL_SEC: "30", MUZZLE_SUDO_DEFAULT_TIMEOUT_MS: "9000" },
    );
    expect(override.sudoGrantTtlSec).toBe(10);
    expect(override.sudoDefaultTimeoutMs).toBe(7_500);
  });
});
