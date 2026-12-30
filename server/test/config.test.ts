import { describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  DEFAULT_API_PORT,
  DEFAULT_BROWSER_MAX_SESSIONS,
  DEFAULT_EXCLAVE_TCP_PORT,
  DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT,
  formatDockerMemory,
  navigatorMemoryBytes,
} from "@muzzle/protocol/vocabulary";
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

  test("execd release signing: the unsigned opt-in defaults OFF and is explicit (T24a)", () => {
    // Fail closed by default: unsigned releases are refused.
    expect(loadConfig({}, {}).execdAllowUnsignedReleases).toBe(false);
    expect(
      loadConfig({}, { MUZZLE_EXECD_ALLOW_UNSIGNED_RELEASES: "0" }).execdAllowUnsignedReleases,
    ).toBe(false);
    // The explicit temporary migration opt-in (truthy-set parser).
    expect(
      loadConfig({}, { MUZZLE_EXECD_ALLOW_UNSIGNED_RELEASES: "1" }).execdAllowUnsignedReleases,
    ).toBe(true);
    expect(
      loadConfig({}, { MUZZLE_EXECD_ALLOW_UNSIGNED_RELEASES: "true" }).execdAllowUnsignedReleases,
    ).toBe(true);
    // Overrides still win over env.
    expect(
      loadConfig(
        { execdAllowUnsignedReleases: false },
        { MUZZLE_EXECD_ALLOW_UNSIGNED_RELEASES: "1" },
      ).execdAllowUnsignedReleases,
    ).toBe(false);
  });

  test("MUZZLE_ENROLL_ALLOW_HTTP: strict boolean opt-in, default OFF, junk fails closed (0.10.11)", () => {
    const warnings: string[] = [];
    const originalWarn = console.warn;
    console.warn = (message?: unknown) => warnings.push(String(message));
    try {
      // Fail closed by default and on explicit falsy keywords.
      expect(loadConfig({}, {}).enrollAllowHttp).toBe(false);
      expect(loadConfig({}, { MUZZLE_ENROLL_ALLOW_HTTP: "0" }).enrollAllowHttp).toBe(false);
      expect(loadConfig({}, { MUZZLE_ENROLL_ALLOW_HTTP: "false" }).enrollAllowHttp).toBe(false);
      expect(loadConfig({}, { MUZZLE_ENROLL_ALLOW_HTTP: "no" }).enrollAllowHttp).toBe(false);
      // The explicit opt-in (any case, trimmed).
      expect(loadConfig({}, { MUZZLE_ENROLL_ALLOW_HTTP: "1" }).enrollAllowHttp).toBe(true);
      expect(loadConfig({}, { MUZZLE_ENROLL_ALLOW_HTTP: " TRUE " }).enrollAllowHttp).toBe(true);
      expect(loadConfig({}, { MUZZLE_ENROLL_ALLOW_HTTP: "yes" }).enrollAllowHttp).toBe(true);
      // Junk warns and fails closed — a typo must never enable plaintext enrollment.
      expect(loadConfig({}, { MUZZLE_ENROLL_ALLOW_HTTP: "yep" }).enrollAllowHttp).toBe(false);
      // Overrides still win over env.
      expect(
        loadConfig({ enrollAllowHttp: false }, { MUZZLE_ENROLL_ALLOW_HTTP: "1" }).enrollAllowHttp,
      ).toBe(false);
    } finally {
      console.warn = originalWarn;
    }
    expect(
      warnings.some((line) => line.includes("MUZZLE_ENROLL_ALLOW_HTTP") && line.includes("yep")),
    ).toBe(true);
    // Enabling it warns loudly at startup (the security warning).
    expect(
      warnings.some(
        (line) => line.includes("WARNING") && line.includes("MUZZLE_ENROLL_ALLOW_HTTP"),
      ),
    ).toBe(true);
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

  test("development without a password generates a random one (demo is explicit opt-in)", () => {
    const config = loadConfig({}, {});
    expect(config.passwordSource).toBe("generated");
    expect(config.password.length).toBeGreaterThan(20);
    expect(config.password).not.toBe("muzzle");
    expect(config.port).toBe(8081);
    expect(config.host).toBe("127.0.0.1");
    expect(config.trustProxy).toEqual([]);
    expect(config.username).toBe("operator");
    expect(config.dbPath).toBe("./data/muzzle.db");
    expect(config.artifactDir).toBe("./data/artifacts");
    expect(config.staticDir).toBe("web/dist");
    expect(config.heartbeatIntervalMs).toBe(30_000);
    expect(config.sessionTimeoutMs).toBe(90_000);
    expect(config.opsLimit).toBe(20);
    expect(config.opsWindowMs).toBe(10_000);
    expect(config.opsFrameBytes).toBe(262_144);
    expect(config.corsOrigins).toEqual(["http://localhost:3000", "http://localhost:5173"]);
  });

  test("the well-known demo password requires the explicit MUZZLE_ALLOW_DEMO_PASSWORD opt-in", () => {
    const demo = loadConfig({}, { MUZZLE_ALLOW_DEMO_PASSWORD: "1" });
    expect(demo.password).toBe("muzzle");
    expect(demo.passwordSource).toBe("demo");

    // Production never demos, even with the opt-in set.
    const prod = loadConfig({}, { NODE_ENV: "production", MUZZLE_ALLOW_DEMO_PASSWORD: "1" });
    expect(prod.passwordSource).toBe("generated");
    expect(prod.password).not.toBe("muzzle");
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

  test("sessionTimeoutMs defaults to 90 s and never drops below heartbeat + 1", () => {
    const defaults = loadConfig({}, {});
    expect(defaults.heartbeatIntervalMs).toBe(30_000);
    expect(defaults.sessionTimeoutMs).toBe(90_000);

    const below = loadConfig(
      {},
      { MUZZLE_SESSION_HEARTBEAT_MS: "5000", MUZZLE_SESSION_TIMEOUT_MS: "1000" },
    );
    expect(below.sessionTimeoutMs).toBe(5_001);

    const equal = loadConfig(
      {},
      { MUZZLE_SESSION_HEARTBEAT_MS: "5000", MUZZLE_SESSION_TIMEOUT_MS: "5000" },
    );
    expect(equal.sessionTimeoutMs).toBe(5_001);

    const above = loadConfig(
      {},
      { MUZZLE_SESSION_HEARTBEAT_MS: "5000", MUZZLE_SESSION_TIMEOUT_MS: "7000" },
    );
    expect(above.sessionTimeoutMs).toBe(7000);

    // A raised heartbeat floors even the default timeout.
    const raisedHeartbeat = loadConfig({}, { MUZZLE_SESSION_HEARTBEAT_MS: "120000" });
    expect(raisedHeartbeat.sessionTimeoutMs).toBe(120_001);

    const invalid = loadConfig({}, { MUZZLE_SESSION_TIMEOUT_MS: "nope" });
    expect(invalid.sessionTimeoutMs).toBe(90_000);

    // Overrides keep winning verbatim, exactly like the stale window.
    const override = loadConfig({ sessionTimeoutMs: 123 }, { MUZZLE_SESSION_TIMEOUT_MS: "9000" });
    expect(override.sessionTimeoutMs).toBe(123);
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
    // T20: the knob is floored at the ErrorMessage wire cap (16 KiB) — a
    // structured error answer must always fit the advertised budget.
    expect(configured.opsFrameBytes).toBe(16_384);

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
    expect(invalid.opsFrameBytes).toBe(262_144);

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

  test('integer env borders: whitespace, "0", negatives, floats, giant and junk strings fall back', () => {
    const fallback = loadConfig(
      {},
      {
        API_PORT: "   ",
        MUZZLE_OPS_LIMIT: "0",
        MUZZLE_OPS_WINDOW_MS: "-7",
        MUZZLE_OPS_FRAME_BYTES: "2.5",
        MUZZLE_OPS_MAX_CONCURRENT: "9".repeat(30),
        MUZZLE_ROTATION_WINDOW_MS: "nope",
      },
    );
    expect(fallback.port).toBe(8081);
    expect(fallback.opsLimit).toBe(20);
    expect(fallback.opsWindowMs).toBe(10_000);
    expect(fallback.opsFrameBytes).toBe(262_144);
    expect(fallback.opsMaxConcurrent).toBe(4);
    expect(fallback.rotationWindowMs).toBe(86_400_000);

    // Number() quirks the DTO coercion keeps: surrounding whitespace and
    // exponent notation still parse, exactly like the old handwritten parser.
    // The heartbeat is pinned low so the session-timeout floor (heartbeat + 1)
    // does not clamp the hex value under test.
    const quirky = loadConfig(
      {},
      {
        API_PORT: " 9090 ",
        MUZZLE_OPS_LIMIT: "1e1",
        MUZZLE_SESSION_HEARTBEAT_MS: "5",
        MUZZLE_SESSION_TIMEOUT_MS: "0x10",
      },
    );
    expect(quirky.port).toBe(9090);
    expect(quirky.opsLimit).toBe(10);
    expect(quirky.sessionTimeoutMs).toBe(16);

    // A non-string (untyped caller) is invalid, not coerced.
    const wrongType = loadConfig({}, { API_PORT: 42 as unknown as string });
    expect(wrongType.port).toBe(8081);
  });

  test("a present but invalid integer env warns loudly, naming the variable (T15)", () => {
    const warnings: string[] = [];
    const originalWarn = console.warn;
    console.warn = (message?: unknown) => warnings.push(String(message));
    try {
      // Junk and out-of-range values still fall back — but now they WARN.
      const junk = loadConfig({}, { API_PORT: "nope", MUZZLE_OPS_LIMIT: "0" });
      expect(junk.port).toBe(8081);
      expect(junk.opsLimit).toBe(20);
      // Blank and absent values read as absent and stay silent.
      const blank = loadConfig({}, { API_PORT: "   ", MUZZLE_OPS_LIMIT: "" });
      expect(blank.port).toBe(8081);
      expect(blank.opsLimit).toBe(20);
    } finally {
      console.warn = originalWarn;
    }
    expect(warnings).toEqual([
      '[config] API_PORT: "nope" is not a valid integer; falling back to 8081.',
      '[config] MUZZLE_OPS_LIMIT: "0" is not a valid integer; falling back to 20.',
    ]);
  });

  test("non-negative port env allows 0 (ephemeral) but not negatives, blanks or floats", () => {
    expect(loadConfig({}, { MUZZLE_EXCLAVE_TCP_PORT: "0" }).exclaveTcpPort).toBe(0);
    expect(loadConfig({}, { MUZZLE_EXCLAVE_TCP_PORT: " 9443 " }).exclaveTcpPort).toBe(9443);
    expect(loadConfig({}, { MUZZLE_EXCLAVE_TCP_PORT: "-1" }).exclaveTcpPort).toBe(8443);
    expect(loadConfig({}, { MUZZLE_EXCLAVE_TCP_PORT: "1.5" }).exclaveTcpPort).toBe(8443);
    expect(loadConfig({}, { MUZZLE_EXCLAVE_TCP_PORT: "  " }).exclaveTcpPort).toBe(8443);
    expect(loadConfig({}, { MUZZLE_EXCLAVE_TCP_PORT: "" }).exclaveTcpPort).toBe(8443);
  });

  test("port env is bounded to 0..65535 / 1..65535: out-of-range reads as absent (F10)", () => {
    // API_PORT: 1..65535 — above the max falls back instead of reaching the listener.
    expect(loadConfig({}, { API_PORT: "65535" }).port).toBe(65535);
    expect(loadConfig({}, { API_PORT: "65536" }).port).toBe(8081);
    expect(loadConfig({}, { API_PORT: "99999" }).port).toBe(8081);
    expect(loadConfig({}, { API_PORT: "0" }).port).toBe(8081);
    // Exclave TCP port: 0..65535 — the ephemeral 0 stays valid, the max is bounded.
    expect(loadConfig({}, { MUZZLE_EXCLAVE_TCP_PORT: "65535" }).exclaveTcpPort).toBe(65535);
    expect(loadConfig({}, { MUZZLE_EXCLAVE_TCP_PORT: "65536" }).exclaveTcpPort).toBe(8443);
    expect(loadConfig({}, { MUZZLE_EXCLAVE_TCP_PORT: "99999" }).exclaveTcpPort).toBe(8443);
    // The legacy renamed env var is bounded the same way.
    expect(loadConfig({}, { MUZZLE_ENCLAVE_TCP_PORT: "70000" }).exclaveTcpPort).toBe(8443);
  });

  test("clamped sudo knobs: blank takes the default, junk takes the default, bounds clamp", () => {
    expect(loadConfig({}, { MUZZLE_SUDO_GRANT_TTL_SEC: " " }).sudoGrantTtlSec).toBe(60);
    expect(loadConfig({}, { MUZZLE_SUDO_GRANT_TTL_SEC: "" }).sudoGrantTtlSec).toBe(60);
    expect(loadConfig({}, { MUZZLE_SUDO_GRANT_TTL_SEC: "abc" }).sudoGrantTtlSec).toBe(60);
    expect(loadConfig({}, { MUZZLE_SUDO_GRANT_TTL_SEC: "7.5" }).sudoGrantTtlSec).toBe(60);
    expect(loadConfig({}, { MUZZLE_SUDO_DEFAULT_TIMEOUT_MS: "1e2" }).sudoDefaultTimeoutMs).toBe(
      1_000,
    );
    // A giant numeric string is beyond MAX_SAFE_INTEGER: rejected, not clamped.
    expect(loadConfig({}, { MUZZLE_SUDO_GRANT_TTL_SEC: "9".repeat(30) }).sudoGrantTtlSec).toBe(60);
  });

  test("algorithm env borders: blank and whitespace fall back silently, case/whitespace variants parse", () => {
    const warnings: string[] = [];
    const originalWarn = console.warn;
    console.warn = (message?: unknown) => warnings.push(String(message));
    try {
      const blank = loadConfig(
        {},
        { MUZZLE_TLS_CERT_ALG: "   ", MUZZLE_EXCLAVE_CERT_ALG: "", MUZZLE_SUDO_SIGNING_ALG: "\t" },
      );
      expect(blank.tlsCertAlg).toBe("ml-dsa-65");
      expect(blank.exclaveCertAlg).toBe("ml-dsa-65");
      expect(blank.sudoSigningAlg).toBe("ed25519");
      expect(warnings).toEqual([]);

      const cased = loadConfig(
        {},
        { MUZZLE_TLS_CERT_ALG: " ED25519 ", MUZZLE_SUDO_SIGNING_ALG: "Ml-Dsa-65" },
      );
      expect(cased.tlsCertAlg).toBe("ed25519");
      expect(cased.sudoSigningAlg).toBe("ml-dsa-65");

      loadConfig({}, { MUZZLE_TLS_CERT_ALG: "rsa" });
    } finally {
      console.warn = originalWarn;
    }
    // Exactly one warning for the invalid value, echoing the raw text and the fallback.
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toBe(
      '[config] MUZZLE_TLS_CERT_ALG: unknown certificate algorithm "rsa"; ' +
        'falling back to "ml-dsa-65". Valid values: ed25519, ml-dsa-65.',
    );
  });

  test("trimmed string envs: whitespace-only keeps the empty-string semantics of ?.trim()", () => {
    const config = loadConfig(
      {},
      {
        MUZZLE_WEB_USERNAME: "  ",
        MUZZLE_DB_PATH: " ./data/x.db ",
        MUZZLE_TLS_CERT_PATH: "  ",
        MUZZLE_TLS_KEY_PATH: "/keys/server.key",
      },
    );
    expect(config.username).toBe("operator"); // "" is falsy → default
    expect(config.dbPath).toBe("./data/x.db");
    // tlsCertPath keeps the old `?.trim()` result: "" for a whitespace-only value.
    expect(config.tlsCertPath).toBe("");
    expect(config.tlsKeyPath).toBe("/keys/server.key");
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

  test("browser egress ingress SPKI pins: plural CSV, singular alias, precedence", () => {
    // Unset -> empty list (app.ts refuses to start without at least one pin).
    expect(loadConfig({}, {}).browserEgressIngressSpkiPins).toEqual([]);

    // Plural var takes a comma-separated list (whitespace trimmed).
    expect(
      loadConfig(
        {},
        { MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PINS: "sha256/AAA=, sha256/BBB= ,sha256/CCC=" },
      ).browserEgressIngressSpkiPins,
    ).toEqual(["sha256/AAA=", "sha256/BBB=", "sha256/CCC="]);

    // Singular var is a backwards-compatible single-pin alias.
    expect(
      loadConfig({}, { MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PIN: "sha256/AAA=" })
        .browserEgressIngressSpkiPins,
    ).toEqual(["sha256/AAA="]);

    // Plural wins when both are set; a blank plural falls back to the singular.
    expect(
      loadConfig(
        {},
        {
          MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PINS: "sha256/AAA=,sha256/BBB=",
          MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PIN: "sha256/CCC=",
        },
      ).browserEgressIngressSpkiPins,
    ).toEqual(["sha256/AAA=", "sha256/BBB="]);
    expect(
      loadConfig(
        {},
        {
          MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PINS: "   ",
          MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PIN: "sha256/CCC=",
        },
      ).browserEgressIngressSpkiPins,
    ).toEqual(["sha256/CCC="]);

    // Explicit overrides beat the env.
    expect(
      loadConfig(
        { browserEgressIngressSpkiPins: ["sha256/OVR="] },
        { MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PINS: "sha256/AAA=" },
      ).browserEgressIngressSpkiPins,
    ).toEqual(["sha256/OVR="]);
  });

  test('whitespace-only SPKI pin env values read as absent ([]) — never [""]', () => {
    // Plural var, whitespace-only, no singular alias.
    expect(
      loadConfig({}, { MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PINS: "   " })
        .browserEgressIngressSpkiPins,
    ).toEqual([]);
    // Singular alias, whitespace-only: trimmedEnv yields "", which must NOT
    // become a one-entry list holding an empty pin.
    expect(
      loadConfig({}, { MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PIN: "   " })
        .browserEgressIngressSpkiPins,
    ).toEqual([]);
    expect(
      loadConfig({}, { MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PIN: "\t\n" })
        .browserEgressIngressSpkiPins,
    ).toEqual([]);
    // A blank entry inside a plural CSV is dropped, not kept as "".
    expect(
      loadConfig({}, { MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PINS: "sha256/AAA=, ,sha256/BBB=" })
        .browserEgressIngressSpkiPins,
    ).toEqual(["sha256/AAA=", "sha256/BBB="]);
  });

  test("browser egress ingress port validates 1..65535 (junk/out-of-range falls back)", () => {
    expect(loadConfig({}, {}).browserEgressIngressPort).toBe(9444);
    expect(
      loadConfig({}, { MUZZLE_BROWSER_EGRESS_INGRESS_PORT: "9444" }).browserEgressIngressPort,
    ).toBe(9444);
    // Bounds are inclusive.
    expect(
      loadConfig({}, { MUZZLE_BROWSER_EGRESS_INGRESS_PORT: "1" }).browserEgressIngressPort,
    ).toBe(1);
    expect(
      loadConfig({}, { MUZZLE_BROWSER_EGRESS_INGRESS_PORT: "65535" }).browserEgressIngressPort,
    ).toBe(65535);
    // Out of range reads as absent → default, never an unusable port.
    expect(
      loadConfig({}, { MUZZLE_BROWSER_EGRESS_INGRESS_PORT: "65536" }).browserEgressIngressPort,
    ).toBe(9444);
    expect(
      loadConfig({}, { MUZZLE_BROWSER_EGRESS_INGRESS_PORT: "70000" }).browserEgressIngressPort,
    ).toBe(9444);
    expect(
      loadConfig({}, { MUZZLE_BROWSER_EGRESS_INGRESS_PORT: "0" }).browserEgressIngressPort,
    ).toBe(9444);
    expect(
      loadConfig({}, { MUZZLE_BROWSER_EGRESS_INGRESS_PORT: "-1" }).browserEgressIngressPort,
    ).toBe(9444);
    expect(
      loadConfig({}, { MUZZLE_BROWSER_EGRESS_INGRESS_PORT: "not-a-port" }).browserEgressIngressPort,
    ).toBe(9444);
    expect(
      loadConfig({}, { MUZZLE_BROWSER_EGRESS_INGRESS_PORT: "94.5" }).browserEgressIngressPort,
    ).toBe(9444);
    // Explicit overrides beat the env.
    expect(
      loadConfig(
        { browserEgressIngressPort: 10444 },
        { MUZZLE_BROWSER_EGRESS_INGRESS_PORT: "70000" },
      ).browserEgressIngressPort,
    ).toBe(10444);
  });

  test("browser session caps: two sessions per exclave by default, global cap fits mem_limit", () => {
    const defaults = loadConfig({}, {});
    expect(defaults.browserMaxSessions).toBe(3);
    expect(defaults.browserMaxSessionsPerExclave).toBe(2);
    expect(
      loadConfig({}, { MUZZLE_BROWSER_MAX_SESSIONS_PER_EXCLAVE: "3" }).browserMaxSessionsPerExclave,
    ).toBe(3);
    expect(loadConfig({ browserMaxSessionsPerExclave: 5 }, {}).browserMaxSessionsPerExclave).toBe(
      5,
    );
  });

  // F28: the derived navigator memory budget must track the global session cap
  // via the shared formula (cap x 2 GB + 2 GB headroom), so the compose
  // mem_limit default and the Hub config can never drift apart.
  test("F28: navigatorMemoryBytes derives from the session cap (default 3 => 8g, raised 4 => 10g)", () => {
    const defaults = loadConfig({}, {});
    expect(defaults.browserMaxSessions).toBe(DEFAULT_BROWSER_MAX_SESSIONS);
    expect(defaults.navigatorMemoryBytes).toBe(navigatorMemoryBytes(DEFAULT_BROWSER_MAX_SESSIONS));
    expect(defaults.navigatorMemoryBytes).toBe(8 * 1024 * 1024 * 1024);
    expect(formatDockerMemory(defaults.navigatorMemoryBytes)).toBe("8g");

    const raised = loadConfig({}, { MUZZLE_BROWSER_MAX_SESSIONS: "4" });
    expect(raised.browserMaxSessions).toBe(4);
    expect(raised.navigatorMemoryBytes).toBe(navigatorMemoryBytes(4));
    expect(raised.navigatorMemoryBytes).toBe(10 * 1024 * 1024 * 1024);
    expect(formatDockerMemory(raised.navigatorMemoryBytes)).toBe("10g");

    // Explicit override wins over env, and the derived budget follows it.
    const override = loadConfig({ browserMaxSessions: 5 }, { MUZZLE_BROWSER_MAX_SESSIONS: "4" });
    expect(override.browserMaxSessions).toBe(5);
    expect(override.navigatorMemoryBytes).toBe(navigatorMemoryBytes(5));
    expect(formatDockerMemory(override.navigatorMemoryBytes)).toBe("12g");
  });

  test("F28: shared port defaults match the config defaults", () => {
    const defaults = loadConfig({}, {});
    expect(defaults.port).toBe(DEFAULT_API_PORT);
    expect(defaults.exclaveTcpPort).toBe(DEFAULT_EXCLAVE_TCP_PORT);
    expect(defaults.browserEgressIngressPort).toBe(DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT);
  });
});

describe("insecure-knob production gate (shared policy: @muzzle/protocol/insecure-knobs)", () => {
  test("NODE_ENV=production refuses MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS=1 without the allowance", () => {
    expect(() =>
      loadConfig({}, { NODE_ENV: "production", MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS: "1" }),
    ).toThrow(/MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS/);
    expect(() =>
      loadConfig({}, { NODE_ENV: "production", MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS: "1" }),
    ).toThrow(/MUZZLE_ALLOW_INSECURE_KNOBS/);
  });

  test("NODE_ENV=production refuses MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR=1 without the allowance", () => {
    expect(() =>
      loadConfig({}, { NODE_ENV: "production", MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR: "1" }),
    ).toThrow(/MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR/);
  });

  test("the gate runs on the RESOLVED value: a production env refuses an enabled override too", () => {
    expect(() =>
      loadConfig({ browserIgnoreHTTPSErrors: true }, { NODE_ENV: "production" }),
    ).toThrow(/MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS/);
  });

  test("the explicit harness allowance lifts the production refusal", () => {
    const config = loadConfig(
      {},
      {
        NODE_ENV: "production",
        MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS: "1",
        MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR: "1",
        MUZZLE_ALLOW_INSECURE_KNOBS: "1",
      },
    );
    expect(config.browserIgnoreHTTPSErrors).toBe(true);
    expect(config.browserAllowInsecureNavigator).toBe(true);
  });

  test("dev/test modes never refuse the knobs", () => {
    for (const nodeEnv of [undefined, "development", "test"]) {
      const config = loadConfig(
        {},
        {
          ...(nodeEnv !== undefined ? { NODE_ENV: nodeEnv } : {}),
          MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS: "1",
          MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR: "1",
        },
      );
      expect(config.browserIgnoreHTTPSErrors).toBe(true);
      expect(config.browserAllowInsecureNavigator).toBe(true);
    }
  });

  test("production without the knobs enabled loads clean", () => {
    const config = loadConfig({}, { NODE_ENV: "production" });
    expect(config.browserIgnoreHTTPSErrors).toBe(false);
    expect(config.browserAllowInsecureNavigator).toBe(false);
  });
});

describe("0.9.3 MUZZLE_BROWSER_AUTO_SCREENSHOT", () => {
  test("defaults to off when unset or blank", () => {
    expect(loadConfig({}, {}).browserAutoScreenshot).toBe("off");
    expect(loadConfig({}, { MUZZLE_BROWSER_AUTO_SCREENSHOT: "" }).browserAutoScreenshot).toBe(
      "off",
    );
    expect(loadConfig({}, { MUZZLE_BROWSER_AUTO_SCREENSHOT: "   " }).browserAutoScreenshot).toBe(
      "off",
    );
  });

  test("accepts off/on_change (trimmed) and the override wins", () => {
    expect(
      loadConfig({}, { MUZZLE_BROWSER_AUTO_SCREENSHOT: "on_change" }).browserAutoScreenshot,
    ).toBe("on_change");
    expect(loadConfig({}, { MUZZLE_BROWSER_AUTO_SCREENSHOT: " off " }).browserAutoScreenshot).toBe(
      "off",
    );
    expect(
      loadConfig({ browserAutoScreenshot: "on_change" }, { MUZZLE_BROWSER_AUTO_SCREENSHOT: "off" })
        .browserAutoScreenshot,
    ).toBe("on_change");
  });

  test("an invalid value fails Hub startup fast (fail-closed)", () => {
    for (const bad of ["always", "ON_CHANGE", "1", "onchange"]) {
      expect(() => loadConfig({}, { MUZZLE_BROWSER_AUTO_SCREENSHOT: bad })).toThrow(
        /MUZZLE_BROWSER_AUTO_SCREENSHOT/,
      );
    }
  });
});

describe("0.10.9 T23 master key (KEK) env", () => {
  /** Synthetic key material: deterministic byte patterns, never real secrets. */
  const KEY_A = new Uint8Array(32).fill(0xaa);
  const KEY_B = new Uint8Array(32).fill(0xbb);
  const HEX_A = Buffer.from(KEY_A).toString("hex");
  const B64_A = Buffer.from(KEY_A).toString("base64");
  const B64URL_A = Buffer.from(KEY_A).toString("base64url");

  test("absent reads as no ring (backward compatibility)", () => {
    expect(loadConfig({}, {}).secretKeyRing).toBeNull();
    expect(loadConfig({}, { MUZZLE_MASTER_KEY: "" }).secretKeyRing).toBeNull();
    expect(loadConfig({}, { MUZZLE_MASTER_KEY: "   " }).secretKeyRing).toBeNull();
  });

  test("accepts 64 hex chars, base64 and base64url of exactly 32 bytes", () => {
    for (const raw of [HEX_A, B64_A, B64URL_A, `  ${HEX_A}\n`]) {
      const ring = loadConfig({}, { MUZZLE_MASTER_KEY: raw }).secretKeyRing;
      expect(ring).not.toBeNull();
      expect(Buffer.from(ring?.current ?? []).equals(Buffer.from(KEY_A))).toBe(true);
      expect(ring?.previous).toBeUndefined();
    }
  });

  test("an invalid key fails startup fast and never echoes the key material", () => {
    for (const bad of ["abcd", "z".repeat(64), Buffer.from(new Uint8Array(16)).toString("hex")]) {
      try {
        loadConfig({}, { MUZZLE_MASTER_KEY: bad });
        throw new Error("expected loadConfig to refuse");
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        expect(message).toContain("MUZZLE_MASTER_KEY");
        expect(message).not.toContain(bad);
      }
    }
  });

  test("env var and keyfile set at once is refused as ambiguous", () => {
    expect(() =>
      loadConfig({}, { MUZZLE_MASTER_KEY: HEX_A, MUZZLE_MASTER_KEY_FILE: "/tmp/key" }),
    ).toThrow(/both set/);
  });

  test("a previous key without a current key is refused", () => {
    expect(() => loadConfig({}, { MUZZLE_MASTER_KEY_PREVIOUS: HEX_A })).toThrow(
      /MUZZLE_MASTER_KEY_PREVIOUS/,
    );
  });

  test("the previous slot carries the rotation key", () => {
    const ring = loadConfig(
      {},
      { MUZZLE_MASTER_KEY: HEX_A, MUZZLE_MASTER_KEY_PREVIOUS: Buffer.from(KEY_B).toString("hex") },
    ).secretKeyRing;
    expect(Buffer.from(ring?.current ?? []).equals(Buffer.from(KEY_A))).toBe(true);
    expect(Buffer.from(ring?.previous ?? []).equals(Buffer.from(KEY_B))).toBe(true);
  });

  test("an explicit override wins verbatim", () => {
    const override = { current: KEY_B };
    expect(
      loadConfig({ secretKeyRing: override }, { MUZZLE_MASTER_KEY: HEX_A }).secretKeyRing,
    ).toBe(override);
    expect(
      loadConfig({ secretKeyRing: null }, { MUZZLE_MASTER_KEY: HEX_A }).secretKeyRing,
    ).toBeNull();
  });
});

describe("0.10.9 T23 master key file (MUZZLE_MASTER_KEY_FILE)", () => {
  const KEY_A = new Uint8Array(32).fill(0xaa);
  const HEX_A = Buffer.from(KEY_A).toString("hex");

  function withKeyFile(content: string, mode: number, run: (path: string) => void): void {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-keyfile-test-"));
    try {
      const path = join(dir, "master.key");
      writeFileSync(path, content, { mode });
      chmodSync(path, mode);
      run(path);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  test("a 0600 keyfile with hex or base64 content is accepted (whitespace trimmed)", () => {
    for (const content of [HEX_A, `${HEX_A}\n`, Buffer.from(KEY_A).toString("base64")]) {
      withKeyFile(content, 0o600, (path) => {
        const ring = loadConfig({}, { MUZZLE_MASTER_KEY_FILE: path }).secretKeyRing;
        expect(Buffer.from(ring?.current ?? []).equals(Buffer.from(KEY_A))).toBe(true);
      });
    }
  });

  test("a group/world-readable keyfile is refused (fail-closed)", () => {
    withKeyFile(HEX_A, 0o644, (path) => {
      expect(() => loadConfig({}, { MUZZLE_MASTER_KEY_FILE: path })).toThrow(/0600/);
    });
  });

  test("a missing keyfile and an invalid keyfile content are refused", () => {
    expect(() => loadConfig({}, { MUZZLE_MASTER_KEY_FILE: "/nonexistent/master.key" })).toThrow(
      /does not exist/,
    );
    withKeyFile("not-a-key", 0o600, (path) => {
      expect(() => loadConfig({}, { MUZZLE_MASTER_KEY_FILE: path })).toThrow(
        /MUZZLE_MASTER_KEY_FILE/,
      );
    });
  });
});

describe("MUZZLE_ENROLL_ALLOW_HTTP parity: Hub and exclave agree (SSOT-14)", () => {
  // The exclave client's parser, imported cross-package on purpose: this test
  // is the drift guard proving the Hub's loadConfig resolution and the
  // exclave's parseEnrollAllowHttp answer identically for every input — both
  // now delegate to the shared @muzzle/protocol/env strict boolean contract.
  test("every tested input resolves identically in both processes", async () => {
    const { parseEnrollAllowHttp } = await import("../../clients/basic/src/config");
    const matrix: Array<string | undefined> = [
      undefined,
      "",
      "   ",
      "0",
      "1",
      "true",
      "TRUE",
      "True",
      " yes ",
      "yes",
      "false",
      "FALSE",
      "no",
      "yep",
      "2",
      "on",
      "1.0",
    ];
    for (const raw of matrix) {
      const env = raw === undefined ? {} : { MUZZLE_ENROLL_ALLOW_HTTP: raw };
      const hub = loadConfig({}, env).enrollAllowHttp;
      const exclave = parseEnrollAllowHttp(raw);
      expect(hub, `Hub vs exclave for ${JSON.stringify(raw)}`).toBe(exclave);
    }
  });
});
