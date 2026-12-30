import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../../core/config";
import { HttpError } from "../../core/errors";
import { BuildQueue, buildArtifact, buildSpawnEnv, redactSecrets } from "./build";

/**
 * 0.10.5 security batch (T11): the build subprocess gets an explicit env
 * allowlist instead of `...process.env` (MUZZLE_NAVIGATOR_TOKEN and the
 * signing key paths must never reach it), build stderr is redacted before it
 * reaches a diagnostic, and the BuildQueue bounds its waiters (cap + timeout).
 */

const dirs: string[] = [];

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-build-env-test-"));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** Sets Hub credential env vars for the duration of one test, then restores. */
async function withHubEnv<T>(vars: Record<string, string>, fn: () => Promise<T>): Promise<T> {
  const saved = new Map<string, string | undefined>();
  for (const [name, value] of Object.entries(vars)) {
    saved.set(name, process.env[name]);
    process.env[name] = value;
  }
  try {
    return await fn();
  } finally {
    for (const [name, value] of saved) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
}

const HUB_CREDENTIAL_VARS = {
  MUZZLE_NAVIGATOR_TOKEN: "nav-token-value",
  MUZZLE_SUDO_SIGNING_KEY_PATH: "/run/secrets/sudo-grant.key",
  MUZZLE_SUDO_SIGNING_PUB_PATH: "/run/secrets/sudo-grant.pub",
  MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH: "/run/secrets/sudo-grant-next.key",
  MUZZLE_TLS_KEY_PATH: "/etc/muzzle/server-key.pem",
  MUZZLE_WEB_PASSWORD: "web-password-value",
  BW_SESSION: "bw-session-value",
  MUZZLE_SOURCE_TIMEOUT_MS: "15000",
};

const SPAWN_CONFIG = loadConfig({ password: "test-password" }, {});

const SPAWN_INPUT = {
  target: "bun-linux-x64" as const,
  baseUrl: "https://hub.example",
  exclaveTcpPort: 9443,
  clientCert: "CLIENT-CERT-PEM",
  clientKey: "CLIENT-KEY-PEM",
  serverCertPem: "SERVER-CERT-PEM",
  exclaveId: "ex_1",
  config: SPAWN_CONFIG,
};

describe("buildSpawnEnv allowlist", () => {
  test("enrollment-era builds embed the enrollment token and no client key (0.10.10 T24b)", () => {
    const env = buildSpawnEnv(
      {
        target: "bun-linux-x64",
        baseUrl: "https://hub.example",
        exclaveTcpPort: 9443,
        enrollToken: "ex_live_enroll-token-value",
        serverCertPem: "SERVER-CERT-PEM",
        exclaveId: "ex_1",
        config: SPAWN_CONFIG,
      },
      "/tmp/out/artifact",
    );

    expect(env.MUZZLE_EMBED_ENROLL_TOKEN).toBe("ex_live_enroll-token-value");
    // The default build embeds NO private key material.
    expect(env.MUZZLE_EMBED_CLIENT_KEY).toBeUndefined();
    expect(env.MUZZLE_EMBED_CLIENT_CERT).toBeUndefined();
  });

  test("picks only the allowlist from the Hub env and never forwards credentials", async () => {
    await withHubEnv(
      { ...HUB_CREDENTIAL_VARS, MUZZLE_EMBED_SERVER_CERTS: '["pin-a"]' },
      async () => {
        const env = buildSpawnEnv(SPAWN_INPUT, "/tmp/out/artifact");

        // Allowlisted toolchain vars and the explicit build inputs are present.
        expect(env.PATH).toBe(process.env.PATH);
        expect(env.BUN_BIN).toBe(process.execPath);
        expect(env.OUTFILE).toBe("/tmp/out/artifact");
        expect(env.BUILD_TARGET).toBe("bun-linux-x64");
        expect(env.MUZZLE_EMBED_BASE_URL).toBe("https://hub.example");
        expect(env.MUZZLE_EMBED_CLIENT_KEY).toBe("CLIENT-KEY-PEM");
        expect(env.MUZZLE_EMBED_EXCLAVE_ID).toBe("ex_1");
        // The multi-pin rotation list is a build input and is forwarded.
        expect(env.MUZZLE_EMBED_SERVER_CERTS).toBe('["pin-a"]');

        // No Hub credential reaches the subprocess env.
        for (const name of Object.keys(HUB_CREDENTIAL_VARS)) {
          expect(env[name]).toBeUndefined();
        }
      },
    );
  });

  test("the HTTP-enrollment opt-in embeds MUZZLE_EMBED_ENROLL_ALLOW_HTTP=1 only when enabled (0.10.11)", () => {
    const base = {
      target: "bun-linux-x64" as const,
      baseUrl: "http://muzzle",
      exclaveTcpPort: 9443,
      enrollToken: "ex_live_enroll-token-value",
      serverCertPem: "SERVER-CERT-PEM",
      exclaveId: "ex_1",
    };
    // Default (fail-closed): no flag in the build env.
    const off = buildSpawnEnv({ ...base, config: SPAWN_CONFIG }, "/tmp/out/artifact");
    expect(off.MUZZLE_EMBED_ENROLL_ALLOW_HTTP).toBeUndefined();
    // Explicit opt-in: the flag travels into the artifact alongside the token.
    const warnings: string[] = [];
    const originalWarn = console.warn;
    console.warn = (message?: unknown) => warnings.push(String(message));
    let on: Record<string, string>;
    try {
      on = buildSpawnEnv(
        {
          ...base,
          config: loadConfig({ password: "test-password", enrollAllowHttp: true }, {}),
        },
        "/tmp/out/artifact",
      );
    } finally {
      console.warn = originalWarn;
    }
    expect(on.MUZZLE_EMBED_ENROLL_ALLOW_HTTP).toBe("1");
    expect(on.MUZZLE_EMBED_ENROLL_TOKEN).toBe("ex_live_enroll-token-value");
    expect(warnings.some((line) => line.includes("MUZZLE_ENROLL_ALLOW_HTTP"))).toBe(true);
  });

  test("the raw MUZZLE_ENROLL_ALLOW_HTTP Hub env never reaches the build subprocess (0.10.11)", async () => {
    await withHubEnv({ MUZZLE_ENROLL_ALLOW_HTTP: "1" }, async () => {
      const warnings: string[] = [];
      const originalWarn = console.warn;
      console.warn = (message?: unknown) => warnings.push(String(message));
      try {
        // The parsed config carries the opt-in…
        const config = loadConfig({ password: "test-password" }, process.env);
        expect(config.enrollAllowHttp).toBe(true);
        const env = buildSpawnEnv({ ...SPAWN_INPUT, config }, "/tmp/out/artifact");
        expect(env.MUZZLE_EMBED_ENROLL_ALLOW_HTTP).toBe("1");
        // …but the raw Hub-side variable itself is not forwarded.
        expect(env.MUZZLE_ENROLL_ALLOW_HTTP).toBeUndefined();
      } finally {
        console.warn = originalWarn;
      }
      expect(warnings.some((line) => line.includes("MUZZLE_ENROLL_ALLOW_HTTP"))).toBe(true);
    });
  });

  test("a mock build mirrors the HTTP-enrollment opt-in into the manifest (0.10.11)", async () => {
    const base = {
      exclaveId: "ex_1",
      name: "demo",
      target: "bun-linux-x64" as const,
      baseUrl: "http://muzzle",
      exclaveTcpPort: 9443,
      enrollToken: "ex_live_enroll-token-value",
      serverCertPem: "SERVER-CERT-PEM",
      fileName: "artifact.json",
      createdAt: new Date().toISOString(),
    };
    const warnings: string[] = [];
    const originalWarn = console.warn;
    console.warn = (message?: unknown) => warnings.push(String(message));
    try {
      const onDir = tempDir();
      const onConfig = loadConfig(
        {
          dbPath: join(onDir, "muzzle.db"),
          artifactDir: join(onDir, "artifacts"),
          buildMock: true,
          password: "test-password",
          enrollAllowHttp: true,
        },
        {},
      );
      await buildArtifact({ ...base, config: onConfig });
      const onManifest = JSON.parse(
        readFileSync(join(onDir, "artifacts", "artifact.json"), "utf8"),
      ) as { runtime: Record<string, unknown> };
      expect(onManifest.runtime.enrollAllowHttp).toBe(true);

      const offDir = tempDir();
      const offConfig = loadConfig(
        {
          dbPath: join(offDir, "muzzle.db"),
          artifactDir: join(offDir, "artifacts"),
          buildMock: true,
          password: "test-password",
        },
        {},
      );
      await buildArtifact({ ...base, config: offConfig });
      const offManifest = JSON.parse(
        readFileSync(join(offDir, "artifacts", "artifact.json"), "utf8"),
      ) as { runtime: Record<string, unknown> };
      expect(offManifest.runtime.enrollAllowHttp).toBeUndefined();
    } finally {
      console.warn = originalWarn;
    }
  });

  test("the spawned build script never sees the navigator token or signing key paths", async () => {
    const dir = tempDir();
    const scriptPath = join(dir, "build.sh");
    // Dump the full child environment next to the artifact for inspection.
    writeFileSync(
      scriptPath,
      `#!/bin/sh\nset -eu\nenv | sort > "\${OUTFILE}.env"\necho artifact-bytes > "\${OUTFILE}"\n`,
    );
    chmodSync(scriptPath, 0o755);
    const artifactDir = join(dir, "artifacts");
    const config = loadConfig(
      {
        dbPath: join(dir, "muzzle.db"),
        artifactDir,
        buildMock: false,
        buildScript: scriptPath,
        password: "test-password",
      },
      {},
    );

    await withHubEnv(HUB_CREDENTIAL_VARS, async () => {
      const size = await buildArtifact({
        config,
        exclaveId: "ex_1",
        name: "demo",
        target: "bun-linux-x64",
        baseUrl: "https://hub.example",
        exclaveTcpPort: 9443,
        clientCert: "CLIENT-CERT-PEM",
        clientKey: "CLIENT-KEY-PEM",
        serverCertPem: "SERVER-CERT-PEM",
        fileName: "artifact.bin",
        createdAt: new Date().toISOString(),
      });
      expect(size).toBeGreaterThan(0);
    });

    const dump = readFileSync(join(artifactDir, "artifact.bin.env"), "utf8");
    expect(dump).toContain("PATH=");
    expect(dump).toContain("MUZZLE_EMBED_CLIENT_KEY=CLIENT-KEY-PEM");
    expect(dump).toContain("MUZZLE_EMBED_EXCLAVE_ID=ex_1");
    for (const name of Object.keys(HUB_CREDENTIAL_VARS)) {
      expect(dump).not.toContain(name);
    }
    expect(dump).not.toContain("nav-token-value");
    expect(dump).not.toContain("bw-session-value");

    // 0.10.5: artifactDir is 0700 and the artifact (it embeds the client key)
    // is 0600 even though the build script wrote it under the default umask.
    expect(statSync(artifactDir).mode & 0o777).toBe(0o700);
    expect(statSync(join(artifactDir, "artifact.bin")).mode & 0o777).toBe(0o600);
  });
});

describe("build stderr redaction", () => {
  test("a failed enrollment-era build redacts the enrollment token (0.10.10 T24b)", async () => {
    const dir = tempDir();
    const scriptPath = join(dir, "fail.sh");
    // The script leaks the enrollment token from its env.
    writeFileSync(
      scriptPath,
      `#!/bin/sh\necho "token leak: \${MUZZLE_EMBED_ENROLL_TOKEN}" >&2\nexit 3\n`,
    );
    chmodSync(scriptPath, 0o755);
    const artifactDir = join(dir, "artifacts");
    const config = loadConfig(
      {
        dbPath: join(dir, "muzzle.db"),
        artifactDir,
        buildMock: false,
        buildScript: scriptPath,
        password: "test-password",
      },
      {},
    );

    let error: unknown;
    try {
      await buildArtifact({
        config,
        exclaveId: "ex_1",
        name: "demo",
        target: "bun-linux-x64",
        baseUrl: "https://hub.example",
        exclaveTcpPort: 9443,
        enrollToken: "ex_live_secret-enroll-token",
        serverCertPem: "SERVER-CERT-PEM",
        fileName: "artifact.bin",
        createdAt: new Date().toISOString(),
      });
    } catch (caught) {
      error = caught;
    }

    expect(error).toBeInstanceOf(HttpError);
    const httpError = error as HttpError;
    expect(httpError.status).toBe(502);
    expect(httpError.message).toContain("[redacted]");
    expect(httpError.message).not.toContain("ex_live_secret-enroll-token");
  });

  test("redactSecrets replaces every occurrence and skips empty values", () => {
    expect(redactSecrets("a tok-1 b tok-1 c", ["tok-1"])).toBe("a [redacted] b [redacted] c");
    expect(redactSecrets("abc", [""])).toBe("abc");
    expect(redactSecrets("nothing to hide", ["x"])).toBe("nothing to hide");
  });

  test("a failed build's diagnostic redacts the client key and the navigator token", async () => {
    const dir = tempDir();
    const scriptPath = join(dir, "fail.sh");
    // The script leaks the client key from its env and the navigator token
    // (embedded here as a literal — the allowlist keeps it out of the env).
    writeFileSync(
      scriptPath,
      `#!/bin/sh\necho "key leak: \${MUZZLE_EMBED_CLIENT_KEY}" >&2\n` +
        `echo "token leak: nav-token-value-123" >&2\nexit 3\n`,
    );
    chmodSync(scriptPath, 0o755);
    const artifactDir = join(dir, "artifacts");
    const config = loadConfig(
      {
        dbPath: join(dir, "muzzle.db"),
        artifactDir,
        buildMock: false,
        buildScript: scriptPath,
        password: "test-password",
        navigatorToken: "nav-token-value-123",
      },
      {},
    );

    let error: unknown;
    try {
      await buildArtifact({
        config,
        exclaveId: "ex_1",
        name: "demo",
        target: "bun-linux-x64",
        baseUrl: "https://hub.example",
        exclaveTcpPort: 9443,
        clientCert: "CLIENT-CERT-PEM",
        clientKey: "CLIENT-KEY-PEM-789",
        serverCertPem: "SERVER-CERT-PEM",
        fileName: "artifact.bin",
        createdAt: new Date().toISOString(),
      });
    } catch (caught) {
      error = caught;
    }

    expect(error).toBeInstanceOf(HttpError);
    const httpError = error as HttpError;
    expect(httpError.status).toBe(502);
    expect(httpError.message).toContain("exit 3");
    expect(httpError.message).toContain("[redacted]");
    expect(httpError.message).not.toContain("CLIENT-KEY-PEM-789");
    expect(httpError.message).not.toContain("nav-token-value-123");
    // The partial artifact is cleaned up on failure.
    expect(existsSync(join(artifactDir, "artifact.bin"))).toBe(false);
  });
});

describe("BuildQueue waiter bounds", () => {
  test("rejects waiters beyond the cap with a 503", async () => {
    const queue = new BuildQueue(1, 2, 60_000);
    const gates: Array<() => void> = [];
    const hold = () =>
      new Promise<void>((resolve) => {
        gates.push(resolve);
      });

    const first = queue.run(hold);
    await new Promise((resolve) => setTimeout(resolve, 10));
    const second = queue.run(hold);
    const third = queue.run(hold);

    let error: unknown;
    try {
      await queue.run(hold);
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(HttpError);
    expect((error as HttpError).status).toBe(503);
    expect((error as HttpError).message).toMatch(/queue is full/);

    // Drain: each release hands the slot to the next queued task.
    while (gates.length > 0) {
      const gate = gates.shift();
      gate?.();
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    await Promise.all([first, second, third]);
  });

  test("rejects a waiter that exceeds the wait timeout and leaks no slot", async () => {
    const queue = new BuildQueue(1, 4, 50);
    let releaseFirst: () => void = () => {};
    const first = queue.run(
      () =>
        new Promise<void>((resolve) => {
          releaseFirst = resolve;
        }),
    );
    await new Promise((resolve) => setTimeout(resolve, 10));

    let error: unknown;
    try {
      await queue.run(() => Promise.resolve("late"));
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(HttpError);
    expect((error as HttpError).status).toBe(503);
    expect((error as HttpError).message).toMatch(/Timed out/);

    releaseFirst();
    await first;
    // The timed-out waiter held no slot: the queue is immediately usable.
    await expect(queue.run(() => Promise.resolve("ok"))).resolves.toBe("ok");
  });
});
