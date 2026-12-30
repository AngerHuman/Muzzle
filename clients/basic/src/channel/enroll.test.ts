import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createCsr,
  createIssuedCert,
  createSelfSignedCert,
  fingerprintOfPem,
  parseCsr,
} from "@muzzle/protocol/x509";
import type { Config } from "../config";
import {
  DEFAULT_ENROLL_ALGORITHM,
  IDENTITY_CERT_FILE,
  IDENTITY_KEY_FILE,
  resolveClientIdentity,
  resolveStoredIdentity,
} from "./enroll";

/**
 * The enrollment client against an injected fetchFn and a temp
 * MUZZLE_RUNTIME_DIR: identity resolution order (embedded → stored →
 * enrolled), fail-closed verification of the issued certificate, owner-only
 * atomic storage, and the scheme/token gates — all without a socket.
 */

const EXCLAVE_ID = "ex_testenroll";
const ENROLL_TOKEN = "ex_live_test-enroll-token";

/** The Hub's TLS identity: its key signs every issued client certificate. */
const HUB = createSelfSignedCert({ cn: "hub", algorithm: "ed25519", days: 2 });
/** A rogue issuer whose signatures must never verify against the pinned Hub cert. */
const ROGUE = createSelfSignedCert({ cn: "rogue", algorithm: "ed25519", days: 2 });

const tempDirs: string[] = [];

function tempRuntimeDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-enroll-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function makeConfig(overrides: Partial<Config> = {}): Config {
  return {
    baseUrl: "https://hub.test:8081",
    exclaveId: EXCLAVE_ID,
    tcpPort: 8443,
    serverCert: HUB.certPem,
    serverCerts: [HUB.certPem],
    enrollToken: ENROLL_TOKEN,
    execdSocketPath: "/run/muzzle/exec.sock",
    execdVersionAllowed: "*",
    version: "0.10.10",
    ...overrides,
  };
}

/** Where the identity files live for one runtime dir (runtimePaths appends the id). */
function identityPaths(runtimeDir: string): { certPath: string; keyPath: string; dir: string } {
  const dir = join(runtimeDir, EXCLAVE_ID);
  return {
    dir,
    certPath: join(dir, IDENTITY_CERT_FILE),
    keyPath: join(dir, IDENTITY_KEY_FILE),
  };
}

interface RecordedRequest {
  url: string;
  authorization: string | null;
  contentType: string | null;
  csrPem: string;
}

interface FakeHubOptions {
  /** Issue for a different CN than the CSR asked for. */
  wrongCn?: boolean;
  /** Issue for a different key than the CSR carries. */
  wrongKey?: boolean;
  /** Sign with the rogue key instead of the Hub's. */
  rogueIssuer?: boolean;
  /** Sign with this key instead (e.g. the Hub's NEXT certificate mid-rotation). */
  issuerKeyPem?: string;
  /** Answer a non-200 status. */
  status?: number;
  /** Answer a body that is not JSON. */
  rawBody?: string;
  /** Answer JSON that fails the response DTO. */
  malformedDto?: boolean;
}

/**
 * A fake Hub enrollment endpoint: records every request, issues a certificate
 * for the incoming CSR (per the tamper options) and answers the enrollment
 * response shape. `requests` proves when the network was or was not touched.
 */
function fakeHub(options: FakeHubOptions = {}): {
  fetchFn: typeof fetch;
  requests: RecordedRequest[];
} {
  const requests: RecordedRequest[] = [];
  const fetchFn = (async (url: string | URL, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    const body = JSON.parse(String(init?.body)) as { csr: string };
    requests.push({
      url: String(url),
      authorization: headers.get("authorization"),
      contentType: headers.get("content-type"),
      csrPem: body.csr,
    });
    if (options.rawBody !== undefined) {
      return new Response(options.rawBody, { status: options.status ?? 200 });
    }
    if (options.status !== undefined && options.status !== 200) {
      return new Response("nope", { status: options.status });
    }
    const csr = parseCsr(body.csr);
    const subject =
      options.wrongKey === true ? createCsr({ cn: csr.cn, algorithm: "ed25519" }) : csr;
    const issued = createIssuedCert({
      cn: options.wrongCn === true ? "ex_someoneelse" : csr.cn,
      days: 1,
      subjectPublicKeyPem: subject.publicKeyPem,
      issuerCn: "hub",
      issuerKeyPem:
        options.issuerKeyPem ?? (options.rogueIssuer === true ? ROGUE.keyPem : HUB.keyPem),
    });
    const responseBody = {
      certificate: issued.certPem,
      fingerprint: fingerprintOfPem(issued.certPem),
      issuedAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
      rotation: false,
      ...(options.malformedDto === true ? { fingerprint: "not-hex" } : {}),
    };
    return new Response(JSON.stringify(responseBody), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }) as typeof fetch;
  return { fetchFn, requests };
}

/** A fetchFn that fails the test when called — proves a path never touches network. */
const noNetwork = (() => {
  throw new Error("network must not be touched on this path");
}) as unknown as typeof fetch;

describe("resolveClientIdentity — embedded and stored identities", () => {
  test("embedded legacy credentials pass through without network or writes", async () => {
    const runtimeDir = tempRuntimeDir();
    const config = makeConfig({ clientCert: "embedded-cert", clientKey: "embedded-key" });
    const identity = await resolveClientIdentity(config, {
      fetchFn: noNetwork,
      env: { MUZZLE_RUNTIME_DIR: runtimeDir },
    });
    expect(identity).toEqual({
      clientCert: "embedded-cert",
      clientKey: "embedded-key",
      source: "embedded",
    });
    // No writes: the runtime dir was never created.
    expect(statSync(identityPaths(runtimeDir).dir, { throwIfNoEntry: false })).toBeUndefined();
  });

  test("no embedded identity and no exclave id is an actionable error", async () => {
    const runtimeDir = tempRuntimeDir();
    await expect(
      resolveClientIdentity(makeConfig({ exclaveId: "" }), {
        fetchFn: noNetwork,
        env: { MUZZLE_RUNTIME_DIR: runtimeDir },
      }),
    ).rejects.toThrow(/no embedded client identity and no exclave id/);
  });

  test("a valid stored identity loads without network", async () => {
    const runtimeDir = tempRuntimeDir();
    const hub = fakeHub();
    const config = makeConfig();
    const env = { MUZZLE_RUNTIME_DIR: runtimeDir };

    const first = await resolveClientIdentity(config, { fetchFn: hub.fetchFn, env });
    expect(first.source).toBe("enrolled");
    expect(hub.requests).toHaveLength(1);

    const second = await resolveClientIdentity(config, { fetchFn: noNetwork, env });
    expect(second.source).toBe("stored");
    expect(second.clientCert).toBe(first.clientCert);
    expect(second.clientKey).toBe(first.clientKey);
  });

  test("a tampered stored identity triggers re-enrollment (and overwrites)", async () => {
    const runtimeDir = tempRuntimeDir();
    const hub = fakeHub();
    const config = makeConfig();
    const env = { MUZZLE_RUNTIME_DIR: runtimeDir };
    await resolveClientIdentity(config, { fetchFn: hub.fetchFn, env });
    expect(hub.requests).toHaveLength(1);

    // Tamper: swap in a certificate issued for a different CN.
    const other = createCsr({ cn: "ex_other", algorithm: "ed25519" });
    const forged = createIssuedCert({
      cn: "ex_other",
      days: 1,
      subjectPublicKeyPem: other.publicKeyPem,
      issuerCn: "hub",
      issuerKeyPem: HUB.keyPem,
    });
    writeFileSync(identityPaths(runtimeDir).certPath, forged.certPem);

    const again = await resolveClientIdentity(config, { fetchFn: hub.fetchFn, env });
    expect(again.source).toBe("enrolled");
    expect(hub.requests).toHaveLength(2);
  });

  test("MUZZLE_REENROLL=1 forces re-enrollment over a valid stored identity", async () => {
    const runtimeDir = tempRuntimeDir();
    const hub = fakeHub();
    const config = makeConfig();
    await resolveClientIdentity(config, {
      fetchFn: hub.fetchFn,
      env: { MUZZLE_RUNTIME_DIR: runtimeDir },
    });
    expect(hub.requests).toHaveLength(1);

    const forced = await resolveClientIdentity(config, {
      fetchFn: hub.fetchFn,
      env: { MUZZLE_RUNTIME_DIR: runtimeDir, MUZZLE_REENROLL: "1" },
    });
    expect(forced.source).toBe("enrolled");
    expect(hub.requests).toHaveLength(2);
  });
});

describe("resolveClientIdentity — enrollment", () => {
  test("a successful enrollment posts the CSR, stores both files 0600 and returns enrolled", async () => {
    const runtimeDir = tempRuntimeDir();
    const hub = fakeHub();
    const config = makeConfig();
    const identity = await resolveClientIdentity(config, {
      fetchFn: hub.fetchFn,
      env: { MUZZLE_RUNTIME_DIR: runtimeDir },
    });

    expect(identity.source).toBe("enrolled");
    expect(hub.requests).toHaveLength(1);
    const request = hub.requests[0];
    expect(request?.url).toBe(`https://hub.test:8081/api/exclaves/${EXCLAVE_ID}/enroll`);
    expect(request?.authorization).toBe(`Bearer ${ENROLL_TOKEN}`);
    expect(request?.contentType).toBe("application/json");
    // The CSR carries the exclave id as CN and a freshly generated key.
    expect(parseCsr(request?.csrPem ?? "").cn).toBe(EXCLAVE_ID);

    // Both files stored, owner-only.
    const paths = identityPaths(runtimeDir);
    expect(statSync(paths.dir).mode & 0o777).toBe(0o700);
    expect(statSync(paths.certPath).mode & 0o777).toBe(0o600);
    expect(statSync(paths.keyPath).mode & 0o777).toBe(0o600);
    // The stored certificate is the issued one; the key matches it.
    const stored = await resolveClientIdentity(config, {
      fetchFn: noNetwork,
      env: { MUZZLE_RUNTIME_DIR: runtimeDir },
    });
    expect(stored.source).toBe("stored");
    expect(stored.clientCert).toBe(identity.clientCert);
    expect(stored.clientKey).toBe(identity.clientKey);
  });

  test("a trailing-slash baseUrl still posts to the right URL", async () => {
    const runtimeDir = tempRuntimeDir();
    const hub = fakeHub();
    await resolveClientIdentity(makeConfig({ baseUrl: "https://hub.test:8081/" }), {
      fetchFn: hub.fetchFn,
      env: { MUZZLE_RUNTIME_DIR: runtimeDir },
    });
    expect(hub.requests[0]?.url).toBe(`https://hub.test:8081/api/exclaves/${EXCLAVE_ID}/enroll`);
  });

  test("a missing enrollment token is an actionable error and stores nothing", async () => {
    const runtimeDir = tempRuntimeDir();
    await expect(
      resolveClientIdentity(makeConfig({ enrollToken: undefined }), {
        fetchFn: noNetwork,
        env: { MUZZLE_RUNTIME_DIR: runtimeDir },
      }),
    ).rejects.toThrow(/no enrollment token/);
    expect(statSync(identityPaths(runtimeDir).dir, { throwIfNoEntry: false })).toBeUndefined();
  });

  test("plain http is refused for non-loopback hosts", async () => {
    const runtimeDir = tempRuntimeDir();
    await expect(
      resolveClientIdentity(makeConfig({ baseUrl: "http://hub.example.com:8081" }), {
        fetchFn: noNetwork,
        env: { MUZZLE_RUNTIME_DIR: runtimeDir },
      }),
    ).rejects.toThrow(/must be https/);
  });

  test("plain http is allowed for loopback dev setups", async () => {
    for (const baseUrl of [
      "http://localhost:8081",
      "http://127.0.0.1:8081",
      "http://[::1]:8081",
      "http://dev.localhost:8081",
    ]) {
      const runtimeDir = tempRuntimeDir();
      const hub = fakeHub();
      const identity = await resolveClientIdentity(makeConfig({ baseUrl }), {
        fetchFn: hub.fetchFn,
        env: { MUZZLE_RUNTIME_DIR: runtimeDir },
      });
      expect(identity.source).toBe("enrolled");
      expect(hub.requests).toHaveLength(1);
    }
  });

  test("plain http non-loopback needs the explicit opt-in: embedded flag or runtime env (0.10.11)", async () => {
    // Default stays fail-closed: no flag, no runtime env.
    const refusedDir = tempRuntimeDir();
    await expect(
      resolveClientIdentity(makeConfig({ baseUrl: "http://muzzle:8081" }), {
        fetchFn: noNetwork,
        env: { MUZZLE_RUNTIME_DIR: refusedDir },
      }),
    ).rejects.toThrow(/must be https/);
    // An explicit false changes nothing.
    await expect(
      resolveClientIdentity(makeConfig({ baseUrl: "http://muzzle:8081", enrollAllowHttp: false }), {
        fetchFn: noNetwork,
        env: { MUZZLE_RUNTIME_DIR: tempRuntimeDir() },
      }),
    ).rejects.toThrow(/must be https/);

    // The embedded build flag enables it…
    const flagDir = tempRuntimeDir();
    const flagHub = fakeHub();
    const flagIdentity = await resolveClientIdentity(
      makeConfig({ baseUrl: "http://muzzle:8081", enrollAllowHttp: true }),
      { fetchFn: flagHub.fetchFn, env: { MUZZLE_RUNTIME_DIR: flagDir } },
    );
    expect(flagIdentity.source).toBe("enrolled");
    expect(flagHub.requests).toHaveLength(1);
    expect(flagHub.requests[0]?.url).toBe(`http://muzzle:8081/api/exclaves/${EXCLAVE_ID}/enroll`);

    // …and so does the runtime env on a binary built without the flag.
    const envDir = tempRuntimeDir();
    const envHub = fakeHub();
    const envIdentity = await resolveClientIdentity(makeConfig({ baseUrl: "http://muzzle:8081" }), {
      fetchFn: envHub.fetchFn,
      env: { MUZZLE_RUNTIME_DIR: envDir, MUZZLE_ENROLL_ALLOW_HTTP: "1" },
    });
    expect(envIdentity.source).toBe("enrolled");
    expect(envHub.requests).toHaveLength(1);
  });

  test("the opt-in HTTP warning is loud but never leaks the token or the URL (0.10.11)", async () => {
    const runtimeDir = tempRuntimeDir();
    const hub = fakeHub();
    const logs: string[] = [];
    await resolveClientIdentity(
      makeConfig({ baseUrl: "http://muzzle:8081", enrollAllowHttp: true }),
      {
        fetchFn: hub.fetchFn,
        env: { MUZZLE_RUNTIME_DIR: runtimeDir },
        log: (msg) => logs.push(msg),
      },
    );
    const warning = logs.find((line) => line.includes("WARNING"));
    expect(warning).toBeDefined();
    expect(warning).toContain("plain HTTP");
    // Non-secret: no enrollment token, no hub URL in any log line.
    for (const line of logs) {
      expect(line).not.toContain(ENROLL_TOKEN);
      expect(line).not.toContain("muzzle:8081");
    }
  });

  test("the https path is unchanged by the opt-in flag: no warning, same request (0.10.11)", async () => {
    const runtimeDir = tempRuntimeDir();
    const hub = fakeHub();
    const logs: string[] = [];
    const identity = await resolveClientIdentity(makeConfig({ enrollAllowHttp: true }), {
      fetchFn: hub.fetchFn,
      env: { MUZZLE_RUNTIME_DIR: runtimeDir },
      log: (msg) => logs.push(msg),
    });
    expect(identity.source).toBe("enrolled");
    expect(hub.requests[0]?.url).toBe(`https://hub.test:8081/api/exclaves/${EXCLAVE_ID}/enroll`);
    expect(logs.some((line) => line.includes("WARNING"))).toBe(false);
  });

  test("a non-200 answer names the status only and stores nothing", async () => {
    const runtimeDir = tempRuntimeDir();
    const hub = fakeHub({ status: 401 });
    await expect(
      resolveClientIdentity(makeConfig(), {
        fetchFn: hub.fetchFn,
        env: { MUZZLE_RUNTIME_DIR: runtimeDir },
      }),
    ).rejects.toThrow(/status 401/);
    expect(statSync(identityPaths(runtimeDir).dir, { throwIfNoEntry: false })).toBeUndefined();
  });
});

describe("resolveClientIdentity — fail-closed verification of the issued certificate", () => {
  async function expectRejectedAndNothingStored(options: FakeHubOptions, pattern: RegExp) {
    const runtimeDir = tempRuntimeDir();
    const hub = fakeHub(options);
    await expect(
      resolveClientIdentity(makeConfig(), {
        fetchFn: hub.fetchFn,
        env: { MUZZLE_RUNTIME_DIR: runtimeDir },
      }),
    ).rejects.toThrow(pattern);
    // Fail closed: no identity files, no runtime dir created.
    const paths = identityPaths(runtimeDir);
    expect(statSync(paths.certPath, { throwIfNoEntry: false })).toBeUndefined();
    expect(statSync(paths.keyPath, { throwIfNoEntry: false })).toBeUndefined();
  }

  test("a certificate issued for the wrong CN is refused", async () => {
    await expectRejectedAndNothingStored({ wrongCn: true }, /did not verify/);
  });

  test("a certificate for a different key than the CSR is refused", async () => {
    await expectRejectedAndNothingStored({ wrongKey: true }, /did not verify/);
  });

  test("a certificate not signed by the pinned Hub key is refused", async () => {
    await expectRejectedAndNothingStored({ rogueIssuer: true }, /did not verify/);
  });

  test("a certificate signed by any pinned server cert verifies (mid-rotation, review follow-up)", async () => {
    // Rotation in flight: the Hub already issues with its NEXT TLS key while
    // the binary pins [current, next] — the primary pin alone would refuse
    // this enrollment, any-pin verification accepts it.
    const runtimeDir = tempRuntimeDir();
    const hubNext = createSelfSignedCert({ cn: "hub-next", algorithm: "ed25519", days: 2 });
    const hub = fakeHub({ issuerKeyPem: hubNext.keyPem });
    const config = makeConfig({
      serverCert: HUB.certPem,
      serverCerts: [HUB.certPem, hubNext.certPem],
    });
    const identity = await resolveClientIdentity(config, {
      fetchFn: hub.fetchFn,
      env: { MUZZLE_RUNTIME_DIR: runtimeDir },
    });
    expect(identity.source).toBe("enrolled");
    // And the mirror negative: pinning ONLY the old cert refuses the next-key issuance.
    const staleDir = tempRuntimeDir();
    const staleHub = fakeHub({ issuerKeyPem: hubNext.keyPem });
    await expect(
      resolveClientIdentity(makeConfig(), {
        fetchFn: staleHub.fetchFn,
        env: { MUZZLE_RUNTIME_DIR: staleDir },
      }),
    ).rejects.toThrow(/did not verify/);
  });

  test("a malformed JSON answer is refused", async () => {
    await expectRejectedAndNothingStored({ rawBody: "this is not json" }, /not valid JSON/);
  });

  test("an answer that fails the response DTO is refused", async () => {
    await expectRejectedAndNothingStored({ malformedDto: true }, /malformed/);
  });

  test("a tampered answer never echoes the enrollment token", async () => {
    const runtimeDir = tempRuntimeDir();
    const hub = fakeHub({ status: 401 });
    const failure = await resolveClientIdentity(makeConfig(), {
      fetchFn: hub.fetchFn,
      env: { MUZZLE_RUNTIME_DIR: runtimeDir },
    }).catch((error: unknown) => error as Error);
    expect(failure).toBeInstanceOf(Error);
    expect((failure as Error).message).not.toContain(ENROLL_TOKEN);
  });
});

describe("resolveStoredIdentity — the installer's read-only variant", () => {
  test("embedded credentials win", () => {
    const identity = resolveStoredIdentity(
      makeConfig({ clientCert: "embedded-cert", clientKey: "embedded-key" }),
      { fetchFn: noNetwork, env: { MUZZLE_RUNTIME_DIR: tempRuntimeDir() } },
    );
    expect(identity).toEqual({
      clientCert: "embedded-cert",
      clientKey: "embedded-key",
      source: "embedded",
    });
  });

  test("a valid stored identity is returned; none exists yields null", async () => {
    const runtimeDir = tempRuntimeDir();
    const env = { MUZZLE_RUNTIME_DIR: runtimeDir };
    const config = makeConfig();

    expect(resolveStoredIdentity(config, { fetchFn: noNetwork, env })).toBeNull();

    const hub = fakeHub();
    const enrolled = await resolveClientIdentity(config, { fetchFn: hub.fetchFn, env });
    const stored = resolveStoredIdentity(config, { fetchFn: noNetwork, env });
    expect(stored?.source).toBe("stored");
    expect(stored?.clientCert).toBe(enrolled.clientCert);
    expect(stored?.clientKey).toBe(enrolled.clientKey);
  });

  test("an invalid stored identity yields null (never a throw, never a write)", async () => {
    const runtimeDir = tempRuntimeDir();
    const env = { MUZZLE_RUNTIME_DIR: runtimeDir };
    const hub = fakeHub();
    await resolveClientIdentity(makeConfig(), { fetchFn: hub.fetchFn, env });
    writeFileSync(identityPaths(runtimeDir).keyPath, "tampered-key-material");

    expect(resolveStoredIdentity(makeConfig(), { fetchFn: noNetwork, env })).toBeNull();
  });

  test("no exclave id and no embedded identity yields null", () => {
    expect(
      resolveStoredIdentity(makeConfig({ exclaveId: "" }), {
        fetchFn: noNetwork,
        env: { MUZZLE_RUNTIME_DIR: tempRuntimeDir() },
      }),
    ).toBeNull();
  });
});

describe("enroll constants", () => {
  test("the default enrollment algorithm and file names are the contract's", () => {
    expect(DEFAULT_ENROLL_ALGORITHM).toBe("ml-dsa-65");
    expect(IDENTITY_CERT_FILE).toBe("identity-cert.pem");
    expect(IDENTITY_KEY_FILE).toBe("identity-key.pem");
  });
});
