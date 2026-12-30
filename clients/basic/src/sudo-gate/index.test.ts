import { afterEach, describe, expect, test } from "bun:test";
import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { ExecdSignatureVerifyFn } from "@muzzle/node-kit/crypto";
import { execdSystemdUnit } from "@muzzle/protocol/daemon-unit";
import { compareSemVer, parseSemVer } from "@muzzle/protocol/execd";
import type { SudoExecdDownloadTokenResult } from "@muzzle/protocol/sudo";
import type { Config } from "../config";
import {
  assertSudoGateHubScheme,
  type ExecFn,
  type ExecResult,
  type FetchFn,
  isSudoGateInvocation,
  parseSudoGateArgs,
  redactToken,
  runSudoGate,
  SUDO_GATE_ROOT_PATH,
  SUDO_GATE_USAGE,
  type SudoGateDeps,
} from "./index";
import type { SudoGatePaths } from "./paths";

/**
 * The installer end to end in a temp root: every root-only effect (apt/group/
 * systemd) goes through the `exec` seam, the network through `fetch`, and every
 * file lands under a `SudoGatePaths` temp tree. What is pinned here is the
 * order and the decisions — self-install/re-exec, the account validation, the
 * sha256 check, the downgrade refusal, the `host.json` union, "keys only when
 * absent", the group membership and the systemd verb.
 */

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempRoot(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-sudo-gate-"));
  dirs.push(dir);
  return dir;
}

const PASSWD = ["root:x:0:0:root:/root:/bin/bash", "agent:x:1001:1001::/home/agent:/bin/sh"].join(
  "\n",
);

function hostFixture(): { root: string; paths: SudoGatePaths } {
  const root = tempRoot();
  const etc = join(root, "etc");
  mkdirSync(join(etc, "sudoers.d"), { recursive: true });
  writeFileSync(join(etc, "passwd"), PASSWD);
  writeFileSync(join(etc, "group"), ["root:x:0:", "users:x:100:", "agent:x:1001:"].join("\n"));
  writeFileSync(join(etc, "sudoers"), "Defaults env_reset\n");
  mkdirSync(join(root, "run", "systemd", "system"), { recursive: true });
  return {
    root,
    paths: {
      passwd: join(etc, "passwd"),
      group: join(etc, "group"),
      sudoers: join(etc, "sudoers"),
      sudoersDir: join(etc, "sudoers.d"),
      configDir: etc,
      grantKeys: join(etc, "grant-keys.json"),
      execdBinary: join(root, "usr", "local", "sbin", "muzzle-execd"),
      hostState: join(root, "var", "lib", "muzzle-execd", "host.json"),
      unit: join(root, "etc", "systemd", "system", "muzzle-execd.service"),
      systemdDir: join(root, "run", "systemd", "system"),
      socket: join(root, "run", "muzzle", "exec.sock"),
    },
  };
}

/**
 * `<root>/home/agent/.local/share/muzzle/<id>/muzzle-mcp` — the agent's
 * user-owned runtime binary (`docs/design/self-update.md`). Derived from
 * `paths.configDir` (`<root>/etc`) so a test only needs the paths it already has.
 */
function homeBinary(paths: SudoGatePaths): string {
  return join(
    dirname(paths.configDir),
    "home",
    "agent",
    ".local",
    "share",
    "muzzle",
    CONFIG.exclaveId,
    "muzzle-mcp",
  );
}

const CONFIG: Config = {
  baseUrl: "https://hub.test:8081",
  exclaveId: "ex_b9b8d009",
  tcpPort: 8443,
  clientCert: "cert",
  clientKey: "key",
  serverCert: "pin",
  serverCerts: ["pin"],
  execdSocketPath: "/run/muzzle/exec.sock",
  execdVersionAllowed: "*",
  version: "0.2.0",
};

function sha256(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** The fake execd binary every download test serves, and its digest. */
const FAKE_EXECD_BYTES = new TextEncoder().encode("#!/bin/sh\necho execd\n");
const FAKE_EXECD_SHA256 = sha256(FAKE_EXECD_BYTES);

/**
 * Test-only release keypairs (T24a), generated in-test and never secrets.
 * The fake Hub signs with the FIRST key and the injected verify seam
 * verifies with it; the second key exercises the wrong-key refusal.
 */
const TEST_RELEASE_KEY = generateKeyPairSync("ed25519");
const WRONG_RELEASE_KEY = generateKeyPairSync("ed25519");

function signB64(bytes: Uint8Array, key = TEST_RELEASE_KEY): string {
  return sign(null, bytes, key.privateKey).toString("base64");
}

const testVerifySignature: ExecdSignatureVerifyFn = (bytes, signatureB64) => {
  try {
    return verify(null, bytes, TEST_RELEASE_KEY.publicKey, Buffer.from(signatureB64, "base64"));
  } catch {
    return false;
  }
};

/** The signature every fake download carries unless a test overrides it. */
const FAKE_EXECD_SIGNATURE = signB64(FAKE_EXECD_BYTES);

/**
 * A REAL grant-signing public key for the fixtures — the installer validates
 * a candidate key set with the same shared validator the daemon runs at
 * startup (kid = sha256(spkiDer).slice(0, 16), alg must match the PEM), so a
 * placeholder PEM would now be refused before anything is written. Test-only
 * key, generated here, never a secret.
 */
const TEST_GRANT_KEY = (() => {
  const { publicKey } = generateKeyPairSync("ed25519");
  const spkiDer = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  return {
    kid: createHash("sha256").update(spkiDer).digest("hex").slice(0, 16),
    alg: "ed25519",
    pubPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
})();

/** A valid grant-keys.json document carrying the test key. */
function validGrantKeysJson(): string {
  return JSON.stringify({ v: 1, keys: [TEST_GRANT_KEY] });
}

/** A fake `exec` that answers `--version`, systemctl and the group commands. */
function fakeExec(
  options: { versions?: Record<string, string>; defaultVersion?: string; active?: boolean } = {},
): ExecFn {
  const calls: string[][] = [];
  const exec: ExecFn = (argv) => {
    calls.push(argv);
    const binary = argv[0] ?? "";
    if (argv[1] === "--version") {
      const version = options.versions?.[binary] ?? options.defaultVersion ?? "2.0.0";
      return { status: 0, stdout: `${version}\n`, stderr: "" };
    }
    if (binary === "systemctl") {
      if (argv[1] === "is-active") {
        return { status: options.active === false ? 3 : 0, stdout: "", stderr: "" };
      }
      return { status: 0, stdout: "", stderr: "" };
    }
    return { status: 0, stdout: "", stderr: "" };
  };
  (exec as unknown as { calls: string[][] }).calls = calls;
  return exec;
}

function callsOf(exec: ExecFn): string[][] {
  return (exec as unknown as { calls: string[][] }).calls ?? [];
}

/** The download + signing-keys seam; records every URL and Authorization header. */
function fakeFetch(
  options: {
    execdVersion?: string;
    headerSha256?: string | null;
    /** T24a: the x-execd-signature header value; null omits the header. */
    headerSignature?: string | null;
    /** T24a: the served bytes (default FAKE_EXECD_BYTES). */
    bytes?: Uint8Array;
    /** T24a: the bytes the served signature covers (default: the served bytes). */
    signOver?: Uint8Array;
    status?: number;
    grantKeysJson?: string;
    keysStatus?: number;
  } = {},
): { fetch: FetchFn; urls: string[]; authorizations: Array<string | undefined> } {
  const urls: string[] = [];
  const authorizations: Array<string | undefined> = [];
  const bytes = options.bytes ?? FAKE_EXECD_BYTES;
  const signature =
    options.headerSignature === undefined
      ? signB64(options.signOver ?? bytes)
      : options.headerSignature;
  const fetchFn: FetchFn = async (url, init) => {
    urls.push(url);
    authorizations.push(init?.authorization);
    if (url.includes("/api/execd/download")) {
      const status = options.status ?? 200;
      return {
        status,
        header: (name) => {
          const lower = name.toLowerCase();
          if (lower === "x-execd-sha256") {
            return options.headerSha256 === undefined ? sha256(bytes) : options.headerSha256;
          }
          if (lower === "x-execd-signature") return signature;
          return null;
        },
        bytes: async () => bytes,
      };
    }
    const keysBody = new TextEncoder().encode(
      JSON.stringify({
        grantKeysJson: options.grantKeysJson ?? validGrantKeysJson(),
      }),
    );
    return {
      status: options.keysStatus ?? 200,
      header: () => null,
      bytes: async () => keysBody,
    };
  };
  return { fetch: fetchFn, urls, authorizations };
}

/** The well-formed token the fake mint returns. */
const MINTED_TOKEN = `exd_${"a".repeat(64)}`;

/**
 * The mTLS mint seam: one fixed well-formed token, counting the calls. A run
 * that needs no network must never call it; a run that fetches keys and the
 * binary must call it exactly once (one token serves both). The promised
 * sha256 defaults to the digest of the bytes `fakeFetch` serves, so the
 * mint-vs-header cross-check passes unless a test overrides it.
 */
function fakeMint(
  options: {
    token?: string;
    sha256?: string;
    /** T24a: the promised release signature; null omits it (unsigned mint). */
    signatureB64?: string | null;
  } = {},
): {
  mintDownloadToken: (config: Config) => Promise<SudoExecdDownloadTokenResult>;
  calls: () => number;
} {
  let count = 0;
  return {
    mintDownloadToken: async () => {
      count += 1;
      const signatureB64 =
        options.signatureB64 === undefined ? FAKE_EXECD_SIGNATURE : options.signatureB64;
      return {
        token: options.token ?? MINTED_TOKEN,
        target: "bun-linux-x64",
        version: "2.0.0",
        sha256: options.sha256 ?? FAKE_EXECD_SHA256,
        ...(signatureB64 === null ? {} : { signatureB64 }),
        url: "/api/execd/download",
        expiresAt: "2026-01-01T00:10:00.000Z",
      };
    },
    calls: () => count,
  };
}

/**
 * T24a: every `runSudoGate` call in this file goes through this wrapper,
 * which injects the in-test keypair's signature verifier (the production
 * default pins the real release public key, which cannot sign these fakes).
 * A test that needs a different verifier passes `verifyExecdSignature` in
 * deps — the explicit dep wins over the wrapper's default.
 */
function runGate(argv: readonly string[], deps: SudoGateDeps = {}): Promise<number> {
  return runSudoGate(argv, { verifyExecdSignature: testVerifySignature, ...deps });
}

/** The stat seam that makes a temp tree look like a root-owned install path. */
function rootOwnedStat(): (path: string) => {
  isDirectory(): boolean;
  isFile(): boolean;
  uid: number;
  mode: number;
} {
  return (path: string) => ({
    isDirectory: () => !path.endsWith("muzzle-mcp") && !path.endsWith(".download"),
    isFile: () => path.endsWith("muzzle-mcp") || path.endsWith(".download"),
    uid: 0,
    mode: 0o755,
  });
}

/** The installed binary's bytes, so a test can see whether they were rewritten. */
const INSTALLED_BYTES = "installed-execd\n";

/**
 * A host that has already been installed once: the exclave copy, an executor
 * binary and a `grant-keys.json` are all in place, so a re-run needs no token.
 */
function installedFixture(): { root: string; paths: SudoGatePaths; target: string } {
  const { root, paths } = hostFixture();
  const target = homeBinary(paths);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, "binary-v2");
  mkdirSync(dirname(paths.execdBinary), { recursive: true });
  writeFileSync(paths.execdBinary, INSTALLED_BYTES);
  mkdirSync(dirname(paths.grantKeys), { recursive: true });
  writeFileSync(
    paths.grantKeys,
    JSON.stringify({ v: 1, keys: [{ kid: "aaaaaaaaaaaaaaaa", alg: "ed25519", pubPem: "PEM" }] }),
  );
  return { root, paths, target };
}

/** One `--probe` answer, shaped exactly as `muzzle-execd --probe` prints it. */
const PROBE_OK = {
  ok: true,
  result: {
    available: true,
    version: "2.0.0",
    os: "linux",
    arch: "x64",
    hostId: "host_probe",
    pinnedGrantKids: ["aaaaaaaaaaaaaaaa"],
    callerUid: 1001,
  },
};

/**
 * A fake `exec` for the two commands these tests are about: the installed
 * binary's `--version` and the agent-uid probe. Everything else (systemctl,
 * groupadd, usermod) succeeds silently.
 */
function fakeHostExec(options: { version?: string; probe: ExecResult }): ExecFn {
  const calls: string[][] = [];
  const exec: ExecFn = (argv) => {
    calls.push(argv);
    if (argv[1] === "--version") {
      return { status: 0, stdout: `${options.version ?? "2.0.0"}\n`, stderr: "" };
    }
    if (argv.includes("--probe")) return options.probe;
    return { status: 0, stdout: "", stderr: "" };
  };
  (exec as unknown as { calls: string[][] }).calls = calls;
  return exec;
}

/** The probe argv, i.e. every call that carries `--probe`. */
function probeCalls(exec: ExecFn): string[][] {
  return callsOf(exec).filter((call) => call.includes("--probe"));
}

describe("the hub URL scheme gate (T14 local outbound policy)", () => {
  test("https hub URLs are accepted", () => {
    expect(() => assertSudoGateHubScheme("https://hub.example.com:8081")).not.toThrow();
  });

  test("plain http to a non-loopback host is refused", () => {
    expect(() => assertSudoGateHubScheme("http://hub.example.com:8081")).toThrow(/https/u);
    expect(() => assertSudoGateHubScheme("http://192.168.1.10:8081")).toThrow(/https/u);
  });

  test("loopback plain http is the explicit dev opt-in", () => {
    expect(() => assertSudoGateHubScheme("http://127.0.0.1:3000")).not.toThrow();
    expect(() => assertSudoGateHubScheme("http://localhost:3000")).not.toThrow();
    expect(() => assertSudoGateHubScheme("http://[::1]:3000")).not.toThrow();
  });

  test("non-http(s) schemes and non-URLs are refused", () => {
    expect(() => assertSudoGateHubScheme("ftp://hub.example.com")).toThrow(/https/u);
    expect(() => assertSudoGateHubScheme("not a url")).toThrow(/absolute URL/u);
  });
});

describe("parseSudoGateArgs", () => {
  test("is recognised only by the --sudo-gate marker", () => {
    expect(isSudoGateInvocation(["node", "--sudo-gate", "--allow-uid", "1001"])).toBe(true);
    expect(isSudoGateInvocation(["--allow-uid", "1001"])).toBe(false);
  });

  test("parses every flag, spaced and inline", () => {
    const options = parseSudoGateArgs([
      "--sudo-gate",
      "--allow-uid",
      "1001",
      "--execd-file",
      "/tmp/execd",
      "--execd-sha256",
      "A".repeat(64),
      "--grant-keys-file=/tmp/keys.json",
      "--force-downgrade",
    ]);
    expect(options).toEqual({
      allowUid: 1001,
      agentUser: null,
      execdFile: "/tmp/execd",
      execdSha256: "a".repeat(64),
      allowUnverifiedExecdFile: false,
      allowUnsignedExecd: false,
      grantKeysFile: "/tmp/keys.json",
      forceDowngrade: true,
      help: false,
    });
  });

  test("refuses --token and --token-file with an actionable message", () => {
    // The installer mints its own token over mTLS; an old Console command
    // carrying --token must fail loudly, never silently ignore the flag.
    expect(() => parseSudoGateArgs(["--token", "abc"])).toThrow(/no longer accepted/);
    expect(() => parseSudoGateArgs(["--token=abc"])).toThrow(/no longer accepted/);
    expect(() => parseSudoGateArgs(["--token-file", "/tmp/t"])).toThrow(/no longer accepted/);
    expect(() => parseSudoGateArgs(["--token", "abc"])).toThrow(/--execd-file/);
  });

  test("refuses a uid 0, an empty user and unknown flags", () => {
    expect(() => parseSudoGateArgs(["--allow-uid", "0"])).toThrow(/uid 0/);
    expect(() => parseSudoGateArgs(["--agent-user", "  "])).toThrow(/must not be empty/);
    expect(() => parseSudoGateArgs(["--frobnicate"])).toThrow(/unknown argument/);
    expect(() => parseSudoGateArgs(["--allow-uid"])).toThrow(/requires a value/);
    expect(() => parseSudoGateArgs(["--execd-sha256", "zz"])).toThrow(/64-char hex/);
    expect(() => parseSudoGateArgs(["--execd-sha256", "a".repeat(64)])).toThrow(
      /only makes sense with --execd-file/,
    );
    expect(() => parseSudoGateArgs(["--allow-unverified-execd-file"])).toThrow(
      /only makes sense with --execd-file/,
    );
  });

  test("0.10.4 T12: parses the explicit unverified-opt-in flag", () => {
    const options = parseSudoGateArgs([
      "--sudo-gate",
      "--allow-uid",
      "1001",
      "--execd-file",
      "/tmp/execd",
      "--allow-unverified-execd-file",
    ]);
    expect(options.allowUnverifiedExecdFile).toBe(true);
    expect(options.execdSha256).toBeNull();
  });

  test("an unknown flag never echoes its inline value", () => {
    // `--typo=<secret>` must not reach the error message: only the flag name.
    const secret = "s3cr3t-inline-value";
    let message = "";
    try {
      parseSudoGateArgs(["--sudo-gate", `--typo=${secret}`]);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toBe("unknown argument: --typo");
    expect(message).not.toContain(secret);
  });

  test("redactToken masks exd_ tokens at the 16-hex threshold and leaves other text alone", () => {
    expect(redactToken(`token exd_${"a".repeat(64)} leaked`)).toBe("token exd_<redacted> leaked");
    expect(redactToken(`exd_${"a".repeat(16)}`)).toBe("exd_<redacted>");
    expect(redactToken(`exd_${"a".repeat(15)}`)).toBe(`exd_${"a".repeat(15)}`);
    expect(redactToken("no token here")).toBe("no token here");
  });

  test("a parse error on stderr never carries a token-shaped argument", async () => {
    // A bare token-shaped argument is an unknown flag, so the flag-only
    // message still names it — the stderr boundary must redact it.
    const token = `exd_${"b".repeat(64)}`;
    const writes: string[] = [];
    const original = process.stderr.write;
    process.stderr.write = ((chunk: unknown) => {
      writes.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;
    try {
      const code = await runGate(["--sudo-gate", token]);
      expect(code).toBe(2);
    } finally {
      process.stderr.write = original;
    }
    const out = writes.join("");
    expect(out).toContain("unknown argument: exd_<redacted>");
    expect(out).not.toContain(token);
  });

  test("usage documents every flag, no token flag, and the never-creates rule", () => {
    for (const flag of [
      "--allow-uid",
      "--agent-user",
      "--execd-file",
      "--execd-sha256",
      "--allow-unverified-execd-file",
      "--allow-unsigned-execd",
      "--grant-keys-file",
      "--force-downgrade",
    ]) {
      expect(SUDO_GATE_USAGE).toContain(flag);
    }
    // The secret-free flow: no token flag is documented anymore.
    expect(SUDO_GATE_USAGE).not.toContain("--token");
    expect(SUDO_GATE_USAGE).toContain("never creates the agent user");
    expect(SUDO_GATE_USAGE).toContain("mTLS");
  });
});

describe("version handling (shared @muzzle/protocol/execd SemVer)", () => {
  test("parseSemVer accepts a bare and a v-prefixed SemVer, rejects the rest", () => {
    expect(parseSemVer("2.0.0")).toEqual({ major: "2", minor: "0", patch: "0", prerelease: [] });
    expect(parseSemVer("v1.4.5\n")).toEqual({ major: "1", minor: "4", patch: "5", prerelease: [] });
    expect(parseSemVer("2.1")).toBeNull();
    expect(parseSemVer("nightly")).toBeNull();
  });

  test("compareSemVer orders by major, then minor, then patch", () => {
    expect(compareSemVer("2.0.0", "1.9.9")).toBeGreaterThan(0);
    expect(compareSemVer("2.0.0", "2.0.0")).toBe(0);
    expect(compareSemVer("2.0.0", "2.1.0")).toBeLessThan(0);
    expect(compareSemVer("2.0.1", "2.0.2")).toBeLessThan(0);
    // The installed 2.0.0 is naturally older than the 2.1.0 release.
    expect(compareSemVer("2.0.0", "2.1.0")).toBeLessThan(0);
  });
});

describe("runSudoGate", () => {
  test("refuses to run as a non-root user", async () => {
    const { paths } = hostFixture();
    const lines: string[] = [];
    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 1000,
      config: CONFIG,
      log: (line) => lines.push(line),
    });
    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("run it with sudo");
  });

  test("refuses on a host without systemd", async () => {
    const { paths, root } = hostFixture();
    rmSync(join(root, "run", "systemd"), { recursive: true, force: true });
    const lines: string[] = [];
    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      log: (line) => lines.push(line),
    });
    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("no systemd on this host");
  });

  test("refuses a binary built without an exclave id", async () => {
    const { paths } = hostFixture();
    const lines: string[] = [];
    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: { ...CONFIG, exclaveId: "" },
      log: (line) => lines.push(line),
    });
    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("MUZZLE_EMBED_EXCLAVE_ID");
  });

  test("an enrollment-era binary with no stored identity gets an actionable error", async () => {
    // 0.10.10: the binary carries no embedded client key; the installer reads
    // the identity the agent stored on its first run — read-only, resolved
    // with the AGENT user's home. Nobody started the agent yet, so the mint
    // refuses with an actionable error instead of a confusing mTLS failure.
    const { paths, root } = hostFixture();
    // The agent's home inside the temp root, so the stored-identity lookup
    // never touches the real filesystem.
    const agentHome = join(root, "home", "agent");
    writeFileSync(
      paths.passwd,
      ["root:x:0:0:root:/root:/bin/bash", `agent:x:1001:1001::${agentHome}:/bin/sh`].join("\n"),
    );
    const source = join(root, "Downloads", "muzzle-mcp");
    mkdirSync(dirname(source), { recursive: true });
    writeFileSync(source, "binary-v2");
    // The runtime-dir resolution honors the process env first; keep it out.
    const savedXdg = process.env.XDG_DATA_HOME;
    const savedRuntime = process.env.MUZZLE_RUNTIME_DIR;
    delete process.env.XDG_DATA_HOME;
    delete process.env.MUZZLE_RUNTIME_DIR;
    const lines: string[] = [];
    try {
      const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
        paths,
        getuid: () => 0,
        config: { ...CONFIG, clientCert: undefined, clientKey: undefined },
        binaryPath: source,
        stat: rootOwnedStat(),
        exec: fakeExec({}),
        log: (line) => lines.push(line),
      });
      expect(code).toBe(1);
    } finally {
      if (savedXdg === undefined) delete process.env.XDG_DATA_HOME;
      else process.env.XDG_DATA_HOME = savedXdg;
      if (savedRuntime === undefined) delete process.env.MUZZLE_RUNTIME_DIR;
      else process.env.MUZZLE_RUNTIME_DIR = savedRuntime;
    }
    expect(lines.join("\n")).toContain("no mTLS identity available");
    expect(lines.join("\n")).toContain("Start the agent once first");
    // Root never writes the agent runtime dir — not even on the failure path.
    expect(existsSync(join(agentHome, ".local", "share", "muzzle", CONFIG.exclaveId))).toBe(false);
  });

  test("never copies itself into the agent's runtime directory", async () => {
    // The runtime binary is user-owned and replaced by the agent's own updater
    // (docs/design/self-update.md): root must not write it, or the installer
    // would pin a stale copy the updater can never touch again.
    const { paths, root } = hostFixture();
    const source = join(root, "Downloads", "muzzle-mcp");
    mkdirSync(dirname(source), { recursive: true });
    writeFileSync(source, "binary-v2");
    const lines: string[] = [];

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001", "--execd-file", "/x"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: source,
      stat: rootOwnedStat(),
      log: (line) => lines.push(line),
      exec: fakeExec({}),
    });

    // The install itself fails only because the fake download is not a real
    // executor; what matters here is that no runtime copy appeared.
    expect(code).toBe(1);
    expect(existsSync(homeBinary(paths))).toBe(false);
    expect(lines.join("\n")).toContain(`source — ${source}`);
  });

  test("refuses to install from a world-writable source", async () => {
    const { paths, root } = hostFixture();
    const source = join(root, "tmp", "muzzle-mcp");
    mkdirSync(dirname(source), { recursive: true });
    writeFileSync(source, "binary-v2");
    const lines: string[] = [];

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: source,
      // Every component is world-writable: the classic /tmp download.
      stat: (path) => ({
        isDirectory: () => !path.endsWith("muzzle-mcp"),
        isFile: () => path.endsWith("muzzle-mcp"),
        uid: 0,
        mode: path.endsWith("muzzle-mcp") ? 0o100666 : 0o40777,
      }),
      log: (line) => lines.push(line),
    });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("is not a trustworthy source");
    expect(lines.join("\n")).toContain("group/world writable");
  });

  test("warns about a runtime directory the agent does not own", async () => {
    // An already-installed host: execd and grant keys are in place, so the run
    // reaches the posture report without a token.
    const { paths, root } = installedFixture();
    const source = join(root, "Downloads", "muzzle-mcp");
    mkdirSync(dirname(source), { recursive: true });
    writeFileSync(source, "binary-v2");
    // The agent's home comes from /etc/passwd (`/home/agent`), so this is the
    // directory the installer inspects — and it never writes it.
    const runtimeDir = `/home/agent/.local/share/muzzle/${CONFIG.exclaveId}`;
    const lines: string[] = [];

    await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: source,
      // The source chain is trusted; the runtime dir is 0777 and root-owned.
      stat: (path) =>
        path === runtimeDir
          ? { isDirectory: () => true, isFile: () => false, uid: 0, mode: 0o40777 }
          : rootOwnedStat()(path),
      exec: fakeExec({}),
      log: (line) => lines.push(line),
    });

    expect(lines.join("\n")).toContain(`  runtime           ${runtimeDir}/muzzle-mcp`);
    expect(lines.join("\n")).toContain("is owned by uid 0, not the agent uid 1001");
    expect(lines.join("\n")).toContain("is group/world accessible (mode 0777)");
  });

  test("the full flow: download, verify, install, union, keys, group, unit, service", async () => {
    const { paths } = hostFixture();
    const lines: string[] = [];
    // A v1 host still has these two files; v2 ignores them and archives them.
    mkdirSync(paths.configDir, { recursive: true });
    writeFileSync(join(paths.configDir, "executor.json"), "{}\n");
    writeFileSync(join(paths.configDir, "sudo-policy.json"), "{}\n");
    // The service is not running yet on a first install: `enable --now`.
    const exec = fakeExec({ active: false });
    const { fetch: fetchFn, urls, authorizations } = fakeFetch();
    const mint = fakeMint();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec,
      fetch: fetchFn,
      mintDownloadToken: mint.mintDownloadToken,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(0);
    // One mint serves both fetches: keys first (the token is only validated
    // there), then the single-use binary download — token-free URL, token in
    // the Authorization header only.
    expect(mint.calls()).toBe(1);
    expect(urls[0]).toBe("https://hub.test:8081/api/sudo/signing-keys");
    expect(urls[1]).toBe("https://hub.test:8081/api/execd/download");
    expect(authorizations[0]).toBe(`Bearer ${MINTED_TOKEN}`);
    expect(authorizations[1]).toBe(`Bearer ${MINTED_TOKEN}`);
    // No token in any URL.
    expect(urls.every((url) => !url.includes("token="))).toBe(true);

    // The executor binary landed at the install path, mode 0755.
    expect(existsSync(paths.execdBinary)).toBe(true);
    expect(statSync(paths.execdBinary).mode & 0o777).toBe(0o755);

    // host.json: this exclave and uid only.
    const host = JSON.parse(readFileSync(paths.hostState, "utf8"));
    expect(host.allowedUids).toEqual([1001]);
    expect(host.allowedExclaves).toEqual([CONFIG.exclaveId]);
    expect(host.hostId).toMatch(/^host_/);

    // grant-keys.json installed from the Hub, and the unit written from the
    // protocol snippet (so the daemon and the docs cannot drift).
    expect(JSON.parse(readFileSync(paths.grantKeys, "utf8")).keys).toHaveLength(1);
    const unit = readFileSync(paths.unit, "utf8");
    expect(unit).toContain(`ExecStart=${paths.execdBinary}`);
    // The unit body comes from `@muzzle/protocol/daemon-unit`, so the daemon,
    // the installer and the docs cannot disagree about the paths.
    expect(unit).toContain("--host /var/lib/muzzle-execd/host.json");
    expect(unit).toContain(`--keys ${paths.grantKeys}`);
    expect(unit).toContain("ExecReload=/bin/kill -HUP $MAINPID");

    // The socket group was created and the agent added to it; the service was
    // enabled because it was not running.
    const argv = callsOf(exec).map((call) => call.join(" "));
    expect(argv).toContain("groupadd --system muzzle-sudo");
    expect(argv).toContain("usermod -aG muzzle-sudo agent");
    expect(argv).toContain("systemctl daemon-reload");
    expect(argv).toContain("systemctl enable --now muzzle-execd");

    // The summary names the account, the host id and the next step.
    const summary = lines.join("\n");
    expect(summary).toContain("host.json — created");
    expect(summary).toContain("agent (uid 1001)");
    expect(summary).toContain("point the agent's MCP config at");
    // The minted token never reached a log line.
    expect(summary).not.toContain(MINTED_TOKEN);

    // The v1 files are archived, not left looking like active configuration.
    expect(existsSync(join(paths.configDir, "executor.json"))).toBe(false);
    expect(existsSync(join(paths.configDir, "sudo-policy.json"))).toBe(false);
    expect(existsSync(join(paths.configDir, "executor.json.migrated"))).toBe(true);
    expect(existsSync(join(paths.configDir, "sudo-policy.json.migrated"))).toBe(true);
    expect(summary).toContain("archived v1 config");
  });

  test("a downgrade is refused unless --force-downgrade", async () => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    mkdirSync(dirname(paths.execdBinary), { recursive: true });
    writeFileSync(paths.execdBinary, "old");
    const lines: string[] = [];
    // The installed binary reports 2.0.0, outside the allowed range (so the
    // installer downloads); the artifact (staged temp) reports 1.9.0.
    const exec = fakeExec({ versions: { [paths.execdBinary]: "2.0.0" } });
    // The staged artifact is the older 1.9.0 the operator pointed at.
    const execWithStaged: ExecFn = (argv) => {
      if (argv[1] === "--version" && (argv[0] ?? "").includes(".new-")) {
        return { status: 0, stdout: "1.9.0\n", stderr: "" };
      }
      return exec(argv);
    };

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: { ...CONFIG, execdVersionAllowed: "^2.1.0" },
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: execWithStaged,
      fetch: fakeFetch().fetch,
      mintDownloadToken: fakeMint().mintDownloadToken,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("refusing to downgrade muzzle-execd 2.0.0 -> 1.9.0");
    // The working binary was not replaced.
    expect(readFileSync(paths.execdBinary, "utf8")).toBe("old");
  });

  test("a miscalculated sha256 aborts before anything is installed", async () => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    const lines: string[] = [];
    // The header names a digest the served bytes do not have; the mint agrees
    // with the header, so it is the bytes-vs-header check that fires.
    const { fetch: fetchFn } = fakeFetch({ headerSha256: "0".repeat(64) });

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: fakeExec({}),
      fetch: fetchFn,
      mintDownloadToken: fakeMint({ sha256: "0".repeat(64) }).mintDownloadToken,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("failed its sha256 check");
    expect(existsSync(paths.execdBinary)).toBe(false);
  });

  test("a download header that disagrees with the minted sha256 is refused", async () => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    const lines: string[] = [];
    // The mint promised one digest over mTLS; the HTTPS response names
    // another. The artifact is pinned to the mint, so the run refuses before
    // anything is installed — even though the header alone is well-formed and
    // matches the served bytes.
    const { fetch: fetchFn } = fakeFetch();

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: fakeExec({}),
      fetch: fetchFn,
      mintDownloadToken: fakeMint({ sha256: "b".repeat(64) }).mintDownloadToken,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("does not match the sha256 the mTLS mint promised");
    expect(existsSync(paths.execdBinary)).toBe(false);
  });

  test("an existing grant-keys.json is kept and never re-fetched", async () => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    mkdirSync(dirname(paths.grantKeys), { recursive: true });
    const existing = JSON.stringify({
      v: 1,
      keys: [{ kid: "aaaaaaaaaaaaaaaa", alg: "ed25519", pubPem: "PEM" }],
    });
    writeFileSync(paths.grantKeys, existing);
    const { fetch: fetchFn, urls } = fakeFetch();

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: fakeExec({}),
      fetch: fetchFn,
      mintDownloadToken: fakeMint().mintDownloadToken,
      log: () => {},
    });

    expect(code).toBe(0);
    expect(urls.some((url) => url.includes("signing-keys"))).toBe(false);
    expect(readFileSync(paths.grantKeys, "utf8")).toBe(existing);
  });

  test("re-running for a second exclave only appends to host.json", async () => {
    const { paths } = hostFixture();
    const first = homeBinary(paths);
    mkdirSync(dirname(first), { recursive: true });
    writeFileSync(first, "binary-v2");
    const base = {
      paths,
      getuid: () => 0,
      binaryPath: first,
      stat: rootOwnedStat(),
      exec: fakeExec({}),
      fetch: fakeFetch().fetch,
      mintDownloadToken: fakeMint().mintDownloadToken,
      log: () => {},
    };

    expect(await runGate(["--sudo-gate", "--allow-uid", "1001"], { ...base, config: CONFIG })).toBe(
      0,
    );
    const afterFirst = JSON.parse(readFileSync(paths.hostState, "utf8"));

    // A second exclave on the same host: new id, new uid, same hostId. The
    // executor installed by the first run is reusable, so the second run
    // needs no download at all.
    const second = { ...CONFIG, exclaveId: "ex_second" };
    const secondTarget = join(dirname(first), "..", "ex_second", "muzzle-mcp");
    mkdirSync(dirname(secondTarget), { recursive: true });
    writeFileSync(secondTarget, "binary-v2");
    expect(
      await runGate(["--sudo-gate", "--agent-user", "agent"], {
        ...base,
        config: second,
        binaryPath: secondTarget,
      }),
    ).toBe(0);

    const afterSecond = JSON.parse(readFileSync(paths.hostState, "utf8"));
    expect(afterSecond.hostId).toBe(afterFirst.hostId);
    expect(afterSecond.allowedExclaves).toEqual(["ex_b9b8d009", "ex_second"]);
    expect(afterSecond.allowedUids).toEqual([1001]);
  });

  test("a same-version download with DIFFERENT bytes is installed and restarts the daemon (T5)", async () => {
    // The installed 2.0.0 is outside ^2.1.0, so the installer downloads; the
    // artifact also reports 2.0.0. The version string alone would call this
    // "unchanged" and never restart the daemon while the on-disk image
    // changed under it — the SHA-256 byte comparison catches it.
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    mkdirSync(dirname(paths.execdBinary), { recursive: true });
    writeFileSync(paths.execdBinary, "old-bytes");
    mkdirSync(dirname(paths.unit), { recursive: true });
    writeFileSync(
      paths.unit,
      execdSystemdUnit({ binaryPath: paths.execdBinary, configDir: paths.configDir }),
    );
    const exec = fakeExec({ active: true, versions: { [paths.execdBinary]: "2.0.0" } });
    const lines: string[] = [];

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: { ...CONFIG, execdVersionAllowed: "^2.1.0" },
      binaryPath: target,
      stat: rootOwnedStat(),
      exec,
      fetch: fakeFetch().fetch,
      mintDownloadToken: fakeMint().mintDownloadToken,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(0);
    const argv = callsOf(exec).map((call) => call.join(" "));
    expect(argv).toContain("systemctl restart muzzle-execd");
    expect(argv).not.toContain("systemctl reload muzzle-execd");
    expect(lines.join("\n")).toContain("— replaced 2.0.0 -> 2.0.0 (same version, different bytes)");
    // The new bytes are on disk.
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(
      new TextDecoder().decode(FAKE_EXECD_BYTES),
    );
  });

  test("a same-version download with IDENTICAL bytes stays unchanged and only reloads (T5)", async () => {
    // Same shape as the byte-change test, but the installed file already
    // carries exactly the artifact bytes: the SHA-256 comparison says
    // unchanged, so a SIGHUP (host.json + grant-keys.json re-read) suffices,
    // never a restart.
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    mkdirSync(dirname(paths.execdBinary), { recursive: true });
    writeFileSync(paths.execdBinary, FAKE_EXECD_BYTES);
    mkdirSync(dirname(paths.unit), { recursive: true });
    writeFileSync(
      paths.unit,
      execdSystemdUnit({ binaryPath: paths.execdBinary, configDir: paths.configDir }),
    );
    const exec = fakeExec({ active: true, versions: { [paths.execdBinary]: "2.0.0" } });
    const lines: string[] = [];

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: { ...CONFIG, execdVersionAllowed: "^2.1.0" },
      binaryPath: target,
      stat: rootOwnedStat(),
      exec,
      fetch: fakeFetch().fetch,
      mintDownloadToken: fakeMint().mintDownloadToken,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(0);
    const argv = callsOf(exec).map((call) => call.join(" "));
    expect(argv).toContain("systemctl reload muzzle-execd");
    expect(argv).not.toContain("systemctl restart muzzle-execd");
    expect(lines.join("\n")).toContain("— unchanged 2.0.0 -> 2.0.0");
    expect(lines.join("\n")).not.toContain("different bytes");
  });

  test("an in-range installed muzzle-execd is reused and only reloaded, never restarted", async () => {
    // Reuse path: the installed 2.0.0 satisfies "*", so no binary download at
    // all — the mint ran only for the missing grant keys, and the service is
    // reloaded (SIGHUP) because only host.json/keys changed.
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    mkdirSync(dirname(paths.execdBinary), { recursive: true });
    writeFileSync(paths.execdBinary, "old");
    mkdirSync(dirname(paths.unit), { recursive: true });
    writeFileSync(
      paths.unit,
      execdSystemdUnit({ binaryPath: paths.execdBinary, configDir: paths.configDir }),
    );
    const exec = fakeExec({ active: true, versions: { [paths.execdBinary]: "2.0.0" } });
    const mint = fakeMint();

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec,
      fetch: fakeFetch().fetch,
      mintDownloadToken: mint.mintDownloadToken,
      log: () => {},
    });

    expect(code).toBe(0);
    expect(mint.calls()).toBe(1);
    const argv = callsOf(exec).map((call) => call.join(" "));
    expect(argv).toContain("systemctl reload muzzle-execd");
    expect(argv).not.toContain("systemctl restart muzzle-execd");
    expect(readFileSync(paths.execdBinary, "utf8")).toBe("old");
  });

  test("an upgrade restarts instead of reloading", async () => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    mkdirSync(dirname(paths.execdBinary), { recursive: true });
    writeFileSync(paths.execdBinary, "old");
    // The installed 1.0.0 is outside the allowed range, so the installer
    // downloads the current artifact (2.0.0): an upgrade, hence a restart.
    const exec = fakeExec({ active: true, versions: { [paths.execdBinary]: "1.0.0" } });
    // The staged artifact reports 2.0.0 (the default fake for any unknown path).
    const execUpgrade: ExecFn = (argv) => {
      if (argv[1] === "--version" && (argv[0] ?? "").includes(".new-")) {
        return { status: 0, stdout: "2.0.0\n", stderr: "" };
      }
      return exec(argv);
    };

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: { ...CONFIG, execdVersionAllowed: "^2.0.0" },
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: execUpgrade,
      fetch: fakeFetch().fetch,
      mintDownloadToken: fakeMint().mintDownloadToken,
      log: () => {},
    });
    expect(code).toBe(0);
    const argv = callsOf(exec).map((call) => call.join(" "));
    expect(argv).toContain("systemctl restart muzzle-execd");
  });

  test("a v1 binary without --version is replaced and the service restarts", async () => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    mkdirSync(dirname(paths.execdBinary), { recursive: true });
    writeFileSync(paths.execdBinary, "old-v1");
    const base = fakeExec({ active: true });
    const execV1: ExecFn = (argv) => {
      if (argv[0] === paths.execdBinary && argv[1] === "--version") {
        // v1 has no --version: the old binary answers with its usage text.
        return { status: 2, stdout: "", stderr: "usage: muzzle-execd" };
      }
      return base(argv);
    };

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: execV1,
      fetch: fakeFetch().fetch,
      mintDownloadToken: fakeMint().mintDownloadToken,
      log: () => {},
    });
    expect(code).toBe(0);
    const argv = callsOf(base).map((call) => call.join(" "));
    expect(argv).toContain("systemctl restart muzzle-execd");
    expect(argv).not.toContain("systemctl reload muzzle-execd");
  });

  test("a changed unit restarts even when the binary version is unchanged", async () => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    mkdirSync(dirname(paths.execdBinary), { recursive: true });
    writeFileSync(paths.execdBinary, "old");
    mkdirSync(dirname(paths.unit), { recursive: true });
    writeFileSync(paths.unit, "[Unit]\nDescription=old v1 unit\n");
    const exec = fakeExec({ active: true, versions: { [paths.execdBinary]: "2.0.0" } });

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec,
      fetch: fakeFetch().fetch,
      mintDownloadToken: fakeMint().mintDownloadToken,
      log: () => {},
    });
    expect(code).toBe(0);
    const argv = callsOf(exec).map((call) => call.join(" "));
    expect(argv).toContain("systemctl restart muzzle-execd");
    expect(argv).not.toContain("systemctl reload muzzle-execd");
  });

  test("refuses an agent account that is already root-equivalent", async () => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    writeFileSync(paths.sudoers, "agent ALL=(ALL) NOPASSWD: ALL\n");
    const lines: string[] = [];

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: fakeExec({}),
      fetch: fakeFetch().fetch,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("already has a sudoers rule");
    // Nothing reached the host: no execd, no host.json, no unit.
    expect(existsSync(paths.execdBinary)).toBe(false);
    expect(existsSync(paths.hostState)).toBe(false);
    expect(existsSync(paths.unit)).toBe(false);
  });
});

describe("re-running without a download", () => {
  test("an installed current muzzle-execd is reused and nothing is downloaded", async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];
    const exec = fakeHostExec({
      probe: { status: 1, stdout: '{"ok":false,"reason":"connect ENOENT"}\n', stderr: "" },
    });
    const { fetch: fetchFn, urls } = fakeFetch();
    const mint = fakeMint();

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec,
      fetch: fetchFn,
      mintDownloadToken: mint.mintDownloadToken,
      exists: () => true,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(0);
    // Neither the binary nor the keys are fetched and the mTLS mint never
    // runs: the whole point of the re-run is host.json/unit.
    expect(urls).toEqual([]);
    expect(mint.calls()).toBe(0);
    expect(lines.join("\n")).toContain(
      `muzzle-execd ${paths.execdBinary} — unchanged 2.0.0 (installed; no download needed)`,
    );
    // The installed bytes were not rewritten; the rest of the flow still ran.
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
    expect(JSON.parse(readFileSync(paths.hostState, "utf8")).allowedUids).toEqual([1001]);
    expect(existsSync(paths.unit)).toBe(true);
  });

  test('an older installed muzzle-execd (2.0.0 < 2.1.0) is reused under the default "*" range', async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];
    const { fetch: fetchFn, urls } = fakeFetch();

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: fakeHostExec({
        version: "2.0.0",
        probe: { status: 1, stdout: '{"ok":false,"reason":"unused"}\n', stderr: "" },
      }),
      fetch: fetchFn,
      exists: () => true,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(0);
    const summary = lines.join("\n");
    expect(summary).toContain(
      `muzzle-execd ${paths.execdBinary} — unchanged 2.0.0 (installed; no download needed)`,
    );
    // No protocol constant is consulted: any valid SemVer within the range is kept.
    expect(urls).toEqual([]);
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
  });

  test("an installed version outside execdVersionAllowed is replaced by an mTLS-minted download", async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];
    const { fetch: fetchFn, urls, authorizations } = fakeFetch();
    const mint = fakeMint();

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: { ...CONFIG, execdVersionAllowed: "^2.1.0" },
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: fakeHostExec({
        version: "2.0.0",
        probe: { status: 1, stdout: '{"ok":false,"reason":"unused"}\n', stderr: "" },
      }),
      fetch: fetchFn,
      mintDownloadToken: mint.mintDownloadToken,
      exists: () => true,
      log: (line) => lines.push(line),
    });

    // Out of range is no longer a refusal: the installer mints its own token
    // and downloads a current executor (grant-keys.json already exists, so
    // only the binary is fetched).
    expect(code).toBe(0);
    expect(mint.calls()).toBe(1);
    expect(urls).toEqual(["https://hub.test:8081/api/execd/download"]);
    expect(authorizations).toEqual([`Bearer ${MINTED_TOKEN}`]);
    expect(readFileSync(paths.execdBinary, "utf8")).not.toBe(INSTALLED_BYTES);
    expect(existsSync(paths.hostState)).toBe(true);
  });

  test("an installed 2.1.0 satisfies ^2.1.0 and is reused without a download", async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: { ...CONFIG, execdVersionAllowed: "^2.1.0" },
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: fakeHostExec({
        version: "2.1.0",
        probe: { status: 1, stdout: '{"ok":false,"reason":"unused"}\n', stderr: "" },
      }),
      fetch: fakeFetch().fetch,
      exists: () => true,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(0);
    expect(lines.join("\n")).toContain("unchanged 2.1.0 (installed; no download needed)");
  });

  test("an unreadable (pre-2.0) installed muzzle-execd is replaced by a download", async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];
    const base = fakeHostExec({
      probe: { status: 1, stdout: '{"ok":false,"reason":"unused"}\n', stderr: "" },
    });
    const execV1: ExecFn = (argv) => {
      if (argv[0] === paths.execdBinary && argv[1] === "--version") {
        // A v1 binary answers --version with its usage text and exit 2.
        return { status: 2, stdout: "", stderr: "usage: muzzle-execd" };
      }
      return base(argv);
    };
    const mint = fakeMint();

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: execV1,
      fetch: fakeFetch().fetch,
      mintDownloadToken: mint.mintDownloadToken,
      exists: () => true,
      log: (line) => lines.push(line),
    });

    // A pre-2.0 binary reports no version, so it is not reusable: the
    // installer downloads a current executor over the minted token.
    expect(code).toBe(0);
    expect(mint.calls()).toBe(1);
    expect(readFileSync(paths.execdBinary, "utf8")).not.toBe(INSTALLED_BYTES);
  });

  test("an explicit --execd-file still replaces the installed binary (opt-in path)", async () => {
    const { paths, target } = installedFixture();
    const source = join(paths.configDir, "muzzle-execd.download");
    mkdirSync(dirname(source), { recursive: true });
    writeFileSync(source, "execd-from-file\n");
    const lines: string[] = [];
    const exec = fakeHostExec({
      probe: { status: 1, stdout: '{"ok":false,"reason":"unused"}\n', stderr: "" },
    });

    const code = await runGate(
      [
        "--sudo-gate",
        "--allow-uid",
        "1001",
        "--execd-file",
        source,
        "--allow-unverified-execd-file",
      ],
      {
        paths,
        getuid: () => 0,
        config: CONFIG,
        binaryPath: target,
        stat: rootOwnedStat(),
        exec,
        fetch: fakeFetch().fetch,
        exists: () => true,
        log: (line) => lines.push(line),
      },
    );

    expect(code).toBe(0);
    expect(readFileSync(paths.execdBinary, "utf8")).toBe("execd-from-file\n");
    // The artifact went through the staging + version + byte comparison path:
    // same reported version, different bytes — installed, and the daemon is
    // restarted so the running process picks up the new image (T5).
    expect(lines.join("\n")).toContain("— replaced 2.0.0 -> 2.0.0 (same version, different bytes)");
    const argv = callsOf(exec).map((call) => call.join(" "));
    expect(argv).toContain("systemctl restart muzzle-execd");
    // The opt-in is loud about what it skipped.
    expect(lines.join("\n")).toContain("WITHOUT a sha256 pin");
  });

  test("0.10.4 T12: --execd-file without a digest and without the opt-in refuses before installing", async () => {
    const { paths, target } = installedFixture();
    const source = join(paths.configDir, "muzzle-execd.download");
    mkdirSync(dirname(source), { recursive: true });
    writeFileSync(source, "execd-from-file\n");
    const lines: string[] = [];

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001", "--execd-file", source], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: fakeHostExec({
        probe: { status: 1, stdout: '{"ok":false,"reason":"unused"}\n', stderr: "" },
      }),
      fetch: fakeFetch().fetch,
      exists: () => true,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("refusing to install an unverified --execd-file");
    // Nothing was installed: the previous executor bytes are untouched.
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
  });

  test("0.10.4 T12: --execd-file from an agent-writable source is refused even with a matching digest", async () => {
    const { paths, target } = installedFixture();
    const source = join(paths.configDir, "muzzle-execd.download");
    mkdirSync(dirname(source), { recursive: true });
    const bytes = "execd-from-file\n";
    writeFileSync(source, bytes);
    const lines: string[] = [];
    // The source file is owned by the agent uid and group-writable — exactly
    // what the agent user could have planted; the directories stay root-owned.
    const agentOwnedStat = (path: string) => ({
      isDirectory: () => !path.endsWith(".download") && !path.endsWith("muzzle-mcp"),
      isFile: () => path.endsWith(".download") || path.endsWith("muzzle-mcp"),
      uid: path.endsWith(".download") ? 1001 : 0,
      mode: path.endsWith(".download") ? 0o664 : 0o755,
    });

    const code = await runGate(
      [
        "--sudo-gate",
        "--allow-uid",
        "1001",
        "--execd-file",
        source,
        "--execd-sha256",
        sha256(bytes),
      ],
      {
        paths,
        getuid: () => 0,
        config: CONFIG,
        binaryPath: target,
        stat: agentOwnedStat,
        exec: fakeHostExec({
          probe: { status: 1, stdout: '{"ok":false,"reason":"unused"}\n', stderr: "" },
        }),
        fetch: fakeFetch().fetch,
        exists: () => true,
        log: (line) => lines.push(line),
      },
    );

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("is not a trustworthy source");
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
  });

  test("--execd-file with a matching --execd-sha256 installs; a mismatch refuses", async () => {
    const { paths, target } = installedFixture();
    const source = join(paths.configDir, "muzzle-execd.download");
    mkdirSync(dirname(source), { recursive: true });
    const bytes = "execd-from-file-pinned\n";
    writeFileSync(source, bytes);
    const goodSha = sha256(bytes);
    const lines: string[] = [];

    const ok = await runGate(
      ["--sudo-gate", "--allow-uid", "1001", "--execd-file", source, "--execd-sha256", goodSha],
      {
        paths,
        getuid: () => 0,
        config: CONFIG,
        binaryPath: target,
        stat: rootOwnedStat(),
        exec: fakeHostExec({
          probe: { status: 1, stdout: '{"ok":false,"reason":"unused"}\n', stderr: "" },
        }),
        fetch: fakeFetch().fetch,
        exists: () => true,
        log: (line) => lines.push(line),
      },
    );
    expect(ok).toBe(0);
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(bytes);

    // A wrong pin refuses before anything is installed.
    const { paths: paths2, target: target2 } = installedFixture();
    const source2 = join(paths2.configDir, "muzzle-execd.download");
    writeFileSync(source2, "tampered\n");
    const lines2: string[] = [];
    const bad = await runGate(
      [
        "--sudo-gate",
        "--allow-uid",
        "1001",
        "--execd-file",
        source2,
        "--execd-sha256",
        "0".repeat(64),
      ],
      {
        paths: paths2,
        getuid: () => 0,
        config: CONFIG,
        binaryPath: target2,
        stat: rootOwnedStat(),
        exec: fakeHostExec({
          probe: { status: 1, stdout: '{"ok":false,"reason":"unused"}\n', stderr: "" },
        }),
        fetch: fakeFetch().fetch,
        exists: () => true,
        log: (line) => lines2.push(line),
      },
    );
    expect(bad).toBe(1);
    expect(lines2.join("\n")).toContain("failed its sha256 check");
    expect(readFileSync(paths2.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
  });

  test("no installed binary downloads one with the minted token", async () => {
    const { paths, target } = installedFixture();
    // grant-keys.json still exists: this test isolates the executor step.
    rmSync(paths.execdBinary);
    const lines: string[] = [];
    const { fetch: fetchFn, urls, authorizations } = fakeFetch();
    const mint = fakeMint();

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: fakeHostExec({
        probe: { status: 1, stdout: '{"ok":false,"reason":"unused"}\n', stderr: "" },
      }),
      fetch: fetchFn,
      mintDownloadToken: mint.mintDownloadToken,
      exists: () => true,
      log: (line) => lines.push(line),
    });

    // The bootstrap case: nothing installed, so the installer mints over
    // mTLS and downloads — no Console token involved.
    expect(code).toBe(0);
    expect(mint.calls()).toBe(1);
    expect(urls).toEqual(["https://hub.test:8081/api/execd/download"]);
    expect(authorizations).toEqual([`Bearer ${MINTED_TOKEN}`]);
    expect(existsSync(paths.execdBinary)).toBe(true);
    expect(existsSync(paths.hostState)).toBe(true);
  });

  test("a mint failure is reported with the offline fallback and never leaks the token into the log", async () => {
    const { paths, target } = installedFixture();
    rmSync(paths.execdBinary);
    rmSync(paths.grantKeys);
    const lines: string[] = [];
    const leaking = new Error(`dial failed while holding ${MINTED_TOKEN}`);

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: fakeHostExec({
        probe: { status: 1, stdout: '{"ok":false,"reason":"unused"}\n', stderr: "" },
      }),
      fetch: fakeFetch().fetch,
      mintDownloadToken: async () => {
        throw leaking;
      },
      exists: () => true,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(1);
    const summary = lines.join("\n");
    expect(summary).toContain("could not mint a download token over mTLS");
    expect(summary).toContain("--grant-keys-file");
    // Defense in depth: the redactor scrubbed the token out of the message.
    expect(summary).not.toContain(MINTED_TOKEN);
    expect(summary).toContain("exd_<redacted>");
  });
});

describe("the posture probe", () => {
  test("runs the installed executor as the agent uid through sudo, never as root", async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];
    const exec = fakeHostExec({
      probe: { status: 0, stdout: `${JSON.stringify(PROBE_OK)}\n`, stderr: "" },
    });

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec,
      fetch: fakeFetch().fetch,
      // Only sudo exists: the installer must not need runuser on this host.
      exists: (path) => path === "/usr/bin/sudo",
      log: (line) => lines.push(line),
    });

    expect(code).toBe(0);
    expect(probeCalls(exec)).toEqual([
      [
        "/usr/bin/sudo",
        "-n",
        "-u",
        "#1001",
        "--",
        paths.execdBinary,
        "--probe",
        "--socket",
        paths.socket,
      ],
    ]);
    // Never the production socket, and never a root client connection: the one
    // probe call carries the agent uid.
    expect(probeCalls(exec)[0]).not.toContain("/run/muzzle/exec.sock");
    const summary = lines.join("\n");
    expect(summary).toContain("probe             v2.0.0 · hostId host_probe");
    // The socket-missing warning still prints (a temp tree has no socket).
    expect(summary).toContain(`${paths.socket} is missing`);
  });

  test("runuser stands in for sudo on a host without it", async () => {
    const { paths, target } = installedFixture();
    const exec = fakeHostExec({
      probe: { status: 0, stdout: `${JSON.stringify(PROBE_OK)}\n`, stderr: "" },
    });

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec,
      fetch: fakeFetch().fetch,
      exists: (path) => path === "/usr/sbin/runuser",
      log: () => {},
    });

    expect(code).toBe(0);
    expect(probeCalls(exec)).toEqual([
      [
        "/usr/sbin/runuser",
        "-u",
        "agent",
        "--",
        paths.execdBinary,
        "--probe",
        "--socket",
        paths.socket,
      ],
    ]);
  });

  test("a refused probe is one informational line and the install still exits 0", async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];
    const exec = fakeHostExec({
      probe: {
        status: 1,
        stdout: '{"ok":false,"reason":"peer_unauthorized"}\n',
        stderr: "muzzle-execd probe: peer_unauthorized\n",
      },
    });

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec,
      fetch: fakeFetch().fetch,
      exists: (path) => path === "/usr/bin/sudo",
      log: (line) => lines.push(line),
    });

    expect(code).toBe(0);
    const summary = lines.join("\n");
    expect(summary).toContain("probe             not answerable as uid 1001: peer_unauthorized");
    // The uid-0 line (and the journald refusal behind it) is gone for good.
    expect(summary).not.toContain("as root");
    expect(summary).not.toContain("error —");
  });

  test("without sudo or runuser the probe is skipped, never retried as root", async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];
    const exec = fakeHostExec({
      probe: { status: 0, stdout: `${JSON.stringify(PROBE_OK)}\n`, stderr: "" },
    });

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec,
      fetch: fakeFetch().fetch,
      exists: () => false,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(0);
    expect(probeCalls(exec)).toEqual([]);
    expect(lines.join("\n")).toContain("probe             skipped (no sudo/runuser)");
  });

  test("a malformed non-JSON probe line is informational, not a crash", async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];
    const exec = fakeHostExec({
      probe: { status: 0, stdout: "this is not a ProbeOutcome\n", stderr: "" },
    });

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec,
      fetch: fakeFetch().fetch,
      exists: (path) => path === "/usr/bin/sudo",
      log: (line) => lines.push(line),
    });

    expect(code).toBe(0);
    const summary = lines.join("\n");
    expect(summary).toContain(
      "probe             not answerable as uid 1001: this is not a ProbeOutcome",
    );
    expect(summary).not.toContain("error —");
    expect(summary).not.toContain("as root");
  });
});

describe("the root command PATH (T5)", () => {
  test("system directories precede /usr/local, so a dropped binary cannot shadow them", () => {
    // A binary planted in /usr/local/sbin must never be picked instead of the
    // system /usr/sbin one for a root command.
    expect(SUDO_GATE_ROOT_PATH).toBe(
      "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin",
    );
    const entries = SUDO_GATE_ROOT_PATH.split(":");
    expect(entries.indexOf("/usr/sbin")).toBeLessThan(entries.indexOf("/usr/local/sbin"));
    expect(entries.indexOf("/usr/bin")).toBeLessThan(entries.indexOf("/usr/local/bin"));
    expect(entries.indexOf("/sbin")).toBeLessThan(entries.indexOf("/usr/local/sbin"));
    expect(entries.indexOf("/bin")).toBeLessThan(entries.indexOf("/usr/local/bin"));
  });
});

describe("--grant-keys-file (T5: trusted source, validated before anything is written)", () => {
  /**
   * Runs the installer with `--grant-keys-file <source>` on a host whose
   * execd is already installed and in range (so the run needs no download and
   * the keys step is isolated). The `stat` seam reports a root-owned tree
   * except for the keys source file, whose uid/mode the test controls.
   */
  const runWithKeysFile = async (
    keysContent: string,
    sourceFile: { uid: number; mode: number },
  ) => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    mkdirSync(dirname(paths.execdBinary), { recursive: true });
    writeFileSync(paths.execdBinary, "installed-execd\n");
    const source = join(paths.configDir, "grant-keys.source.json");
    writeFileSync(source, keysContent);
    const lines: string[] = [];
    const code = await runGate(
      ["--sudo-gate", "--allow-uid", "1001", "--grant-keys-file", source],
      {
        paths,
        getuid: () => 0,
        config: CONFIG,
        binaryPath: target,
        stat: (path: string) => {
          const isSource = path.endsWith("grant-keys.source.json");
          const isBinary = path.endsWith("muzzle-mcp");
          return {
            isDirectory: () => !isSource && !isBinary,
            isFile: () => isSource || isBinary,
            uid: isSource ? sourceFile.uid : 0,
            mode: isSource ? sourceFile.mode : 0o755,
          };
        },
        exec: fakeExec({}),
        log: (line) => lines.push(line),
      },
    );
    return { code, lines, paths };
  };

  test("a grant-keys file in an agent-writable location is refused before anything is written", async () => {
    // The file is owned by the agent uid and group-writable — exactly what
    // the agent user could have planted; the directories stay root-owned.
    const { code, lines, paths } = await runWithKeysFile(validGrantKeysJson(), {
      uid: 1001,
      mode: 0o664,
    });

    expect(code).toBe(1);
    const summary = lines.join("\n");
    expect(summary).toContain("is not a trustworthy source");
    expect(summary).toContain("grant-keys.source.json");
    expect(summary).toContain("is owned by uid 1001");
    // The keys step runs before the binary/host-state steps: nothing landed.
    expect(existsSync(paths.grantKeys)).toBe(false);
    expect(existsSync(paths.hostState)).toBe(false);
    expect(readFileSync(paths.execdBinary, "utf8")).toBe("installed-execd\n");
  });

  test("a root-owned read-only grant-keys file is accepted and installed", async () => {
    const { code, lines, paths } = await runWithKeysFile(validGrantKeysJson(), {
      uid: 0,
      mode: 0o444,
    });

    expect(code).toBe(0);
    expect(lines.join("\n")).toContain("grant-keys.json — installed");
    const installed = JSON.parse(readFileSync(paths.grantKeys, "utf8")) as {
      keys: Array<{ kid: string }>;
    };
    expect(installed.keys.map((key) => key.kid)).toEqual([TEST_GRANT_KEY.kid]);
  });

  test("a malformed PEM is rejected before anything is written", async () => {
    const content = JSON.stringify({
      v: 1,
      keys: [
        {
          kid: TEST_GRANT_KEY.kid,
          alg: "ed25519",
          pubPem: "-----BEGIN PUBLIC KEY-----\nnope\n-----END PUBLIC KEY-----\n",
        },
      ],
    });
    const { code, lines, paths } = await runWithKeysFile(content, { uid: 0, mode: 0o444 });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("refusing to install grant-keys.json");
    expect(lines.join("\n")).toContain("pubPem is not a parseable PEM public key");
    expect(existsSync(paths.grantKeys)).toBe(false);
    expect(existsSync(paths.hostState)).toBe(false);
  });

  test("an unknown alg is rejected before anything is written", async () => {
    const content = JSON.stringify({
      v: 1,
      keys: [{ kid: TEST_GRANT_KEY.kid, alg: "rsa", pubPem: TEST_GRANT_KEY.pubPem }],
    });
    const { code, lines, paths } = await runWithKeysFile(content, { uid: 0, mode: 0o444 });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("alg must be one of");
    expect(existsSync(paths.grantKeys)).toBe(false);
  });

  test("a missing or blank kid is rejected before anything is written", async () => {
    const missing = JSON.stringify({
      v: 1,
      keys: [{ alg: "ed25519", pubPem: TEST_GRANT_KEY.pubPem }],
    });
    const blank = JSON.stringify({
      v: 1,
      keys: [{ kid: "", alg: "ed25519", pubPem: TEST_GRANT_KEY.pubPem }],
    });
    for (const content of [missing, blank]) {
      const { code, lines, paths } = await runWithKeysFile(content, { uid: 0, mode: 0o444 });
      expect(code).toBe(1);
      expect(lines.join("\n")).toContain("kid must be 16 lowercase hex chars");
      expect(existsSync(paths.grantKeys)).toBe(false);
    }
  });

  test("a kid that does not match the PEM is rejected before anything is written", async () => {
    const content = JSON.stringify({
      v: 1,
      keys: [{ kid: "0123456789abcdef", alg: "ed25519", pubPem: TEST_GRANT_KEY.pubPem }],
    });
    const { code, lines, paths } = await runWithKeysFile(content, { uid: 0, mode: 0o444 });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("does not match the PEM");
    expect(existsSync(paths.grantKeys)).toBe(false);
  });

  test("malformed keys served by the Hub are refused the same way", async () => {
    // The fetch path validates with the same shared validator: a broken
    // signing-keys response is refused in the terminal, not in journald.
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    mkdirSync(dirname(paths.execdBinary), { recursive: true });
    writeFileSync(paths.execdBinary, "installed-execd\n");
    const lines: string[] = [];

    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: fakeExec({}),
      fetch: fakeFetch({
        grantKeysJson: JSON.stringify({
          v: 1,
          keys: [{ kid: "0123456789abcdef", alg: "ed25519", pubPem: "PEM" }],
        }),
      }).fetch,
      mintDownloadToken: fakeMint().mintDownloadToken,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain(
      "refusing to install grant-keys.json from the Hub signing-keys response",
    );
    expect(existsSync(paths.grantKeys)).toBe(false);
    expect(existsSync(paths.hostState)).toBe(false);
  });
});

describe("execd release signature verification (T24a, fail-closed)", () => {
  /** A fresh host whose grant-keys.json already exists, isolating the binary step. */
  function signatureFixture() {
    const { paths, target } = installedFixture();
    rmSync(paths.execdBinary);
    const lines: string[] = [];
    const base = {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: fakeHostExec({
        probe: { status: 1, stdout: '{"ok":false,"reason":"unused"}\n', stderr: "" },
      }),
      exists: () => true,
      log: (line: string) => lines.push(line),
    };
    return { paths, lines, base };
  }

  test("a valid signature is accepted and installed", async () => {
    const { paths, lines, base } = signatureFixture();
    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      ...base,
      fetch: fakeFetch().fetch,
      mintDownloadToken: fakeMint().mintDownloadToken,
    });
    expect(code).toBe(0);
    expect(existsSync(paths.execdBinary)).toBe(true);
    expect(lines.join("\n")).not.toContain("WITHOUT an Ed25519 release signature");
  });

  test("a tampered binary (signature over the original bytes) is refused", async () => {
    // The header sha256 and the mint agree on the TAMPERED bytes (so the
    // sha256 checks pass); only the signature — made over the ORIGINAL
    // bytes — can catch the swap.
    const tampered = new TextEncoder().encode("#!/bin/sh\necho tampered\n");
    const { paths, lines, base } = signatureFixture();
    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      ...base,
      fetch: fakeFetch({ bytes: tampered, signOver: FAKE_EXECD_BYTES }).fetch,
      mintDownloadToken: fakeMint({ sha256: sha256(tampered) }).mintDownloadToken,
    });
    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("failed its Ed25519 release-signature check");
    expect(existsSync(paths.execdBinary)).toBe(false);
  });

  test("a missing signature header is refused when the opt-in is off", async () => {
    const { paths, lines, base } = signatureFixture();
    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      ...base,
      fetch: fakeFetch({ headerSignature: null }).fetch,
      mintDownloadToken: fakeMint({ signatureB64: null }).mintDownloadToken,
    });
    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("no x-execd-signature header");
    expect(existsSync(paths.execdBinary)).toBe(false);
  });

  test("a mint that promised a signature but a download without one is refused", async () => {
    const { paths, lines, base } = signatureFixture();
    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      ...base,
      fetch: fakeFetch({ headerSignature: null }).fetch,
      mintDownloadToken: fakeMint().mintDownloadToken,
    });
    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("promised an Ed25519 release signature");
    expect(existsSync(paths.execdBinary)).toBe(false);
  });

  test("a malformed signature header is refused", async () => {
    const { paths, lines, base } = signatureFixture();
    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      ...base,
      fetch: fakeFetch({ headerSignature: "not-a-signature" }).fetch,
      mintDownloadToken: fakeMint({ signatureB64: null }).mintDownloadToken,
    });
    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("not a base64 Ed25519 signature");
    expect(existsSync(paths.execdBinary)).toBe(false);
  });

  test("a wrong-key signature is refused", async () => {
    const { paths, lines, base } = signatureFixture();
    const wrongKeySignature = signB64(FAKE_EXECD_BYTES, WRONG_RELEASE_KEY);
    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      ...base,
      fetch: fakeFetch({ headerSignature: wrongKeySignature }).fetch,
      mintDownloadToken: fakeMint({ signatureB64: wrongKeySignature }).mintDownloadToken,
    });
    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("failed its Ed25519 release-signature check");
    expect(existsSync(paths.execdBinary)).toBe(false);
  });

  test("a header signature that disagrees with the mint is refused", async () => {
    const { paths, lines, base } = signatureFixture();
    const otherSignature = signB64(new TextEncoder().encode("other bytes"));
    const code = await runGate(["--sudo-gate", "--allow-uid", "1001"], {
      ...base,
      fetch: fakeFetch({ headerSignature: otherSignature }).fetch,
      mintDownloadToken: fakeMint().mintDownloadToken,
    });
    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("does not match the signature the mTLS mint promised");
    expect(existsSync(paths.execdBinary)).toBe(false);
  });

  test("an unsigned download is accepted ONLY with --allow-unsigned-execd", async () => {
    const { paths, lines, base } = signatureFixture();
    const code = await runGate(["--sudo-gate", "--allow-uid", "1001", "--allow-unsigned-execd"], {
      ...base,
      fetch: fakeFetch({ headerSignature: null }).fetch,
      mintDownloadToken: fakeMint({ signatureB64: null }).mintDownloadToken,
    });
    expect(code).toBe(0);
    expect(existsSync(paths.execdBinary)).toBe(true);
    expect(lines.join("\n")).toContain(
      "WITHOUT an Ed25519 release signature (explicit --allow-unsigned-execd)",
    );
  });

  test("--allow-unsigned-execd parses, is refused with --execd-file, and is documented", () => {
    const options = parseSudoGateArgs([
      "--sudo-gate",
      "--allow-uid",
      "1001",
      "--allow-unsigned-execd",
    ]);
    expect(options.allowUnsignedExecd).toBe(true);
    expect(() =>
      parseSudoGateArgs([
        "--sudo-gate",
        "--allow-uid",
        "1001",
        "--execd-file",
        "/tmp/execd",
        "--allow-unsigned-execd",
      ]),
    ).toThrow(/only makes sense for the Hub download path/);
    expect(SUDO_GATE_USAGE).toContain("--allow-unsigned-execd");
  });
});
