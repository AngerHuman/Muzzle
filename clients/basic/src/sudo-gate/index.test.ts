import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { execdSystemdUnit } from "@muzzle/protocol/daemon-unit";
import { compareSemVer, parseSemVer } from "@muzzle/protocol/execd";
import type { Config } from "../config";
import {
  type ExecFn,
  type ExecResult,
  type FetchFn,
  isSudoGateInvocation,
  parseSudoGateArgs,
  runSudoGate,
  SUDO_GATE_USAGE,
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
      execdShim: join(root, "usr", "local", "sbin", "muzzle-execd-shim"),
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

/**
 * Writes a shim artifact file into the fixture tree and returns its path, so
 * an install test can pass `--shim-file <path>` (the offline shim source; the
 * token path downloads the shim half from the Hub when the executor's probe
 * requires it).
 */
function shimSource(paths: SudoGatePaths, bytes = "shim-from-file\n"): string {
  const source = join(paths.configDir, "muzzle-execd-shim.download");
  mkdirSync(dirname(source), { recursive: true });
  writeFileSync(source, bytes);
  return source;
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

/** A fake `exec` that answers `--version`, systemctl and the group commands. */
function fakeExec(
  options: {
    versions?: Record<string, string>;
    defaultVersion?: string;
    active?: boolean;
    /**
     * Simulate a pre-shim (legacy) executor: `--requires-shim` is an unknown
     * flag and exits 2, exactly like a binary built before the fd-exec shim.
     * Default false — fakes answer "true" like a current-build daemon.
     */
    legacyExecutor?: boolean;
    /**
     * Return this verbatim for `--requires-shim` (takes precedence over
     * legacyExecutor): simulates a broken binary whose probe answer is
     * neither "true" nor the legacy unknown-flag signature.
     */
    requiresShimProbe?: ExecResult;
    /**
     * Make `--version` fail for binaries whose path contains this substring
     * (simulates an artifact that does not run, e.g. a corrupt download).
     */
    failVersionContaining?: string;
  } = {},
): ExecFn {
  const calls: string[][] = [];
  const exec: ExecFn = (argv) => {
    calls.push(argv);
    const binary = argv[0] ?? "";
    if (argv[1] === "--version") {
      if (
        options.failVersionContaining !== undefined &&
        binary.includes(options.failVersionContaining)
      ) {
        return { status: 1, stdout: "", stderr: "exec format error" };
      }
      const version = options.versions?.[binary] ?? options.defaultVersion ?? "2.0.0";
      return { status: 0, stdout: `${version}\n`, stderr: "" };
    }
    if (argv[1] === "--requires-shim") {
      if (options.requiresShimProbe !== undefined) return options.requiresShimProbe;
      return options.legacyExecutor === true
        ? { status: 2, stdout: "", stderr: "unknown argument: --requires-shim" }
        : { status: 0, stdout: "true\n", stderr: "" };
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

/** The download + signing-keys seam; records every URL it was asked for. */
function fakeFetch(
  options: {
    execdVersion?: string;
    headerSha256?: string | null;
    status?: number;
    grantKeysJson?: string;
    keysStatus?: number;
    /** The shim half of the download pair (default: served, sha-pinned). */
    shimBytes?: Uint8Array;
    shimStatus?: number;
    shimHeaderSha256?: string | null;
    /**
     * Answer the shim download with the Hub's dedicated legacy status
     * (x-execd-shim-status: not-required) instead of bytes — a release that
     * predates the shim asset.
     */
    shimNotRequired?: boolean;
  } = {},
): { fetch: FetchFn; urls: string[] } {
  const urls: string[] = [];
  const execdBytes = new TextEncoder().encode("#!/bin/sh\necho execd\n");
  const shimBytes = options.shimBytes ?? new TextEncoder().encode("fake-shim-binary\n");
  const fetchFn: FetchFn = async (url) => {
    urls.push(url);
    // The shim URL contains the executor URL as a prefix — check it first.
    if (url.includes("/api/execd/download-shim")) {
      if (options.shimNotRequired === true) {
        return {
          status: 404,
          header: (name) => (name.toLowerCase() === "x-execd-shim-status" ? "not-required" : null),
          bytes: async () =>
            new TextEncoder().encode(
              JSON.stringify({ error: "shim_not_required", message: "legacy release" }),
            ),
        };
      }
      return {
        status: options.shimStatus ?? 200,
        header: (name) =>
          name.toLowerCase() === "x-execd-sha256"
            ? options.shimHeaderSha256 === undefined
              ? sha256(shimBytes)
              : options.shimHeaderSha256
            : null,
        bytes: async () => shimBytes,
      };
    }
    if (url.includes("/api/execd/download")) {
      const status = options.status ?? 200;
      return {
        status,
        header: (name) =>
          name.toLowerCase() === "x-execd-sha256"
            ? options.headerSha256 === undefined
              ? sha256(execdBytes)
              : options.headerSha256
            : null,
        bytes: async () => execdBytes,
      };
    }
    const keysBody = new TextEncoder().encode(
      JSON.stringify({
        grantKeysJson:
          options.grantKeysJson ??
          JSON.stringify({
            v: 1,
            keys: [{ kid: "0123456789abcdef", alg: "ed25519", pubPem: "PEM" }],
          }),
      }),
    );
    return {
      status: options.keysStatus ?? 200,
      header: () => null,
      bytes: async () => keysBody,
    };
  };
  return { fetch: fetchFn, urls };
}

/** The stat seam that makes a temp tree look like a root-owned install path. */
function rootOwnedStat(): (path: string) => {
  isDirectory(): boolean;
  isFile(): boolean;
  uid: number;
  mode: number;
} {
  return (path: string) => ({
    isDirectory: () => !path.endsWith("muzzle-mcp"),
    isFile: () => path.endsWith("muzzle-mcp"),
    uid: 0,
    mode: 0o755,
  });
}

/** The installed binary's bytes, so a test can see whether they were rewritten. */
const INSTALLED_BYTES = "installed-execd\n";
/** The installed shim's bytes, for the same reason. */
const INSTALLED_SHIM_BYTES = "installed-shim\n";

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
  writeFileSync(paths.execdShim, INSTALLED_SHIM_BYTES);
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
function fakeHostExec(options: {
  version?: string;
  probe: ExecResult;
  legacyExecutor?: boolean;
}): ExecFn {
  const calls: string[][] = [];
  const exec: ExecFn = (argv) => {
    calls.push(argv);
    if (argv[1] === "--version") {
      return { status: 0, stdout: `${options.version ?? "2.0.0"}\n`, stderr: "" };
    }
    if (argv[1] === "--requires-shim") {
      return options.legacyExecutor === true
        ? { status: 2, stdout: "", stderr: "unknown argument: --requires-shim" }
        : { status: 0, stdout: "true\n", stderr: "" };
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
      "--token=abc",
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
      token: "abc",
      tokenFile: null,
      execdFile: "/tmp/execd",
      execdSha256: "a".repeat(64),
      shimFile: null,
      shimSha256: null,
      grantKeysFile: "/tmp/keys.json",
      forceDowngrade: true,
      help: false,
    });
  });

  test("refuses a uid 0, an empty user, both token sources and unknown flags", () => {
    expect(() => parseSudoGateArgs(["--allow-uid", "0"])).toThrow(/uid 0/);
    expect(() => parseSudoGateArgs(["--agent-user", "  "])).toThrow(/must not be empty/);
    expect(() => parseSudoGateArgs(["--token", "a", "--token-file", "/tmp/t"])).toThrow(/not both/);
    expect(() => parseSudoGateArgs(["--frobnicate"])).toThrow(/unknown argument/);
    expect(() => parseSudoGateArgs(["--allow-uid"])).toThrow(/requires a value/);
    expect(() => parseSudoGateArgs(["--execd-sha256", "zz"])).toThrow(/64-char hex/);
    expect(() => parseSudoGateArgs(["--execd-sha256", "a".repeat(64)])).toThrow(
      /only makes sense with --execd-file/,
    );
    expect(() => parseSudoGateArgs(["--shim-sha256", "a".repeat(64)])).toThrow(
      /only makes sense with --shim-file/,
    );
    expect(() => parseSudoGateArgs(["--shim-sha256", "zz"])).toThrow(/64-char hex/);
  });

  test("usage documents every flag and the never-creates rule", () => {
    for (const flag of [
      "--allow-uid",
      "--agent-user",
      "--token",
      "--token-file",
      "--execd-file",
      "--execd-sha256",
      "--shim-file",
      "--shim-sha256",
      "--grant-keys-file",
      "--force-downgrade",
    ]) {
      expect(SUDO_GATE_USAGE).toContain(flag);
    }
    expect(SUDO_GATE_USAGE).toContain("never creates the agent user");
  });
});

describe("version handling (shared @muzzle/protocol/execd SemVer)", () => {
  test("parseSemVer accepts a bare and a v-prefixed SemVer, rejects the rest", () => {
    expect(parseSemVer("2.0.0")).toEqual({ major: 2, minor: 0, patch: 0, prerelease: [] });
    expect(parseSemVer("v1.4.5\n")).toEqual({ major: 1, minor: 4, patch: 5, prerelease: [] });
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
    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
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
    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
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
    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: { ...CONFIG, exclaveId: "" },
      log: (line) => lines.push(line),
    });
    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("MUZZLE_EMBED_EXCLAVE_ID");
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

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001", "--execd-file", "/x"], {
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

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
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

    await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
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
    const { fetch: fetchFn, urls } = fakeFetch();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");

    const shim = shimSource(paths);
    const code = await runSudoGate(
      ["--sudo-gate", "--allow-uid", "1001", "--token", "tok_1", "--shim-file", shim],
      {
        paths,
        getuid: () => 0,
        config: CONFIG,
        binaryPath: target,
        stat: rootOwnedStat(),
        exec,
        fetch: fetchFn,
        log: (line) => lines.push(line),
      },
    );

    expect(code).toBe(0);
    // Keys first (the token is only validated there), then the single-use
    // binary download, both over the pinned certificate.
    expect(urls[0]).toBe("https://hub.test:8081/api/sudo/signing-keys");
    expect(urls[1]).toBe("https://hub.test:8081/api/execd/download?token=tok_1");

    // The executor binary landed at the install path, mode 0755.
    expect(existsSync(paths.execdBinary)).toBe(true);
    expect(statSync(paths.execdBinary).mode & 0o777).toBe(0o755);

    // The fd-exec shim was installed beside it as the matching half of the pair.
    expect(readFileSync(paths.execdShim, "utf8")).toBe("shim-from-file\n");
    expect(statSync(paths.execdShim).mode & 0o777).toBe(0o755);
    expect(lines.join("\n")).toContain("muzzle-execd-shim");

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
    // The installed binary reports 2.0.0; the artifact (staged temp) reports 1.9.0.
    const exec = fakeExec({ versions: { [paths.execdBinary]: "2.0.0" } });
    // The staged artifact is the older 1.9.0 the operator pointed at.
    const execWithStaged: ExecFn = (argv) => {
      if (argv[1] === "--version" && (argv[0] ?? "").includes(".new-")) {
        return { status: 0, stdout: "1.9.0\n", stderr: "" };
      }
      return exec(argv);
    };

    const code = await runSudoGate(
      ["--sudo-gate", "--allow-uid", "1001", "--token", "tok", "--shim-file", shimSource(paths)],
      {
        paths,
        getuid: () => 0,
        config: CONFIG,
        binaryPath: target,
        stat: rootOwnedStat(),
        exec: execWithStaged,
        fetch: fakeFetch().fetch,
        log: (line) => lines.push(line),
      },
    );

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
    const { fetch: fetchFn } = fakeFetch({ headerSha256: "0".repeat(64) });

    const code = await runSudoGate(
      ["--sudo-gate", "--allow-uid", "1001", "--token", "tok", "--shim-file", shimSource(paths)],
      {
        paths,
        getuid: () => 0,
        config: CONFIG,
        binaryPath: target,
        stat: rootOwnedStat(),
        exec: fakeExec({}),
        fetch: fetchFn,
        log: (line) => lines.push(line),
      },
    );

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("failed its sha256 check");
    expect(existsSync(paths.execdBinary)).toBe(false);
    expect(existsSync(paths.execdShim)).toBe(false);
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

    const code = await runSudoGate(
      ["--sudo-gate", "--allow-uid", "1001", "--token", "tok", "--shim-file", shimSource(paths)],
      {
        paths,
        getuid: () => 0,
        config: CONFIG,
        binaryPath: target,
        stat: rootOwnedStat(),
        exec: fakeExec({}),
        fetch: fetchFn,
        log: () => {},
      },
    );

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
      log: () => {},
    };

    const shim = shimSource(paths);
    expect(
      await runSudoGate(
        ["--sudo-gate", "--allow-uid", "1001", "--token", "a", "--shim-file", shim],
        {
          ...base,
          config: CONFIG,
        },
      ),
    ).toBe(0);
    const afterFirst = JSON.parse(readFileSync(paths.hostState, "utf8"));

    // A second exclave on the same host: new id, new uid, same hostId.
    const second = { ...CONFIG, exclaveId: "ex_second" };
    const secondTarget = join(dirname(first), "..", "ex_second", "muzzle-mcp");
    mkdirSync(dirname(secondTarget), { recursive: true });
    writeFileSync(secondTarget, "binary-v2");
    expect(
      await runSudoGate(
        ["--sudo-gate", "--agent-user", "agent", "--token", "b", "--shim-file", shim],
        {
          ...base,
          config: second,
          binaryPath: secondTarget,
        },
      ),
    ).toBe(0);

    const afterSecond = JSON.parse(readFileSync(paths.hostState, "utf8"));
    expect(afterSecond.hostId).toBe(afterFirst.hostId);
    expect(afterSecond.allowedExclaves).toEqual(["ex_b9b8d009", "ex_second"]);
    expect(afterSecond.allowedUids).toEqual([1001]);
  });

  test("a running service is reloaded, a version change restarts it", async () => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    mkdirSync(dirname(paths.execdBinary), { recursive: true });
    writeFileSync(paths.execdBinary, "old");
    // The unit already matches what this reinstall writes: only host.json and
    // grant-keys.json changed, so a SIGHUP is enough.
    mkdirSync(dirname(paths.unit), { recursive: true });
    writeFileSync(
      paths.unit,
      execdSystemdUnit({ binaryPath: paths.execdBinary, configDir: paths.configDir }),
    );
    const exec = fakeExec({ active: true, versions: { [paths.execdBinary]: "2.0.0" } });

    // Same version (the artifact also reports 2.0.0): a SIGHUP is enough.
    {
      const code = await runSudoGate(
        ["--sudo-gate", "--allow-uid", "1001", "--token", "tok", "--shim-file", shimSource(paths)],
        {
          paths,
          getuid: () => 0,
          config: CONFIG,
          binaryPath: target,
          stat: rootOwnedStat(),
          exec,
          fetch: fakeFetch().fetch,
          log: () => {},
        },
      );
      expect(code).toBe(0);
      const argv = callsOf(exec).map((call) => call.join(" "));
      expect(argv).toContain("systemctl reload muzzle-execd");
      expect(argv).not.toContain("systemctl restart muzzle-execd");
    }
  });

  test("an upgrade restarts instead of reloading", async () => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    mkdirSync(dirname(paths.execdBinary), { recursive: true });
    writeFileSync(paths.execdBinary, "old");
    const exec = fakeExec({ active: true, versions: { [paths.execdBinary]: "1.0.0" } });
    // The staged artifact reports 2.0.0 (the default fake for any unknown path).
    const execUpgrade: ExecFn = (argv) => {
      if (argv[1] === "--version" && (argv[0] ?? "").includes(".new-")) {
        return { status: 0, stdout: "2.0.0\n", stderr: "" };
      }
      return exec(argv);
    };

    const code = await runSudoGate(
      ["--sudo-gate", "--allow-uid", "1001", "--token", "tok", "--shim-file", shimSource(paths)],
      {
        paths,
        getuid: () => 0,
        config: CONFIG,
        binaryPath: target,
        stat: rootOwnedStat(),
        exec: execUpgrade,
        fetch: fakeFetch().fetch,
        log: () => {},
      },
    );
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

    const code = await runSudoGate(
      ["--sudo-gate", "--allow-uid", "1001", "--token", "tok", "--shim-file", shimSource(paths)],
      {
        paths,
        getuid: () => 0,
        config: CONFIG,
        binaryPath: target,
        stat: rootOwnedStat(),
        exec: execV1,
        fetch: fakeFetch().fetch,
        log: () => {},
      },
    );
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

    const code = await runSudoGate(
      ["--sudo-gate", "--allow-uid", "1001", "--token", "tok", "--shim-file", shimSource(paths)],
      {
        paths,
        getuid: () => 0,
        config: CONFIG,
        binaryPath: target,
        stat: rootOwnedStat(),
        exec,
        fetch: fakeFetch().fetch,
        log: () => {},
      },
    );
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

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001", "--token", "tok"], {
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

describe("re-running without a token", () => {
  test("an installed current muzzle-execd is reused and nothing is downloaded", async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];
    const exec = fakeHostExec({
      probe: { status: 1, stdout: '{"ok":false,"reason":"connect ENOENT"}\n', stderr: "" },
    });
    const { fetch: fetchFn, urls } = fakeFetch();

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec,
      fetch: fetchFn,
      exists: () => true,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(0);
    // Neither the binary nor the keys are fetched: the whole point of the
    // re-run is host.json/unit.
    expect(urls).toEqual([]);
    expect(lines.join("\n")).toContain(
      `muzzle-execd ${paths.execdBinary} — unchanged 2.0.0 (installed; no token needed)`,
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

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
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
      `muzzle-execd ${paths.execdBinary} — unchanged 2.0.0 (installed; no token needed)`,
    );
    // No protocol constant is consulted: any valid SemVer within the range is kept.
    expect(urls).toEqual([]);
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
  });

  test("an installed version outside execdVersionAllowed is refused, naming the range and the two sources", async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];
    const { fetch: fetchFn, urls } = fakeFetch();

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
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
      exists: () => true,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(1);
    const summary = lines.join("\n");
    expect(summary).toContain(`the muzzle-execd installed at ${paths.execdBinary} is 2.0.0`);
    expect(summary).toContain("execdVersionAllowed range ^2.1.0");
    expect(summary).toContain("--token");
    expect(summary).toContain("--execd-file");
    expect(urls).toEqual([]);
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
    expect(existsSync(paths.hostState)).toBe(false);
  });

  test("an installed 2.1.0 satisfies ^2.1.0 and is reused without a token", async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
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
    expect(lines.join("\n")).toContain("unchanged 2.1.0 (installed; no token needed)");
  });

  test("an unreadable (pre-2.0) installed muzzle-execd is refused the same way", async () => {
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

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: execV1,
      fetch: fakeFetch().fetch,
      exists: () => true,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("reports no version (a pre-2.0 build)");
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
  });

  test("an explicit --execd-file still replaces the installed binary", async () => {
    const { paths, target } = installedFixture();
    const source = join(paths.configDir, "muzzle-execd.download");
    mkdirSync(dirname(source), { recursive: true });
    writeFileSync(source, "execd-from-file\n");
    const lines: string[] = [];

    const code = await runSudoGate(
      [
        "--sudo-gate",
        "--allow-uid",
        "1001",
        "--execd-file",
        source,
        "--shim-file",
        shimSource(paths),
      ],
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

    expect(code).toBe(0);
    expect(readFileSync(paths.execdBinary, "utf8")).toBe("execd-from-file\n");
    expect(readFileSync(paths.execdShim, "utf8")).toBe("shim-from-file\n");
    // The artifact went through the staging + version comparison path.
    expect(lines.join("\n")).toContain("— unchanged 2.0.0 -> 2.0.0");
  });

  test("--execd-file with a matching --execd-sha256 installs; a mismatch refuses", async () => {
    const { paths, target } = installedFixture();
    const source = join(paths.configDir, "muzzle-execd.download");
    mkdirSync(dirname(source), { recursive: true });
    const bytes = "execd-from-file-pinned\n";
    writeFileSync(source, bytes);
    const goodSha = sha256(bytes);
    const lines: string[] = [];

    const ok = await runSudoGate(
      [
        "--sudo-gate",
        "--allow-uid",
        "1001",
        "--execd-file",
        source,
        "--execd-sha256",
        goodSha,
        "--shim-file",
        shimSource(paths),
      ],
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
    const bad = await runSudoGate(
      [
        "--sudo-gate",
        "--allow-uid",
        "1001",
        "--execd-file",
        source2,
        "--execd-sha256",
        "0".repeat(64),
        "--shim-file",
        shimSource(paths2),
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

  test("no installed binary and no token is refused with both sources named", async () => {
    const { paths, target } = installedFixture();
    // grant-keys.json still exists: this test isolates the executor step, so
    // the failure must name the missing muzzle-execd, not the keys.
    rmSync(paths.execdBinary);
    const lines: string[] = [];
    const { fetch: fetchFn, urls } = fakeFetch();

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
      paths,
      getuid: () => 0,
      config: CONFIG,
      binaryPath: target,
      stat: rootOwnedStat(),
      exec: fakeHostExec({
        probe: { status: 1, stdout: '{"ok":false,"reason":"unused"}\n', stderr: "" },
      }),
      fetch: fetchFn,
      exists: () => true,
      log: (line) => lines.push(line),
    });

    expect(code).toBe(1);
    const summary = lines.join("\n");
    expect(summary).toContain(`no muzzle-execd is installed at ${paths.execdBinary}`);
    expect(summary).toContain("--token");
    expect(summary).toContain("--execd-file");
    // Nothing was downloaded and no host state was written.
    expect(urls).toEqual([]);
    expect(existsSync(paths.hostState)).toBe(false);
  });
});

describe("the fd-exec shim pair", () => {
  const baseDeps = (paths: SudoGatePaths, target: string, lines: string[]) => ({
    paths,
    getuid: () => 0,
    config: CONFIG,
    binaryPath: target,
    stat: rootOwnedStat(),
    log: (line: string) => lines.push(line),
  });

  test("installs the executor and the shim as a version-matched pair", async () => {
    const { paths, target } = installedFixture();
    const execdSource = join(paths.configDir, "muzzle-execd.download");
    writeFileSync(execdSource, "execd-bytes\n");
    const lines: string[] = [];

    const code = await runSudoGate(
      [
        "--sudo-gate",
        "--allow-uid",
        "1001",
        "--execd-file",
        execdSource,
        "--shim-file",
        shimSource(paths),
      ],
      {
        ...baseDeps(paths, target, lines),
        exec: fakeExec({}),
        fetch: fakeFetch().fetch,
      },
    );

    expect(code).toBe(0);
    expect(readFileSync(paths.execdBinary, "utf8")).toBe("execd-bytes\n");
    expect(readFileSync(paths.execdShim, "utf8")).toBe("shim-from-file\n");
    expect(statSync(paths.execdShim).mode & 0o777).toBe(0o755);
    expect(lines.join("\n")).toContain(`muzzle-execd-shim ${paths.execdShim} — unchanged 2.0.0`);
  });

  test("a token install fetches the executor and the shim as a pair", async () => {
    // The production one-command flow: the console command carries only
    // --token; the Hub serves both halves of the pair.
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    const lines: string[] = [];
    const { fetch: fetchFn, urls } = fakeFetch();

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001", "--token", "tok"], {
      ...baseDeps(paths, target, lines),
      exec: fakeExec({}),
      fetch: fetchFn,
    });

    expect(code).toBe(0);
    expect(urls.some((url) => url.includes("/api/execd/download?token="))).toBe(true);
    expect(urls.some((url) => url.includes("/api/execd/download-shim?token="))).toBe(true);
    // Both halves installed, the shim from the Hub's bytes.
    expect(existsSync(paths.execdBinary)).toBe(true);
    expect(readFileSync(paths.execdShim, "utf8")).toBe("fake-shim-binary\n");
    expect(lines.join("\n")).toContain("muzzle-execd-shim");
  });

  test("a Hub that refuses the shim download aborts with a --shim-file pointer", async () => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    const lines: string[] = [];
    const { fetch: fetchFn } = fakeFetch({ shimStatus: 404 });

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001", "--token", "tok"], {
      ...baseDeps(paths, target, lines),
      exec: fakeExec({}),
      fetch: fetchFn,
    });

    expect(code).toBe(1);
    const summary = lines.join("\n");
    expect(summary).toContain("the Hub refused the shim download (HTTP 404)");
    expect(summary).toContain("--shim-file");
    // Nothing was installed: the pair is all-or-nothing.
    expect(existsSync(paths.execdBinary)).toBe(false);
    expect(existsSync(paths.execdShim)).toBe(false);
  });

  test("an offline install without --shim-file refuses before installing anything", async () => {
    const { paths, target } = installedFixture();
    const execdSource = join(paths.configDir, "muzzle-execd.download");
    writeFileSync(execdSource, "execd-bytes\n");
    const lines: string[] = [];

    const code = await runSudoGate(
      ["--sudo-gate", "--allow-uid", "1001", "--execd-file", execdSource],
      {
        ...baseDeps(paths, target, lines),
        exec: fakeExec({}),
        fetch: fakeFetch().fetch,
      },
    );

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("no muzzle-execd-shim source");
    // The installed pair is untouched.
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
    expect(readFileSync(paths.execdShim, "utf8")).toBe(INSTALLED_SHIM_BYTES);
  });

  test("a legacy (pre-shim) release installs executor-only from a token", async () => {
    // The currently published execd release predates the shim asset and its
    // executor does not require one. The installer probes the staged binary,
    // sees "legacy", and never calls download-shim — no 401 guessing.
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    const lines: string[] = [];
    const { fetch: fetchFn, urls } = fakeFetch({ shimStatus: 404 });

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001", "--token", "tok"], {
      ...baseDeps(paths, target, lines),
      exec: fakeExec({ legacyExecutor: true }),
      fetch: fetchFn,
    });

    expect(code).toBe(0);
    expect(urls.some((url) => url.includes("/api/execd/download?token="))).toBe(true);
    // The shim half is never requested for a legacy executor.
    expect(urls.some((url) => url.includes("/api/execd/download-shim"))).toBe(false);
    expect(existsSync(paths.execdBinary)).toBe(true);
    expect(existsSync(paths.execdShim)).toBe(false);
    expect(lines.join("\n")).toContain("predates the fd-exec shim");
  });

  test("an offline legacy executor installs alone without --shim-file", async () => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    mkdirSync(dirname(paths.grantKeys), { recursive: true });
    writeFileSync(
      paths.grantKeys,
      JSON.stringify({ v: 1, keys: [{ kid: "aaaaaaaaaaaaaaaa", alg: "ed25519", pubPem: "PEM" }] }),
    );
    const execdSource = join(paths.configDir, "muzzle-execd.download");
    writeFileSync(execdSource, "legacy-execd-bytes\n");
    const lines: string[] = [];

    const code = await runSudoGate(
      ["--sudo-gate", "--allow-uid", "1001", "--execd-file", execdSource],
      {
        ...baseDeps(paths, target, lines),
        exec: fakeExec({ legacyExecutor: true }),
        fetch: fakeFetch().fetch,
      },
    );

    expect(code).toBe(0);
    expect(readFileSync(paths.execdBinary, "utf8")).toBe("legacy-execd-bytes\n");
    expect(existsSync(paths.execdShim)).toBe(false);
    expect(lines.join("\n")).toContain("predates the fd-exec shim");
  });

  test("a shim-requiring executor from a shim-less release is refused precisely", async () => {
    // Broken release: the executor demands a shim (probe says true) but the
    // Hub answers download-shim with the dedicated not-required status. The
    // installer must refuse with the precise message — not guess from a 401 —
    // and install nothing.
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    const lines: string[] = [];
    const { fetch: fetchFn } = fakeFetch({ shimNotRequired: true });

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001", "--token", "tok"], {
      ...baseDeps(paths, target, lines),
      exec: fakeExec({}),
      fetch: fetchFn,
    });

    expect(code).toBe(1);
    const summary = lines.join("\n");
    expect(summary).toContain("shim_not_required");
    expect(summary).toContain("the release is incomplete");
    expect(summary).toContain("--shim-file");
    expect(existsSync(paths.execdBinary)).toBe(false);
    expect(existsSync(paths.execdShim)).toBe(false);
  });

  test("a no-source re-run keeps a legacy installed executor with no shim", async () => {
    // Legacy host: executor installed, no shim (correct for a pre-shim
    // build). The re-run probes the installed binary and keeps it.
    const { paths, target } = installedFixture();
    unlinkSync(paths.execdShim);
    const lines: string[] = [];

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
      ...baseDeps(paths, target, lines),
      exec: fakeExec({ legacyExecutor: true }),
      fetch: fakeFetch().fetch,
      exists: () => true,
    });

    expect(code).toBe(0);
    expect(lines.join("\n")).toContain("not required by the installed muzzle-execd");
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
    expect(existsSync(paths.execdShim)).toBe(false);
  });

  test("a broken --requires-shim probe refuses the install (fail-closed, not legacy)", async () => {
    // A new binary that crashes on the probe must NOT be misclassified as
    // legacy and installed without its shim: only the explicit exit-2
    // unknown-flag signature reads as legacy.
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    const lines: string[] = [];

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001", "--token", "tok"], {
      ...baseDeps(paths, target, lines),
      exec: fakeExec({ requiresShimProbe: { status: 1, stdout: "", stderr: "boom" } }),
      fetch: fakeFetch().fetch,
    });

    expect(code).toBe(1);
    const summary = lines.join("\n");
    expect(summary).toContain("cannot determine whether");
    expect(summary).toContain("requires the fd-exec shim");
    expect(existsSync(paths.execdBinary)).toBe(false);
    expect(existsSync(paths.execdShim)).toBe(false);
  });

  test('an unexpected probe output (exit 0 without "true") also refuses the install', async () => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    const lines: string[] = [];

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001", "--token", "tok"], {
      ...baseDeps(paths, target, lines),
      exec: fakeExec({ requiresShimProbe: { status: 0, stdout: "yes\n", stderr: "" } }),
      fetch: fakeFetch().fetch,
    });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("cannot determine whether");
    expect(existsSync(paths.execdBinary)).toBe(false);
    expect(existsSync(paths.execdShim)).toBe(false);
  });

  test("a broken probe on a no-source re-run refuses instead of keeping the pair blind", async () => {
    // verifyInstalledPair probes the INSTALLED binary; an inconclusive answer
    // must refuse the re-run, not silently keep an unverified pair.
    const { paths, target } = installedFixture();
    const lines: string[] = [];

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
      ...baseDeps(paths, target, lines),
      exec: fakeExec({ requiresShimProbe: { status: 127, stdout: "", stderr: "" } }),
      fetch: fakeFetch().fetch,
      exists: () => true,
    });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("cannot determine whether");
  });

  test("a failing shim names its OWN source: --token + --shim-file says 'given', not 'downloaded'", async () => {
    // The executor is downloaded but the shim comes from --shim-file; the
    // shim's run error must name the SHIM's source, not the executor's.
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    const shimFile = shimSource(paths);
    const lines: string[] = [];

    const code = await runSudoGate(
      ["--sudo-gate", "--allow-uid", "1001", "--token", "tok", "--shim-file", shimFile],
      {
        ...baseDeps(paths, target, lines),
        exec: fakeExec({ failVersionContaining: "muzzle-execd-shim" }),
        fetch: fakeFetch().fetch,
      },
    );

    expect(code).toBe(1);
    const summary = lines.join("\n");
    expect(summary).toContain("the given muzzle-execd-shim does not run");
    expect(summary).not.toContain("the downloaded muzzle-execd-shim does not run");
    expect(existsSync(paths.execdBinary)).toBe(false);
    expect(existsSync(paths.execdShim)).toBe(false);
  });

  test("a failing downloaded shim still says 'downloaded' (pure token install)", async () => {
    const { paths } = hostFixture();
    const target = homeBinary(paths);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, "binary-v2");
    const lines: string[] = [];

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001", "--token", "tok"], {
      ...baseDeps(paths, target, lines),
      exec: fakeExec({ failVersionContaining: "muzzle-execd-shim" }),
      fetch: fakeFetch().fetch,
    });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("the downloaded muzzle-execd-shim does not run");
    expect(existsSync(paths.execdBinary)).toBe(false);
    expect(existsSync(paths.execdShim)).toBe(false);
  });

  test("refuses a shim whose version does not match the executor", async () => {
    const { paths, target } = installedFixture();
    const execdSource = join(paths.configDir, "muzzle-execd.download");
    writeFileSync(execdSource, "execd-bytes\n");
    const lines: string[] = [];
    // The staged shim reports 9.9.9 while the staged executor reports 2.0.0.
    const base = fakeExec({});
    const execMismatch: ExecFn = (argv) => {
      if (argv[1] === "--version" && (argv[0] ?? "").includes("muzzle-execd-shim.new-")) {
        return { status: 0, stdout: "9.9.9\n", stderr: "" };
      }
      return base(argv);
    };

    const code = await runSudoGate(
      [
        "--sudo-gate",
        "--allow-uid",
        "1001",
        "--execd-file",
        execdSource,
        "--shim-file",
        shimSource(paths),
      ],
      {
        ...baseDeps(paths, target, lines),
        exec: execMismatch,
        fetch: fakeFetch().fetch,
      },
    );

    expect(code).toBe(1);
    const summary = lines.join("\n");
    expect(summary).toContain("the pair must come from the same release");
    expect(summary).toContain("nothing was installed");
    // Both artifacts are verified BEFORE the first rename: the installed pair
    // is untouched and no staged file litters the install directory.
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
    expect(readFileSync(paths.execdShim, "utf8")).toBe(INSTALLED_SHIM_BYTES);
    expect(readdirSync(dirname(paths.execdShim)).filter((name) => name.includes(".new-"))).toEqual(
      [],
    );
    expect(
      readdirSync(dirname(paths.execdBinary)).filter((name) => name.includes(".new-")),
    ).toEqual([]);
  });

  test("refuses a --shim-file that fails its --shim-sha256 pin", async () => {
    const { paths, target } = installedFixture();
    const execdSource = join(paths.configDir, "muzzle-execd.download");
    writeFileSync(execdSource, "execd-bytes\n");
    const lines: string[] = [];

    const code = await runSudoGate(
      [
        "--sudo-gate",
        "--allow-uid",
        "1001",
        "--execd-file",
        execdSource,
        "--shim-file",
        shimSource(paths),
        "--shim-sha256",
        "0".repeat(64),
      ],
      {
        ...baseDeps(paths, target, lines),
        exec: fakeExec({}),
        fetch: fakeFetch().fetch,
      },
    );

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("failed its sha256 check");
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
    expect(readFileSync(paths.execdShim, "utf8")).toBe(INSTALLED_SHIM_BYTES);
  });

  test("a token re-run refuses when the installed shim is missing", async () => {
    const { paths, target } = installedFixture();
    unlinkSync(paths.execdShim);
    const lines: string[] = [];

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
      ...baseDeps(paths, target, lines),
      exec: fakeExec({}),
      fetch: fakeFetch().fetch,
      exists: () => true,
    });

    expect(code).toBe(1);
    const summary = lines.join("\n");
    expect(summary).toContain("no muzzle-execd-shim is installed");
    expect(summary).toContain("--execd-file <path> and --shim-file <path>");
    // The installed executor was kept, not replaced.
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
  });

  test("a token re-run refuses when the installed shim version differs from the executor", async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];
    const base = fakeExec({});
    const execMismatch: ExecFn = (argv) => {
      if (argv[0] === paths.execdShim && argv[1] === "--version") {
        return { status: 0, stdout: "1.0.0\n", stderr: "" };
      }
      return base(argv);
    };

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
      ...baseDeps(paths, target, lines),
      exec: execMismatch,
      fetch: fakeFetch().fetch,
      exists: () => true,
    });

    expect(code).toBe(1);
    expect(lines.join("\n")).toContain("the pair must match");
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
    expect(readFileSync(paths.execdShim, "utf8")).toBe(INSTALLED_SHIM_BYTES);
  });

  test("a token re-run keeps a matching installed pair without any source flag", async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
      ...baseDeps(paths, target, lines),
      exec: fakeExec({}),
      fetch: fakeFetch().fetch,
      exists: () => true,
    });

    expect(code).toBe(0);
    const summary = lines.join("\n");
    expect(summary).toContain("unchanged 2.0.0 (installed; matches the executor)");
    expect(readFileSync(paths.execdBinary, "utf8")).toBe(INSTALLED_BYTES);
    expect(readFileSync(paths.execdShim, "utf8")).toBe(INSTALLED_SHIM_BYTES);
  });
});

describe("the posture probe", () => {
  test("runs the installed executor as the agent uid through sudo, never as root", async () => {
    const { paths, target } = installedFixture();
    const lines: string[] = [];
    const exec = fakeHostExec({
      probe: { status: 0, stdout: `${JSON.stringify(PROBE_OK)}\n`, stderr: "" },
    });

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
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

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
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

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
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

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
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

    const code = await runSudoGate(["--sudo-gate", "--allow-uid", "1001"], {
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
