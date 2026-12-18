import { sign as cryptoSign, randomUUID } from "node:crypto";
import { existsSync, statSync } from "node:fs";
import { chmod, mkdir, mkdtemp, readFile, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { SUDO_GRANT_DOMAIN_PREFIX, type SudoGrantEnvelope } from "@muzzle/protocol/sudo";
import { createExecdClient, type ExecdClient } from "../../clients/basic/src/execd/client";

/**
 * Phase 5 root executor for E2E: the *compiled* `muzzle-execd` binary, run by
 * root through `sudo -n`, against real `0644 root:root` config and a real
 * `SO_PEERCRED` peer (the unprivileged test process). No test flags exist in
 * the binary; the test process only orchestrates files and the process.
 *
 * The suite skips when `sudo -n true` is unavailable — a normal developer run
 * stays green, while the release gate runs it on a Linux host with sudo.
 */

const REPO_ROOT = resolve(import.meta.dir, "../..");

export function rootAvailable(): boolean {
  if (process.platform !== "linux") return false;
  // The root profiles run as uid 0 and fail closed without a systemd scope
  // (`requireSystemdScopeForRoot`): a host without a real systemd would
  // refuse every root exec, so the suite skips there instead of failing.
  if (!existsSync("/run/systemd/system")) return false;
  const probe = Bun.spawnSync(["sudo", "-n", "true"], {
    stdin: "ignore",
    stdout: "ignore",
    stderr: "ignore",
  });
  return probe.exitCode === 0;
}

function sudo(args: string[], cwd?: string): void {
  const result = Bun.spawnSync(["sudo", "-n", ...args], {
    cwd,
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });
  if (result.exitCode !== 0) {
    throw new Error(`sudo ${args.join(" ")} failed: ${result.stderr.toString()}`);
  }
}

/** Like `sudo`, but captures stdout (for commands that print a path). */
function sudoOutput(args: string[]): string {
  const result = Bun.spawnSync(["sudo", "-n", ...args], {
    cwd: REPO_ROOT,
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });
  if (result.exitCode !== 0) {
    throw new Error(`sudo ${args.join(" ")} failed: ${result.stderr.toString()}`);
  }
  return result.stdout.toString().trim();
}

/**
 * The first root-owned, non-writable directory that can parent the staged
 * shim — the daemon refuses a shim whose path chain is not root-owned and
 * non-writable (fdexec.ts assertShimUsable), so the /tmp temp tree cannot
 * hold it.
 */
function shimParent(): string {
  for (const candidate of ["/var/lib", "/opt", "/usr/local/lib", "/root"]) {
    try {
      const stats = statSync(candidate);
      if (stats.isDirectory() && stats.uid === 0 && (stats.mode & 0o022) === 0) return candidate;
    } catch {
      // Try the next candidate.
    }
  }
  throw new Error("e2e root executor needs a root-owned non-writable parent for the shim");
}

function currentUid(): number {
  const uid = process.getuid?.();
  if (uid === undefined) throw new Error("e2e root executor needs a POSIX uid");
  return uid;
}

function currentGroup(): string {
  const result = Bun.spawnSync(["id", "-gn"], { stdout: "pipe", stderr: "ignore" });
  const name = result.stdout.toString().trim();
  if (result.exitCode !== 0 || name === "") throw new Error("id -gn failed");
  return name;
}

export interface RootExecdOptions {
  /** `GET /api/sudo/signing-keys` → `grantKeysJson` (active + staged). */
  grantKeysJson: string;
  exclaveId: string;
  /** UID allowed to connect (the unprivileged test process). */
  allowedUid?: number;
  /** Primary group of the test user; the socket is chowned to it. */
  socketGroup?: string;
  binaryPath?: string;
  /** The fd-exec shim; defaults to dist/muzzle-execd-shim next to the binary. */
  shimPath?: string;
}

export class RootExecd {
  private proc: Bun.Subprocess<"ignore", "pipe", "pipe">;

  private constructor(
    proc: Bun.Subprocess<"ignore", "pipe", "pipe">,
    private readonly dir: string,
    private readonly binaryPath: string,
    private readonly shimPath: string,
    private readonly hostPath: string,
    private readonly keysPath: string,
    private readonly jtiDbPath: string,
    private readonly socketGroup: string,
    readonly socketPath: string,
    readonly hostId: string,
  ) {
    this.proc = proc;
  }

  static async start(options: RootExecdOptions): Promise<RootExecd> {
    const binaryPath = options.binaryPath ?? join(REPO_ROOT, "dist/muzzle-execd");
    const shimSource = options.shimPath ?? join(REPO_ROOT, "dist/muzzle-execd-shim");
    try {
      await stat(binaryPath);
      await stat(shimSource);
    } catch {
      const built = Bun.spawnSync(["bun", "run", "build:execd"], {
        cwd: REPO_ROOT,
        stdout: "pipe",
        stderr: "pipe",
      });
      if (built.exitCode !== 0) {
        throw new Error(`build:execd failed: ${built.stderr.toString()}`);
      }
    }

    const uid = options.allowedUid ?? currentUid();
    const group = options.socketGroup ?? currentGroup();
    const dir = await mkdtemp(join(tmpdir(), "muzzle-e2e-execd-"));
    const etc = join(dir, "etc");
    const state = join(dir, "state");
    const socketPath = join(dir, "exec.sock");
    const hostId = `host_e2e_${randomUUID().replaceAll("-", "").slice(0, 12)}`;
    await mkdir(etc, { recursive: true });
    await mkdir(state, { recursive: true });
    await chmod(dir, 0o755);
    await chmod(etc, 0o755);
    await chmod(state, 0o700);

    const hostPath = join(state, "host.json");
    const keysPath = join(etc, "grant-keys.json");
    const jtiDbPath = join(state, "jti.db");
    // The daemon refuses a shim whose path chain is not root-owned and
    // non-writable (fdexec.ts assertShimUsable) — the /tmp temp tree cannot
    // hold it. Stage the shim in a root-owned directory under a safe parent;
    // only the root daemon ever reads it, so everything goes through sudo and
    // the developer needs no write access there.
    const shimDir = sudoOutput(["mktemp", "-d", join(shimParent(), "muzzle-e2e-shim.XXXXXX")]);
    // 0755, not mktemp's 0700: the daemon setuids to the payload uid BEFORE
    // exec'ing the shim, so the run-as uid must be able to traverse the dir
    // (root-owned and non-writable still satisfies the chain rule — the same
    // shape as /usr/local/sbin in production).
    sudo(["chmod", "0755", shimDir], REPO_ROOT);
    const shimPath = join(shimDir, "muzzle-execd-shim");
    sudo(["cp", shimSource, shimPath], REPO_ROOT);
    sudo(["chown", "root:root", shimPath], REPO_ROOT);
    sudo(["chmod", "0755", shimPath], REPO_ROOT);
    await writeFile(
      hostPath,
      `${JSON.stringify(
        { v: 1, hostId, allowedUids: [uid], allowedExclaves: [options.exclaveId] },
        null,
        2,
      )}\n`,
    );
    // The server's own `grantKeysJson` is copied verbatim: the UI/CLI contract
    // is that the operator never reassembles it from keys.
    await writeFile(
      keysPath,
      options.grantKeysJson.endsWith("\n") ? options.grantKeysJson : `${options.grantKeysJson}\n`,
    );
    sudo(["chown", "root:root", keysPath, hostPath], REPO_ROOT);
    sudo(["chmod", "0644", keysPath, hostPath], REPO_ROOT);
    sudo(["chown", "root:root", state], REPO_ROOT);
    sudo(["chmod", "0700", state], REPO_ROOT);

    const execd = new RootExecd(
      undefined as unknown as Bun.Subprocess<"ignore", "pipe", "pipe">,
      dir,
      binaryPath,
      shimPath,
      hostPath,
      keysPath,
      jtiDbPath,
      group,
      socketPath,
      hostId,
    );
    await execd.spawnProcess();
    // A refused-uid instance answers no probe by design; the socket file is
    // the readiness signal there. Everything else must answer.
    if (uid === currentUid()) {
      const client = createExecdClient({ socketPath, timeoutMs: 5_000 });
      const deadline = Date.now() + 10_000;
      while (Date.now() < deadline) {
        if (execd.proc.exitCode !== null) {
          const stderr = await new Response(execd.proc.stderr).text();
          execd.removeDir();
          throw new Error(`muzzle-execd exited early with ${execd.proc.exitCode}: ${stderr}`);
        }
        if ((await client.probe()) !== null) break;
        await Bun.sleep(100);
      }
      const ready = await client.probe();
      if (ready === null) {
        // Kill through the shared path — the setuid-root sudo wrapper can
        // outlive a bare SIGTERM — and do not leak the temp dir.
        await execd.killDaemon();
        execd.removeDir();
        throw new Error("muzzle-execd did not answer probe within 10s");
      }
    } else {
      const deadline = Date.now() + 10_000;
      while (Date.now() < deadline) {
        try {
          await stat(socketPath);
          break;
        } catch {
          await Bun.sleep(100);
        }
      }
    }
    return execd;
  }

  get client(): ExecdClient {
    return createExecdClient({ socketPath: this.socketPath, timeoutMs: 5_000 });
  }

  private spawnProcess(): void {
    this.proc = Bun.spawn(
      [
        "sudo",
        "-n",
        this.binaryPath,
        "--host",
        this.hostPath,
        "--keys",
        this.keysPath,
        "--jti",
        this.jtiDbPath,
        "--socket",
        this.socketPath,
        "--socket-group",
        this.socketGroup,
        "--shim",
        this.shimPath,
      ],
      { stdin: "ignore", stdout: "pipe", stderr: "pipe" },
    );
  }

  /**
   * Kills the daemon and waits for it: SIGTERM, then SIGKILL after 3 s. The
   * `sudo -n pkill` rides along because the setuid-root wrapper can outlive
   * the signal on some hosts; the socket path is this instance's unique
   * marker. Used by `start`'s failure paths, `restart` and `stop`.
   */
  private async killDaemon(): Promise<void> {
    try {
      this.proc.kill("SIGTERM");
    } catch {
      // Already gone.
    }
    const exited = await Promise.race([
      this.proc.exited.then(() => true),
      Bun.sleep(3_000).then(() => false),
    ]);
    if (!exited) {
      try {
        this.proc.kill("SIGKILL");
      } catch {
        // Already gone.
      }
      await this.proc.exited;
    }
    Bun.spawnSync(["sudo", "-n", "pkill", "-f", this.socketPath], {
      cwd: REPO_ROOT,
      stdin: "ignore",
      stdout: "ignore",
      stderr: "ignore",
    });
  }

  /** Removes this instance's temp dirs; their files are root-owned, so `sudo rm`. */
  private removeDir(): void {
    Bun.spawnSync(["sudo", "-n", "rm", "-rf", this.dir, dirname(this.shimPath)], {
      cwd: REPO_ROOT,
      stdin: "ignore",
      stdout: "ignore",
      stderr: "ignore",
    });
  }

  /** Restart the daemon in place: the jti database survives, so replay must too. */
  async restart(): Promise<void> {
    await this.killDaemon();
    this.spawnProcess();
    const client = this.client;
    const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) {
      if (await client.probe()) return;
      await Bun.sleep(100);
    }
    throw new Error("muzzle-execd did not answer probe after restart");
  }

  async stop(): Promise<void> {
    await this.killDaemon();
    this.removeDir();
  }
}

/** Reads the Hub's grant-signing private key from the server temp dir. */
export async function readServerSigningKey(serverDir: string): Promise<string> {
  return readFile(join(serverDir, "sudo-grant-key.pem"), "utf8");
}

export interface TestGrantInput {
  privateKeyPem: string;
  kid: string;
  alg: "ed25519" | "ml-dsa-65";
  payload: Omit<import("@muzzle/protocol/sudo").SudoGrantPayload, "v" | "kid" | "alg">;
}

/**
 * Signs a grant exactly like `server/src/features/sudo/signing.ts`: the
 * signature covers `domainPrefix || payloadB64` verbatim. Used for the
 * direct-UDS replay/policy tests where going through the Hub would spend the
 * jti before the test can replay it.
 */
export function signTestGrant(input: TestGrantInput): SudoGrantEnvelope {
  const payload = { v: 1 as const, kid: input.kid, alg: input.alg, ...input.payload };
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const signature = cryptoSign(
    null,
    Buffer.concat([
      Buffer.from(SUDO_GRANT_DOMAIN_PREFIX, "utf8"),
      Buffer.from(payloadB64, "ascii"),
    ]),
    input.privateKeyPem,
  );
  return { payloadB64, sigB64: signature.toString("base64url") };
}
