import { chmod, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { BuildTarget } from "@muzzle/protocol";
import type { ExclaveRecord } from "../../server/src/features/exclaves";
import { buildExclaveWithArtifact } from "../../server/test/build-exclave";
import { drainStream, OutputTail } from "./io";

const STARTUP_TIMEOUT_MS = 20_000;
const HEALTH_TIMEOUT_MS = 20_000;
const BUILD_TIMEOUT_MS = 30_000;

type ServerChild = Bun.Subprocess<"ignore", "pipe", "pipe">;

export interface BuiltExclave {
  exclaveId: string;
  name: string;
  binaryPath: string;
}

function hostTarget(): BuildTarget {
  const platform = process.platform;
  const arch = process.arch;
  if (platform === "linux" && arch === "x64") return "bun-linux-x64";
  if (platform === "linux" && arch === "arm64") return "bun-linux-arm64";
  if (platform === "darwin" && arch === "arm64") return "bun-darwin-arm64";
  if (platform === "darwin" && arch === "x64") return "bun-darwin-x64";
  throw new Error(`Unsupported e2e host: ${platform}/${arch}`);
}

function childEnv(
  dir: string,
  password: string,
  port?: number,
  exclaveTcpPort?: number,
): Record<string, string> {
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
    HOME: process.env.HOME ?? dir,
    E2E_DB_PATH: join(dir, "muzzle.db"),
    E2E_ARTIFACT_DIR: join(dir, "artifacts"),
    E2E_STATIC_DIR: join(dir, "static"),
    E2E_PASSWORD: password,
  };
  if (port !== undefined) env.E2E_PORT = String(port);
  // Fixed exclave TCP port: the compiled binary has it baked in, so restarts
  // must rebind the same port.
  if (exclaveTcpPort !== undefined) env.E2E_EXCLAVE_TCP_PORT = String(exclaveTcpPort);
  return env;
}

/** Grabs a free TCP port and releases it (small race window, acceptable in tests). */
function freePort(): number {
  const listener = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
  const port = listener.port;
  listener.stop();
  return port;
}

async function waitFor(
  check: () => Promise<boolean> | boolean,
  timeoutMs: number,
  label: string,
): Promise<void> {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (await check()) return;
    await Bun.sleep(10);
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for ${label}`);
}

/**
 * One real server process (separate from the test process) plus an admin
 * session, temp DB/artifact/static dirs and the real build endpoint. The
 * server is launched through `launch-server.ts` and stopped with SIGTERM.
 */
export class E2eServer {
  private proc: ServerChild | undefined;
  private token = "";
  private stdoutTail = new OutputTail();
  private stderrTail = new OutputTail();
  private port = 0;
  private exclaveTcpPort = 0;

  private constructor(
    readonly dir: string,
    readonly password: string,
  ) {}

  static async start(): Promise<E2eServer> {
    const dir = await mkdtemp(join(tmpdir(), "muzzle-e2e-"));
    const server = new E2eServer(dir, `e2e-${crypto.randomUUID()}`);
    try {
      server.exclaveTcpPort = freePort();
      await server.spawn(undefined, server.exclaveTcpPort);
      await server.login();
      return server;
    } catch (error) {
      await server.dispose();
      throw error;
    }
  }

  get baseUrl(): string {
    if (this.port === 0) throw new Error("e2e server is not running");
    return `http://127.0.0.1:${this.port}`;
  }

  get wsUrl(): string {
    return this.baseUrl.replace("http://", "ws://");
  }

  stdout(): string {
    return this.stdoutTail.text();
  }

  stderr(): string {
    return this.stderrTail.text();
  }

  /** Spawns the launcher and waits for its explicit port line, then /api/health. */
  private async spawn(port?: number, exclaveTcpPort?: number): Promise<void> {
    this.stdoutTail = new OutputTail();
    this.stderrTail = new OutputTail();
    this.port = 0;

    const launcher = join(import.meta.dir, "launch-server.ts");
    const proc = Bun.spawn([process.execPath, launcher], {
      env: childEnv(this.dir, this.password, port, exclaveTcpPort),
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
    });
    this.proc = proc;

    void drainStream(proc.stdout, (text) => this.stdoutTail.push(text));
    void drainStream(proc.stderr, (text) => this.stderrTail.push(text));

    const deadline = Date.now() + STARTUP_TIMEOUT_MS;
    while (true) {
      const match = /MUZZLE_E2E_PORT=(\d+)/.exec(this.stdoutTail.text());
      if (match) {
        this.port = Number(match[1]);
        break;
      }
      if (proc.exitCode !== null) {
        throw new Error(`launcher exited with ${proc.exitCode}: ${this.stderrTail.text()}`);
      }
      if (Date.now() > deadline) {
        throw new Error(`no MUZZLE_E2E_PORT line within ${STARTUP_TIMEOUT_MS}ms`);
      }
      await Bun.sleep(10);
    }

    if (this.port === 0) throw new Error("launcher printed port 0");
    if (port !== undefined && this.port !== port) {
      throw new Error(`launcher rebound to ${this.port}, expected ${port}`);
    }

    await waitFor(
      async () => {
        try {
          const response = await fetch(`${this.baseUrl}/api/health`, {
            signal: AbortSignal.timeout(1_000),
          });
          return response.ok;
        } catch {
          return false;
        }
      },
      HEALTH_TIMEOUT_MS,
      "GET /api/health",
    );
  }

  async login(): Promise<void> {
    const response = await fetch(`${this.baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ password: this.password }),
    });
    if (response.status !== 200) {
      throw new Error(`login failed: ${response.status} ${await response.text()}`);
    }
    const body = (await response.json()) as { token?: string };
    this.token = body.token ?? "";
  }

  api(path: string, init: RequestInit = {}): Promise<Response> {
    const headers = new Headers(init.headers);
    if (this.token) headers.set("authorization", `Bearer ${this.token}`);
    if (init.body && !headers.has("content-type")) headers.set("content-type", "application/json");
    return fetch(`${this.baseUrl}${path}`, { ...init, headers });
  }

  async createSecret(body: Record<string, unknown>): Promise<void> {
    // 0.10.8 T22: production defaults are deny-by-default (modes off, no
    // exclave grants, approval required). E2E fixture secrets exist to be
    // exercised by the test exclave, so the helper opts each one into access
    // explicitly — scope 'all' (every exclave, the legacy-grandfathered
    // value) and approval off unless the test asks for it.
    const response = await this.api("/api/secrets", {
      method: "POST",
      body: JSON.stringify({ requireApproval: false, ...body }),
    });
    if (response.status !== 201) {
      throw new Error(`create secret failed: ${response.status} ${await response.text()}`);
    }
    const record = (await response.json()) as { id?: string };
    const acl = await this.api(`/api/secrets/${record.id}/exclave-acl`, {
      method: "PATCH",
      body: JSON.stringify({ scope: "all", exclaveIds: [] }),
    });
    if (acl.status !== 200) {
      throw new Error(`grant secret access failed: ${acl.status} ${await acl.text()}`);
    }
  }

  /** Real `POST /api/exclaves/build` + download of the token-baked binary. */
  async buildExclave(label: string): Promise<BuiltExclave> {
    const name = `e2e_${label}_${crypto.randomUUID().slice(0, 6)}`;
    const { response: body, artifact: download } = await buildExclaveWithArtifact(
      (path, init) => this.api(path, init),
      { name, baseUrl: this.baseUrl, port: this.port, target: hostTarget() },
      { signal: AbortSignal.timeout(BUILD_TIMEOUT_MS) },
    );

    const bytes = new Uint8Array(await download.arrayBuffer());
    if (bytes.byteLength < 1_000_000) {
      throw new Error(`compiled artifact looks too small: ${bytes.byteLength} bytes`);
    }

    const binDir = join(this.dir, "bin");
    await mkdir(binDir, { recursive: true });
    const binaryPath = join(binDir, name);
    await writeFile(binaryPath, bytes);
    await chmod(binaryPath, 0o755);

    return { exclaveId: body.exclave.id, name, binaryPath };
  }

  async exclave(exclaveId: string): Promise<ExclaveRecord> {
    const response = await this.api(`/api/exclaves/${exclaveId}`);
    if (response.status !== 200) {
      throw new Error(`exclave ${exclaveId}: ${response.status} ${await response.text()}`);
    }
    return (await response.json()) as ExclaveRecord;
  }

  async waitForConnected(exclaveId: string, timeoutMs = 10_000): Promise<void> {
    await waitFor(
      async () => (await this.exclave(exclaveId)).connected,
      timeoutMs,
      `exclave ${exclaveId} to connect`,
    );
  }

  async revoke(exclaveId: string): Promise<void> {
    // Soft revoke; DELETE is a hard delete (record gone -> 404, not 410/4403).
    const response = await this.api(`/api/exclaves/${exclaveId}/revoke`, { method: "POST" });
    if (response.status !== 200) {
      throw new Error(`revoke failed: ${response.status} ${await response.text()}`);
    }
  }

  /** Hard-deletes the exclave: record, artifact and live session. */
  async deleteExclave(exclaveId: string): Promise<void> {
    const response = await this.api(`/api/exclaves/${exclaveId}`, { method: "DELETE" });
    if (response.status !== 204) {
      throw new Error(`delete failed: ${response.status} ${await response.text()}`);
    }
  }

  /** SIGTERM → ≤3 s → SIGKILL, keeping the temp dir and the admin session. */
  async stopProcess(): Promise<void> {
    const proc = this.proc;
    if (!proc) return;
    this.proc = undefined;

    try {
      proc.kill("SIGTERM");
    } catch {
      // Already gone.
    }
    const exited = await Promise.race([
      proc.exited.then(() => true),
      Bun.sleep(3_000).then(() => false),
    ]);
    if (!exited) {
      try {
        proc.kill("SIGKILL");
      } catch {
        // Already gone.
      }
      await proc.exited;
    }
  }

  /**
   * Restarts on the same port (the client has that origin baked in). A single
   * retry covers an EADDRINUSE race with the previous process.
   */
  async restart(): Promise<void> {
    const port = this.port;
    const exclaveTcpPort = this.exclaveTcpPort;
    await this.stopProcess();

    try {
      await this.spawn(port, exclaveTcpPort);
    } catch {
      await this.stopProcess();
      await Bun.sleep(300);
      await this.spawn(port, exclaveTcpPort);
    }
  }

  async dispose(): Promise<void> {
    await this.stopProcess();
    if (process.env.KEEP) {
      console.log(`[e2e] kept temp dir: ${this.dir}`);
      return;
    }
    await rm(this.dir, { recursive: true, force: true });
  }
}
