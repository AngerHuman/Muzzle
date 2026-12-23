import { existsSync, mkdirSync, statSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { parseServerCertPins } from "@muzzle/protocol/x509";
import type { ServerConfig } from "../../core/config";
import { HttpError } from "../../core/errors";
import { PRODUCT_VERSION } from "../../core/version";
import type { BuildTarget } from "./types";

/** Result of reading the multi-pin env var: a usable list, or why it is unusable. */
export interface EmbeddedServerCertsResult {
  certs?: string[];
  problem?: string;
}

/**
 * Multi-pin list of trusted server certs for exclave binaries (JSON array of PEMs,
 * from `MUZZLE_EMBED_SERVER_CERTS`). Shares one parser with the exclave side, so a
 * pin that is not a real certificate is reported here and not only at handshake time.
 */
export function parseEmbeddedServerCerts(raw: string | undefined): EmbeddedServerCertsResult {
  return parseServerCertPins(raw);
}

export function readEmbeddedServerCerts(
  env: Record<string, string | undefined>,
  label = "build",
): string[] | undefined {
  const { certs, problem } = parseEmbeddedServerCerts(env.MUZZLE_EMBED_SERVER_CERTS);
  if (problem) {
    console.warn(
      `[muzzle-server] MUZZLE_EMBED_SERVER_CERTS ${problem} (${label}); the built binary ` +
        `gets the single server pin instead. An extra pin meant for rotation is lost — ` +
        `those exclaves fail with 4402 once the server certificate changes.`,
    );
  }
  return certs;
}

/** Validates the multi-pin list a real build forwards verbatim via `MUZZLE_EMBED_*`. */
export function checkForwardedServerCerts(
  env: Record<string, string | undefined>,
  exclaveName: string,
): void {
  readEmbeddedServerCerts(env, exclaveName);
}

export interface ArtifactBuildInput {
  config: ServerConfig;
  exclaveId: string;
  name: string;
  target: BuildTarget;
  baseUrl: string;
  /** Exclave TCP channel port the built binary should dial (mTLS). */
  exclaveTcpPort: number;
  /** Self-signed client certificate (PEM) for mTLS; embedded in the binary. */
  clientCert: string;
  /** Private key (PEM) matching `clientCert`; embedded, never logged. */
  clientKey: string;
  /** Server TLS certificate (PEM); embedded as the pin (`ca`) for server verification. */
  serverCertPem: string;
  fileName: string;
  createdAt: string;
  /** Gateway env var names holding external source credentials; scrubbed from build env. */
  secretEnvNames?: readonly string[];
}

export class BuildQueue {
  private running = 0;
  private readonly waiters: Array<() => void> = [];

  constructor(private readonly limit = 2) {}

  async run<T>(task: () => Promise<T>): Promise<T> {
    await this.acquire();
    try {
      return await task();
    } finally {
      this.release();
    }
  }

  private acquire(): Promise<void> {
    if (this.running < this.limit) {
      this.running += 1;
      return Promise.resolve();
    }

    return new Promise((resolve) => {
      this.waiters.push(resolve);
    });
  }

  private release(): void {
    const next = this.waiters.shift();
    if (next) {
      next();
      return;
    }
    this.running -= 1;
  }
}

function redact(text: string, token: string): string {
  return token.length > 0 ? text.split(token).join("[redacted]") : text;
}

function tail(text: string, max = 4_000): string {
  const trimmed = text.trim();
  return trimmed.length > max ? trimmed.slice(trimmed.length - max) : trimmed;
}

/**
 * Removes gateway-owned source credentials and `MUZZLE_SOURCE_*` vars from the
 * build environment and returns their non-empty values so failure diagnostics
 * can redact them too.
 */
export function scrubBuildEnv(
  env: Record<string, string | undefined>,
  secretEnvNames: readonly string[],
): string[] {
  const values: string[] = [];
  const drop = (name: string) => {
    const val = env[name];
    if (val && val.length > 0) values.push(val);
    delete env[name];
  };
  for (const name of secretEnvNames) drop(name);
  for (const name of Object.keys(env)) {
    if (name.startsWith("MUZZLE_SOURCE_")) drop(name);
  }
  return values;
}

export function removeIfPresent(path: string): void {
  try {
    if (existsSync(path)) unlinkSync(path);
  } catch {
    // Best effort cleanup of a partial artifact.
  }
}

/**
 * Builds the exclave artifact. The raw token is only ever passed to the build
 * script through the environment (or embedded in the mock manifest).
 */
export async function buildArtifact(input: ArtifactBuildInput): Promise<number> {
  mkdirSync(input.config.artifactDir, { recursive: true });
  const outfile = join(input.config.artifactDir, input.fileName);

  if (input.config.buildMock) {
    const serverCerts = readEmbeddedServerCerts(process.env, input.exclaveId);
    const manifest = {
      $schema: "https://muzzle.local/schemas/exclave-artifact/v0",
      mock: true,
      exclave: {
        id: input.exclaveId,
        name: input.name,
        target: input.target,
        // Additive: the product version this Hub would have embedded.
        version: PRODUCT_VERSION,
        createdAt: input.createdAt,
      },
      runtime: {
        baseUrl: input.baseUrl,
        exclaveTcpPort: input.exclaveTcpPort,
        clientCert: input.clientCert,
        clientKey: input.clientKey,
        serverCert: input.serverCertPem,
        // Additive: present only when MUZZLE_EMBED_SERVER_CERTS is configured.
        ...(serverCerts ? { serverCerts } : {}),
        protocol: "muzzle-tcp-v2",
      },
      generatedAt: new Date().toISOString(),
    };

    await Bun.write(outfile, `${JSON.stringify(manifest, null, 2)}\n`);
    return statSync(outfile).size;
  }

  const env: Record<string, string | undefined> = {
    ...process.env,
    BUN_BIN: process.execPath,
    OUTFILE: outfile,
    BUILD_TARGET: input.target,
    MUZZLE_EMBED_BASE_URL: input.baseUrl,
    MUZZLE_EMBED_EXCLAVE_TCP_PORT: String(input.exclaveTcpPort),
    MUZZLE_EMBED_CLIENT_CERT: input.clientCert,
    MUZZLE_EMBED_CLIENT_KEY: input.clientKey,
    MUZZLE_EMBED_SERVER_CERT: input.serverCertPem,
    // The product version of the Hub that builds the artifact: a compiled
    // binary cannot read `version.txt`, so its version is whatever was
    // embedded here (build.sh passes every `MUZZLE_EMBED_*` through `--env`).
    MUZZLE_EMBED_VERSION: PRODUCT_VERSION,
    // The exclave's own id, so `--sudo-gate` knows which `<exclave>` entry of
    // host.json's allowedExclaves (and which `~/.local/share/muzzle/<id>/`
    // runtime dir) belongs to the running binary.
    MUZZLE_EMBED_EXCLAVE_ID: input.exclaveId,
  };
  delete env.MUZZLE_WEB_PASSWORD;
  delete env.MUZZLE_SERVER_PASSWORD;
  delete env.MUZZLE_TLS_KEY_PATH;
  const secretValues = scrubBuildEnv(env, input.secretEnvNames ?? []);
  checkForwardedServerCerts(env, input.name);

  const proc = Bun.spawn(["sh", input.config.buildScript], {
    env,
    stdout: "ignore",
    stderr: "pipe",
  });

  const [stderr, exitCode] = await Promise.all([new Response(proc.stderr).text(), proc.exited]);

  if (exitCode !== 0) {
    removeIfPresent(outfile);
    let scrubbed = redact(redact(stderr, input.clientKey), input.clientCert);
    scrubbed = redact(scrubbed, input.config.password);
    for (const value of secretValues) scrubbed = redact(scrubbed, value);
    const detail = tail(scrubbed);
    throw new HttpError(
      502,
      detail
        ? `Exclave build failed (exit ${exitCode}): ${detail}`
        : `Exclave build failed (exit ${exitCode}).`,
    );
  }

  if (!existsSync(outfile)) {
    throw new HttpError(502, "Exclave build finished without producing an artifact.");
  }

  return statSync(outfile).size;
}
