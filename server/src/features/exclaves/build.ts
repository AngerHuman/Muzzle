import { chmodSync, existsSync, statSync, unlinkSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseServerCertPins } from "@muzzle/protocol/x509";
import type { ServerConfig } from "../../core/config";
import { ensurePrivateDir, safeWriteFile } from "../../core/db";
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

/**
 * The identity provisioning one artifact build carries (0.10.10 T24b): the
 * legacy embedded client cert/key pair, or the enrollment token — never
 * both. The pair counts only when BOTH halves are present; anything else
 * falls back to the enrollment token (an absent token yields no identity
 * fields), so a partial pair can never embed half an identity.
 */
export function artifactIdentity(
  clientCert: string | undefined,
  clientKey: string | undefined,
  enrollToken: string | undefined,
): { clientCert?: string; clientKey?: string; enrollToken?: string } {
  if (clientCert !== undefined && clientKey !== undefined) {
    return { clientCert, clientKey };
  }
  return enrollToken !== undefined ? { enrollToken } : {};
}

export interface ArtifactBuildInput {
  config: ServerConfig;
  exclaveId: string;
  name: string;
  target: BuildTarget;
  baseUrl: string;
  /** Exclave TCP channel port the built binary should dial (mTLS). */
  exclaveTcpPort: number;
  /**
   * Legacy-embed identity (0.10.10 T24b, `config.exclaveLegacyEmbed`): the
   * self-signed client certificate (PEM) embedded in the binary. Absent for
   * enrollment-era builds, which carry no identity.
   */
  clientCert?: string;
  /** Private key (PEM) matching `clientCert`; embedded, never logged. Legacy-embed only. */
  clientKey?: string;
  /**
   * Enrollment token (0.10.10 T24b): embedded as `MUZZLE_EMBED_ENROLL_TOKEN`
   * so the binary can enroll its own freshly generated keypair at first run
   * through `POST /api/exclaves/:id/enroll`. Mutually exclusive with the
   * legacy client cert/key pair. A secret: redacted from diagnostics.
   */
  enrollToken?: string;
  /** Server TLS certificate (PEM); embedded as the pin (`ca`) for server verification. */
  serverCertPem: string;
  fileName: string;
  createdAt: string;
  /** Gateway env var names holding external source credentials; scrubbed from build env. */
  secretEnvNames?: readonly string[];
}

export class BuildQueue {
  private running = 0;
  private readonly waiters: Array<{
    resolve: () => void;
    timer: ReturnType<typeof setTimeout>;
  }> = [];

  /**
   * @param limit concurrent builds allowed at once.
   * @param maxWaiters queued builds beyond this are rejected (503) instead of
   *   waiting unboundedly (0.10.5 security batch: a flood of build requests
   *   must not pin unbounded memory in pending waiters).
   * @param waitTimeoutMs a queued build waiting longer than this is rejected
   *   (503) — a slot that never frees must not hold a waiter forever.
   */
  constructor(
    private readonly limit = 2,
    private readonly maxWaiters = 16,
    private readonly waitTimeoutMs = 600_000,
  ) {}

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
    if (this.waiters.length >= this.maxWaiters) {
      return Promise.reject(new HttpError(503, "Exclave build queue is full; try again shortly."));
    }

    return new Promise((resolve, reject) => {
      const waiter = {
        resolve: () => {
          clearTimeout(waiter.timer);
          resolve();
        },
        timer: setTimeout(() => {
          // The waiter never acquired a slot, so no release is owed; drop it
          // so a later release() cannot hand a slot to a dead waiter.
          const index = this.waiters.indexOf(waiter);
          if (index !== -1) this.waiters.splice(index, 1);
          reject(new HttpError(503, "Timed out waiting for the exclave build queue."));
        }, this.waitTimeoutMs),
      };
      this.waiters.push(waiter);
    });
  }

  private release(): void {
    const next = this.waiters.shift();
    if (next) {
      next.resolve();
      return;
    }
    this.running -= 1;
  }
}

/**
 * Redacts every secret value from text before it reaches a build-failure
 * diagnostic (0.10.5 security batch). Empty values are skipped — redacting
 * "" would splice "[redacted]" between every character.
 */
export function redactSecrets(text: string, secrets: readonly string[]): string {
  let out = text;
  for (const secret of secrets) {
    if (secret.length > 0) out = out.split(secret).join("[redacted]");
  }
  return out;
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
 * Hub environment variables the build subprocess may inherit (0.10.5 security
 * batch). Everything else — `MUZZLE_NAVIGATOR_TOKEN`, the sudo signing key
 * paths, TLS key paths, web passwords, source credentials — is deliberately
 * absent: the subprocess gets an explicit allowlist instead of
 * `...process.env`, so a compromised or malicious build script cannot read Hub
 * credentials straight from its environment.
 *
 * `BUN_INSTALL_CACHE_DIR` (0.10.9 T25) is a cache PATH, not a credential: it
 * is forwarded so the image's ENV can redirect the cross-target compile cache
 * (`bun build --compile --target=...` downloads the target bun runtime into
 * it) onto the writable data volume instead of the read-only rootfs.
 */
const BUILD_ENV_ALLOWLIST = [
  "PATH",
  "HOME",
  "TMPDIR",
  "LANG",
  "LC_ALL",
  "TZ",
  "BUN_INSTALL_CACHE_DIR",
] as const;

/**
 * Builds the environment for the build subprocess: the allowlist picked from
 * the Hub environment plus the explicit `MUZZLE_EMBED_*` build inputs. The
 * multi-pin rotation list (`MUZZLE_EMBED_SERVER_CERTS`) is a build input, not
 * a credential — it is validated by `checkForwardedServerCerts` before the
 * build runs and forwarded verbatim like the other `MUZZLE_EMBED_*` values.
 * The 0.10.11 HTTP-enrollment opt-in reaches the subprocess ONLY as the
 * explicit `MUZZLE_EMBED_ENROLL_ALLOW_HTTP=1` build input derived from the
 * parsed Hub config (`input.config.enrollAllowHttp`) — the raw Hub-side
 * `MUZZLE_ENROLL_ALLOW_HTTP` is never inherited, so the allowlist is
 * unchanged.
 */
export function buildSpawnEnv(
  input: Pick<
    ArtifactBuildInput,
    | "target"
    | "baseUrl"
    | "exclaveTcpPort"
    | "clientCert"
    | "clientKey"
    | "enrollToken"
    | "serverCertPem"
    | "exclaveId"
    | "config"
  >,
  outfile: string,
): Record<string, string> {
  const env: Record<string, string> = {};
  for (const name of BUILD_ENV_ALLOWLIST) {
    const value = process.env[name];
    if (value !== undefined) env[name] = value;
  }
  const serverCerts = process.env.MUZZLE_EMBED_SERVER_CERTS;
  if (serverCerts !== undefined) env.MUZZLE_EMBED_SERVER_CERTS = serverCerts;
  env.BUN_BIN = process.execPath;
  env.OUTFILE = outfile;
  env.BUILD_TARGET = input.target;
  env.MUZZLE_EMBED_BASE_URL = input.baseUrl;
  env.MUZZLE_EMBED_EXCLAVE_TCP_PORT = String(input.exclaveTcpPort);
  // 0.10.10 T24b: exactly one identity provisioning travels into the build —
  // the legacy embedded client cert/key pair, or the enrollment token. A
  // default build embeds NO private key.
  if (input.clientCert !== undefined && input.clientKey !== undefined) {
    env.MUZZLE_EMBED_CLIENT_CERT = input.clientCert;
    env.MUZZLE_EMBED_CLIENT_KEY = input.clientKey;
  }
  if (input.enrollToken !== undefined) {
    env.MUZZLE_EMBED_ENROLL_TOKEN = input.enrollToken;
  }
  // 0.10.11: the explicit HTTP-enrollment opt-in travels into the artifact
  // only when the parsed Hub config enables it — the binary's enrollment
  // scheme gate stays https-only otherwise (fail-closed default preserved).
  if (input.config.enrollAllowHttp) {
    env.MUZZLE_EMBED_ENROLL_ALLOW_HTTP = "1";
  }
  env.MUZZLE_EMBED_SERVER_CERT = input.serverCertPem;
  // The product version of the Hub that builds the artifact: a compiled
  // binary cannot read `version.txt`, so its version is whatever was
  // embedded here (build.sh passes every `MUZZLE_EMBED_*` through `--env`).
  env.MUZZLE_EMBED_VERSION = PRODUCT_VERSION;
  // The exclave's own id, so `--sudo-gate` knows which `<exclave>` entry of
  // host.json's allowedExclaves (and which `~/.local/share/muzzle/<id>/`
  // runtime dir) belongs to the running binary.
  env.MUZZLE_EMBED_EXCLAVE_ID = input.exclaveId;
  return env;
}

/**
 * Builds the exclave artifact. The raw token is only ever passed to the build
 * script through the environment (or embedded in the mock manifest).
 */
export async function buildArtifact(input: ArtifactBuildInput): Promise<number> {
  ensurePrivateDir(input.config.artifactDir);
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
        // 0.10.10 T24b: the mock manifest mirrors the real build dichotomy —
        // legacy client cert/key, or the enrollment token, never both.
        ...artifactIdentity(input.clientCert, input.clientKey, input.enrollToken),
        // 0.10.11: additive — present only when the Hub opted into HTTP enrollment.
        ...(input.config.enrollAllowHttp ? { enrollAllowHttp: true } : {}),
        serverCert: input.serverCertPem,
        // Additive: present only when MUZZLE_EMBED_SERVER_CERTS is configured.
        ...(serverCerts ? { serverCerts } : {}),
        protocol: "muzzle-tcp-v2",
      },
      generatedAt: new Date().toISOString(),
    };

    // The mock manifest embeds the identity material (legacy client key or
    // enrollment token): write it owner-only (0600).
    safeWriteFile(outfile, `${JSON.stringify(manifest, null, 2)}\n`);
    return statSync(outfile).size;
  }

  // 0.10.5 security batch: explicit allowlist instead of ...process.env.
  const env = buildSpawnEnv(input, outfile);
  checkForwardedServerCerts(env, input.name);
  // Redaction values only: the allowlist never forwards gateway source
  // credentials or MUZZLE_SOURCE_* to the subprocess, but a custom build
  // script could still echo them from elsewhere — collect their Hub-side
  // values (on a throwaway copy) so failure diagnostics can redact them.
  const secretValues = scrubBuildEnv({ ...process.env }, input.secretEnvNames ?? []);

  // 0.10.9 T25: the build runs with the ARTIFACT directory as its working
  // directory, not the Hub's own cwd. `bun build --compile --target=<cross>`
  // stages the downloaded target runtime as a temp file in the PROCESS cwd
  // before moving it into BUN_INSTALL_CACHE_DIR — with the Hub's cwd on a
  // read-only rootfs (the hardened container) every cross-target build failed
  // with EROFS. The artifact directory is guaranteed writable (the OUTFILE
  // is written there) and lives on the same filesystem as the image's
  // BUN_INSTALL_CACHE_DIR, so the staged download is a rename, not a copy.
  // The script path is absolutized against the Hub's cwd first, so a relative
  // MUZZLE_BUILD_SCRIPT keeps resolving exactly like before.
  const proc = Bun.spawn(["sh", resolve(input.config.buildScript)], {
    cwd: input.config.artifactDir,
    env,
    stdout: "ignore",
    stderr: "pipe",
  });

  const [stderr, exitCode] = await Promise.all([
    Bun.readableStreamToText(proc.stderr),
    proc.exited,
  ]);

  if (exitCode !== 0) {
    removeIfPresent(outfile);
    const scrubbed = redactSecrets(stderr, [
      input.clientKey ?? "",
      input.clientCert ?? "",
      input.enrollToken ?? "",
      input.config.password,
      input.config.navigatorToken ?? "",
      ...secretValues,
    ]);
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

  // The artifact embeds identity material (a legacy client key or an
  // enrollment token): keep it owner-only even when the build script wrote
  // it with a permissive umask.
  chmodSync(outfile, 0o600);

  return statSync(outfile).size;
}
