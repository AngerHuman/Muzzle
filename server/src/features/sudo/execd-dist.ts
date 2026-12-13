import { createHash } from "node:crypto";
import {
  createReadStream,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { EXECD_PROTOCOL_VERSION } from "@muzzle/protocol/execd";
import { BUILD_TARGETS, type BuildTarget } from "@muzzle/protocol/vocabulary";
import type { ServerConfig } from "../../core/config";
import { randomHex } from "../../core/crypto";
import { HttpError } from "../../core/errors";
import type { BuildQueue } from "../exclaves";

/**
 * Execd distribution: the Hub builds the host-level `muzzle-execd` binary
 * per target and hands it out over a token-authenticated HTTP endpoint, so
 * `sudo ./muzzle-mcp --sudo-gate --token …` on a host can fetch a pinned
 * binary without admin cookies and without base64-ing ~90 MiB through a
 * JSON-RPC frame.
 *
 * Delivery contract (separate from the exclave TCP ops channel):
 *
 *   POST /api/execd/download-token  (admin session)  { target }
 *     -> { token, target, version, sha256, url }
 *   GET  /api/execd/download?token=…                  (token only)
 *     -> application/octet-stream, header x-execd-sha256
 *
 * Tokens are single-use and expire after `EXECD_DOWNLOAD_TOKEN_TTL_MS`; the
 * download consumes the token, so a leaked URL is dead on first use.
 *
 * Artifacts are built through the shared `BuildQueue` with
 * `clients/execd/build.sh` (`BUILD_TARGET`/`OUTFILE` env) and cached by
 * target+sha256 under `<artifactDir>/execd` — a rebuild that produces the
 * same bytes lands on the same file name, so the cache key IS the content
 * address.
 */

/** Download tokens live 10 minutes: long enough to copy, short enough to leak safely. */
export const EXECD_DOWNLOAD_TOKEN_TTL_MS = 10 * 60 * 1000;

/** muzzle-execd is a Linux host daemon; only Linux targets are built. */
export const EXECD_BUILD_TARGETS: readonly BuildTarget[] = BUILD_TARGETS.filter((target) =>
  target.startsWith("bun-linux-"),
);

/** The `POST /api/execd/download-token` response (and the console's prefill source). */
export interface ExecdDownloadTokenResponse {
  token: string;
  target: BuildTarget;
  version: string;
  sha256: string;
  url: string;
}

/** A built (or cache-hit) execd artifact. */
export interface ExecdArtifact {
  target: BuildTarget;
  version: string;
  sha256: string;
  path: string;
  sizeBytes: number;
}

interface PendingDownload {
  token: string;
  target: BuildTarget;
  sha256: string;
  path: string;
  expiresAtMs: number;
}

export interface ExecdDistributionDeps {
  config: ServerConfig;
  buildQueue: BuildQueue;
  /** Clock, injected for tests. */
  now?: () => number;
}

/** sha256 of a file, streamed (the binary is tens of MiB). */
function sha256File(path: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = createHash("sha256");
    const stream = createReadStream(path);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
    stream.on("error", reject);
  });
}

export class ExecdDistribution {
  private readonly tokens = new Map<string, PendingDownload>();
  private readonly inflight = new Map<BuildTarget, Promise<ExecdArtifact>>();

  constructor(private readonly deps: ExecdDistributionDeps) {}

  private now(): number {
    return this.deps.now?.() ?? Date.now();
  }

  private artifactDir(): string {
    return join(this.deps.config.artifactDir, "execd");
  }

  private artifactName(target: BuildTarget, sha256: string): string {
    return `muzzle-execd-${target}-${sha256}`;
  }

  private pointerPath(target: BuildTarget): string {
    return join(this.artifactDir(), `muzzle-execd-${target}.sha256`);
  }

  /**
   * The cached artifact for a target when the pointer names a file that
   * still exists; `null` when a build is required.
   */
  private cachedArtifact(target: BuildTarget): ExecdArtifact | null {
    const pointer = this.pointerPath(target);
    if (!existsSync(pointer)) return null;
    let sha256: string;
    try {
      sha256 = readFileSync(pointer, "utf8").trim();
    } catch {
      return null;
    }
    if (!/^[0-9a-f]{64}$/.test(sha256)) return null;
    const path = join(this.artifactDir(), this.artifactName(target, sha256));
    if (!existsSync(path)) return null;
    return {
      target,
      version: EXECD_PROTOCOL_VERSION,
      sha256,
      path,
      sizeBytes: statSync(path).size,
    };
  }

  /**
   * One build per target at a time: concurrent mints share the in-flight
   * promise instead of racing two ~90 MiB compiles.
   */
  private build(target: BuildTarget): Promise<ExecdArtifact> {
    const running = this.inflight.get(target);
    if (running !== undefined) return running;
    const task = this.runBuild(target).finally(() => {
      this.inflight.delete(target);
    });
    this.inflight.set(target, task);
    return task;
  }

  private async runBuild(target: BuildTarget): Promise<ExecdArtifact> {
    // Re-check the cache inside the queue slot: another target's build may
    // have refreshed this pointer while we waited.
    const cached = this.cachedArtifact(target);
    if (cached !== null) return cached;

    const dir = this.artifactDir();
    mkdirSync(dir, { recursive: true });
    const tmpPath = join(dir, `.tmp-${target}-${randomHex(8)}`);
    try {
      await this.deps.buildQueue.run(async () => {
        const env: Record<string, string | undefined> = {
          ...process.env,
          BUN_BIN: process.execPath,
          BUILD_TARGET: target,
          OUTFILE: tmpPath,
        };
        delete env.MUZZLE_WEB_PASSWORD;
        delete env.MUZZLE_SERVER_PASSWORD;
        delete env.MUZZLE_TLS_KEY_PATH;
        const proc = Bun.spawn(["sh", this.deps.config.execdBuildScript], {
          env,
          stdout: "ignore",
          stderr: "pipe",
        });
        const [stderr, exitCode] = await Promise.all([
          new Response(proc.stderr).text(),
          proc.exited,
        ]);
        if (exitCode !== 0) {
          throw new HttpError(
            502,
            `muzzle-execd build failed for ${target} (exit ${exitCode}): ${stderr.trim().slice(-2000)}`,
          );
        }
        if (!existsSync(tmpPath)) {
          throw new HttpError(502, `muzzle-execd build produced no artifact for ${target}.`);
        }
      });

      const sha256 = await sha256File(tmpPath);
      const finalPath = join(dir, this.artifactName(target, sha256));
      if (existsSync(finalPath)) {
        // Same bytes as an earlier build: the content address already has a
        // file, so the temp copy is dropped and the cache entry reused.
        unlinkSync(tmpPath);
      } else {
        renameSync(tmpPath, finalPath);
      }
      writeFileSync(this.pointerPath(target), `${sha256}\n`, "utf8");
      return {
        target,
        version: EXECD_PROTOCOL_VERSION,
        sha256,
        path: finalPath,
        sizeBytes: statSync(finalPath).size,
      };
    } catch (error) {
      try {
        if (existsSync(tmpPath)) unlinkSync(tmpPath);
      } catch {
        // Best-effort temp cleanup.
      }
      throw error;
    }
  }

  /** The built artifact for a target, from cache when the bytes are unchanged. */
  artifactFor(target: BuildTarget): Promise<ExecdArtifact> {
    const cached = this.cachedArtifact(target);
    if (cached !== null) return Promise.resolve(cached);
    return this.build(target);
  }

  /**
   * Mints a single-use download token for a target's current artifact.
   * Admin-only at the route; the token itself is the download credential.
   */
  async mintDownloadToken(target: string): Promise<ExecdDownloadTokenResponse> {
    if (!EXECD_BUILD_TARGETS.includes(target as BuildTarget)) {
      throw new HttpError(
        400,
        `target must be one of: ${EXECD_BUILD_TARGETS.join(", ")} (muzzle-execd is Linux-only).`,
      );
    }
    const artifact = await this.artifactFor(target as BuildTarget);
    this.sweepExpiredTokens();
    const token = `exd_${randomHex(32)}`;
    this.tokens.set(token, {
      token,
      target: artifact.target,
      sha256: artifact.sha256,
      path: artifact.path,
      expiresAtMs: this.now() + EXECD_DOWNLOAD_TOKEN_TTL_MS,
    });
    return {
      token,
      target: artifact.target,
      version: artifact.version,
      sha256: artifact.sha256,
      url: `/api/execd/download?token=${encodeURIComponent(token)}`,
    };
  }

  /**
   * Consumes one download token: single-use and expiring, so the answer is
   * `null` for unknown, expired and already-used tokens alike (the caller
   * cannot distinguish "burned" from "never existed").
   */
  /**
   * True when the token is live and its artifact is still on disk. Does not
   * consume it: the host reads the public grant keys with the same Console
   * token before the single-use binary download.
   */
  validateDownloadToken(token: string): boolean {
    const pending = this.tokens.get(token);
    if (pending === undefined) return false;
    if (pending.expiresAtMs <= this.now()) {
      this.tokens.delete(token);
      return false;
    }
    return existsSync(pending.path);
  }

  consumeDownloadToken(token: string): PendingDownload | null {
    const pending = this.tokens.get(token);
    if (pending === undefined) return null;
    this.tokens.delete(token);
    if (pending.expiresAtMs <= this.now()) return null;
    if (!existsSync(pending.path)) return null;
    return pending;
  }

  private sweepExpiredTokens(): void {
    const now = this.now();
    for (const [token, pending] of this.tokens) {
      if (pending.expiresAtMs <= now) this.tokens.delete(token);
    }
  }
}
