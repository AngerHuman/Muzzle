import { createHash } from "node:crypto";
import { existsSync, mkdirSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { ExecdLatestResponse } from "@muzzle/protocol/admin";
import { parseSemVer } from "@muzzle/protocol/execd";
import { BUILD_TARGETS, type BuildTarget } from "@muzzle/protocol/vocabulary";
import type { ServerConfig } from "../../core/config";
import { randomHex } from "../../core/crypto";
import { HttpError } from "../../core/errors";

/**
 * Execd distribution: the Hub does NOT build `muzzle-execd` anymore. It resolves
 * the latest public `execd-v*` release of the configured GitHub repository
 * (Releases are public), downloads the
 * `muzzle-execd-<version>-<platform>` asset for the requested Linux target,
 * verifies it against the release's `sha256sums.txt`, caches it under
 * `<artifactDir>/execd` and hands it out over the token-authenticated HTTP
 * endpoint, so `sudo ./muzzle-mcp --sudo-gate` on a host can fetch a pinned
 * binary without admin cookies and without base64-ing ~90 MiB through a
 * JSON-RPC frame. The installer mints its single-use token itself over the
 * exclave mTLS channel (`sudo.execdDownloadToken`), so no user token ever
 * appears in the Console, argv, a URL or a log line.
 *
 * Delivery contract (separate from the exclave TCP ops channel):
 *
 *   GET  /api/execd/latest                        (admin session)  -> { version, tag }
 *   POST /api/execd/download-token                (admin session)  { target }
 *     -> { token, target, version, sha256, url, expiresAt } — `version` is the execd's own SemVer
 *   GET  /api/execd/download                      (Bearer token only)
 *     -> application/octet-stream, header x-execd-sha256
 *
 * The installer mints its own token over the exclave mTLS channel
 * (`sudo.execdDownloadToken`, docs/design/sudo-gate.md), so the token never
 * appears in a URL, argv or log line: `url` is the token-free download path
 * and the token rides only the `Authorization: Bearer` header. Tokens are
 * single-use and expire after `EXECD_DOWNLOAD_TOKEN_TTL_MS`; the download
 * consumes the token, so a leaked header value is dead on first use. A token
 * minted for an exclave stops working the moment that exclave is revoked or
 * its sudo gate is disabled (`isExclaveAllowed`, defense in depth).
 *
 * Cached artifacts are content-addressed by the release version + target
 * (`muzzle-execd-<version>-<target>-<sha256>`), so a Hub restart serves the same
 * bytes without re-downloading; the release list itself is cached for
 * `EXECD_RELEASE_LIST_TTL_MS` and refreshed stale-while-revalidate on error.
 */

/** Download tokens live 10 minutes: long enough to copy, short enough to leak safely. */
export const EXECD_DOWNLOAD_TOKEN_TTL_MS = 10 * 60 * 1000;

/** How long the resolved latest `execd-v*` release is cached before re-listing. */
export const EXECD_RELEASE_LIST_TTL_MS = 5 * 60 * 1000;

/** muzzle-execd is a Linux host daemon; only Linux targets are distributed. */
export const EXECD_BUILD_TARGETS: readonly BuildTarget[] = BUILD_TARGETS.filter((target) =>
  target.startsWith("bun-linux-"),
);

/** The token-free download path; the token rides the Authorization header only. */
export const EXECD_DOWNLOAD_PATH = "/api/execd/download";

/** The `POST /api/execd/download-token` response (and the console's prefill source). */
export interface ExecdDownloadTokenResponse {
  token: string;
  target: BuildTarget;
  version: string;
  sha256: string;
  /** Token-free download path (`EXECD_DOWNLOAD_PATH`); never carries the token. */
  url: string;
  /** ISO expiry of the single-use token. */
  expiresAt: string;
}

/** A downloaded (or cache-hit) execd artifact. */
export interface ExecdArtifact {
  target: BuildTarget;
  version: string;
  sha256: string;
  path: string;
  sizeBytes: number;
}

/** The latest public `execd-v*` release, as `GET /api/execd/latest` serves it. */
export type ExecdReleaseInfo = ExecdLatestResponse;

interface PendingDownload {
  token: string;
  target: BuildTarget;
  sha256: string;
  path: string;
  expiresAtMs: number;
  /**
   * The exclave the token was minted for, when the mint came over the mTLS
   * ops channel; null for an admin-minted token. A bound token stops
   * validating the moment the exclave is revoked or its gate closes.
   */
  exclaveId: string | null;
}

/** One HTTP answer, reduced to what the release fetcher needs (test seam). */
export interface ReleaseFetchResponse {
  status: number;
  json(): Promise<unknown>;
  bytes(): Promise<Uint8Array>;
}

/** The HTTP seam; production uses `fetch` against the public GitHub API/assets. */
export type ReleaseFetchFn = (
  url: string,
  headers: Record<string, string>,
) => Promise<ReleaseFetchResponse>;

const defaultFetch: ReleaseFetchFn = async (url, headers) => {
  const response = await fetch(url, {
    method: "GET",
    redirect: "follow",
    signal: AbortSignal.timeout(60_000),
    headers,
  });
  return {
    status: response.status,
    json: async () => (await response.json()) as unknown,
    bytes: async () => new Uint8Array(await response.arrayBuffer()),
  };
};

export interface ExecdDistributionDeps {
  config: ServerConfig;
  /** Clock, injected for tests. */
  now?: () => number;
  /** HTTP seam, injected for tests (offline). */
  fetchFn?: ReleaseFetchFn;
  /** Release-list cache TTL override (tests shrink it). */
  releaseListTtlMs?: number;
  /**
   * Defense in depth for exclave-bound tokens: asked at validate/consume
   * time whether the bound exclave may still download (active and
   * sudo-enabled). A token minted before a revoke/disable must fail after
   * it. Absent means bound tokens are not re-checked (tests, admin-only
   * deployments); the composition root always wires it.
   */
  isExclaveAllowed?: (exclaveId: string) => boolean;
}

/** sha256 of the downloaded bytes (verified against the release's sha256sums.txt). */
function sha256Bytes(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** `bun-linux-x64` -> `linux-x64`; anything else is not an execd target. */
function platformOf(target: BuildTarget): string | null {
  if (target === "bun-linux-x64") return "linux-x64";
  if (target === "bun-linux-arm64") return "linux-arm64";
  return null;
}

/** `execd-v2.1.0` -> `2.1.0` (a valid SemVer), or `null` for non-execd tags. */
function versionFromTag(tag: string): string | null {
  const match = /^execd-v(.+)$/.exec(tag);
  if (match === null) return null;
  return parseSemVer(match[1] ?? "") === null ? null : (match[1] ?? "");
}

interface ReleaseAssetJson {
  name?: unknown;
  browser_download_url?: unknown;
}

interface ReleaseJson {
  tag_name?: unknown;
  published_at?: unknown;
  /** Prereleases never become the "latest" the Hub distributes. */
  prerelease?: unknown;
  assets?: unknown;
}

export class ExecdDistribution {
  private readonly tokens = new Map<string, PendingDownload>();
  private readonly inflight = new Map<BuildTarget, Promise<ExecdArtifact>>();
  private releaseCache: { release: ReleaseJson; version: string; fetchedAtMs: number } | null =
    null;

  constructor(private readonly deps: ExecdDistributionDeps) {}

  private now(): number {
    return this.deps.now?.() ?? Date.now();
  }

  private get fetchFn(): ReleaseFetchFn {
    return this.deps.fetchFn ?? defaultFetch;
  }

  private get releaseListTtlMs(): number {
    return this.deps.releaseListTtlMs ?? EXECD_RELEASE_LIST_TTL_MS;
  }

  private apiHeaders(): Record<string, string> {
    return {
      accept: "application/vnd.github+json",
      "user-agent": "muzzle-hub",
      "x-github-api-version": "2022-11-28",
    };
  }

  private artifactDir(): string {
    return join(this.deps.config.artifactDir, "execd");
  }

  private artifactName(version: string, target: BuildTarget, sha256: string): string {
    return `muzzle-execd-${version}-${target}-${sha256}`;
  }

  /**
   * Resolves the latest public `execd-v*` release (with its assets) from the
   * configured repo. The release list is cached for `EXECD_RELEASE_LIST_TTL_MS`;
   * a fetch failure falls back to the cached value (stale-while-revalidate)
   * and only fails when nothing was ever resolved.
   */
  private async latestReleaseJson(): Promise<{ release: ReleaseJson; version: string }> {
    const cached = this.releaseCache;
    if (cached !== null && this.now() - cached.fetchedAtMs < this.releaseListTtlMs) {
      return cached;
    }
    const url = `${this.deps.config.execdGithubApiBase}/repos/${this.deps.config.execdGithubRepo}/releases?per_page=30`;
    let releases: unknown;
    try {
      const response = await this.fetchFn(url, this.apiHeaders());
      if (response.status !== 200) {
        throw new HttpError(
          502,
          `GitHub releases list for ${this.deps.config.execdGithubRepo} answered HTTP ${response.status}.`,
        );
      }
      releases = await response.json();
    } catch (error) {
      if (cached !== null) return cached;
      if (error instanceof HttpError) throw error;
      throw new HttpError(
        502,
        `cannot list GitHub releases for ${this.deps.config.execdGithubRepo}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    if (!Array.isArray(releases)) {
      if (cached !== null) return cached;
      throw new HttpError(502, "GitHub releases list did not decode to an array.");
    }
    // Releases come newest-first; the first stable (non-prerelease) `execd-v*`
    // tag wins — a newer `execd-v*-rc` prerelease is never distributed as latest.
    for (const entry of releases) {
      const release = entry as ReleaseJson;
      if (release.prerelease === true) continue;
      if (typeof release.tag_name !== "string") continue;
      const version = versionFromTag(release.tag_name);
      if (version === null) continue;
      const resolved = { release, version };
      this.releaseCache = { ...resolved, fetchedAtMs: this.now() };
      return resolved;
    }
    if (cached !== null) return cached;
    throw new HttpError(
      404,
      `no execd-v* release found in ${this.deps.config.execdGithubRepo}; publish one first (see docs/versioning.md).`,
    );
  }

  /** The latest public `execd-v*` release, as `GET /api/execd/latest` serves it. */
  async latestRelease(): Promise<ExecdReleaseInfo> {
    const { release, version } = await this.latestReleaseJson();
    return { version, tag: release.tag_name as string };
  }

  /** The asset name of the binary for a target inside a release. */
  private assetName(version: string, target: BuildTarget): string {
    const platform = platformOf(target);
    if (platform === null) {
      throw new HttpError(400, `target ${target} has no execd asset (Linux only).`);
    }
    return `muzzle-execd-${version}-${platform}`;
  }

  /**
   * Finds the two assets this target needs (the binary and `sha256sums.txt`)
   * in the release's asset list.
   */
  private findAssets(
    release: ReleaseJson,
    version: string,
    target: BuildTarget,
  ): {
    binaryUrl: string;
    sumsUrl: string;
  } {
    if (!Array.isArray(release.assets)) {
      throw new HttpError(502, `release ${release.tag_name ?? "?"} carries no asset list.`);
    }
    const binaryName = this.assetName(version, target);
    let binaryUrl: string | null = null;
    let sumsUrl: string | null = null;
    for (const raw of release.assets) {
      const asset = raw as ReleaseAssetJson;
      if (typeof asset.name !== "string" || typeof asset.browser_download_url !== "string")
        continue;
      if (asset.name === binaryName) binaryUrl = asset.browser_download_url;
      if (asset.name === "sha256sums.txt") sumsUrl = asset.browser_download_url;
    }
    if (binaryUrl === null || sumsUrl === null) {
      throw new HttpError(
        502,
        `release ${release.tag_name ?? version} has no ${binaryName} + sha256sums.txt assets.`,
      );
    }
    return { binaryUrl, sumsUrl };
  }

  /** The sha256 the release's `sha256sums.txt` pins for `assetName`. */
  private expectedSha256(sumsText: string, assetName: string): string {
    for (const line of sumsText.split("\n")) {
      const trimmed = line.trim();
      if (trimmed === "") continue;
      const match = /^([0-9a-f]{64})\s+\*?(.+)$/.exec(trimmed);
      if (match !== null && match[2] === assetName) return match[1] ?? "";
    }
    throw new HttpError(502, `sha256sums.txt has no entry for ${assetName}.`);
  }

  /** The cached artifact for a release+target when the file is still on disk. */
  private cachedArtifact(
    version: string,
    target: BuildTarget,
    sha256: string,
  ): ExecdArtifact | null {
    const path = join(this.artifactDir(), this.artifactName(version, target, sha256));
    if (!existsSync(path)) return null;
    return {
      target,
      version,
      sha256,
      path,
      sizeBytes: statSync(path).size,
    };
  }

  /**
   * One download per target at a time: concurrent mints share the in-flight
   * promise instead of racing two ~90 MiB downloads.
   */
  private fetchArtifact(target: BuildTarget): Promise<ExecdArtifact> {
    const running = this.inflight.get(target);
    if (running !== undefined) return running;
    const task = this.runFetch(target).finally(() => {
      this.inflight.delete(target);
    });
    this.inflight.set(target, task);
    return task;
  }

  private async runFetch(target: BuildTarget): Promise<ExecdArtifact> {
    if (!EXECD_BUILD_TARGETS.includes(target)) {
      throw new HttpError(
        400,
        `target must be one of: ${EXECD_BUILD_TARGETS.join(", ")} (muzzle-execd is Linux-only).`,
      );
    }
    const { release: releaseJson, version } = await this.latestReleaseJson();
    const { binaryUrl, sumsUrl } = this.findAssets(releaseJson, version, target);
    const binaryName = this.assetName(version, target);

    // 1. sha256sums.txt first: the expected digest comes from the release, not
    //    from the (untrusted until verified) binary download.
    const sumsResponse = await this.fetchFn(sumsUrl, this.apiHeaders());
    if (sumsResponse.status !== 200) {
      throw new HttpError(
        502,
        `sha256sums.txt of ${releaseJson.tag_name ?? version} answered HTTP ${sumsResponse.status}.`,
      );
    }
    const expected = this.expectedSha256(
      new TextDecoder().decode(await sumsResponse.bytes()),
      binaryName,
    );

    // 2. Cache hit: the content address already has a file.
    const cached = this.cachedArtifact(version, target, expected);
    if (cached !== null) return cached;

    // 3. Download to a temp file, verify, then rename into place.
    const dir = this.artifactDir();
    mkdirSync(dir, { recursive: true });
    const tmpPath = join(dir, `.tmp-${version}-${target}-${randomHex(8)}`);
    try {
      const binaryResponse = await this.fetchFn(binaryUrl, this.apiHeaders());
      if (binaryResponse.status !== 200) {
        throw new HttpError(502, `${binaryName} answered HTTP ${binaryResponse.status}.`);
      }
      const bytes = await binaryResponse.bytes();
      const actual = sha256Bytes(bytes);
      if (actual !== expected) {
        throw new HttpError(
          502,
          `${binaryName} failed its sha256 check against sha256sums.txt (expected ${expected}, got ${actual}).`,
        );
      }
      writeFileSync(tmpPath, bytes);
      const finalPath = join(dir, this.artifactName(version, target, actual));
      if (existsSync(finalPath)) {
        unlinkSync(tmpPath);
      } else {
        renameSync(tmpPath, finalPath);
      }
      return {
        target,
        version,
        sha256: actual,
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

  /** The artifact for a target: local cache first, then the public release. */
  artifactFor(target: BuildTarget): Promise<ExecdArtifact> {
    return this.fetchArtifact(target);
  }

  /**
   * Mints a single-use download token for a target's current artifact.
   * Admin-only at the REST route; the installer mints over the mTLS ops
   * channel with `opts.exclaveId` binding the token to that exclave.
   * `version` is the execd's own SemVer from the `execd-v*` release tag.
   * The returned `url` is token-free — the token rides only the
   * `Authorization: Bearer` header, never a URL, argv or log line.
   */
  async mintDownloadToken(
    target: string,
    opts: { exclaveId?: string | null } = {},
  ): Promise<ExecdDownloadTokenResponse> {
    if (!EXECD_BUILD_TARGETS.includes(target as BuildTarget)) {
      throw new HttpError(
        400,
        `target must be one of: ${EXECD_BUILD_TARGETS.join(", ")} (muzzle-execd is Linux-only).`,
      );
    }
    const artifact = await this.artifactFor(target as BuildTarget);
    this.sweepExpiredTokens();
    const token = `exd_${randomHex(32)}`;
    const expiresAtMs = this.now() + EXECD_DOWNLOAD_TOKEN_TTL_MS;
    this.tokens.set(token, {
      token,
      target: artifact.target,
      sha256: artifact.sha256,
      path: artifact.path,
      expiresAtMs,
      exclaveId: opts.exclaveId ?? null,
    });
    return {
      token,
      target: artifact.target,
      version: artifact.version,
      sha256: artifact.sha256,
      url: EXECD_DOWNLOAD_PATH,
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  }

  /**
   * Defense in depth for exclave-bound tokens: a token minted before the
   * exclave was revoked or its sudo gate disabled must fail afterwards, even
   * inside its TTL. Unbound (admin-minted) tokens are not re-checked.
   */
  private exclaveStillAllowed(pending: PendingDownload): boolean {
    if (pending.exclaveId === null) return true;
    const check = this.deps.isExclaveAllowed;
    return check === undefined ? true : check(pending.exclaveId);
  }

  /**
   * True when the token is live, its exclave (when bound) is still allowed
   * and its artifact is still on disk. Does not consume it: the host reads
   * the public grant keys with the same token before the single-use binary
   * download.
   */
  validateDownloadToken(token: string): boolean {
    const pending = this.tokens.get(token);
    if (pending === undefined) return false;
    if (pending.expiresAtMs <= this.now()) {
      this.tokens.delete(token);
      return false;
    }
    if (!this.exclaveStillAllowed(pending)) {
      this.tokens.delete(token);
      return false;
    }
    return existsSync(pending.path);
  }

  /**
   * Consumes one download token: single-use and expiring, so the answer is
   * `null` for unknown, expired, already-used and newly-disallowed tokens
   * alike (the caller cannot distinguish "burned" from "never existed").
   */
  consumeDownloadToken(token: string): PendingDownload | null {
    const pending = this.tokens.get(token);
    if (pending === undefined) return null;
    this.tokens.delete(token);
    if (pending.expiresAtMs <= this.now()) return null;
    if (!this.exclaveStillAllowed(pending)) return null;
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
