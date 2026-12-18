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
 * endpoint, so `sudo ./muzzle-mcp --sudo-gate --token …` on a host can fetch a
 * pinned binary without admin cookies and without base64-ing ~90 MiB through
 * a JSON-RPC frame.
 *
 * Delivery contract (separate from the exclave TCP ops channel):
 *
 *   GET  /api/execd/latest                        (admin session)  -> { version, tag }
 *   POST /api/execd/download-token                (admin session)  { target }
 *     -> { token, target, version, sha256, url, shimSha256?, shimUrl? }
 *                                                  — `version` is the execd's own SemVer
 *   GET  /api/execd/download?token=…                (token only)
 *     -> application/octet-stream, header x-execd-sha256   (the executor)
 *   GET  /api/execd/download-shim?token=…           (token only)
 *     -> application/octet-stream, header x-execd-sha256   (the fd-exec shim)
 *
 * The daemon and the shim are distributed as a PAIR when the release carries
 * both: the daemon fails closed at exec time without its shim, so a token
 * mint carries both artifacts of ONE resolved release. Releases predating the
 * shim asset mint executor-only tokens — their executors predate the shim and
 * do not require one, and installers verify that with the binary's own
 * `--requires-shim` probe rather than guessing from a 401; `download-shim`
 * answers such tokens with a dedicated `x-execd-shim-status: not-required`
 * response instead of a bare 401. Each artifact is single-use per token: the
 * executor download consumes the executor half, the shim download the shim
 * half, and the token dies once both halves are consumed (or at
 * `EXECD_DOWNLOAD_TOKEN_TTL_MS`) — a legacy token outlives its executor
 * download only so `download-shim` can still give the dedicated answer.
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

/** The two artifacts a host install needs; the shim rides as the second half. */
export type ExecdArtifactKind = "execd" | "shim";

/** The `POST /api/execd/download-token` response (and the console's prefill source). */
export interface ExecdDownloadTokenResponse {
  token: string;
  target: BuildTarget;
  version: string;
  sha256: string;
  url: string;
  /**
   * The fd-exec shim half of the pair. Absent when the resolved release
   * predates the shim asset: those executors predate the shim requirement,
   * and the installer learns that from the binary's own `--requires-shim`
   * probe (installing executor-only), not from this field — `download-shim`
   * answers such live tokens with the dedicated `not-required` status.
   */
  shimSha256?: string;
  shimUrl?: string;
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
  /** The release version both halves came from (one resolved release). */
  version: string;
  sha256: string;
  path: string;
  /** The shim half; null when the release carries no shim asset. */
  shimSha256: string | null;
  shimPath: string | null;
  expiresAtMs: number;
  /** Per-artifact single-use: each half may be served once per token. */
  consumed: { execd: boolean; shim: boolean };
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
  private readonly inflight = new Map<string, Promise<ExecdArtifact>>();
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

  private artifactName(
    kind: ExecdArtifactKind,
    version: string,
    target: BuildTarget,
    sha256: string,
  ): string {
    return kind === "shim"
      ? `muzzle-execd-shim-${version}-${target}-${sha256}`
      : `muzzle-execd-${version}-${target}-${sha256}`;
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

  /** The asset name of one artifact (daemon or shim) for a target in a release. */
  private assetName(kind: ExecdArtifactKind, version: string, target: BuildTarget): string {
    const platform = platformOf(target);
    if (platform === null) {
      throw new HttpError(400, `target ${target} has no execd asset (Linux only).`);
    }
    return kind === "shim"
      ? `muzzle-execd-shim-${version}-${platform}`
      : `muzzle-execd-${version}-${platform}`;
  }

  /**
   * Finds the assets this target needs in the release's asset list: the
   * executor binary, `sha256sums.txt`, and — when the release publishes one —
   * the fd-exec shim. A release predating the shim yields `shimUrl: null`
   * rather than an error, so old releases keep serving executor-only tokens.
   */
  private findAssets(
    release: ReleaseJson,
    version: string,
    target: BuildTarget,
  ): {
    binaryUrl: string;
    shimUrl: string | null;
    sumsUrl: string;
  } {
    if (!Array.isArray(release.assets)) {
      throw new HttpError(502, `release ${release.tag_name ?? "?"} carries no asset list.`);
    }
    const binaryName = this.assetName("execd", version, target);
    const shimName = this.assetName("shim", version, target);
    let binaryUrl: string | null = null;
    let shimUrl: string | null = null;
    let sumsUrl: string | null = null;
    for (const raw of release.assets) {
      const asset = raw as ReleaseAssetJson;
      if (typeof asset.name !== "string" || typeof asset.browser_download_url !== "string")
        continue;
      if (asset.name === binaryName) binaryUrl = asset.browser_download_url;
      if (asset.name === shimName) shimUrl = asset.browser_download_url;
      if (asset.name === "sha256sums.txt") sumsUrl = asset.browser_download_url;
    }
    if (binaryUrl === null || sumsUrl === null) {
      throw new HttpError(
        502,
        `release ${release.tag_name ?? version} has no ${binaryName} + sha256sums.txt assets.`,
      );
    }
    return { binaryUrl, shimUrl, sumsUrl };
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

  /** The cached artifact for a kind+release+target when the file is still on disk. */
  private cachedArtifact(
    kind: ExecdArtifactKind,
    version: string,
    target: BuildTarget,
    sha256: string,
  ): ExecdArtifact | null {
    const path = join(this.artifactDir(), this.artifactName(kind, version, target, sha256));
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
   * One download per kind+target at a time: concurrent mints share the
   * in-flight promise instead of racing two ~90 MiB downloads.
   */
  private fetchArtifact(
    kind: ExecdArtifactKind,
    target: BuildTarget,
    /** Pre-resolved release: both halves of a mint must come from ONE release. */
    resolved?: { release: ReleaseJson; version: string },
  ): Promise<ExecdArtifact> {
    const key =
      resolved === undefined ? `${kind}:${target}` : `${kind}:${target}@${resolved.version}`;
    const running = this.inflight.get(key);
    if (running !== undefined) return running;
    const task = this.runFetch(kind, target, resolved).finally(() => {
      this.inflight.delete(key);
    });
    this.inflight.set(key, task);
    return task;
  }

  private async runFetch(
    kind: ExecdArtifactKind,
    target: BuildTarget,
    resolved?: { release: ReleaseJson; version: string },
  ): Promise<ExecdArtifact> {
    if (!EXECD_BUILD_TARGETS.includes(target)) {
      throw new HttpError(
        400,
        `target must be one of: ${EXECD_BUILD_TARGETS.join(", ")} (muzzle-execd is Linux-only).`,
      );
    }
    const { release: releaseJson, version } = resolved ?? (await this.latestReleaseJson());
    const { binaryUrl, shimUrl, sumsUrl } = this.findAssets(releaseJson, version, target);
    const assetUrl = kind === "shim" ? shimUrl : binaryUrl;
    const assetName = this.assetName(kind, version, target);
    if (assetUrl === null) {
      // Only reachable for the shim: the release predates the shim asset.
      throw new HttpError(
        502,
        `release ${releaseJson.tag_name ?? version} has no ${assetName} asset (it predates the fd-exec shim).`,
      );
    }

    // 1. sha256sums.txt first: the expected digest comes from the release, not
    //    from the (untrusted until verified) artifact download.
    const sumsResponse = await this.fetchFn(sumsUrl, this.apiHeaders());
    if (sumsResponse.status !== 200) {
      throw new HttpError(
        502,
        `sha256sums.txt of ${releaseJson.tag_name ?? version} answered HTTP ${sumsResponse.status}.`,
      );
    }
    const expected = this.expectedSha256(
      new TextDecoder().decode(await sumsResponse.bytes()),
      assetName,
    );

    // 2. Cache hit: the content address already has a file.
    const cached = this.cachedArtifact(kind, version, target, expected);
    if (cached !== null) return cached;

    // 3. Download to a temp file, verify, then rename into place.
    const dir = this.artifactDir();
    mkdirSync(dir, { recursive: true });
    const tmpPath = join(dir, `.tmp-${kind}-${version}-${target}-${randomHex(8)}`);
    try {
      const binaryResponse = await this.fetchFn(assetUrl, this.apiHeaders());
      if (binaryResponse.status !== 200) {
        throw new HttpError(502, `${assetName} answered HTTP ${binaryResponse.status}.`);
      }
      const bytes = await binaryResponse.bytes();
      const actual = sha256Bytes(bytes);
      if (actual !== expected) {
        throw new HttpError(
          502,
          `${assetName} failed its sha256 check against sha256sums.txt (expected ${expected}, got ${actual}).`,
        );
      }
      writeFileSync(tmpPath, bytes);
      const finalPath = join(dir, this.artifactName(kind, version, target, actual));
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

  /** The artifact for a kind+target: local cache first, then the public release. */
  artifactFor(kind: ExecdArtifactKind, target: BuildTarget): Promise<ExecdArtifact> {
    return this.fetchArtifact(kind, target);
  }

  /**
   * The shim half of the pair, or null when the resolved release predates the
   * shim asset (executor-only tokens keep working for old releases: the
   * installer probes the executor's `--requires-shim` flag and installs
   * executor-only when the binary predates the shim requirement). Fetch
   * errors propagate — a release that HAS the asset but cannot serve it is a
   * Hub problem, not an absent shim.
   */
  private async shimArtifactOrNull(
    target: BuildTarget,
    resolved?: { release: ReleaseJson; version: string },
  ): Promise<ExecdArtifact | null> {
    const { release, version } = resolved ?? (await this.latestReleaseJson());
    const { shimUrl } = this.findAssets(release, version, target);
    if (shimUrl === null) return null;
    return this.fetchArtifact("shim", target, resolved);
  }

  /**
   * Mints a download token for a target's current artifact PAIR (executor +
   * fd-exec shim). Admin-only at the route; the token itself is the download
   * credential. `version` is the execd's own SemVer from the `execd-v*`
   * release tag. When the release predates the shim asset the token carries
   * the executor only — those executors do not require a shim, and the
   * installer discovers that from the binary's `--requires-shim` probe
   * rather than from the token shape.
   */
  async mintDownloadToken(target: string): Promise<ExecdDownloadTokenResponse> {
    if (!EXECD_BUILD_TARGETS.includes(target as BuildTarget)) {
      throw new HttpError(
        400,
        `target must be one of: ${EXECD_BUILD_TARGETS.join(", ")} (muzzle-execd is Linux-only).`,
      );
    }
    const buildTarget = target as BuildTarget;
    // Resolve the release ONCE: the executor and the shim must come from the
    // same release. Resolving per artifact could pair executor A with shim B
    // when the release list changes (or the cache TTL expires) between the
    // two fetches — a mismatched pair that fails the installer's version
    // check, or worse, installs.
    const resolved = await this.latestReleaseJson();
    const artifact = await this.fetchArtifact("execd", buildTarget, resolved);
    const shim = await this.shimArtifactOrNull(buildTarget, resolved);
    this.sweepExpiredTokens();
    const token = `exd_${randomHex(32)}`;
    this.tokens.set(token, {
      token,
      target: artifact.target,
      version: artifact.version,
      sha256: artifact.sha256,
      path: artifact.path,
      shimSha256: shim?.sha256 ?? null,
      shimPath: shim?.path ?? null,
      expiresAtMs: this.now() + EXECD_DOWNLOAD_TOKEN_TTL_MS,
      consumed: { execd: false, shim: false },
    });
    return {
      token,
      target: artifact.target,
      version: artifact.version,
      sha256: artifact.sha256,
      url: `/api/execd/download?token=${encodeURIComponent(token)}`,
      ...(shim === null
        ? {}
        : {
            shimSha256: shim.sha256,
            shimUrl: `/api/execd/download-shim?token=${encodeURIComponent(token)}`,
          }),
    };
  }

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
    if (!existsSync(pending.path)) return false;
    return pending.shimPath === null || existsSync(pending.shimPath);
  }

  /**
   * Non-consuming lookup of a live token. Lets a route distinguish "unknown
   * or expired token" (401) from "live token whose release carries no shim
   * half" (the dedicated legacy answer) without burning anything.
   */
  peekDownloadToken(token: string): PendingDownload | null {
    const pending = this.tokens.get(token);
    if (pending === undefined) return null;
    if (pending.expiresAtMs <= this.now()) {
      this.tokens.delete(token);
      return null;
    }
    return pending;
  }

  /**
   * Consumes one half of a download token: each artifact (executor, shim) is
   * single-use per token, so the answer is `null` for unknown, expired and
   * already-used halves alike (the caller cannot distinguish "burned" from
   * "never existed"). The token itself dies only once BOTH halves have been
   * consumed or it expires — a legacy token (no shim half) stays alive after
   * its executor download so `download-shim` can still answer the dedicated
   * `not-required` status instead of a bare 401; it serves no bytes either
   * way, so the extra lifetime costs nothing.
   */
  consumeDownloadToken(token: string, kind: ExecdArtifactKind = "execd"): PendingDownload | null {
    const pending = this.tokens.get(token);
    if (pending === undefined) return null;
    if (pending.expiresAtMs <= this.now()) {
      this.tokens.delete(token);
      return null;
    }
    if (kind === "shim") {
      if (pending.shimPath === null || pending.consumed.shim) return null;
      if (!existsSync(pending.shimPath)) return null;
      pending.consumed.shim = true;
    } else {
      if (pending.consumed.execd) return null;
      if (!existsSync(pending.path)) return null;
      pending.consumed.execd = true;
    }
    if (pending.consumed.execd && pending.consumed.shim) this.tokens.delete(token);
    return pending;
  }

  private sweepExpiredTokens(): void {
    const now = this.now();
    for (const [token, pending] of this.tokens) {
      if (pending.expiresAtMs <= now) this.tokens.delete(token);
    }
  }
}
