import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { type ExecdSignatureVerifyFn, verifyExecdReleaseSignature } from "@muzzle/node-kit/crypto";
import type { ExecdLatestResponse } from "@muzzle/protocol/admin";
import { parseSemVer } from "@muzzle/protocol/execd";
import {
  EXECD_SIGNATURE_B64_RE,
  EXECD_SUMS_ASSET_NAME,
  execdSignatureAssetName,
} from "@muzzle/protocol/execd-signing";
import type { SudoExecdDownloadTokenResult } from "@muzzle/protocol/sudo";
import { BUILD_TARGETS, type BuildTarget } from "@muzzle/protocol/vocabulary";
import type { ServerConfig } from "../../core/config";
import { randomHex } from "../../core/crypto";
import { HttpError } from "../../core/errors";
import {
  insecureHttpAllowedByDefault,
  outboundFetch,
  verifyCachedSha256,
} from "../../core/http/outbound";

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
 *   GET  /api/execd/download                      (Bearer token only)
 *     -> application/octet-stream, headers x-execd-sha256 + x-execd-signature
 *
 * Release signing (0.10.8 T24a): every release asset is signed by the
 * workflow with an Ed25519 key whose private half lives only in the GitHub
 * Actions secret EXECD_RELEASE_SIGNING_KEY; the detached base64 signatures
 * ride as `<asset>.sig` release assets. Before trusting anything this class
 * downloads `sha256sums.txt.sig` and verifies it over the sums bytes, then
 * verifies `<binary>.sig` over the binary bytes — both against the pinned
 * public key (@muzzle/protocol/execd-signing) — BEFORE caching or serving.
 * A missing, malformed or wrong-key signature fails closed with an HttpError;
 * unsigned releases are accepted only through the explicit temporary opt-in
 * `config.execdAllowUnsignedReleases` (MUZZLE_EXECD_ALLOW_UNSIGNED_RELEASES,
 * default OFF). The verified binary signature is stored next to the cached
 * artifact (a `.sig` sidecar), carried in the mint result (`signatureB64`)
 * and served as the `x-execd-signature` header so the installer can verify
 * the bytes itself against the same pinned key.
 *
 * The installer mints its own token over the exclave mTLS channel
 * (`sudo.execdDownloadToken`) — there is no admin mint route — so the token
 * never appears in a URL, argv or log line: `url` is the token-free path and
 * the token rides only the `Authorization: Bearer` header. Tokens are
 * single-use, expire after `EXECD_DOWNLOAD_TOKEN_TTL_MS`, and stop working
 * the moment the exclave is revoked or its gate disabled (`isExclaveAllowed`).
 *
 * Cached artifacts are content-addressed by the release version + target
 * (`muzzle-execd-<version>-<target>-<sha256>`), so a Hub restart serves the same
 * bytes without re-downloading; the release list itself is cached for
 * `EXECD_RELEASE_LIST_TTL_MS` and refreshed stale-while-revalidate on error.
 */

/** Download tokens live 10 minutes: short-lived for the installer's immediate use. */
export const EXECD_DOWNLOAD_TOKEN_TTL_MS = 10 * 60 * 1000;

/** How long the resolved latest `execd-v*` release is cached before re-listing. */
export /** GitHub releases page size (0.10.4 T12: the list is paginated). */
const EXECD_RELEASE_LIST_PER_PAGE = 30;
/** Bounded pagination: at most this many pages (300 releases) are scanned. */
const EXECD_RELEASE_LIST_MAX_PAGES = 10;

const EXECD_RELEASE_LIST_TTL_MS = 5 * 60 * 1000;

/** muzzle-execd is a Linux host daemon; only Linux targets are distributed. */
export const EXECD_BUILD_TARGETS: readonly BuildTarget[] = BUILD_TARGETS.filter((target) =>
  target.startsWith("bun-linux-"),
);

/** The token-free download path; the token rides the Authorization header only. */
export const EXECD_DOWNLOAD_PATH = "/api/execd/download";

/** A downloaded (or cache-hit) execd artifact. */
export interface ExecdArtifact {
  target: BuildTarget;
  version: string;
  sha256: string;
  path: string;
  sizeBytes: number;
  /**
   * The base64 Ed25519 signature over the binary bytes, verified against the
   * pinned release public key at ingest (T24a). `null` only for an unsigned
   * release accepted through the explicit temporary opt-in.
   */
  signatureB64: string | null;
}

/** The latest public `execd-v*` release, as `GET /api/execd/latest` serves it. */
export type ExecdReleaseInfo = ExecdLatestResponse;

interface PendingDownload {
  token: string;
  target: BuildTarget;
  sha256: string;
  /** The verified release signature over the binary bytes (null only under the unsigned opt-in). */
  signatureB64: string | null;
  path: string;
  expiresAtMs: number;
  /** The bound exclave; the token stops validating when it is revoked or its gate closes. */
  exclaveId: string;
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

/**
 * Hard cap on one distribution fetch (T14). The execd binary is ~90 MiB, so
 * the cap sits well above it; the release list and sha256sums.txt are tiny.
 * The shared outbound helper enforces the cap while streaming.
 */
const EXECD_FETCH_MAX_BYTES = 256 * 1024 * 1024;

/**
 * T14: the production fetch goes through the shared outbound helper —
 * validated scheme/host (https, or the loopback/dev opt-in), MANUAL redirects
 * with per-hop validation (GitHub asset URLs redirect to the CDN), the
 * streamed byte cap, and the timeout.
 */
const defaultFetch: ReleaseFetchFn = async (url, headers) => {
  const response = await outboundFetch(url, {
    headers,
    timeoutMs: 60_000,
    maxBytes: EXECD_FETCH_MAX_BYTES,
    allowInsecureHttp: insecureHttpAllowedByDefault(),
  });
  const body = response.body;
  return {
    status: response.status,
    json: async () => JSON.parse(new TextDecoder().decode(body)) as unknown,
    bytes: async () => body,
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
   * Ed25519 release-signature verification seam (T24a). Production verifies
   * against the pinned public key from @muzzle/protocol/execd-signing;
   * tests inject a verifier built on their own generated test keypair.
   */
  verifySignature?: ExecdSignatureVerifyFn;
  /** Defense in depth, asked at validate/consume time: may the minted-for exclave still download? */
  isExclaveAllowed: (exclaveId: string) => boolean;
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

  private get verifySignature(): ExecdSignatureVerifyFn {
    return this.deps.verifySignature ?? verifyExecdReleaseSignature;
  }

  /**
   * The explicit temporary opt-in for unsigned releases (T24a). Default OFF:
   * a missing/invalid release signature fails closed.
   */
  private get allowUnsignedReleases(): boolean {
    return this.deps.config.execdAllowUnsignedReleases === true;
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
   *
   * 0.10.4 T12: the list is PAGINATED (`per_page=30`, bounded at
   * EXECD_RELEASE_LIST_MAX_PAGES pages) — the first page alone can be thirty
   * newer app `v*` tags with the execd release sitting on page two, which the
   * single-page fetch reported as "no execd-v* release found".
   */
  private async latestReleaseJson(): Promise<{ release: ReleaseJson; version: string }> {
    const cached = this.releaseCache;
    if (cached !== null && this.now() - cached.fetchedAtMs < this.releaseListTtlMs) {
      return cached;
    }
    const base = `${this.deps.config.execdGithubApiBase}/repos/${this.deps.config.execdGithubRepo}/releases`;
    let resolved: { release: ReleaseJson; version: string } | null = null;
    try {
      for (let page = 1; page <= EXECD_RELEASE_LIST_MAX_PAGES; page += 1) {
        const url = `${base}?per_page=${EXECD_RELEASE_LIST_PER_PAGE}&page=${page}`;
        const response = await this.fetchFn(url, this.apiHeaders());
        if (response.status !== 200) {
          throw new HttpError(
            502,
            `GitHub releases list for ${this.deps.config.execdGithubRepo} answered HTTP ${response.status}.`,
          );
        }
        const entries: unknown = await response.json();
        if (!Array.isArray(entries)) {
          throw new HttpError(502, "GitHub releases list did not decode to an array.");
        }
        // Releases come newest-first; the first stable (non-prerelease)
        // `execd-v*` tag wins — a newer `execd-v*-rc` prerelease is never
        // distributed as latest.
        for (const entry of entries) {
          const release = entry as ReleaseJson;
          if (release.prerelease === true) continue;
          if (typeof release.tag_name !== "string") continue;
          const version = versionFromTag(release.tag_name);
          if (version === null) continue;
          resolved = { release, version };
          break;
        }
        if (resolved !== null) break;
        // A short page is the last one — nothing further to scan.
        if (entries.length < EXECD_RELEASE_LIST_PER_PAGE) break;
      }
    } catch (error) {
      if (cached !== null) return cached;
      if (error instanceof HttpError) throw error;
      throw new HttpError(
        502,
        `cannot list GitHub releases for ${this.deps.config.execdGithubRepo}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    if (resolved !== null) {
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
   * Finds the assets this target needs (the binary, `sha256sums.txt` and
   * their detached `.sig` signatures) in the release's asset list. The
   * signature URLs are `null` when the release carries no such asset — the
   * fail-closed decision happens in `runFetch`, which knows the opt-in.
   */
  private findAssets(
    release: ReleaseJson,
    version: string,
    target: BuildTarget,
  ): {
    binaryUrl: string;
    sumsUrl: string;
    binarySignatureUrl: string | null;
    sumsSignatureUrl: string | null;
  } {
    if (!Array.isArray(release.assets)) {
      throw new HttpError(502, `release ${release.tag_name ?? "?"} carries no asset list.`);
    }
    const binaryName = this.assetName(version, target);
    const binarySigName = execdSignatureAssetName(binaryName);
    const sumsSigName = execdSignatureAssetName(EXECD_SUMS_ASSET_NAME);
    let binaryUrl: string | null = null;
    let sumsUrl: string | null = null;
    let binarySignatureUrl: string | null = null;
    let sumsSignatureUrl: string | null = null;
    for (const raw of release.assets) {
      const asset = raw as ReleaseAssetJson;
      if (typeof asset.name !== "string" || typeof asset.browser_download_url !== "string")
        continue;
      if (asset.name === binaryName) binaryUrl = asset.browser_download_url;
      if (asset.name === EXECD_SUMS_ASSET_NAME) sumsUrl = asset.browser_download_url;
      if (asset.name === binarySigName) binarySignatureUrl = asset.browser_download_url;
      if (asset.name === sumsSigName) sumsSignatureUrl = asset.browser_download_url;
    }
    if (binaryUrl === null || sumsUrl === null) {
      throw new HttpError(
        502,
        `release ${release.tag_name ?? version} has no ${binaryName} + sha256sums.txt assets.`,
      );
    }
    return { binaryUrl, sumsUrl, binarySignatureUrl, sumsSignatureUrl };
  }

  /**
   * Downloads one detached-signature asset through the same outbound seam as
   * every other release fetch (T14 policy: https-only, validated redirects,
   * streamed byte cap). Fail-closed (T24a): an absent asset, a non-200 answer
   * or a malformed base64 signature is a 502 unless the explicit temporary
   * opt-in (`config.execdAllowUnsignedReleases`) is on, in which case an
   * absent asset reads as `null` (unsigned).
   */
  private async fetchSignatureAsset(
    url: string | null,
    assetName: string,
    tag: string,
  ): Promise<string | null> {
    const sigName = execdSignatureAssetName(assetName);
    if (url === null) {
      if (this.allowUnsignedReleases) return null;
      throw new HttpError(
        502,
        `release ${tag} carries no ${sigName} asset; refusing an unsigned execd release ` +
          "(MUZZLE_EXECD_ALLOW_UNSIGNED_RELEASES is the documented temporary migration opt-in).",
      );
    }
    const response = await this.fetchFn(url, this.apiHeaders());
    if (response.status !== 200) {
      throw new HttpError(502, `${sigName} of ${tag} answered HTTP ${response.status}.`);
    }
    const text = new TextDecoder().decode(await response.bytes()).trim();
    if (!EXECD_SIGNATURE_B64_RE.test(text)) {
      throw new HttpError(
        502,
        `${sigName} of ${tag} is not a base64 Ed25519 signature; refusing the release.`,
      );
    }
    return text;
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
    // T14 cache re-hash: the content address is a promise, so the bytes are
    // re-verified against it on every read. A tampered (or corrupted) cache
    // entry is dropped and re-downloaded instead of being served to a host.
    let bytes: Buffer;
    try {
      bytes = readFileSync(path);
    } catch {
      return null;
    }
    if (!verifyCachedSha256(bytes, sha256)) {
      try {
        unlinkSync(path);
      } catch {
        // Best-effort drop; a re-download overwrites via the temp+rename path.
      }
      return null;
    }
    // T24a: the verified signature sidecar is part of the artifact's promise.
    // A signed-mode cache entry without a readable sidecar is NOT served —
    // it is re-downloaded (and re-verified) instead.
    let signatureB64: string | null = null;
    try {
      const sidecar = readFileSync(`${path}.sig`, "utf8").trim();
      if (EXECD_SIGNATURE_B64_RE.test(sidecar)) signatureB64 = sidecar;
    } catch {
      // No sidecar (a pre-T24a cache entry, or an unsigned-opt-in artifact).
    }
    if (signatureB64 === null && !this.allowUnsignedReleases) return null;
    return {
      target,
      version,
      sha256,
      path,
      sizeBytes: bytes.length,
      signatureB64,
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
    const tag = typeof releaseJson.tag_name === "string" ? releaseJson.tag_name : version;
    const { binaryUrl, sumsUrl, binarySignatureUrl, sumsSignatureUrl } = this.findAssets(
      releaseJson,
      version,
      target,
    );
    const binaryName = this.assetName(version, target);

    // 1. sha256sums.txt first: the expected digest comes from the release, not
    //    from the (untrusted until verified) binary download. T24a: the sums
    //    are the trust root for the content address, so their detached
    //    signature is verified BEFORE the sums are read at all.
    const sumsResponse = await this.fetchFn(sumsUrl, this.apiHeaders());
    if (sumsResponse.status !== 200) {
      throw new HttpError(502, `sha256sums.txt of ${tag} answered HTTP ${sumsResponse.status}.`);
    }
    const sumsBytes = await sumsResponse.bytes();
    const sumsSignature = await this.fetchSignatureAsset(
      sumsSignatureUrl,
      EXECD_SUMS_ASSET_NAME,
      tag,
    );
    if (sumsSignature !== null && !this.verifySignature(sumsBytes, sumsSignature)) {
      throw new HttpError(
        502,
        `sha256sums.txt of ${tag} failed its Ed25519 release-signature check against the ` +
          "pinned public key; refusing the release.",
      );
    }
    const expected = this.expectedSha256(new TextDecoder().decode(sumsBytes), binaryName);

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
      // T24a: the binary's own detached signature is verified against the
      // pinned public key BEFORE a single byte is cached or served.
      const binarySignature = await this.fetchSignatureAsset(binarySignatureUrl, binaryName, tag);
      if (binarySignature !== null && !this.verifySignature(bytes, binarySignature)) {
        throw new HttpError(
          502,
          `${binaryName} of ${tag} failed its Ed25519 release-signature check against the ` +
            "pinned public key; refusing the release.",
        );
      }
      // 0.10.10 T9b: explicit modes — the cache writes must not depend on the
      // process umask (mechanical invariant gate). These are public,
      // signature-verified release artifacts, so 0644 is the right mode.
      writeFileSync(tmpPath, bytes, { mode: 0o644 });
      if (binarySignature !== null) {
        writeFileSync(`${tmpPath}.sig`, `${binarySignature}\n`, { mode: 0o644 });
      }
      const finalPath = join(dir, this.artifactName(version, target, actual));
      if (existsSync(finalPath)) {
        unlinkSync(tmpPath);
        if (binarySignature !== null) {
          unlinkSync(`${tmpPath}.sig`);
          // A pre-T24a cache entry at the same content address gains its
          // sidecar instead of being re-served unsigned.
          if (!existsSync(`${finalPath}.sig`)) {
            writeFileSync(`${finalPath}.sig`, `${binarySignature}\n`, { mode: 0o644 });
          }
        }
      } else {
        renameSync(tmpPath, finalPath);
        if (binarySignature !== null) renameSync(`${tmpPath}.sig`, `${finalPath}.sig`);
      }
      return {
        target,
        version,
        sha256: actual,
        path: finalPath,
        sizeBytes: statSync(finalPath).size,
        signatureB64: binarySignature,
      };
    } catch (error) {
      try {
        if (existsSync(tmpPath)) unlinkSync(tmpPath);
        if (existsSync(`${tmpPath}.sig`)) unlinkSync(`${tmpPath}.sig`);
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
   * Mints a single-use token for a target's current artifact, bound to the
   * exclave the installer authenticated as (`sudo.execdDownloadToken`).
   * `version` is the execd SemVer from the `execd-v*` tag; `url` is
   * token-free — the token rides only the `Authorization: Bearer` header.
   */
  async mintDownloadToken(
    target: string,
    opts: { exclaveId: string },
  ): Promise<SudoExecdDownloadTokenResult> {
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
      signatureB64: artifact.signatureB64,
      path: artifact.path,
      expiresAtMs,
      exclaveId: opts.exclaveId,
    });
    return {
      token,
      target: artifact.target,
      version: artifact.version,
      sha256: artifact.sha256,
      // T24a: the verified release signature rides the mint so the installer
      // can cross-check the download header against it (absent when unsigned).
      ...(artifact.signatureB64 === null ? {} : { signatureB64: artifact.signatureB64 }),
      url: EXECD_DOWNLOAD_PATH,
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  }

  /**
   * True when the token is live, its exclave still allowed and its artifact
   * on disk. Does not consume: grant keys are read with the same token
   * before the single-use download.
   */
  validateDownloadToken(token: string): boolean {
    const pending = this.tokens.get(token);
    if (pending === undefined) return false;
    if (pending.expiresAtMs <= this.now()) {
      this.tokens.delete(token);
      return false;
    }
    // Defense in depth: a token minted before a revoke/disable fails after it.
    if (!this.deps.isExclaveAllowed(pending.exclaveId)) {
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
    if (!this.deps.isExclaveAllowed(pending.exclaveId)) return null;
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
