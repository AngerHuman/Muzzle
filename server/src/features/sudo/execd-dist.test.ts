import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ServerConfig } from "../../core/config";
import { HttpError } from "../../core/errors";
import {
  EXECD_RELEASE_LIST_TTL_MS,
  ExecdDistribution,
  type ExecdDistributionDeps,
  type ReleaseFetchFn,
} from "./execd-dist";

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const BINARY = new TextEncoder().encode("#!/bin/sh\necho execd\n");
const BINARY_SHA = createHash("sha256").update(BINARY).digest("hex");
const SHIM = new TextEncoder().encode("fake-shim-binary");
const SHIM_SHA = createHash("sha256").update(SHIM).digest("hex");

interface FakeGithub {
  fetch: ReleaseFetchFn;
  urls: string[];
  releases: unknown[];
  binaryBytes: Uint8Array;
  sumsText: Uint8Array;
}

/**
 * A fake public GitHub: a release list (newest first) with one app `v*` tag
 * that must be skipped and the `execd-v2.1.0` release carrying the two linux
 * executor assets, the two linux shim assets (unless `shim: false` — a release
 * predating the fd-exec shim) plus `sha256sums.txt`.
 */
function fakeGithub(
  options: { binaryBytes?: Uint8Array; sumsText?: Uint8Array; shim?: boolean } = {},
): FakeGithub {
  const binaryBytes = options.binaryBytes ?? BINARY;
  const withShim = options.shim ?? true;
  const sumsText =
    options.sumsText ??
    new TextEncoder().encode(
      `${BINARY_SHA}  muzzle-execd-2.1.0-linux-x64\n` +
        `${BINARY_SHA}  muzzle-execd-2.1.0-linux-arm64\n` +
        (withShim
          ? `${SHIM_SHA}  muzzle-execd-shim-2.1.0-linux-x64\n` +
            `${SHIM_SHA}  muzzle-execd-shim-2.1.0-linux-arm64\n`
          : ""),
    );
  const releases = [
    { tag_name: "v0.3.0", assets: [] },
    {
      tag_name: "execd-v2.1.0",
      published_at: "2026-02-01T00:00:00Z",
      assets: [
        { name: "muzzle-execd-2.1.0-linux-x64", browser_download_url: "https://dl.test/execd-x64" },
        {
          name: "muzzle-execd-2.1.0-linux-arm64",
          browser_download_url: "https://dl.test/execd-arm64",
        },
        ...(withShim
          ? [
              {
                name: "muzzle-execd-shim-2.1.0-linux-x64",
                browser_download_url: "https://dl.test/shim-x64",
              },
              {
                name: "muzzle-execd-shim-2.1.0-linux-arm64",
                browser_download_url: "https://dl.test/shim-arm64",
              },
            ]
          : []),
        { name: "sha256sums.txt", browser_download_url: "https://dl.test/sums" },
      ],
    },
    { tag_name: "execd-v2.0.0", assets: [] },
  ];
  const urls: string[] = [];
  const fetch: ReleaseFetchFn = async (url) => {
    urls.push(url);
    if (url.includes("/releases?")) {
      return { status: 200, json: async () => releases, bytes: async () => new Uint8Array() };
    }
    if (url.endsWith("/sums")) {
      return { status: 200, json: async () => ({}), bytes: async () => sumsText };
    }
    if (url.includes("/shim-")) {
      return { status: 200, json: async () => ({}), bytes: async () => SHIM };
    }
    if (url.includes("/execd-")) {
      return { status: 200, json: async () => ({}), bytes: async () => binaryBytes };
    }
    return { status: 404, json: async () => ({}), bytes: async () => new Uint8Array() };
  };
  return { fetch, urls, releases, binaryBytes, sumsText };
}

function fixture(github: FakeGithub, overrides: Partial<ExecdDistributionDeps> = {}) {
  const root = mkdtempSync(join(tmpdir(), "muzzle-execd-dist-"));
  dirs.push(root);
  const config = {
    artifactDir: join(root, "artifacts"),
    execdGithubRepo: "AngerHuman/Muzzle",
    execdGithubApiBase: "https://api.test",
  } as unknown as ServerConfig;
  const dist = new ExecdDistribution({
    config,
    fetchFn: github.fetch,
    ...overrides,
  });
  return { root, config, dist };
}

describe("ExecdDistribution: latest execd-v* release", () => {
  test("the newest execd-v* release wins; app v* tags are skipped", async () => {
    const github = fakeGithub();
    const { dist } = fixture(github);
    expect(await dist.latestRelease()).toEqual({ version: "2.1.0", tag: "execd-v2.1.0" });
  });

  test("a newer execd-v* prerelease is skipped in favour of the last stable one", async () => {
    const github = fakeGithub();
    github.releases.unshift({
      tag_name: "execd-v2.2.0-rc.1",
      prerelease: true,
      assets: [],
    });
    const { dist } = fixture(github);
    expect(await dist.latestRelease()).toEqual({ version: "2.1.0", tag: "execd-v2.1.0" });
  });

  test("the release list is cached for the TTL and stale-while-revalidate on error", async () => {
    const github = fakeGithub();
    let fail = false;
    const flaky: ReleaseFetchFn = async (url, headers) => {
      if (fail) throw new Error("network down");
      return github.fetch(url, headers);
    };
    let now = 1_000_000;
    const root = mkdtempSync(join(tmpdir(), "muzzle-execd-dist-"));
    dirs.push(root);
    const config = {
      artifactDir: join(root, "artifacts"),
      execdGithubRepo: "AngerHuman/Muzzle",
      execdGithubApiBase: "https://api.test",
    } as unknown as ServerConfig;
    const dist = new ExecdDistribution({ config, fetchFn: flaky, now: () => now });

    await dist.latestRelease();
    await dist.latestRelease();
    expect(github.urls.filter((url) => url.includes("/releases?"))).toHaveLength(1);

    // Past the TTL the list is re-fetched; a fetch failure then serves the cache.
    now += 10 * 60 * 1000;
    fail = true;
    expect(await dist.latestRelease()).toEqual({ version: "2.1.0", tag: "execd-v2.1.0" });

    // A cold instance with a failing fetch and no cache answers 502.
    const cold = new ExecdDistribution({ config, fetchFn: flaky, now: () => now });
    await expect(cold.latestRelease()).rejects.toBeInstanceOf(HttpError);
  });

  test("no execd-v* release at all is a 404", async () => {
    const github = fakeGithub();
    github.releases.splice(0, github.releases.length, { tag_name: "v0.3.0", assets: [] });
    const { dist } = fixture(github);
    let caught: unknown;
    try {
      await dist.latestRelease();
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(HttpError);
    expect((caught as HttpError).status).toBe(404);
  });
});

describe("ExecdDistribution: download, sha256 verify, cache", () => {
  test("downloads the asset, verifies it against sha256sums.txt and caches by content address", async () => {
    const github = fakeGithub();
    const { dist, root } = fixture(github);

    const artifact = await dist.artifactFor("execd", "bun-linux-x64");
    expect(artifact.version).toBe("2.1.0");
    expect(artifact.sha256).toBe(BINARY_SHA);
    expect(existsSync(artifact.path)).toBe(true);
    expect(artifact.path).toContain(join(root, "artifacts", "execd"));

    const binaryCalls = github.urls.filter((url) => url.includes("/execd-")).length;
    const again = await dist.artifactFor("execd", "bun-linux-x64");
    expect(again.sha256).toBe(artifact.sha256);
    // Cache hit: no second binary download.
    expect(github.urls.filter((url) => url.includes("/execd-")).length).toBe(binaryCalls);
  });

  test("a sha256 mismatch with sha256sums.txt refuses the download and leaves no file", async () => {
    const github = fakeGithub({
      sumsText: new TextEncoder().encode(`${"0".repeat(64)}  muzzle-execd-2.1.0-linux-x64\n`),
    });
    const { dist, root } = fixture(github);
    let caught: unknown;
    try {
      await dist.artifactFor("execd", "bun-linux-x64");
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(HttpError);
    expect((caught as HttpError).status).toBe(502);
    expect((caught as HttpError).message).toContain("sha256");
    expect(
      readdirSync(join(root, "artifacts", "execd")).filter((name) => !name.startsWith(".tmp-")),
    ).toHaveLength(0);
  });

  test("a non-linux target is rejected without any fetch", async () => {
    const github = fakeGithub();
    const { dist } = fixture(github);
    let caught: unknown;
    try {
      await dist.artifactFor("execd", "bun-darwin-arm64" as never);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(HttpError);
    expect((caught as HttpError).status).toBe(400);
    expect(github.urls).toEqual([]);
  });

  test("concurrent mints for one target share a single download", async () => {
    const github = fakeGithub();
    const { dist } = fixture(github);
    const [a, b] = await Promise.all([
      dist.artifactFor("execd", "bun-linux-arm64"),
      dist.artifactFor("execd", "bun-linux-arm64"),
    ]);
    expect(a.sha256).toBe(b.sha256);
    expect(github.urls.filter((url) => url.includes("/execd-"))).toHaveLength(1);
  });
});

describe("ExecdDistribution: download tokens", () => {
  test("mint carries the pair; each half is single-use; expiry is honored", async () => {
    const github = fakeGithub();
    let now = 5_000_000;
    const { dist } = fixture(github, { now: () => now });

    const minted = await dist.mintDownloadToken("bun-linux-x64");
    expect(minted.version).toBe("2.1.0");
    expect(minted.sha256).toBe(BINARY_SHA);
    expect(minted.url).toBe(`/api/execd/download?token=${minted.token}`);
    // The shim half rides along: the daemon fails closed without it.
    expect(minted.shimSha256).toBe(SHIM_SHA);
    expect(minted.shimUrl).toBe(`/api/execd/download-shim?token=${minted.token}`);
    expect(dist.validateDownloadToken(minted.token)).toBe(true);

    // Each half is single-use per token, in either order.
    const execdHalf = dist.consumeDownloadToken(minted.token, "execd");
    expect(execdHalf?.sha256).toBe(BINARY_SHA);
    expect(dist.consumeDownloadToken(minted.token, "execd")).toBeNull();
    // The executor half is spent but the shim half still lives.
    expect(dist.validateDownloadToken(minted.token)).toBe(true);
    const shimHalf = dist.consumeDownloadToken(minted.token, "shim");
    expect(shimHalf?.shimSha256).toBe(SHIM_SHA);
    expect(dist.consumeDownloadToken(minted.token, "shim")).toBeNull();
    // Both halves served: the token is dead.
    expect(dist.validateDownloadToken(minted.token)).toBe(false);

    // A fresh token expires after the TTL.
    const second = await dist.mintDownloadToken("bun-linux-x64");
    now += 10 * 60 * 1000 + 1;
    expect(dist.consumeDownloadToken(second.token)).toBeNull();
    expect(dist.consumeDownloadToken(second.token, "shim")).toBeNull();
  });

  test("a release predating the shim mints an executor-only token", async () => {
    const github = fakeGithub({ shim: false });
    let now = 5_000_000;
    const { dist } = fixture(github, { now: () => now });

    const minted = await dist.mintDownloadToken("bun-linux-x64");
    expect(minted.sha256).toBe(BINARY_SHA);
    expect(minted.shimSha256).toBeUndefined();
    expect(minted.shimUrl).toBeUndefined();
    // The executor half works once…
    expect(dist.consumeDownloadToken(minted.token, "execd")?.sha256).toBe(BINARY_SHA);
    expect(dist.consumeDownloadToken(minted.token, "execd")).toBeNull();
    // …and the token stays alive (until TTL) so download-shim can still
    // answer the dedicated not-required status instead of a bare 401.
    expect(dist.validateDownloadToken(minted.token)).toBe(true);
    expect(dist.peekDownloadToken(minted.token)?.shimPath).toBeNull();
    // There is no shim half to consume.
    expect(dist.consumeDownloadToken(minted.token, "shim")).toBeNull();
    // It dies at the TTL like any other token.
    now += 10 * 60 * 1000 + 1;
    expect(dist.validateDownloadToken(minted.token)).toBe(false);
    expect(dist.peekDownloadToken(minted.token)).toBeNull();
  });

  test("the shim artifact is verified against sha256sums.txt like the executor", async () => {
    const github = fakeGithub();
    const { dist, root } = fixture(github);

    const shim = await dist.artifactFor("shim", "bun-linux-x64");
    expect(shim.sha256).toBe(SHIM_SHA);
    expect(existsSync(shim.path)).toBe(true);
    expect(shim.path).toContain("muzzle-execd-shim-2.1.0-bun-linux-x64");

    // A shim sha mismatch refuses and leaves no file behind.
    const bad = fakeGithub({
      sumsText: new TextEncoder().encode(
        `${BINARY_SHA}  muzzle-execd-2.1.0-linux-x64\n${"0".repeat(64)}  muzzle-execd-shim-2.1.0-linux-x64\n`,
      ),
    });
    const { dist: badDist, root: badRoot } = fixture(bad);
    let caught: unknown;
    try {
      await badDist.artifactFor("shim", "bun-linux-x64");
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(HttpError);
    expect((caught as HttpError).message).toContain("sha256");
    expect(
      readdirSync(join(badRoot, "artifacts", "execd")).filter((name) => !name.startsWith(".tmp-")),
    ).toHaveLength(0);
    expect(root).toBeTruthy();
  });

  test("an unknown target is a 400 before any fetch", async () => {
    const github = fakeGithub();
    const { dist } = fixture(github);
    let caught: unknown;
    try {
      await dist.mintDownloadToken("sparc-solaris");
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(HttpError);
    expect((caught as HttpError).status).toBe(400);
    expect(github.urls).toEqual([]);
  });

  test("mint pairs executor and shim from ONE resolved release, even mid-mint list changes", async () => {
    // Regression: mint used to resolve the latest release once per artifact.
    // If the release list changed (or the cache TTL expired) between the two
    // fetches, the token could pair executor A with shim B. The fake below
    // mutates the release list after the first fetch and jumps the clock past
    // the list TTL on every fetch — without single-resolution the mint would
    // re-resolve, see the mutated list, and fail or mispair.
    const github = fakeGithub();
    let now = 5_000_000;
    let releaseFetches = 0;
    const inner = github.fetch;
    const mutatingFetch: ReleaseFetchFn = async (url, headers) => {
      if (url.includes("/releases?")) {
        releaseFetches += 1;
        if (releaseFetches > 1) {
          // A newer release appears mid-mint, with no assets at all.
          github.releases.unshift({ tag_name: "execd-v9.9.9", assets: [] });
        }
      }
      now += EXECD_RELEASE_LIST_TTL_MS + 1;
      return inner(url, headers);
    };
    const { dist } = fixture(github, { now: () => now, fetchFn: mutatingFetch });

    const minted = await dist.mintDownloadToken("bun-linux-x64");
    // Both halves came from the ONE release resolved at mint time.
    expect(minted.version).toBe("2.1.0");
    expect(minted.sha256).toBe(BINARY_SHA);
    expect(minted.shimSha256).toBe(SHIM_SHA);
    // The release list was resolved exactly once for the whole mint.
    expect(releaseFetches).toBe(1);
  });
});
