import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ServerConfig } from "../../core/config";
import { HttpError } from "../../core/errors";
import { ExecdDistribution, type ExecdDistributionDeps, type ReleaseFetchFn } from "./execd-dist";

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const BINARY = new TextEncoder().encode("#!/bin/sh\necho execd\n");
const BINARY_SHA = createHash("sha256").update(BINARY).digest("hex");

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
 * assets plus `sha256sums.txt`.
 */
function fakeGithub(options: { binaryBytes?: Uint8Array; sumsText?: Uint8Array } = {}): FakeGithub {
  const binaryBytes = options.binaryBytes ?? BINARY;
  const sumsText =
    options.sumsText ??
    new TextEncoder().encode(
      `${createHash("sha256").update(binaryBytes).digest("hex")}  muzzle-execd-2.1.0-linux-x64\n` +
        `${createHash("sha256").update(binaryBytes).digest("hex")}  muzzle-execd-2.1.0-linux-arm64\n`,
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
    // Every token is exclave-bound now; the default gate answer is "allowed"
    // unless a test overrides it.
    isExclaveAllowed: () => true,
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

  test("0.10.4 T12: the release list is paginated — an execd release past the first 30 tags is found", async () => {
    // Regression: the single-page fetch (per_page=30, no page loop) reported
    // "no execd-v* release found" when thirty newer app v* tags filled page 1.
    const page1 = Array.from({ length: 30 }, (_, i) => ({
      tag_name: `v0.9.${30 - i}`,
      assets: [],
    }));
    const page2 = [
      {
        tag_name: "execd-v2.1.0",
        published_at: "2026-02-01T00:00:00Z",
        assets: [
          {
            name: "muzzle-execd-2.1.0-linux-x64",
            browser_download_url: "https://dl.test/execd-x64",
          },
          { name: "sha256sums.txt", browser_download_url: "https://dl.test/sums" },
        ],
      },
    ];
    const urls: string[] = [];
    const fetch: ReleaseFetchFn = async (url) => {
      urls.push(url);
      if (url.includes("/releases?")) {
        const page = Number(new URL(url).searchParams.get("page") ?? "1");
        const entries = page === 1 ? page1 : page2;
        return { status: 200, json: async () => entries, bytes: async () => new Uint8Array() };
      }
      return { status: 404, json: async () => ({}), bytes: async () => new Uint8Array() };
    };
    const root = mkdtempSync(join(tmpdir(), "muzzle-execd-dist-"));
    dirs.push(root);
    const dist = new ExecdDistribution({
      config: {
        artifactDir: join(root, "artifacts"),
        execdGithubRepo: "AngerHuman/Muzzle",
        execdGithubApiBase: "https://api.test",
      } as unknown as ServerConfig,
      fetchFn: fetch,
      isExclaveAllowed: () => true,
    });

    expect(await dist.latestRelease()).toEqual({ version: "2.1.0", tag: "execd-v2.1.0" });
    const listUrls = urls.filter((url) => url.includes("/releases?"));
    expect(listUrls).toHaveLength(2);
    expect(listUrls[0]).toContain("per_page=30");
    expect(listUrls[1]).toContain("page=2");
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
    const dist = new ExecdDistribution({
      config,
      fetchFn: flaky,
      now: () => now,
      isExclaveAllowed: () => true,
    });

    await dist.latestRelease();
    await dist.latestRelease();
    expect(github.urls.filter((url) => url.includes("/releases?"))).toHaveLength(1);

    // Past the TTL the list is re-fetched; a fetch failure then serves the cache.
    now += 10 * 60 * 1000;
    fail = true;
    expect(await dist.latestRelease()).toEqual({ version: "2.1.0", tag: "execd-v2.1.0" });

    // A cold instance with a failing fetch and no cache answers 502.
    const cold = new ExecdDistribution({
      config,
      fetchFn: flaky,
      now: () => now,
      isExclaveAllowed: () => true,
    });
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

    const artifact = await dist.artifactFor("bun-linux-x64");
    expect(artifact.version).toBe("2.1.0");
    expect(artifact.sha256).toBe(BINARY_SHA);
    expect(existsSync(artifact.path)).toBe(true);
    expect(artifact.path).toContain(join(root, "artifacts", "execd"));

    const binaryCalls = github.urls.filter((url) => url.includes("/execd-")).length;
    const again = await dist.artifactFor("bun-linux-x64");
    expect(again.sha256).toBe(artifact.sha256);
    // Cache hit: no second binary download.
    expect(github.urls.filter((url) => url.includes("/execd-")).length).toBe(binaryCalls);
  });

  test("T14 cache re-hash: a tampered cached artifact is dropped and re-downloaded", async () => {
    const github = fakeGithub();
    const { dist } = fixture(github);

    const artifact = await dist.artifactFor("bun-linux-x64");
    const binaryCalls = github.urls.filter((url) => url.includes("/execd-")).length;

    // Tamper with the cached bytes under their content address.
    writeFileSync(artifact.path, new TextEncoder().encode("tampered-bytes"));

    // The re-hash refuses the tampered entry: the binary is fetched again and
    // the served artifact verifies against sha256sums.txt.
    const refreshed = await dist.artifactFor("bun-linux-x64");
    expect(refreshed.sha256).toBe(BINARY_SHA);
    expect(github.urls.filter((url) => url.includes("/execd-")).length).toBe(binaryCalls + 1);
    expect(new TextDecoder().decode(readFileSync(refreshed.path))).toBe(
      new TextDecoder().decode(BINARY),
    );
  });

  test("a sha256 mismatch with sha256sums.txt refuses the download and leaves no file", async () => {
    const github = fakeGithub({
      sumsText: new TextEncoder().encode(`${"0".repeat(64)}  muzzle-execd-2.1.0-linux-x64\n`),
    });
    const { dist, root } = fixture(github);
    let caught: unknown;
    try {
      await dist.artifactFor("bun-linux-x64");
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
      await dist.artifactFor("bun-darwin-arm64" as never);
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
      dist.artifactFor("bun-linux-arm64"),
      dist.artifactFor("bun-linux-arm64"),
    ]);
    expect(a.sha256).toBe(b.sha256);
    expect(github.urls.filter((url) => url.includes("/execd-"))).toHaveLength(1);
  });
});

describe("ExecdDistribution: download tokens", () => {
  test("mint carries the execd release version; consume is single-use; expiry is honored", async () => {
    const github = fakeGithub();
    let now = 5_000_000;
    const { dist } = fixture(github, { now: () => now });

    const minted = await dist.mintDownloadToken("bun-linux-x64", { exclaveId: "ex_1" });
    expect(minted.version).toBe("2.1.0");
    expect(minted.sha256).toBe(BINARY_SHA);
    expect(minted.token).toMatch(/^exd_[0-9a-f]{64}$/);
    // Token-free URL: the token rides only the Authorization header.
    expect(minted.url).toBe("/api/execd/download");
    expect(minted.expiresAt).toBe(new Date(5_000_000 + 10 * 60 * 1000).toISOString());
    expect(dist.validateDownloadToken(minted.token)).toBe(true);

    const consumed = dist.consumeDownloadToken(minted.token);
    expect(consumed?.sha256).toBe(BINARY_SHA);
    // Single-use: the second consume is dead, and validation no longer sees it.
    expect(dist.consumeDownloadToken(minted.token)).toBeNull();
    expect(dist.validateDownloadToken(minted.token)).toBe(false);

    // A fresh token expires after the TTL.
    const second = await dist.mintDownloadToken("bun-linux-x64", { exclaveId: "ex_1" });
    now += 10 * 60 * 1000 + 1;
    expect(dist.consumeDownloadToken(second.token)).toBeNull();
  });

  test("an exclave-bound token dies when the exclave is no longer allowed", async () => {
    const github = fakeGithub();
    let allowed = true;
    const { dist } = fixture(github, { isExclaveAllowed: () => allowed });

    const minted = await dist.mintDownloadToken("bun-linux-x64", { exclaveId: "ex_1" });
    expect(dist.validateDownloadToken(minted.token)).toBe(true);

    // Revoked/disabled after the mint: validate and consume both refuse, and
    // the token is dropped so it cannot come back.
    allowed = false;
    expect(dist.validateDownloadToken(minted.token)).toBe(false);
    const second = await dist.mintDownloadToken("bun-linux-x64", { exclaveId: "ex_1" });
    expect(dist.consumeDownloadToken(second.token)).toBeNull();
  });

  test("an unknown target is a 400 before any fetch", async () => {
    const github = fakeGithub();
    const { dist } = fixture(github);
    let caught: unknown;
    try {
      await dist.mintDownloadToken("sparc-solaris", { exclaveId: "ex_1" });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(HttpError);
    expect((caught as HttpError).status).toBe(400);
    expect(github.urls).toEqual([]);
  });
});
