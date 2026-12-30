import { afterEach, describe, expect, test } from "bun:test";
import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExecdSignatureVerifyFn } from "@muzzle/node-kit/crypto";
import type { ServerConfig } from "../../core/config";
import { HttpError } from "../../core/errors";
import { ExecdDistribution, type ExecdDistributionDeps, type ReleaseFetchFn } from "./execd-dist";

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const BINARY = new TextEncoder().encode("#!/bin/sh\necho execd\n");
const BINARY_SHA = createHash("sha256").update(BINARY).digest("hex");

/**
 * Test-only release keypairs (T24a), generated in-test and never secrets.
 * The distribution's verify seam is injected with the FIRST key's verifier,
 * so the fake GitHub signs with it by default; the second key exercises the
 * wrong-key refusal.
 */
const TEST_RELEASE_KEY = generateKeyPairSync("ed25519");
const WRONG_RELEASE_KEY = generateKeyPairSync("ed25519");

function signB64(bytes: Uint8Array, key = TEST_RELEASE_KEY): string {
  return sign(null, bytes, key.privateKey).toString("base64");
}

const testVerify: ExecdSignatureVerifyFn = (bytes, signatureB64) => {
  try {
    return verify(null, bytes, TEST_RELEASE_KEY.publicKey, Buffer.from(signatureB64, "base64"));
  } catch {
    return false;
  }
};

interface FakeGithub {
  fetch: ReleaseFetchFn;
  urls: string[];
  releases: unknown[];
  binaryBytes: Uint8Array;
  sumsText: Uint8Array;
  /** The base64 signature served for the binary (null when unsigned). */
  binarySignature: string | null;
  /** The base64 signature served for sha256sums.txt (null when unsigned). */
  sumsSignature: string | null;
}

/**
 * A fake public GitHub: a release list (newest first) with one app `v*` tag
 * that must be skipped and the `execd-v2.1.0` release carrying the two linux
 * assets plus `sha256sums.txt` — and, unless `signed: false`, the detached
 * `.sig` assets (T24a) made with the test key.
 *
 * `signSumsOver` / `signBinaryOver` default to the SERVED bytes; overriding
 * them models a tampered asset (the signature was made over the original
 * bytes but different bytes are served).
 */
function fakeGithub(
  options: {
    binaryBytes?: Uint8Array;
    sumsText?: Uint8Array;
    signed?: boolean;
    wrongKey?: boolean;
    signSumsOver?: Uint8Array;
    signBinaryOver?: Uint8Array;
  } = {},
): FakeGithub {
  const binaryBytes = options.binaryBytes ?? BINARY;
  const sumsText =
    options.sumsText ??
    new TextEncoder().encode(
      `${createHash("sha256").update(binaryBytes).digest("hex")}  muzzle-execd-2.1.0-linux-x64\n` +
        `${createHash("sha256").update(binaryBytes).digest("hex")}  muzzle-execd-2.1.0-linux-arm64\n`,
    );
  const signed = options.signed ?? true;
  const key = options.wrongKey === true ? WRONG_RELEASE_KEY : TEST_RELEASE_KEY;
  const sumsSignature = signed === false ? null : signB64(options.signSumsOver ?? sumsText, key);
  const binarySignature =
    signed === false ? null : signB64(options.signBinaryOver ?? binaryBytes, key);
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
        ...(sumsSignature === null
          ? []
          : [{ name: "sha256sums.txt.sig", browser_download_url: "https://dl.test/sums.sig" }]),
        ...(binarySignature === null
          ? []
          : [
              {
                name: "muzzle-execd-2.1.0-linux-x64.sig",
                browser_download_url: "https://dl.test/x64.sig",
              },
              {
                name: "muzzle-execd-2.1.0-linux-arm64.sig",
                browser_download_url: "https://dl.test/arm64.sig",
              },
            ]),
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
    if (url.endsWith("/sums.sig")) {
      return {
        status: 200,
        json: async () => ({}),
        bytes: async () => new TextEncoder().encode(`${sumsSignature ?? ""}\n`),
      };
    }
    if (url.endsWith(".sig")) {
      return {
        status: 200,
        json: async () => ({}),
        bytes: async () => new TextEncoder().encode(`${binarySignature ?? ""}\n`),
      };
    }
    if (url.endsWith("/sums")) {
      return { status: 200, json: async () => ({}), bytes: async () => sumsText };
    }
    if (url.includes("/execd-")) {
      return { status: 200, json: async () => ({}), bytes: async () => binaryBytes };
    }
    return { status: 404, json: async () => ({}), bytes: async () => new Uint8Array() };
  };
  return { fetch, urls, releases, binaryBytes, sumsText, binarySignature, sumsSignature };
}

/** The fake's binary signature, asserting the fake was built signed (T24a). */
function signedBinarySignature(github: FakeGithub): string {
  if (github.binarySignature === null) throw new Error("test setup: fake is unsigned");
  return github.binarySignature;
}

function fixture(
  github: FakeGithub,
  overrides: Partial<ExecdDistributionDeps> = {},
  configOverrides: Partial<ServerConfig> = {},
) {
  const root = mkdtempSync(join(tmpdir(), "muzzle-execd-dist-"));
  dirs.push(root);
  const config = {
    artifactDir: join(root, "artifacts"),
    execdGithubRepo: "AngerHuman/Muzzle",
    execdGithubApiBase: "https://api.test",
    // T24a: fail closed by default; tests opt in explicitly.
    execdAllowUnsignedReleases: false,
    ...configOverrides,
  } as unknown as ServerConfig;
  const dist = new ExecdDistribution({
    config,
    fetchFn: github.fetch,
    // T24a: the signature seam — tests verify with their own test keypair.
    verifySignature: testVerify,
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
    // T24a: the verified release signature rides the artifact and is cached
    // as a sidecar next to the content-addressed binary.
    expect(artifact.signatureB64).toBe(signedBinarySignature(github));
    expect(readFileSync(`${artifact.path}.sig`, "utf8").trim()).toBe(signedBinarySignature(github));

    const binaryCalls = github.urls.filter((url) => url.includes("/execd-")).length;
    const again = await dist.artifactFor("bun-linux-x64");
    expect(again.sha256).toBe(artifact.sha256);
    expect(again.signatureB64).toBe(signedBinarySignature(github));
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
    // T24a: the verified release signature rides the mint result.
    expect(minted.signatureB64).toBe(signedBinarySignature(github));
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

describe("ExecdDistribution: release signature verification (T24a, fail-closed)", () => {
  test("a valid signature is accepted and carried into the mint result", async () => {
    const github = fakeGithub();
    const { dist } = fixture(github);
    const artifact = await dist.artifactFor("bun-linux-x64");
    expect(artifact.signatureB64).toBe(signedBinarySignature(github));
    const minted = await dist.mintDownloadToken("bun-linux-x64", { exclaveId: "ex_1" });
    expect(minted.signatureB64).toBe(signedBinarySignature(github));
    expect(dist.consumeDownloadToken(minted.token)?.signatureB64).toBe(
      signedBinarySignature(github),
    );
  });

  test("a tampered binary (signature over the original bytes) is refused", async () => {
    // The sums pin the TAMPERED bytes (so the sha256 check passes) but the
    // signature was made over the ORIGINAL bytes: only the signature check
    // can catch this.
    const tampered = new TextEncoder().encode("#!/bin/sh\necho tampered\n");
    const github = fakeGithub({
      binaryBytes: tampered,
      signBinaryOver: BINARY,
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
    expect((caught as HttpError).message).toContain("release-signature");
    expect(
      readdirSync(join(root, "artifacts", "execd")).filter((name) => !name.startsWith(".tmp-")),
    ).toHaveLength(0);
  });

  test("a tampered sha256sums.txt (signature over the original sums) is refused", async () => {
    const originalSums = new TextEncoder().encode(
      `${BINARY_SHA}  muzzle-execd-2.1.0-linux-x64\n${BINARY_SHA}  muzzle-execd-2.1.0-linux-arm64\n`,
    );
    const tamperedSums = new TextEncoder().encode(
      `${"0".repeat(64)}  muzzle-execd-2.1.0-linux-x64\n`,
    );
    const github = fakeGithub({ sumsText: tamperedSums, signSumsOver: originalSums });
    const { dist } = fixture(github);
    let caught: unknown;
    try {
      await dist.artifactFor("bun-linux-x64");
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(HttpError);
    expect((caught as HttpError).status).toBe(502);
    expect((caught as HttpError).message).toContain("sha256sums.txt");
    expect((caught as HttpError).message).toContain("release-signature");
  });

  test("a missing signature asset fails closed when the opt-in is off", async () => {
    const github = fakeGithub({ signed: false });
    const { dist, root } = fixture(github);
    let caught: unknown;
    try {
      await dist.artifactFor("bun-linux-x64");
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(HttpError);
    expect((caught as HttpError).status).toBe(502);
    expect((caught as HttpError).message).toContain("sha256sums.txt.sig");
    expect((caught as HttpError).message).toContain("unsigned");
    // Nothing was cached: the refusal happens before the artifact dir exists.
    const execdDir = join(root, "artifacts", "execd");
    expect(existsSync(execdDir) ? readdirSync(execdDir) : []).toHaveLength(0);
  });

  test("a malformed signature asset fails closed", async () => {
    const github = fakeGithub();
    // Serve junk instead of a base64 signature for the sums signature.
    const baseFetch = github.fetch;
    github.fetch = async (url, headers) => {
      if (url.endsWith("/sums.sig")) {
        return {
          status: 200,
          json: async () => ({}),
          bytes: async () => new TextEncoder().encode("not-a-signature\n"),
        };
      }
      return baseFetch(url, headers);
    };
    const { dist } = fixture(github);
    let caught: unknown;
    try {
      await dist.artifactFor("bun-linux-x64");
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(HttpError);
    expect((caught as HttpError).status).toBe(502);
    expect((caught as HttpError).message).toContain("not a base64 Ed25519 signature");
  });

  test("a wrong-key signature is refused", async () => {
    const github = fakeGithub({ wrongKey: true });
    const { dist } = fixture(github);
    let caught: unknown;
    try {
      await dist.artifactFor("bun-linux-x64");
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(HttpError);
    expect((caught as HttpError).status).toBe(502);
    expect((caught as HttpError).message).toContain("release-signature");
  });

  test("an unsigned release is accepted ONLY through the explicit opt-in", async () => {
    const github = fakeGithub({ signed: false });
    // Opt-in ON: the artifact is served, honestly labelled unsigned.
    const { dist } = fixture(github, {}, { execdAllowUnsignedReleases: true });
    const artifact = await dist.artifactFor("bun-linux-x64");
    expect(artifact.sha256).toBe(BINARY_SHA);
    expect(artifact.signatureB64).toBeNull();
    const minted = await dist.mintDownloadToken("bun-linux-x64", { exclaveId: "ex_1" });
    expect(minted.signatureB64).toBeUndefined();
    expect(dist.consumeDownloadToken(minted.token)?.signatureB64).toBeNull();

    // Opt-in OFF (default): the same release is refused.
    const strict = fixture(github).dist;
    await expect(strict.artifactFor("bun-linux-x64")).rejects.toBeInstanceOf(HttpError);
  });

  test("a signed-mode cache entry without its sidecar is re-downloaded, not served unsigned", async () => {
    const github = fakeGithub();
    const { dist } = fixture(github);
    const artifact = await dist.artifactFor("bun-linux-x64");
    // Drop the sidecar (a pre-T24a cache entry): the next read must not
    // serve the artifact without its verified signature.
    rmSync(`${artifact.path}.sig`);
    const binaryCalls = github.urls.filter((url) => url.includes("/execd-")).length;
    const refreshed = await dist.artifactFor("bun-linux-x64");
    expect(refreshed.signatureB64).toBe(signedBinarySignature(github));
    expect(github.urls.filter((url) => url.includes("/execd-")).length).toBe(binaryCalls + 1);
  });
});
