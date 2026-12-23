/**
 * NavigatorClient transport-policy tests: with insecure mode off (the
 * default), no authenticated request may leave for a plaintext HTTP or
 * unpinned-HTTPS navigator — the bearer token and fill_secret values travel
 * only over HTTPS with a pinned CA.
 */
import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { NavigatorClient, NavigatorError } from "../src/features/browser/navigator-client";
import { startFakeNavigator } from "./browser-helpers";

const TOKEN = "test-navigator-token";

async function expectNavError(promise: Promise<unknown>, code: string): Promise<void> {
  try {
    await promise;
  } catch (err) {
    expect(err).toBeInstanceOf(NavigatorError);
    expect((err as NavigatorError).code).toBe(code);
    return;
  }
  throw new Error(`expected a NavigatorError with code ${code}`);
}

describe("NavigatorClient transport policy", () => {
  test("plaintext HTTP with insecure mode off refuses before any fetch (no token sent)", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      // allowInsecure defaults to false.
      const client = new NavigatorClient(fake.url, TOKEN);
      await expectNavError(client.health(), "insecure_transport");
      await expectNavError(client.revokeStale("boot-1"), "insecure_transport");
      // Not a single request reached the navigator — the bearer token never left.
      expect(fake.requests).toHaveLength(0);
    } finally {
      await fake.stop();
    }
  });

  test("https without a pinned CA with insecure mode off refuses before any fetch", async () => {
    // Nothing listens on port 1; the refusal must happen before any dial.
    const client = new NavigatorClient("https://127.0.0.1:1", TOKEN);
    await expectNavError(client.health(), "insecure_transport");
  });

  test("https with a pinned CA passes the transport gate", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "muzzle-nav-client-"));
    const caPath = path.join(dir, "ca.pem");
    fs.writeFileSync(caPath, "-----BEGIN CERTIFICATE-----\ndGVzdA==\n-----END CERTIFICATE-----\n");
    try {
      // Nothing listens on port 1: the failure must be unreachable (the gate
      // passed), not insecure_transport.
      const client = new NavigatorClient("https://127.0.0.1:1", TOKEN, 1000, {
        caCertPath: caPath,
      });
      await expectNavError(client.health(), "unreachable");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("allowInsecure opts into plaintext for local development", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      const health = await client.health();
      expect(health.ok).toBe(true);
      expect(fake.requests.length).toBeGreaterThan(0);
    } finally {
      await fake.stop();
    }
  });

  test("trailing slashes are stripped from the base URL", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(`${fake.url}///`, TOKEN, 60_000, { allowInsecure: true });
      const health = await client.health();
      expect(health.ok).toBe(true);
      expect(fake.requests[0]?.path).toBe("/health");
    } finally {
      await fake.stop();
    }
  });
});

describe("NavigatorClient.fetchArtifactStream relay deadline (Phase 1 review fix)", () => {
  const ARTIFACT_ID = "a".repeat(32);

  async function waitFor(flag: () => boolean, ms = 2_000): Promise<void> {
    const deadline = Date.now() + ms;
    while (!flag()) {
      if (Date.now() > deadline) throw new Error("waitFor timed out");
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  }

  test("a stalled body keeps the deadline armed: the read aborts at the timeout, upstream body cancelled", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      fake.artifactStall = true;
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      // fetch resolves at HEADERS — the old code cleared the timer here and
      // the body could then stall forever. The timer must stay armed.
      const res = await client.fetchArtifactStream("bs_stall-1", ARTIFACT_ID, { timeoutMs: 300 });
      expect(res.status).toBe(200);
      const reader = res.body?.getReader();
      if (reader === undefined) throw new Error("expected a body stream");
      const started = Date.now();
      await expect(reader.read()).rejects.toThrow();
      expect(Date.now() - started).toBeGreaterThanOrEqual(250);
      // The abort propagated upstream: the fake's body stream saw cancel.
      await waitFor(() => fake.artifactStreamCancelled);
      expect(fake.artifactStreamCancelled).toBe(true);
    } finally {
      await fake.stop();
    }
  });

  test("a downstream abort signal is forwarded upstream and fails the body read", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      fake.artifactStall = true;
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      const downstream = new AbortController();
      const res = await client.fetchArtifactStream("bs_stall-2", ARTIFACT_ID, {
        timeoutMs: 30_000,
        signal: downstream.signal,
      });
      const reader = res.body?.getReader();
      if (reader === undefined) throw new Error("expected a body stream");
      downstream.abort();
      await expect(reader.read()).rejects.toThrow();
      await waitFor(() => fake.artifactStreamCancelled);
      expect(fake.artifactStreamCancelled).toBe(true);
    } finally {
      await fake.stop();
    }
  });

  test("a fully streamed body releases the deadline and later calls still work", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const descriptor = fake.putArtifact("bs_full-1", "video/webm", Buffer.from("0123456789"));
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      const res = await client.fetchArtifactStream("bs_full-1", descriptor.artifactId, {
        timeoutMs: 1_000,
      });
      expect(await res.text()).toBe("0123456789");
      // The deadline was released on completion — a second call works.
      const res2 = await client.fetchArtifactStream("bs_full-1", descriptor.artifactId, {
        timeoutMs: 1_000,
      });
      expect(res2.status).toBe(200);
      expect(await res2.text()).toBe("0123456789");
      // Range passthrough still framed at the client level.
      const res3 = await client.fetchArtifactStream("bs_full-1", descriptor.artifactId, {
        range: "bytes=2-5",
        timeoutMs: 1_000,
      });
      expect(res3.status).toBe(206);
      expect(res3.headers.get("content-range")).toBe("bytes 2-5/10");
      expect(await res3.text()).toBe("2345");
    } finally {
      await fake.stop();
    }
  });
});
