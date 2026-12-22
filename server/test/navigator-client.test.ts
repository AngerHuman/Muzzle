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
