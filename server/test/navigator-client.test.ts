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

describe("NavigatorClient response validation (F06 health + F14 response DTOs)", () => {
  const OPEN_INPUT = {
    sessionId: "bs_f14-1",
    exclaveId: "ex-1",
    token: "t".repeat(64),
    grantExpiresAt: Date.now() + 60_000,
    hubBootId: "boot-1",
  };

  test("health refuses an ok=false 200 answer (unhealthy, not healthy)", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      fake.healthAnswer = { ok: false, sessions: 0, version: "fake-0.1" };
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await expectNavError(client.health(), "unhealthy");
    } finally {
      await fake.stop();
    }
  });

  test("health refuses a malformed 200 answer (missing/wrong-typed ok)", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      fake.healthAnswer = { sessions: 3, version: "fake-0.1" };
      await expectNavError(client.health(), "malformed_response");
      fake.healthAnswer = { ok: "yes", sessions: 3, version: "fake-0.1" };
      await expectNavError(client.health(), "malformed_response");
    } finally {
      await fake.stop();
    }
  });

  test("health tolerates version skew: unknown extra keys are stripped, not rejected", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      fake.healthAnswer = {
        ok: true,
        sessions: 2,
        version: "fake-0.2",
        futureField: { nested: ["anything"] },
      };
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      const health = await client.health();
      expect(health.ok).toBe(true);
      expect(health.sessions).toBe(2);
      expect(health.version).toBe("fake-0.2");
    } finally {
      await fake.stop();
    }
  });

  test("navigate refuses a malformed challenge object (fail-closed, no cast)", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.navigateAnswer = {
        ok: true,
        url: "https://example.com/",
        title: "T",
        challenge: { detected: "yes", kind: null },
      };
      await expectNavError(
        client.navigate("bs_f14-1", "https://example.com/"),
        "malformed_response",
      );
      fake.navigateAnswer = {
        ok: true,
        url: "https://example.com/",
        title: "T",
        challenge: { detected: false, kind: "not-a-kind" },
      };
      await expectNavError(
        client.navigate("bs_f14-1", "https://example.com/"),
        "malformed_response",
      );
    } finally {
      await fake.stop();
    }
  });

  test("navigate accepts the well-formed answer including the UNVERIFIABLE challenge state", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      // detected: true, kind: null is the documented UNVERIFIABLE state —
      // fail-closed but VALID; it must not be rejected as malformed.
      fake.navigateAnswer = {
        ok: true,
        url: "https://example.com/",
        title: "T",
        challenge: { detected: true, kind: null },
        httpStatus: 403,
      };
      const res = await client.navigate("bs_f14-1", "https://example.com/");
      expect(res.ok).toBe(true);
      expect(res.challenge).toEqual({ detected: true, kind: null });
      expect(res.httpStatus).toBe(403);
    } finally {
      await fake.stop();
    }
  });

  test("open refuses a malformed sessionId in the answer (fail-closed, no cast)", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      fake.openAnswer = { ok: true, sessionId: 42 };
      await expectNavError(client.openSession(OPEN_INPUT), "malformed_response");
      fake.openAnswer = { ok: true };
      await expectNavError(client.openSession(OPEN_INPUT), "malformed_response");
    } finally {
      await fake.stop();
    }
  });

  test("open tolerates version skew: unknown extra keys are stripped, not rejected", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      fake.openAnswer = {
        ok: true,
        sessionId: "bs_f14-1",
        futureField: { nested: ["anything"] },
      };
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      const opened = await client.openSession(OPEN_INPUT);
      // The exact known shape — the unknown key did not ride through.
      expect(opened).toEqual({ ok: true, sessionId: "bs_f14-1" });
    } finally {
      await fake.stop();
    }
  });

  test("act refuses a malformed ok in the answer (fail-closed, no cast)", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.actAnswer = { ok: "yes", url: "about:blank", title: "Fake Title", urlChanged: false };
      await expectNavError(
        client.act("bs_f14-1", { action: "click", ref: "e1" }),
        "malformed_response",
      );
    } finally {
      await fake.stop();
    }
  });

  test("act tolerates version skew: unknown extra keys are stripped from the parsed answer", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.actAnswer = {
        ok: true,
        url: "about:blank",
        title: "Fake Title",
        urlChanged: false,
        futureField: { nested: ["anything"] },
      };
      const res = await client.act("bs_f14-1", { action: "click", ref: "e1" });
      // act() returns the DTO-parsed value directly, so the stripped key is
      // directly observable: the exact known shape, nothing extra.
      expect(res).toEqual({
        ok: true,
        url: "about:blank",
        title: "Fake Title",
        urlChanged: false,
      });
      expect("futureField" in res).toBe(false);
    } finally {
      await fake.stop();
    }
  });

  test("snapshot refuses a non-string snapshot in the answer (fail-closed, no cast)", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.snapshotAnswer = { ok: true, snapshot: 42, challenge: { detected: false, kind: null } };
      await expectNavError(client.snapshot("bs_f14-1"), "malformed_response");
    } finally {
      await fake.stop();
    }
  });

  test("snapshot tolerates version skew: unknown extra keys are stripped, not rejected", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.snapshotAnswer = {
        ok: true,
        snapshot: '- heading "Fake"',
        challenge: { detected: false, kind: null },
        futureField: { nested: ["anything"] },
      };
      const res = await client.snapshot("bs_f14-1");
      expect(res).toEqual({
        ok: true,
        snapshot: '- heading "Fake"',
        challenge: { detected: false, kind: null },
      });
    } finally {
      await fake.stop();
    }
  });

  test("close refuses a malformed profileSaved in the answer (fail-closed, no cast)", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.closeAnswer = { ok: true, profileSaved: "yes" };
      await expectNavError(
        client.closeSession("bs_f14-1", { saveProfile: true }),
        "malformed_response",
      );
    } finally {
      await fake.stop();
    }
  });

  test("close tolerates version skew: unknown extra keys are stripped, not rejected", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.closeAnswer = {
        ok: true,
        profileSaved: true,
        futureField: { nested: ["anything"] },
      };
      const res = await client.closeSession("bs_f14-1", { saveProfile: true });
      expect(res).toEqual({ ok: true, profileSaved: true });
    } finally {
      await fake.stop();
    }
  });
});
