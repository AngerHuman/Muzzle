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
import {
  NavigatorNavigateAnswerDto,
  NavigatorReloadAnswerDto,
} from "../src/features/browser/navigator-dto";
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

/** Full validateOrThrow parity: exact message, status and code. */
async function expectNavErrorFull(
  promise: Promise<unknown>,
  expected: { message: string; status: number; code: string },
): Promise<void> {
  try {
    await promise;
  } catch (err) {
    expect(err).toBeInstanceOf(NavigatorError);
    const navErr = err as NavigatorError;
    expect(navErr.message).toBe(expected.message);
    expect(navErr.status).toBe(expected.status);
    expect(navErr.code).toBe(expected.code);
    return;
  }
  throw new Error(`expected a NavigatorError ${JSON.stringify(expected)}`);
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

describe("NavigatorClient CR19-01: nested challenge DTO + validateOrThrow parity", () => {
  const OPEN_INPUT = {
    sessionId: "bs_cr19-1",
    exclaveId: "ex-1",
    token: "t".repeat(64),
    grantExpiresAt: Date.now() + 60_000,
    hubBootId: "boot-1",
  };

  const WELL_FORMED_NAVIGATE = {
    ok: true,
    url: "https://example.com/",
    title: "T",
    challenge: { detected: false, kind: null },
  };

  const VALID_ARTIFACT = {
    artifactId: "a".repeat(32),
    mimeType: "image/jpeg",
    byteLength: 9,
    sha256: "b".repeat(64),
    expiresAt: Date.now() + 300_000,
  };

  test("reload refuses a malformed challenge with the exact reload error", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.reloadAnswer = { ...WELL_FORMED_NAVIGATE, challenge: { detected: "yes", kind: null } };
      await expectNavErrorFull(client.reload("bs_cr19-1"), {
        message: "navigator answered a malformed reload answer",
        status: 502,
        code: "malformed_response",
      });
      fake.reloadAnswer = {
        ...WELL_FORMED_NAVIGATE,
        challenge: { detected: false, kind: "bogus" },
      };
      await expectNavErrorFull(client.reload("bs_cr19-1"), {
        message: "navigator answered a malformed reload answer",
        status: 502,
        code: "malformed_response",
      });
    } finally {
      await fake.stop();
    }
  });

  test("snapshot refuses a malformed challenge with the exact snapshot error", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.snapshotAnswer = {
        ok: true,
        snapshot: "- heading",
        challenge: { detected: false, kind: "bogus" },
      };
      await expectNavErrorFull(client.snapshot("bs_cr19-1"), {
        message: "navigator answered a malformed snapshot answer",
        status: 502,
        code: "malformed_response",
      });
      // A missing challenge is malformed too (required on snapshot).
      fake.snapshotAnswer = { ok: true, snapshot: "- heading" };
      await expectNavErrorFull(client.snapshot("bs_cr19-1"), {
        message: "navigator answered a malformed snapshot answer",
        status: 502,
        code: "malformed_response",
      });
    } finally {
      await fake.stop();
    }
  });

  test("fill-secret refuses a malformed challenge when present, accepts it absent", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      // Nothing filled → the fake rides the fillOutcome challenge along.
      fake.fillOutcome = { status: "no_form", challenge: { detected: false, kind: "bogus" } };
      await expectNavErrorFull(client.fillSecret("bs_cr19-1", { expectedHost: "example.com" }), {
        message: "navigator answered a malformed fill-secret answer",
        status: 502,
        code: "malformed_response",
      });
      // Absent challenge stays valid (version skew).
      fake.fillOutcome = null;
      const res = await client.fillSecret("bs_cr19-1", { expectedHost: "example.com" });
      expect(res.ok).toBe(true);
      expect(res.challenge).toBeUndefined();
    } finally {
      await fake.stop();
    }
  });

  test("navigate/reload pass an explicit screenshotUnchanged: false through (consumers check === true)", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.navigateAnswer = { ...WELL_FORMED_NAVIGATE, screenshotUnchanged: false };
      const navigated = await client.navigate("bs_cr19-1", "https://example.com/");
      expect(navigated.screenshotUnchanged).toBe(false);
      fake.reloadAnswer = { ...WELL_FORMED_NAVIGATE, screenshotUnchanged: false };
      const reloaded = await client.reload("bs_cr19-1");
      expect(reloaded.screenshotUnchanged).toBe(false);
      // true still passes through.
      fake.navigateAnswer = { ...WELL_FORMED_NAVIGATE, screenshotUnchanged: true };
      const unchanged = await client.navigate("bs_cr19-1", "https://example.com/");
      expect(unchanged.screenshotUnchanged).toBe(true);
    } finally {
      await fake.stop();
    }
  });

  test("navigate tolerates unknown keys inside the nested download descriptor (stripped)", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.navigateAnswer = {
        ...WELL_FORMED_NAVIGATE,
        download: {
          artifactId: "c".repeat(32),
          filename: "report.pdf",
          mimeType: "application/octet-stream",
          byteLength: 1024,
          sha256: "d".repeat(64),
          expiresAt: Date.now() + 300_000,
          futureField: "stripped",
        },
      };
      const res = await client.navigate("bs_cr19-1", "https://example.com/");
      expect(res.download).toEqual({
        artifactId: "c".repeat(32),
        filename: "report.pdf",
        mimeType: "application/octet-stream",
        byteLength: 1024,
        sha256: "d".repeat(64),
        expiresAt: expect.any(Number),
      });
      expect("futureField" in (res.download ?? {})).toBe(false);
    } finally {
      await fake.stop();
    }
  });

  test("screenshotArtifact keeps STRICT direct descriptor validation (unknown keys rejected)", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.screenshotArtifactAnswer = {
        ok: true,
        artifact: { ...VALID_ARTIFACT, futureField: "rejected" },
      };
      await expectNavErrorFull(client.screenshotArtifact("bs_cr19-1"), {
        message: "navigator answered a malformed artifact descriptor",
        status: 502,
        code: "malformed_response",
      });
    } finally {
      await fake.stop();
    }
  });

  test("screenshotArtifact validates only record.artifact and normalizes the answer to ok:true", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      // ok:false in the envelope is not validated — the method-specific
      // contract returns {ok:true, artifact} for a well-formed descriptor.
      fake.screenshotArtifactAnswer = { ok: false, artifact: VALID_ARTIFACT };
      const res = await client.screenshotArtifact("bs_cr19-1");
      expect(res.ok).toBe(true);
      expect(res.artifact.artifactId).toBe("a".repeat(32));
    } finally {
      await fake.stop();
    }
  });

  test("closeSession keeps STRICT direct recording validation with its own message", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.closeAnswer = {
        ok: true,
        recording: { ...VALID_ARTIFACT, futureField: "rejected" },
      };
      await expectNavErrorFull(client.closeSession("bs_cr19-1"), {
        message: "navigator answered a malformed recording descriptor",
        status: 502,
        code: "malformed_response",
      });
      // A malformed close answer keeps its own distinct message (the first
      // close already removed the session, so re-open under a new id).
      await client.openSession({ ...OPEN_INPUT, sessionId: "bs_cr19-2" });
      fake.closeAnswer = { ok: true, profileSaved: "yes" };
      await expectNavErrorFull(client.closeSession("bs_cr19-2"), {
        message: "navigator answered a malformed close answer",
        status: 502,
        code: "malformed_response",
      });
    } finally {
      await fake.stop();
    }
  });

  test("closeSession normalizes an ok:false answer to ok:true", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.closeAnswer = { ok: false, profileSaved: true };
      const res = await client.closeSession("bs_cr19-1", { saveProfile: true });
      expect(res).toEqual({ ok: true, profileSaved: true });
    } finally {
      await fake.stop();
    }
  });

  test("deleteProfile and fetchArtifactStream keep their exact bad_request errors", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      // deleteProfile validates synchronously (non-async method) — wrap so
      // the throw surfaces as a rejected promise for the parity helper.
      await expectNavErrorFull((async () => client.deleteProfile("bad id with spaces"))(), {
        message: "malformed profile id",
        status: 0,
        code: "bad_request",
      });
      await expectNavErrorFull(client.fetchArtifactStream("bad id", "a".repeat(32)), {
        message: "malformed artifact path",
        status: 0,
        code: "bad_request",
      });
      await expectNavErrorFull(
        client.fetchArtifactStream("bs_cr19-1", "a".repeat(32), { range: "not-a-range" }),
        {
          message: "malformed Range header",
          status: 0,
          code: "bad_request",
        },
      );
    } finally {
      await fake.stop();
    }
  });

  test("navigate keeps its exact malformed-answer error (validateOrThrow parity)", async () => {
    const fake = await startFakeNavigator(TOKEN);
    try {
      const client = new NavigatorClient(fake.url, TOKEN, 60_000, { allowInsecure: true });
      await client.openSession(OPEN_INPUT);
      fake.navigateAnswer = { ok: "yes", url: "https://example.com/", title: "T" };
      await expectNavErrorFull(client.navigate("bs_cr19-1", "https://example.com/"), {
        message: "navigator answered a malformed navigate answer",
        status: 502,
        code: "malformed_response",
      });
    } finally {
      await fake.stop();
    }
  });

  test("shared-base first-error precedence: base fields report before the nested challenge", () => {
    // The challenge field is declared LAST in the answer DTOs, preserving
    // the pre-nested-DTO precedence (enclosing parse, then the challenge
    // guard); reload inherits every field from the navigate base.
    const badUrlAndChallenge = NavigatorReloadAnswerDto.validate({
      ok: true,
      url: 42,
      title: "T",
      challenge: { detected: "yes", kind: null },
    });
    expect(badUrlAndChallenge.ok).toBe(false);
    if (!badUrlAndChallenge.ok) {
      expect(badUrlAndChallenge.issues[0]?.path).toBe("url");
    }
    const badOkAndChallenge = NavigatorNavigateAnswerDto.validate({
      ok: "yes",
      url: "https://example.com/",
      title: "T",
      challenge: { detected: "yes", kind: null },
    });
    expect(badOkAndChallenge.ok).toBe(false);
    if (!badOkAndChallenge.ok) {
      expect(badOkAndChallenge.issues[0]?.path).toBe("ok");
    }
  });
});

describe("NavigatorNavigateAnswerDto emitted schema admits null challenge.kind (CR22-04 follow-up)", () => {
  test("the emitted challenge.kind schema matches runtime validation for null", () => {
    // Runtime accepts `kind: null` (the UNVERIFIABLE state); the advertised
    // schema must not reject it through the @IsIn enum (JSON Schema applies
    // type and enum conjunctively).
    const schema = NavigatorNavigateAnswerDto.toJsonSchema() as {
      properties: Record<string, { properties: Record<string, Record<string, unknown>> }>;
    };
    const kind = schema.properties.challenge?.properties.kind;
    expect(kind).toBeDefined();
    expect(kind?.type).toEqual(["string", "null"]);
    expect(kind?.enum).toEqual(["cloudflare", "anubis", "generic", null]);

    expect(
      NavigatorNavigateAnswerDto.validate({
        ok: true,
        url: "https://example.com/",
        title: "T",
        challenge: { detected: true, kind: null },
      }).ok,
    ).toBe(true);
    expect(
      NavigatorNavigateAnswerDto.validate({
        ok: true,
        url: "https://example.com/",
        title: "T",
        challenge: { detected: true, kind: "bogus" },
      }).ok,
    ).toBe(false);
  });
});
