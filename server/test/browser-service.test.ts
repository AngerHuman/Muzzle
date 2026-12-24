/**
 * BrowserService unit tests: grant-expiry lifecycle at the service level
 * (idle sweep termination, fail-closed open when the grant expires mid-flight)
 * with a stubbed navigator client.
 */
import { describe, expect, test } from "bun:test";
import { loadConfig } from "../src/core/config";
import type { NavigatorClient } from "../src/features/browser/navigator-client";
import { BrowserService, RESULT_ENVELOPE_HEADROOM_BYTES } from "../src/features/browser/service";

function makeConfig(overrides: Record<string, unknown> = {}) {
  return loadConfig(
    {
      navigatorUrl: "http://127.0.0.1:1",
      navigatorToken: "test-navigator-token",
      // Dev opt-in: the stub navigator is not a real TLS endpoint.
      browserAllowInsecureNavigator: true,
      browserEgressIngressHost: "navigator.test",
      browserEgressIngressSpkiPins: ["sha256/dGVzdC1pbmdyZXNzLXNwa2ktcGluLWZvci10ZXN0cw=="],
      browserGrantTtlMs: 60_000,
      browserSessionIdleMs: 60_000,
      browserHealthMs: 60_000,
      ...overrides,
    },
    {},
  );
}

interface NavigatorStubCalls {
  open: Array<Record<string, unknown>>;
  close: string[];
  revokeStale: string[];
}

function makeNavigatorStub(calls: NavigatorStubCalls): NavigatorClient {
  return {
    openSession: async (input: Record<string, unknown>) => {
      calls.open.push(input);
      return { ok: true, sessionId: input.sessionId };
    },
    closeSession: async (sessionId: string) => {
      calls.close.push(sessionId);
      return { ok: true };
    },
    health: async () => ({ ok: true, sessions: 0, version: "stub" }),
    revokeStale: async (hubBootId: string) => {
      calls.revokeStale.push(hubBootId);
      return { ok: true, revoked: 0 };
    },
  } as unknown as NavigatorClient;
}

describe("BrowserService readiness", () => {
  test("no navigator URL reads as disabled (the URL is the enable signal)", () => {
    const service = new BrowserService({
      config: makeConfig({ navigatorUrl: undefined }),
      navigator: makeNavigatorStub({ open: [], close: [], revokeStale: [] }),
      log: () => {},
    });
    expect(service.ready()).toEqual({ ok: false, reason: "disabled" });
  });

  test("a navigator URL without a token reads as navigator_not_configured", () => {
    const service = new BrowserService({
      config: makeConfig({ navigatorToken: undefined }),
      navigator: makeNavigatorStub({ open: [], close: [], revokeStale: [] }),
      log: () => {},
    });
    expect(service.ready()).toEqual({ ok: false, reason: "navigator_not_configured" });
  });

  test("a fully configured navigator reads as ready", () => {
    const service = new BrowserService({
      config: makeConfig(),
      navigator: makeNavigatorStub({ open: [], close: [], revokeStale: [] }),
      log: () => {},
    });
    expect(service.ready()).toEqual({ ok: true });
  });
});

describe("BrowserService grant expiry", () => {
  test("the idle sweep closes a grant-expired session with reason grant_expired", async () => {
    const calls: NavigatorStubCalls = { open: [], close: [], revokeStale: [] };
    const lifecycle: Array<{ event: string; detail?: Record<string, unknown> }> = [];
    const service = new BrowserService({
      // Grant expires at 150ms; the sweep runs every 500ms (min(idleMs, 30s))
      // so the grant is already expired before the idle budget can fire.
      config: makeConfig({ browserGrantTtlMs: 150, browserSessionIdleMs: 500 }),
      navigator: makeNavigatorStub(calls),
      log: () => {},
      onLifecycle: (event, _session, detail) => {
        lifecycle.push({ event, detail });
      },
    });
    service.start();
    try {
      const { session } = await service.open("ex1", "hub1");
      const deadline = Date.now() + 5000;
      while (
        (!calls.close.includes(session.sessionId) ||
          !lifecycle.some((e) => e.event === "session.close")) &&
        Date.now() < deadline
      ) {
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(calls.close).toContain(session.sessionId);
      const closeEvent = lifecycle.find((e) => e.event === "session.close");
      expect(closeEvent?.detail?.reason).toBe("grant_expired");
      expect(service.listSessions()).toHaveLength(0);
    } finally {
      await service.stop();
    }
  });

  test("open fails closed when the grant expires while the navigator open is in flight", async () => {
    const calls: NavigatorStubCalls = { open: [], close: [], revokeStale: [] };
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const stub = makeNavigatorStub(calls);
    // Hold the navigator open response past the grant expiry.
    (
      stub as unknown as { openSession: (input: Record<string, unknown>) => Promise<unknown> }
    ).openSession = async (input: Record<string, unknown>) => {
      calls.open.push(input);
      await gate;
      return { ok: true, sessionId: input.sessionId };
    };
    const service = new BrowserService({
      config: makeConfig({ browserGrantTtlMs: 150 }),
      navigator: stub,
      log: () => {},
    });
    try {
      const openPromise = service.open("ex1", "hub1");
      // Let the grant (150ms) expire while the navigator open is held.
      await new Promise((r) => setTimeout(r, 300));
      release();
      try {
        await openPromise;
        throw new Error("expected the open to fail");
      } catch (err) {
        expect((err as { code?: string }).code).toBe("session_terminated");
      }
      // The Hub best-effort closed the navigator session and registered nothing.
      expect(calls.open).toHaveLength(1);
      expect(calls.close).toHaveLength(1);
      expect(service.listSessions()).toHaveLength(0);
    } finally {
      await service.stop();
    }
  });

  test("start() refuses to arm timers or send the token when the transport is insecure", async () => {
    const calls: NavigatorStubCalls = { open: [], close: [], revokeStale: [] };
    const service = new BrowserService({
      config: makeConfig({
        browserAllowInsecureNavigator: false,
        navigatorUrl: "http://127.0.0.1:1", // plaintext, insecure mode off
      }),
      navigator: makeNavigatorStub(calls),
      log: () => {},
    });
    service.start();
    try {
      // No revoke-stale call, no health probes: the bearer token never moves.
      await new Promise((r) => setTimeout(r, 50));
      expect(calls.revokeStale).toHaveLength(0);
    } finally {
      await service.stop();
    }
  });

  test("open passes a per-result budget derived from the ops frame cap", async () => {
    const calls: NavigatorStubCalls = { open: [], close: [], revokeStale: [] };
    const service = new BrowserService({
      config: makeConfig({ opsFrameBytes: 131_072 }),
      navigator: makeNavigatorStub(calls),
      log: () => {},
    });
    try {
      await service.open("ex1", "hub1");
      const sent = calls.open[0] as Record<string, unknown>;
      // Wire cap minus the derived envelope headroom (F11).
      expect(sent.maxResultBytes).toBe(131_072 - RESULT_ENVELOPE_HEADROOM_BYTES);
    } finally {
      await service.stop();
    }
  });

  test("the per-result budget is clamped to the wire cap when opsFrameBytes exceeds it", async () => {
    const calls: NavigatorStubCalls = { open: [], close: [], revokeStale: [] };
    const service = new BrowserService({
      config: makeConfig({ opsFrameBytes: 999_999 }),
      navigator: makeNavigatorStub(calls),
      log: () => {},
    });
    try {
      await service.open("ex1", "hub1");
      const sent = calls.open[0] as Record<string, unknown>;
      expect(sent.maxResultBytes).toBe(128 * 1024 - RESULT_ENVELOPE_HEADROOM_BYTES);
    } finally {
      await service.stop();
    }
  });
});

describe("BrowserService screenshot-blocked audit event", () => {
  test("recordScreenshotBlocked emits session.screenshot_blocked with session id only", async () => {
    const calls: NavigatorStubCalls = { open: [], close: [], revokeStale: [] };
    const lifecycle: Array<{
      event: string;
      session: { sessionId: string };
      detail?: Record<string, unknown>;
    }> = [];
    const logEntries: Array<Record<string, unknown>> = [];
    const service = new BrowserService({
      config: makeConfig(),
      navigator: makeNavigatorStub(calls),
      log: (entry) => {
        logEntries.push(entry);
      },
      onLifecycle: (event, session, detail) => {
        lifecycle.push({ event, session, detail });
      },
    });
    try {
      const { session } = await service.open("ex1", "hub1");
      service.recordScreenshotBlocked(session);
      const event = lifecycle.find((e) => e.event === "session.screenshot_blocked");
      expect(event).toBeDefined();
      expect(event?.session.sessionId).toBe(session.sessionId);
      // The structured log entry carries the event + session id only — no
      // page content, no secret values.
      const logEntry = logEntries.find((e) => e.event === "session.screenshot_blocked");
      expect(logEntry).toBeDefined();
      expect(logEntry?.sessionId).toBe(session.sessionId);
      expect(JSON.stringify(logEntry)).not.toContain("password");
      expect(JSON.stringify(logEntry)).not.toContain("s3cret");
    } finally {
      await service.stop();
    }
  });
});
