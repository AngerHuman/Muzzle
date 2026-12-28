/**
 * BrowserService unit tests: grant-expiry lifecycle at the service level
 * (idle sweep termination, fail-closed open when the grant expires mid-flight),
 * the F06 navigator-health open gate and the Hub close/tombstone/reconciliation
 * policy, all with a stubbed navigator client.
 */
import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { loadConfig } from "../src/core/config";
import { openDatabase } from "../src/core/db";
import { BROWSER_ERROR_MESSAGES } from "../src/features/browser/error-catalog";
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
  /** Number of health() probes the stub received. */
  health: number;
  /** keepProfileIds lists the gcProfiles() calls received. */
  gcProfiles: string[][];
  /** Profile ids the deleteProfile() calls received. */
  deleteProfile: string[];
}

function newCalls(): NavigatorStubCalls {
  return { open: [], close: [], revokeStale: [], health: 0, gcProfiles: [], deleteProfile: [] };
}

/**
 * Mutable seams the tests flip while the service runs: failed health probes,
 * probes/closes held in flight on a gate promise, failed closes and
 * profileSaved close answers.
 */
interface NavigatorStubControls {
  failHealth: boolean;
  healthGate: Promise<void> | null;
  failClose: boolean;
  closeGate: Promise<void> | null;
  closeProfileSaved: boolean;
  /** Hold the navigator openSession call in flight (reservation tests). */
  openGate: Promise<void> | null;
  /** Fail every navigator openSession call (reservation release tests). */
  failOpen: boolean;
}

function newControls(): NavigatorStubControls {
  return {
    failHealth: false,
    healthGate: null,
    failClose: false,
    closeGate: null,
    closeProfileSaved: false,
    openGate: null,
    failOpen: false,
  };
}

function makeNavigatorStub(
  calls: NavigatorStubCalls,
  controls: NavigatorStubControls = newControls(),
): NavigatorClient {
  return {
    openSession: async (input: Record<string, unknown>) => {
      calls.open.push(input);
      const gate = controls.openGate;
      if (gate !== null) await gate;
      if (controls.failOpen) throw new Error("stub navigator open failed");
      return { ok: true, sessionId: input.sessionId };
    },
    closeSession: async (sessionId: string) => {
      calls.close.push(sessionId);
      const gate = controls.closeGate;
      if (gate !== null) await gate;
      if (controls.failClose) throw new Error("stub navigator close failed");
      return { ok: true, ...(controls.closeProfileSaved ? { profileSaved: true } : {}) };
    },
    health: async () => {
      calls.health += 1;
      const gate = controls.healthGate;
      if (gate !== null) await gate;
      if (controls.failHealth) throw new Error("stub navigator unhealthy");
      return { ok: true, sessions: 0, version: "stub" };
    },
    revokeStale: async (hubBootId: string) => {
      calls.revokeStale.push(hubBootId);
      return { ok: true, revoked: 0 };
    },
    gcProfiles: async (keepProfileIds: readonly string[]) => {
      calls.gcProfiles.push([...keepProfileIds]);
      return { ok: true, removed: 0 };
    },
    deleteProfile: async (profileId: string) => {
      calls.deleteProfile.push(profileId);
      return { ok: true, deleted: true };
    },
  } as unknown as NavigatorClient;
}

/** Polls cond() every 25ms until it holds or the deadline passes. */
async function waitFor(cond: () => boolean, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond() && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 25));
  }
}

/**
 * Polls open() until it rejects with navigator_unavailable. A probe open that
 * still succeeds (the state has not flipped yet) is closed again immediately
 * so the poll leaves no session behind.
 */
async function waitForOpenRejected(service: BrowserService, timeoutMs = 5000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const { session } = await service.open("ex1", "hub1");
      await service.close(session.sessionId, "health poll");
    } catch (err) {
      if ((err as { code?: string }).code === "navigator_unavailable") return true;
      throw err;
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  return false;
}

/** Polls open() until it succeeds; returns the new session id or null. */
async function waitForOpenAccepted(
  service: BrowserService,
  timeoutMs = 5000,
): Promise<string | null> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const { session } = await service.open("ex1", "hub1");
      return session.sessionId;
    } catch (err) {
      if ((err as { code?: string }).code !== "navigator_unavailable") throw err;
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  return null;
}

function profileRows(db: Database): Array<Record<string, unknown>> {
  return db.query("SELECT * FROM browser_profiles").all() as Array<Record<string, unknown>>;
}

describe("BrowserService readiness", () => {
  test("no navigator URL reads as disabled (the URL is the enable signal)", () => {
    const service = new BrowserService({
      config: makeConfig({ navigatorUrl: undefined }),
      navigator: makeNavigatorStub(newCalls()),
      log: () => {},
    });
    expect(service.ready()).toEqual({ ok: false, reason: "disabled" });
  });

  test("a navigator URL without a token reads as navigator_not_configured", () => {
    const service = new BrowserService({
      config: makeConfig({ navigatorToken: undefined }),
      navigator: makeNavigatorStub(newCalls()),
      log: () => {},
    });
    expect(service.ready()).toEqual({ ok: false, reason: "navigator_not_configured" });
  });

  test("a fully configured navigator reads as ready", () => {
    const service = new BrowserService({
      config: makeConfig(),
      navigator: makeNavigatorStub(newCalls()),
      log: () => {},
    });
    expect(service.ready()).toEqual({ ok: true });
  });
});

describe("BrowserService grant expiry", () => {
  test("the idle sweep closes a grant-expired session with reason grant_expired", async () => {
    const calls = newCalls();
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
    const calls = newCalls();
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
    const calls = newCalls();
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

  test("open passes a per-result budget derived from the OpResult wire cap", async () => {
    const calls = newCalls();
    const service = new BrowserService({
      config: makeConfig({ opsFrameBytes: 262_144 }),
      navigator: makeNavigatorStub(calls),
      log: () => {},
    });
    try {
      await service.open("ex1", "hub1");
      const sent = calls.open[0] as Record<string, unknown>;
      // OpResult wire cap minus the derived envelope headroom (F11).
      expect(sent.maxResultBytes).toBe(262_144 - RESULT_ENVELOPE_HEADROOM_BYTES);
    } finally {
      await service.stop();
    }
  });

  test("an operator-lowered opsFrameBytes bounds the per-result budget", async () => {
    const calls = newCalls();
    const service = new BrowserService({
      config: makeConfig({ opsFrameBytes: 131_072 }),
      navigator: makeNavigatorStub(calls),
      log: () => {},
    });
    try {
      await service.open("ex1", "hub1");
      const sent = calls.open[0] as Record<string, unknown>;
      expect(sent.maxResultBytes).toBe(131_072 - RESULT_ENVELOPE_HEADROOM_BYTES);
    } finally {
      await service.stop();
    }
  });

  test("the per-result budget is clamped to the OpResult wire cap when opsFrameBytes exceeds it", async () => {
    const calls = newCalls();
    const service = new BrowserService({
      config: makeConfig({ opsFrameBytes: 999_999 }),
      navigator: makeNavigatorStub(calls),
      log: () => {},
    });
    try {
      await service.open("ex1", "hub1");
      const sent = calls.open[0] as Record<string, unknown>;
      expect(sent.maxResultBytes).toBe(256 * 1024 - RESULT_ENVELOPE_HEADROOM_BYTES);
    } finally {
      await service.stop();
    }
  });
});

describe("BrowserService screenshot-blocked audit event", () => {
  test("recordScreenshotBlocked emits session.screenshot_blocked with session id only", async () => {
    const calls = newCalls();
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

describe("BrowserService navigator health gating (F06)", () => {
  test("open is allowed before the first probe (optimistic initial state)", async () => {
    const calls = newCalls();
    // Even a navigator that would fail every probe cannot block opens before
    // the first probe has run: no start(), no probe, optimistic state.
    const controls = newControls();
    controls.failHealth = true;
    const service = new BrowserService({
      config: makeConfig(),
      navigator: makeNavigatorStub(calls, controls),
      log: () => {},
    });
    try {
      const { session } = await service.open("ex1", "hub1");
      expect(session.status).toBe("active");
      expect(calls.health).toBe(0);
      expect(calls.open).toHaveLength(1);
    } finally {
      await service.stop();
    }
  });

  test("a probe in flight preserves the last known healthy state", async () => {
    const calls = newCalls();
    const controls = newControls();
    const service = new BrowserService({
      config: makeConfig({ browserHealthMs: 25 }),
      navigator: makeNavigatorStub(calls, controls),
      log: () => {},
    });
    service.start();
    try {
      // Let the first periodic probe complete (healthy).
      await waitFor(() => calls.health >= 1);
      // Hold the NEXT periodic probe in flight. While it is parked on the
      // gate, the last known state — healthy — still governs open().
      const marked = calls.health;
      let releaseProbe: () => void = () => {};
      controls.healthGate = new Promise<void>((r) => {
        releaseProbe = r;
      });
      await waitFor(() => calls.health > marked);
      const { session } = await service.open("ex1", "hub1");
      expect(session.status).toBe("active");
      releaseProbe();
    } finally {
      await service.stop();
    }
  });

  test("a probe in flight preserves the last known unhealthy state", async () => {
    const calls = newCalls();
    const controls = newControls();
    controls.failHealth = true;
    const service = new BrowserService({
      config: makeConfig({ browserHealthMs: 25 }),
      navigator: makeNavigatorStub(calls, controls),
      log: () => {},
    });
    service.start();
    try {
      // The recurring failed probes flip the state to unhealthy.
      expect(await waitForOpenRejected(service)).toBe(true);

      // Hold the next probe in flight (the gate is sticky: every probe that
      // starts from now on waits on it). While it is in flight the last known
      // state — unhealthy — still governs open().
      const marked = calls.health;
      let releaseProbe: () => void = () => {};
      controls.healthGate = new Promise<void>((r) => {
        releaseProbe = r;
      });
      await waitFor(() => calls.health > marked);
      await expect(service.open("ex1", "hub1")).rejects.toMatchObject({
        code: "navigator_unavailable",
        message: BROWSER_ERROR_MESSAGES.navigator_unavailable,
      });
      releaseProbe();
    } finally {
      await service.stop();
    }
  });

  test("a failed probe terminates existing sessions and rejects new opens without consuming caps, locks or navigator calls", async () => {
    const db = openDatabase(":memory:");
    const calls = newCalls();
    const controls = newControls();
    const logEntries: Array<Record<string, unknown>> = [];
    const service = new BrowserService({
      // One global slot: a leaked cap reservation would answer rate_limited
      // on the recovery open below instead of succeeding.
      config: makeConfig({ browserHealthMs: 25, browserMaxSessions: 1 }),
      navigator: makeNavigatorStub(calls, controls),
      db,
      log: (entry) => {
        logEntries.push(entry);
      },
    });
    service.start();
    try {
      // Healthy first: open a profile-bound session (takes the single slot).
      const { session } = await service.open("ex1", "hub1", { profile: "work" });
      expect(session.profileId).toMatch(/^bp_/);
      expect(profileRows(db)).toHaveLength(1);

      // The navigator goes down: the next probe fails.
      controls.failHealth = true;
      await waitFor(() =>
        service
          .listSessions()
          .some((s) => s.sessionId === session.sessionId && s.status === "terminated"),
      );
      expect(service.listSessions().find((s) => s.sessionId === session.sessionId)?.status).toBe(
        "terminated",
      );
      expect(logEntries.some((e) => e.event === "navigator.unhealthy")).toBe(true);

      // New opens reject with the structured catalog error — before any cap
      // reservation, profile lock or navigator openSession call.
      const openCallsBefore = calls.open.length;
      await expect(service.open("ex1", "hub1")).rejects.toMatchObject({
        code: "navigator_unavailable",
        message: BROWSER_ERROR_MESSAGES.navigator_unavailable,
      });
      await expect(service.open("ex1", "hub1", { profile: "other" })).rejects.toMatchObject({
        code: "navigator_unavailable",
      });
      expect(calls.open).toHaveLength(openCallsBefore);
      // The rejected profile open created no registry row and took no lock.
      expect(profileRows(db)).toHaveLength(1);

      // No cap slot leaked either: once a later probe succeeds, the single
      // slot is immediately usable again.
      controls.failHealth = false;
      expect(await waitForOpenAccepted(service)).not.toBeNull();
    } finally {
      await service.stop();
      db.close();
    }
  });

  test("a later healthy probe permits new opens again", async () => {
    const calls = newCalls();
    const controls = newControls();
    controls.failHealth = true;
    const service = new BrowserService({
      config: makeConfig({ browserHealthMs: 25 }),
      navigator: makeNavigatorStub(calls, controls),
      log: () => {},
    });
    service.start();
    try {
      expect(await waitForOpenRejected(service)).toBe(true);
      // The navigator recovers: the next successful probe flips the state
      // back and opens succeed again.
      controls.failHealth = false;
      const sessionId = await waitForOpenAccepted(service);
      expect(sessionId).not.toBeNull();
      expect(
        service.listSessions().some((s) => s.sessionId === sessionId && s.status === "active"),
      ).toBe(true);
    } finally {
      await service.stop();
    }
  });
});

describe("BrowserService close / tombstone / reconciliation policy (F06)", () => {
  test("a navigator close failure still removes the session, releases the profile lock and logs close_navigator_failed", async () => {
    const db = openDatabase(":memory:");
    const calls = newCalls();
    const controls = newControls();
    controls.failClose = true;
    const logEntries: Array<Record<string, unknown>> = [];
    const service = new BrowserService({
      config: makeConfig(),
      navigator: makeNavigatorStub(calls, controls),
      db,
      log: (entry) => {
        logEntries.push(entry);
      },
    });
    try {
      const { session } = await service.open("ex1", "hub1", { profile: "work" });
      const profileId = session.profileId as string;
      const result = await service.close(session.sessionId, "agent close", { saveProfile: true });
      // The navigator close failed, but the local teardown is fail-closed:
      // the registry entry is gone and nothing reports a saved profile.
      expect(result).toEqual({ recording: null, profileSaved: false });
      expect(service.listSessions()).toHaveLength(0);
      expect(
        logEntries.some(
          (e) => e.event === "session.close_navigator_failed" && e.sessionId === session.sessionId,
        ),
      ).toBe(true);
      // A later close is a safe no-op: unknown session, no second navigator
      // close call.
      expect(await service.close(session.sessionId, "again")).toBe(false);
      expect(calls.close).toHaveLength(1);
      // The profile lock was released in the finally: reopening the same
      // profile is not blocked by an orphan lock and reuses the live row.
      controls.failClose = false;
      const again = await service.open("ex1", "hub2", { profile: "work" });
      expect(again.session.profileId).toBe(profileId);
      expect(profileRows(db)).toHaveLength(1);
      await service.close(again.session.sessionId, "done");
    } finally {
      await service.stop();
      db.close();
    }
  });

  test("a concurrent duplicate close returns false and closes the navigator session once", async () => {
    const calls = newCalls();
    const controls = newControls();
    let releaseClose: () => void = () => {};
    controls.closeGate = new Promise<void>((r) => {
      releaseClose = r;
    });
    const service = new BrowserService({
      config: makeConfig(),
      navigator: makeNavigatorStub(calls, controls),
      log: () => {},
    });
    try {
      const { session } = await service.open("ex1", "hub1");
      // The first close deletes the registry entry synchronously, then holds
      // on the navigator call.
      const first = service.close(session.sessionId, "first");
      await waitFor(() => calls.close.length >= 1);
      // The duplicate close finds no registry entry: a safe no-op that never
      // reaches the navigator.
      expect(await service.close(session.sessionId, "second")).toBe(false);
      expect(calls.close).toHaveLength(1);
      releaseClose();
      const firstResult = await first;
      expect(firstResult).not.toBe(false);
      expect(calls.close).toHaveLength(1);
      expect(service.listSessions()).toHaveLength(0);
    } finally {
      releaseClose();
      await service.stop();
    }
  });

  test("a Hub restart mints a new boot id, revokes stale sessions and runs startup profile GC", async () => {
    const db = openDatabase(":memory:");
    const config = makeConfig();
    // The previous Hub process: opens and closes a profile-bound session,
    // leaving a live profile row in the shared registry.
    const oldService = new BrowserService({
      config,
      navigator: makeNavigatorStub(newCalls()),
      db,
      log: () => {},
    });
    const { session } = await oldService.open("ex1", "hub1", { profile: "work" });
    const profileId = session.profileId as string;
    await oldService.close(session.sessionId, "process exit");
    await oldService.stop();

    // The restarted Hub process: a fresh instance over the same registry.
    const after = newCalls();
    const newService = new BrowserService({
      config,
      navigator: makeNavigatorStub(after),
      db,
      log: () => {},
    });
    try {
      expect(newService.bootId).not.toBe(oldService.bootId);
      newService.start();
      await waitFor(() => after.revokeStale.length >= 1 && after.gcProfiles.length >= 1);
      // The stale-session revoke carries the NEW boot id.
      expect(after.revokeStale).toEqual([newService.bootId]);
      // Startup profile GC sends the live profile id list so the navigator
      // purges orphans (the row survived the restart).
      expect(after.gcProfiles).toEqual([[profileId]]);
    } finally {
      await newService.stop();
      db.close();
    }
  });

  test("a profile revoked while close({saveProfile:true}) is in flight reports profileSaved false and leaves no row or lock behind", async () => {
    const db = openDatabase(":memory:");
    const calls = newCalls();
    const controls = newControls();
    controls.closeProfileSaved = true;
    let releaseClose: () => void = () => {};
    controls.closeGate = new Promise<void>((r) => {
      releaseClose = r;
    });
    const logEntries: Array<Record<string, unknown>> = [];
    const service = new BrowserService({
      config: makeConfig(),
      navigator: makeNavigatorStub(calls, controls),
      db,
      log: (entry) => {
        logEntries.push(entry);
      },
    });
    try {
      const { session } = await service.open("ex1", "hub1", { profile: "work" });
      const profileId = session.profileId as string;
      // The agent close commits the profile navigator-side; hold the answer.
      const closePromise = service.close(session.sessionId, "agent close", { saveProfile: true });
      await waitFor(() => calls.close.length >= 1);
      // The profile is revoked mid-close (policy cascade path): the row is
      // deleted and the revocation tombstone is marked synchronously, while
      // the close continuation is still parked on the navigator answer.
      await service.terminateForPolicyChange({ exclaveId: "ex1" }, "test revoke");
      expect(profileRows(db)).toHaveLength(0);
      // The navigator now answers profileSaved: true — the Hub's
      // defense-in-depth override must refuse the report.
      releaseClose();
      const result = await closePromise;
      expect(result).toEqual({ recording: null, profileSaved: false });
      expect(
        logEntries.some(
          (e) =>
            e.event === "profile.save_refused_revoked" &&
            e.sessionId === session.sessionId &&
            e.profileId === profileId,
        ),
      ).toBe(true);
      // The deleted row was not re-touched, and no orphan lock blocks a
      // fresh open of the same profile name (new row, new id).
      expect(profileRows(db)).toHaveLength(0);
      controls.closeGate = null;
      controls.closeProfileSaved = false;
      const reopened = await service.open("ex1", "hub2", { profile: "work" });
      expect(reopened.session.profileId).not.toBe(profileId);
      expect(profileRows(db)).toHaveLength(1);
      await service.close(reopened.session.sessionId, "done");
    } finally {
      releaseClose();
      await service.stop();
      db.close();
    }
  });
});

describe("BrowserService opening reservations (derived from inFlightOpens)", () => {
  test("concurrent opens hit the global cap atomically", async () => {
    const calls = newCalls();
    const controls = newControls();
    let releaseOpen: () => void = () => {};
    controls.openGate = new Promise<void>((r) => {
      releaseOpen = r;
    });
    const service = new BrowserService({
      config: makeConfig({ browserMaxSessions: 2, browserMaxSessionsPerExclave: 10 }),
      navigator: makeNavigatorStub(calls, controls),
      log: () => {},
    });
    try {
      // Each open() runs its cap check + reservation synchronously before
      // the first await, so the third concurrent open already sees both
      // slots reserved — no await window lets all three pass the check.
      const first = service.open("ex1", "hub1");
      const second = service.open("ex2", "hub1");
      await expect(service.open("ex3", "hub1")).rejects.toMatchObject({
        code: "rate_limited",
        details: { cap: "global", limit: 2 },
      });
      // The refused open never reached the navigator.
      expect(calls.open).toHaveLength(2);

      releaseOpen();
      const [a, b] = await Promise.all([first, second]);
      expect(service.listSessions()).toHaveLength(2);

      // No drift after success: closing both frees both slots exactly.
      await service.close(a.session.sessionId, "done");
      await service.close(b.session.sessionId, "done");
      const again = await service.open("ex1", "hub1");
      expect(again.session.status).toBe("active");
      await service.close(again.session.sessionId, "done");
    } finally {
      releaseOpen();
      await service.stop();
    }
  });

  test("concurrent opens hit the per-exclave cap atomically", async () => {
    const calls = newCalls();
    const controls = newControls();
    let releaseOpen: () => void = () => {};
    controls.openGate = new Promise<void>((r) => {
      releaseOpen = r;
    });
    const service = new BrowserService({
      config: makeConfig({ browserMaxSessions: 10, browserMaxSessionsPerExclave: 1 }),
      navigator: makeNavigatorStub(calls, controls),
      log: () => {},
    });
    try {
      const first = service.open("ex1", "hub1");
      // The in-flight reservation counts toward ex1's cap immediately.
      await expect(service.open("ex1", "hub1")).rejects.toMatchObject({
        code: "rate_limited",
        details: { cap: "per_exclave", limit: 1 },
      });
      // A different exclave still has its own slot.
      const other = service.open("ex2", "hub1");
      releaseOpen();
      await Promise.all([first, other]);
      expect(service.listSessions()).toHaveLength(2);
    } finally {
      releaseOpen();
      await service.stop();
    }
  });

  test("concurrent recording opens hit the recording cap atomically", async () => {
    const calls = newCalls();
    const controls = newControls();
    let releaseOpen: () => void = () => {};
    controls.openGate = new Promise<void>((r) => {
      releaseOpen = r;
    });
    const service = new BrowserService({
      config: makeConfig({
        browserMaxSessions: 10,
        browserMaxSessionsPerExclave: 10,
        browserMaxRecordingSessions: 1,
      }),
      navigator: makeNavigatorStub(calls, controls),
      log: () => {},
    });
    try {
      const recording = service.open("ex1", "hub1", { recordVideo: true });
      await expect(service.open("ex1", "hub1", { recordVideo: true })).rejects.toMatchObject({
        code: "rate_limited",
        details: { cap: "recording", limit: 1 },
      });
      // A non-recording open still fits under the session caps.
      const plain = service.open("ex1", "hub1");
      releaseOpen();
      await Promise.all([recording, plain]);
      expect(service.listSessions()).toHaveLength(2);
    } finally {
      releaseOpen();
      await service.stop();
    }
  });

  test("a navigator open failure releases the reservation so later opens succeed", async () => {
    const calls = newCalls();
    const controls = newControls();
    controls.failOpen = true;
    const service = new BrowserService({
      // One slot: a leaked reservation would answer rate_limited below.
      config: makeConfig({ browserMaxSessions: 1, browserMaxSessionsPerExclave: 1 }),
      navigator: makeNavigatorStub(calls, controls),
      log: () => {},
    });
    try {
      for (let i = 0; i < 3; i++) {
        await expect(service.open("ex1", "hub1")).rejects.toThrow("stub navigator open failed");
      }
      // No reservation leaked across the failures: the single slot is free.
      controls.failOpen = false;
      const { session } = await service.open("ex1", "hub1");
      expect(session.status).toBe("active");
      await service.close(session.sessionId, "done");
    } finally {
      await service.stop();
    }
  });

  test("a profile resolution failure releases the reservation", async () => {
    const calls = newCalls();
    const service = new BrowserService({
      // No db: profile opens fail closed with profile_storage_disabled.
      config: makeConfig({ browserMaxSessions: 1, browserMaxSessionsPerExclave: 1 }),
      navigator: makeNavigatorStub(calls),
      log: () => {},
    });
    try {
      await expect(service.open("ex1", "hub1", { profile: "work" })).rejects.toMatchObject({
        code: "profile_storage_disabled",
      });
      // The failed profile open never reached the navigator and leaked no
      // slot: a plain open succeeds immediately.
      expect(calls.open).toHaveLength(0);
      const { session } = await service.open("ex1", "hub1");
      expect(session.status).toBe("active");
      await service.close(session.sessionId, "done");
    } finally {
      await service.stop();
    }
  });

  test("teardownHubSession cancels an in-flight open and releases its reservation exactly once", async () => {
    const calls = newCalls();
    const controls = newControls();
    let releaseOpen: () => void = () => {};
    controls.openGate = new Promise<void>((r) => {
      releaseOpen = r;
    });
    const service = new BrowserService({
      config: makeConfig({ browserMaxSessions: 1, browserMaxSessionsPerExclave: 1 }),
      navigator: makeNavigatorStub(calls, controls),
      log: () => {},
    });
    try {
      const pending = service.open("ex1", "hub1");
      await waitFor(() => calls.open.length === 1);
      // The hub session ends mid-open: the in-flight open is cancelled.
      await service.teardownHubSession("ex1", "hub1", "test teardown");
      releaseOpen();
      await expect(pending).rejects.toMatchObject({ code: "session_terminated" });
      expect(service.listSessions()).toHaveLength(0);

      // The reservation was released exactly once: the single slot is free
      // for a new hub session (a leak or drift would answer rate_limited).
      const { session } = await service.open("ex1", "hub2");
      expect(session.status).toBe("active");
      await service.close(session.sessionId, "done");
    } finally {
      releaseOpen();
      await service.stop();
    }
  });

  test("repeated failure/success cycles leave no reservation drift", async () => {
    const calls = newCalls();
    const controls = newControls();
    const service = new BrowserService({
      config: makeConfig({ browserMaxSessions: 1, browserMaxSessionsPerExclave: 1 }),
      navigator: makeNavigatorStub(calls, controls),
      log: () => {},
    });
    try {
      controls.failOpen = true;
      for (let i = 0; i < 3; i++) {
        await expect(service.open("ex1", "hub1")).rejects.toThrow("stub navigator open failed");
      }
      controls.failOpen = false;
      for (let i = 0; i < 3; i++) {
        const { session } = await service.open("ex1", "hub1");
        expect(session.status).toBe("active");
        await service.close(session.sessionId, "cycle");
      }
      // After all cycles the single slot is still exactly free.
      const { session } = await service.open("ex1", "hub1");
      expect(service.listSessions()).toHaveLength(1);
      await service.close(session.sessionId, "done");
      expect(service.listSessions()).toHaveLength(0);
    } finally {
      await service.stop();
    }
  });
});

describe("BrowserService profile lock exclusivity (Phase 1)", () => {
  test("concurrent opens on the same profile name: exactly one acquires the lock and the loser fails profile_in_use without calling the navigator", async () => {
    const db = openDatabase(":memory:");
    const calls = newCalls();
    const controls = newControls();
    let releaseOpen: () => void = () => {};
    controls.openGate = new Promise<void>((r) => {
      releaseOpen = r;
    });
    const service = new BrowserService({
      config: makeConfig(),
      navigator: makeNavigatorStub(calls, controls),
      db,
      log: () => {},
    });
    try {
      // The first open resolves the profile name and claims the lock
      // synchronously (before its first await), then parks on the held
      // navigator answer.
      const first = service.open("ex1", "hub1", { profile: "work" });
      await waitFor(() => calls.open.length === 1);
      // The second open names the same profile while the first navigator
      // call is still in flight: the lock is already held, so it fails
      // closed with profile_in_use before any cap reservation or navigator
      // call — lock exclusivity holds across the await window.
      await expect(service.open("ex1", "hub1", { profile: "work" })).rejects.toMatchObject({
        code: "profile_in_use",
        message: BROWSER_ERROR_MESSAGES.profile_in_use,
      });
      await expect(service.open("ex1", "hub2", { profile: "work" })).rejects.toMatchObject({
        code: "profile_in_use",
      });
      // The losers never reached the navigator: exactly one openSession call
      // and exactly one profile registry row.
      expect(calls.open).toHaveLength(1);
      expect(profileRows(db)).toHaveLength(1);

      // The winner completes and registers exactly one session.
      releaseOpen();
      const { session } = await first;
      expect(session.status).toBe("active");
      expect(service.listSessions()).toHaveLength(1);
      expect(calls.open).toHaveLength(1);

      // The winner keeps the lock after registering: a later duplicate open
      // of the same profile still fails profile_in_use with no navigator call.
      await expect(service.open("ex1", "hub1", { profile: "work" })).rejects.toMatchObject({
        code: "profile_in_use",
      });
      expect(calls.open).toHaveLength(1);

      // Closing the winner releases the lock: the same profile name opens
      // again and reuses the live registry row.
      await service.close(session.sessionId, "done");
      const reopened = await service.open("ex1", "hub1", { profile: "work" });
      expect(reopened.session.profileId).toBe(session.profileId);
      await service.close(reopened.session.sessionId, "done");
    } finally {
      releaseOpen();
      await service.stop();
      db.close();
    }
  });
});

describe("BrowserService.open egress identity forwarding (0.9.18)", () => {
  test("forwards egressLocale/egressTimezone to the navigator as locale/timezone", async () => {
    const calls = newCalls();
    const service = new BrowserService({
      config: makeConfig(),
      navigator: makeNavigatorStub(calls),
      log: () => {},
    });
    service.start();
    try {
      const { session } = await service.open("ex1", "hub1", {
        egressLocale: "pl-PL",
        egressTimezone: "Europe/Warsaw",
      });
      expect(calls.open).toHaveLength(1);
      const input = calls.open[0] as Record<string, unknown>;
      expect(input.locale).toBe("pl-PL");
      expect(input.timezone).toBe("Europe/Warsaw");
      await service.close(session.sessionId, "done");
    } finally {
      await service.stop();
    }
  });

  test("omits locale/timezone when the exclave sent no egress identity (fallback)", async () => {
    const calls = newCalls();
    const service = new BrowserService({
      config: makeConfig(),
      navigator: makeNavigatorStub(calls),
      log: () => {},
    });
    service.start();
    try {
      const { session } = await service.open("ex1", "hub1", {});
      expect(calls.open).toHaveLength(1);
      const input = calls.open[0] as Record<string, unknown>;
      expect("locale" in input).toBe(false);
      expect("timezone" in input).toBe(false);
      await service.close(session.sessionId, "done");
    } finally {
      await service.stop();
    }
  });
});
