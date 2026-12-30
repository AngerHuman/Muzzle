/**
 * Phase 1 persistent browser profiles — Hub-side tests.
 *
 * Two layers:
 * - Full in-process stack (real Hub + fake navigator control API) driven
 *   through the real exclave mTLS ops wire: browser.open {profile},
 *   browser.close profileSaved, browser.profiles.list, browser.profile.delete
 *   and the structured error codes (profile_in_use / profile_quota_exceeded /
 *   profile_unrestorable / bad_request).
 * - Service level (real BrowserService + real NavigatorClient against the
 *   fake navigator + a real in-memory SQLite registry): the profile registry
 *   lifecycle, the secret/source/exclave cascades, the TTL sweep, the
 *   startup orphan GC and the fail-closed rollbacks.
 */

import type { Database } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import { MESSAGE_TYPE } from "@muzzle/wire";
import { loadConfig, type ServerConfig } from "../src/core/config";
import { openDatabase } from "../src/core/db";
import {
  BROWSER_ERROR_MESSAGES,
  browserProfileInUseOwnedMessage,
} from "../src/features/browser/error-catalog";
import { NavigatorClient } from "../src/features/browser/navigator-client";
import { BrowserService, BrowserServiceError } from "../src/features/browser/service";
import { type FakeNavigator, startFakeNavigator } from "./browser-helpers";
import {
  type MockExclaveCredentials,
  makeTestServer,
  openExclave,
  opResponse,
  sendOp,
  type TcpConnection,
  type TestContext,
} from "./helpers";

const NAVIGATOR_TOKEN = "test-navigator-token-profiles";
const INGRESS_HOST = "navigator.test";
const INGRESS_PORT = 9444;
const INGRESS_SPKI_PINS = ["sha256/dGVzdC1pbmdyZXNzLXNwa2ktcGluLWZvci10ZXN0cyE="];

// ---------------------------------------------------------------------------
// Full-stack ops tests
// ---------------------------------------------------------------------------

interface BrowserStack {
  ctx: TestContext;
  navigator: FakeNavigator;
  creds: MockExclaveCredentials;
  conn: TcpConnection;
  cleanup: () => Promise<void>;
}

const stacks: BrowserStack[] = [];

afterEach(async () => {
  while (stacks.length > 0) {
    const stack = stacks.pop();
    await stack?.cleanup();
  }
});

let opIdCounter = 1;

interface OpReply {
  type: number;
  opId: number | null;
  result: Record<string, unknown>;
  code?: string;
  message?: string;
}

async function callOp(
  conn: TcpConnection,
  method: string,
  params: Record<string, unknown> = {},
): Promise<OpReply> {
  const opId = opIdCounter++;
  sendOp(conn, opId, method, params);
  const frame = (await opResponse(conn, opId, 8000)) as Record<string, unknown>;
  return { result: {}, ...frame } as unknown as OpReply;
}

/**
 * Polls until cond() holds or the deadline passes. The navigator-side
 * profile deletes are fire-and-forget (best-effort by design), so tests
 * assert them through this helper instead of racing the HTTP request.
 */
async function waitFor(cond: () => boolean, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond() && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 25));
  }
}

async function setupBrowserStack(overrides: Partial<ServerConfig> = {}): Promise<BrowserStack> {
  const navigator = await startFakeNavigator(NAVIGATOR_TOKEN);
  const ctx = await makeTestServer({
    navigatorUrl: navigator.url,
    navigatorToken: NAVIGATOR_TOKEN,
    browserAllowInsecureNavigator: true,
    browserEgressIngressHost: INGRESS_HOST,
    browserEgressIngressPort: INGRESS_PORT,
    browserEgressIngressSpkiPins: INGRESS_SPKI_PINS,
    browserSessionIdleMs: 600_000,
    browserHealthMs: 60_000,
    // The profile tests hold several concurrent sessions per exclave; the
    // product default (1) would rate-limit them before the profile lock is
    // ever reached.
    browserMaxSessions: 20,
    browserMaxSessionsPerExclave: 10,
    ...overrides,
  });
  await ctx.login();
  const built = await ctx.buildMockExclave();
  const creds = built.credentials;
  const { connection } = await openExclave(ctx, creds);
  const stack: BrowserStack = {
    ctx,
    navigator,
    creds,
    conn: connection,
    cleanup: async () => {
      connection.close();
      await connection.closed.catch(() => {});
      await ctx.cleanup();
      await navigator.stop();
    },
  };
  stacks.push(stack);
  return stack;
}

describe("browser.open profile param (Phase 1 persistent profiles)", () => {
  test("profile name is resolved to an opaque profileId on the wire; result echoes profile + profileStatus", async () => {
    const stack = await setupBrowserStack();
    stack.navigator.openProfileStatus = "created";
    const res = await callOp(stack.conn, "browser.open", { profile: "work" });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.profile).toBe("work");
    expect(res.result.profileStatus).toBe("created");
    const openBody = stack.navigator.openBodies.at(-1) as Record<string, unknown>;
    // The agent-facing NAME never leaves the Hub: only the opaque id rides
    // the control channel.
    expect(typeof openBody.profileId).toBe("string");
    expect(String(openBody.profileId)).toMatch(/^bp_/);
    expect(JSON.stringify(openBody)).not.toContain("work");
  });

  test("browser_open({}) keeps the pre-profile behavior: no profileId on the wire", async () => {
    const stack = await setupBrowserStack();
    const res = await callOp(stack.conn, "browser.open", {});
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    const openBody = stack.navigator.openBodies.at(-1) as Record<string, unknown>;
    expect("profileId" in openBody).toBe(false);
  });

  test("a malformed profile name is a bad_request (shared strict DTO)", async () => {
    const stack = await setupBrowserStack();
    for (const profile of ["../etc", "bad name", "", "x".repeat(65), 42]) {
      const res = await callOp(stack.conn, "browser.open", { profile });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("bad_request");
    }
  });

  test("a second open naming the same profile fails closed with profile_in_use", async () => {
    const stack = await setupBrowserStack();
    const first = await callOp(stack.conn, "browser.open", { profile: "work" });
    expect(first.type).toBe(MESSAGE_TYPE.RESULT);
    const second = await callOp(stack.conn, "browser.open", { profile: "work" });
    expect(second.type).toBe(MESSAGE_TYPE.ERROR);
    expect(second.code).toBe("profile_in_use");
    // A different profile still opens (the lock is per profile).
    const other = await callOp(stack.conn, "browser.open", { profile: "other" });
    expect(other.type).toBe(MESSAGE_TYPE.RESULT);
  });

  test("the per-exclave profile quota fails closed with profile_quota_exceeded", async () => {
    const stack = await setupBrowserStack({ browserMaxProfilesPerExclave: 2 });
    expect((await callOp(stack.conn, "browser.open", { profile: "p1" })).type).toBe(
      MESSAGE_TYPE.RESULT,
    );
    expect((await callOp(stack.conn, "browser.open", { profile: "p2" })).type).toBe(
      MESSAGE_TYPE.RESULT,
    );
    const third = await callOp(stack.conn, "browser.open", { profile: "p3" });
    expect(third.type).toBe(MESSAGE_TYPE.ERROR);
    expect(third.code).toBe("profile_quota_exceeded");
  });

  test("a navigator profile_unrestorable answer maps to the structured op error", async () => {
    const stack = await setupBrowserStack();
    stack.navigator.failOpenCode = "profile_unrestorable";
    const res = await callOp(stack.conn, "browser.open", { profile: "work" });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("profile_unrestorable");
    expect(res.message).toContain("browser_profile_delete");
  });

  test("a navigator profile_storage_disabled answer maps to the structured op error", async () => {
    const stack = await setupBrowserStack();
    stack.navigator.failOpenCode = "profile_storage_disabled";
    const res = await callOp(stack.conn, "browser.open", { profile: "work" });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("profile_storage_disabled");
  });

  test("a navigator profile_io answer maps to the structured op error (round-4 finding 7)", async () => {
    const stack = await setupBrowserStack();
    stack.navigator.failOpenCode = "profile_io";
    const res = await callOp(stack.conn, "browser.open", { profile: "work" });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("profile_io");
    expect(res.message).toContain("browser_profile_delete");
    expect(res.message).not.toBe("Navigator request failed.");
  });

  test("a navigator open timeout maps to navigator_timeout, not generic navigator_error (round-4 finding 7)", async () => {
    const stack = await setupBrowserStack();
    stack.navigator.failOpenCode = "launch_timeout";
    const res = await callOp(stack.conn, "browser.open", { profile: "work" });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("navigator_timeout");
    expect(res.message).toBe("Navigator request timed out; retry.");
  });

  test("a failed profile open rolls back the registry row (no quota leak)", async () => {
    const stack = await setupBrowserStack({ browserMaxProfilesPerExclave: 1 });
    stack.navigator.failOpenCode = "profile_unrestorable";
    const failed = await callOp(stack.conn, "browser.open", { profile: "work" });
    expect(failed.type).toBe(MESSAGE_TYPE.ERROR);
    // The rollback freed the quota: the same name opens once the navigator
    // accepts again.
    stack.navigator.failOpenCode = null;
    const retry = await callOp(stack.conn, "browser.open", { profile: "work" });
    expect(retry.type).toBe(MESSAGE_TYPE.RESULT);
  });
});

describe("browser.close profileSaved (Phase 1)", () => {
  test("the agent close passes saveProfile:true and surfaces profileSaved", async () => {
    const stack = await setupBrowserStack();
    stack.navigator.closeProfileSaved = true;
    const open = await callOp(stack.conn, "browser.open", { profile: "work" });
    const sessionId = open.result.sessionId as string;
    const close = await callOp(stack.conn, "browser.close", { sessionId });
    expect(close.type).toBe(MESSAGE_TYPE.RESULT);
    expect(close.result.profileSaved).toBe(true);
    const closeBody = stack.navigator.closeBodies.at(-1) as Record<string, unknown>;
    expect(closeBody.saveProfile).toBe(true);
  });

  test("an ephemeral session close sends saveProfile:false and no profileSaved", async () => {
    const stack = await setupBrowserStack();
    const open = await callOp(stack.conn, "browser.open", {});
    const sessionId = open.result.sessionId as string;
    const close = await callOp(stack.conn, "browser.close", { sessionId });
    expect(close.type).toBe(MESSAGE_TYPE.RESULT);
    expect("profileSaved" in close.result).toBe(false);
    const closeBody = stack.navigator.closeBodies.at(-1) as Record<string, unknown>;
    expect(closeBody.saveProfile).toBe(false);
  });
});

describe("browser.profiles.list / browser.profile.delete (Phase 1)", () => {
  test("profiles.list answers the calling exclave's profiles with inUse flags", async () => {
    const stack = await setupBrowserStack();
    await callOp(stack.conn, "browser.open", { profile: "work" });
    await callOp(stack.conn, "browser.open", { profile: "play" });
    // Close one so its inUse flag clears.
    const list1 = await callOp(stack.conn, "browser.profiles.list", {});
    expect(list1.type).toBe(MESSAGE_TYPE.RESULT);
    const profiles = list1.result.profiles as Array<Record<string, unknown>>;
    expect(profiles.map((p) => p.name).sort()).toEqual(["play", "work"]);
    expect(profiles.every((p) => p.inUse === true)).toBe(true);
    expect(profiles.every((p) => typeof p.lastUsedAt === "number")).toBe(true);
    expect(profiles.every((p) => typeof p.expiresAt === "number")).toBe(true);
  });

  test("profile.delete removes a dormant profile and drives the navigator delete", async () => {
    const stack = await setupBrowserStack();
    const open = await callOp(stack.conn, "browser.open", { profile: "work" });
    const sessionId = open.result.sessionId as string;
    await callOp(stack.conn, "browser.close", { sessionId });
    const del = await callOp(stack.conn, "browser.profile.delete", { profile: "work" });
    expect(del.type).toBe(MESSAGE_TYPE.RESULT);
    expect(del.result.ok).toBe(true);
    await waitFor(() => stack.navigator.deletedProfiles.length === 1);
    expect(stack.navigator.deletedProfiles.length).toBe(1);
    expect(stack.navigator.deletedProfiles[0]).toMatch(/^bp_/);
    const list = await callOp(stack.conn, "browser.profiles.list", {});
    expect(list.result.profiles).toEqual([]);
  });

  test("profile.delete refuses an in-use profile with profile_in_use", async () => {
    const stack = await setupBrowserStack();
    await callOp(stack.conn, "browser.open", { profile: "work" });
    const del = await callOp(stack.conn, "browser.profile.delete", { profile: "work" });
    expect(del.type).toBe(MESSAGE_TYPE.ERROR);
    expect(del.code).toBe("profile_in_use");
  });

  test("profile.delete answers not_found for an unknown name (no existence leak)", async () => {
    const stack = await setupBrowserStack();
    const del = await callOp(stack.conn, "browser.profile.delete", { profile: "ghost" });
    expect(del.type).toBe(MESSAGE_TYPE.ERROR);
    expect(del.code).toBe("not_found");
    // Round-4 finding 6: the agent-facing message is profile-appropriate,
    // not the shared not_found text ("Secret not found.").
    expect(del.message).toBe("Profile not found.");
  });

  test("profile.delete validates the name with the shared strict DTO", async () => {
    const stack = await setupBrowserStack();
    const del = await callOp(stack.conn, "browser.profile.delete", { profile: "../etc" });
    expect(del.type).toBe(MESSAGE_TYPE.ERROR);
    expect(del.code).toBe("bad_request");
  });
});

// ---------------------------------------------------------------------------
// 0.9.17: profile_in_use caller-owned sessionId recovery (ops wire level)
// ---------------------------------------------------------------------------

describe("profile_in_use caller-owned sessionId recovery (0.9.17, ops wire)", () => {
  /** The err frame's structured details (absent when the frame carries none). */
  function frameDetails(reply: OpReply): Record<string, unknown> | undefined {
    return (reply as unknown as Record<string, unknown>).details as
      | Record<string, unknown>
      | undefined;
  }

  test("a duplicate open from the SAME hub session names the owning sessionId in message + details", async () => {
    const stack = await setupBrowserStack();
    const first = await callOp(stack.conn, "browser.open", { profile: "work" });
    expect(first.type).toBe(MESSAGE_TYPE.RESULT);
    const sessionId = first.result.sessionId as string;
    const second = await callOp(stack.conn, "browser.open", { profile: "work" });
    expect(second.type).toBe(MESSAGE_TYPE.ERROR);
    expect(second.code).toBe("profile_in_use");
    expect(second.message).toContain(sessionId);
    expect(second.message).toContain("browser_close");
    expect(frameDetails(second)?.sessionId).toBe(sessionId);
  });

  test("a duplicate open while the first is still IN FLIGHT keeps the opaque text (no sessionId)", async () => {
    // The hub admits one live tunnel session per exclave, so a different
    // hubSessionId cannot hold the lock concurrently over the wire — the
    // different-caller predicate is covered at service level below. The
    // in-flight owner IS reachable on the wire (concurrent ops) and must
    // stay opaque: an in-flight sessionId cannot be closed with
    // browser_close yet.
    const stack = await setupBrowserStack();
    let releaseOpen: () => void = () => {};
    stack.navigator.openGate = new Promise<void>((r) => {
      releaseOpen = r;
    });
    const firstPromise = callOp(stack.conn, "browser.open", { profile: "work" });
    await waitFor(() => stack.navigator.openBodies.length === 1);
    const second = await callOp(stack.conn, "browser.open", { profile: "work" });
    expect(second.type).toBe(MESSAGE_TYPE.ERROR);
    expect(second.code).toBe("profile_in_use");
    expect(second.message).toBe(BROWSER_ERROR_MESSAGES.profile_in_use);
    expect(frameDetails(second)?.sessionId).toBeUndefined();
    releaseOpen();
    stack.navigator.openGate = null;
    const first = await firstPromise;
    expect(first.type).toBe(MESSAGE_TYPE.RESULT);
  });

  test("profile.delete from the SAME hub session names the owning sessionId in message + details", async () => {
    const stack = await setupBrowserStack();
    const open = await callOp(stack.conn, "browser.open", { profile: "work" });
    const sessionId = open.result.sessionId as string;
    const del = await callOp(stack.conn, "browser.profile.delete", { profile: "work" });
    expect(del.type).toBe(MESSAGE_TYPE.ERROR);
    expect(del.code).toBe("profile_in_use");
    expect(del.message).toContain(sessionId);
    expect(frameDetails(del)?.sessionId).toBe(sessionId);
  });
});

// ---------------------------------------------------------------------------
// Service-level tests (registry lifecycle, cascades, TTL, startup GC)
// ---------------------------------------------------------------------------

interface ServiceStack {
  service: BrowserService;
  navigator: FakeNavigator;
  db: Database;
  cleanup: () => Promise<void>;
}

const serviceStacks: ServiceStack[] = [];

afterEach(async () => {
  while (serviceStacks.length > 0) {
    const stack = serviceStacks.pop();
    await stack?.cleanup();
  }
});

async function setupService(overrides: Record<string, unknown> = {}): Promise<ServiceStack> {
  const navigator = await startFakeNavigator(NAVIGATOR_TOKEN);
  const db = openDatabase(":memory:");
  const config = loadConfig(
    {
      navigatorUrl: navigator.url,
      navigatorToken: NAVIGATOR_TOKEN,
      browserAllowInsecureNavigator: true,
      browserEgressIngressHost: INGRESS_HOST,
      browserEgressIngressPort: INGRESS_PORT,
      browserEgressIngressSpkiPins: INGRESS_SPKI_PINS,
      browserGrantTtlMs: 60_000,
      browserSessionIdleMs: 60_000,
      browserHealthMs: 60_000,
      // See setupBrowserStack: the profile tests hold several concurrent
      // sessions per exclave.
      browserMaxSessions: 20,
      browserMaxSessionsPerExclave: 10,
      ...overrides,
    },
    {},
  );
  const service = new BrowserService({
    config,
    db,
    navigator: new NavigatorClient(navigator.url, NAVIGATOR_TOKEN, 60_000, {
      allowInsecure: true,
    }),
    log: () => {},
  });
  const stack: ServiceStack = {
    service,
    navigator,
    db,
    cleanup: async () => {
      await service.stop().catch(() => {});
      db.close();
      await navigator.stop();
    },
  };
  serviceStacks.push(stack);
  return stack;
}

function profileRows(db: Database): Array<Record<string, unknown>> {
  return db.query("SELECT * FROM browser_profiles").all() as Array<Record<string, unknown>>;
}

function secretLinks(db: Database): Array<Record<string, unknown>> {
  return db.query("SELECT * FROM browser_profile_secrets").all() as Array<Record<string, unknown>>;
}

describe("BrowserService profile registry (Phase 1)", () => {
  test("open with a profile creates the row, locks it, and close releases the lock", async () => {
    const { service, db } = await setupService();
    const { session } = await service.open("ex1", "hub1", { profile: "work" });
    expect(session.profileId).toMatch(/^bp_/);
    expect(session.profileName).toBe("work");
    expect(profileRows(db).length).toBe(1);
    // The lock blocks a second open of the same profile.
    await expect(service.open("ex1", "hub1", { profile: "work" })).rejects.toMatchObject({
      code: "profile_in_use",
    });
    await service.close(session.sessionId, "closed by agent", { saveProfile: true });
    // After close the profile can be opened again (row reused, not duplicated).
    const again = await service.open("ex1", "hub2", { profile: "work" });
    expect(again.session.profileId).toBe(session.profileId);
    expect(profileRows(db).length).toBe(1);
    await service.close(again.session.sessionId, "closed by agent");
  });

  test("profiles are scoped per exclave: the same name in another exclave is a different profile", async () => {
    const { service, db } = await setupService();
    const a = await service.open("ex1", "hub1", { profile: "work" });
    const b = await service.open("ex2", "hub1", { profile: "work" });
    expect(a.session.profileId).not.toBe(b.session.profileId);
    expect(profileRows(db).length).toBe(2);
    await service.close(a.session.sessionId, "t");
    await service.close(b.session.sessionId, "t");
  });

  test("profile operations fail closed with profile_storage_disabled without a registry", async () => {
    const navigator = await startFakeNavigator(NAVIGATOR_TOKEN);
    const config = loadConfig(
      {
        navigatorUrl: navigator.url,
        navigatorToken: NAVIGATOR_TOKEN,
        browserAllowInsecureNavigator: true,
        browserEgressIngressHost: INGRESS_HOST,
        browserEgressIngressSpkiPins: INGRESS_SPKI_PINS,
      },
      {},
    );
    const service = new BrowserService({
      config,
      navigator: new NavigatorClient(navigator.url, NAVIGATOR_TOKEN, 60_000, {
        allowInsecure: true,
      }),
      log: () => {},
    });
    try {
      await expect(service.open("ex1", "hub1", { profile: "work" })).rejects.toMatchObject({
        code: "profile_storage_disabled",
      });
      expect(() => service.deleteProfile("ex1", "hub1", "work")).toThrow(BrowserServiceError);
      expect(service.listProfiles("ex1")).toEqual([]);
    } finally {
      await service.stop().catch(() => {});
      await navigator.stop();
    }
  });

  test("recordFillSecret links the secret KEY (never a value) to the profile", async () => {
    const { service, db } = await setupService();
    const { session } = await service.open("ex1", "hub1", { profile: "work" });
    service.recordFillSecret(session, "site-login", ["username", "password"]);
    const links = secretLinks(db);
    expect(links.length).toBe(1);
    expect(links[0]?.secret_key).toBe("site-login");
    expect(links[0]?.profile_id).toBe(session.profileId);
    // No secret value anywhere in the link table.
    expect(JSON.stringify(links)).not.toContain("password");
    await service.close(session.sessionId, "t");
  });

  test("the secret cascade revokes the profiles that used the secret (no save, row + bytes gone)", async () => {
    const { service, navigator, db } = await setupService();
    const { session } = await service.open("ex1", "hub1", { profile: "work" });
    service.recordFillSecret(session, "site-login", ["password"]);
    const other = await service.open("ex1", "hub1", { profile: "unrelated" });
    const closed = await service.terminateForPolicyChange(
      { secretKey: "site-login" },
      "secret deleted",
    );
    // The profile-bound session was force-closed; the unrelated one too
    // (global session scope is the pre-profile behavior).
    expect(closed).toBeGreaterThanOrEqual(1);
    expect(
      profileRows(db)
        .map((r) => r.name)
        .sort(),
    ).toEqual(["unrelated"]);
    expect(secretLinks(db).length).toBe(0);
    await waitFor(() => navigator.deletedProfiles.includes(session.profileId ?? ""));
    expect(navigator.deletedProfiles).toContain(session.profileId as string);
    // The force-close did NOT save the profile.
    const closeBody = navigator.closeBodies.at(-1) as Record<string, unknown>;
    expect(closeBody.saveProfile).toBe(false);
    expect(service.listSessions().length).toBe(0);
    await service.close(other.session.sessionId, "t").catch(() => {});
  });

  test("the exclave cascade revokes only that exclave's profiles", async () => {
    const { service, navigator, db } = await setupService();
    const a = await service.open("ex1", "hub1", { profile: "work" });
    const b = await service.open("ex2", "hub1", { profile: "work" });
    await service.terminateForPolicyChange({ exclaveId: "ex1" }, "exclave deleted");
    const names = profileRows(db).map((r) => `${r.exclave_id}:${r.name}`);
    expect(names).toEqual(["ex2:work"]);
    await waitFor(() => navigator.deletedProfiles.includes(a.session.profileId ?? ""));
    expect(navigator.deletedProfiles).toContain(a.session.profileId as string);
    expect(navigator.deletedProfiles).not.toContain(b.session.profileId);
    await service.close(b.session.sessionId, "t").catch(() => {});
  });

  test("the source cascade revokes profiles that filled from the source's secrets", async () => {
    const { service, navigator, db } = await setupService();
    // Wire a secret bound to a source directly (the routes do this through
    // the sources feature; the cascade only reads the tables).
    const now = new Date().toISOString();
    db.query(
      "INSERT INTO secrets (id, key, type, created_at, updated_at) VALUES (?, ?, 'text', ?, ?)",
    ).run("sec1", "vault-login", now, now);
    db.query("INSERT INTO source_kinds (kind) VALUES ('mock')").run();
    db.query(
      "INSERT INTO secret_sources (id, name, kind, created_at, updated_at) VALUES (?, ?, 'mock', ?, ?)",
    ).run("src1", "vault", now, now);
    db.query(
      "INSERT INTO secret_bindings (secret_id, source_id, external_ref, item_type, created_at, updated_at) VALUES (?, ?, ?, 'login', ?, ?)",
    ).run("sec1", "src1", "item/1", now, now);
    const { session } = await service.open("ex1", "hub1", { profile: "work" });
    service.recordFillSecret(session, "vault-login", ["password"]);
    await service.terminateForPolicyChange({ sourceId: "src1" }, "source deleted");
    expect(profileRows(db).length).toBe(0);
    await waitFor(() => navigator.deletedProfiles.includes(session.profileId ?? ""));
    expect(navigator.deletedProfiles).toContain(session.profileId as string);
  });

  test("deleteProfile answers not_found / profile_in_use / ok and drives the navigator", async () => {
    const { service, navigator } = await setupService();
    expect(() => service.deleteProfile("ex1", "hub1", "ghost")).toThrow(BrowserServiceError);
    const { session } = await service.open("ex1", "hub1", { profile: "work" });
    expect(() => service.deleteProfile("ex1", "hub1", "work")).toThrow(
      expect.objectContaining({ code: "profile_in_use" }),
    );
    await service.close(session.sessionId, "t");
    service.deleteProfile("ex1", "hub1", "work");
    await waitFor(() => navigator.deletedProfiles.includes(session.profileId ?? ""));
    expect(navigator.deletedProfiles).toContain(session.profileId as string);
    expect(service.listProfiles("ex1")).toEqual([]);
  });

  test("listProfiles scopes to the exclave and flags in-use profiles", async () => {
    const { service } = await setupService();
    const a = await service.open("ex1", "hub1", { profile: "work" });
    await service.open("ex2", "hub1", { profile: "other" });
    const mine = service.listProfiles("ex1");
    expect(mine.length).toBe(1);
    expect(mine[0]?.name).toBe("work");
    expect(mine[0]?.inUse).toBe(true);
    await service.close(a.session.sessionId, "t");
    expect(service.listProfiles("ex1")[0]?.inUse).toBe(false);
  });

  test("the startup GC sends the live profile ids and sweeps expired rows", async () => {
    const { service, navigator, db } = await setupService({
      browserProfileTtlMs: 60_000,
    });
    const live = await service.open("ex1", "hub1", { profile: "live" });
    await service.close(live.session.sessionId, "t");
    // Plant an expired row directly (old last_used/expires).
    const now = Date.now();
    db.query(
      "INSERT INTO browser_profiles (id, exclave_id, name, created_at, last_used_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
    ).run("bp_expired", "ex1", "expired", now - 100_000, now - 100_000, now - 1_000);
    service.start();
    // Give the startup GC a moment to reach the fake navigator.
    const deadline = Date.now() + 5000;
    while (navigator.gcKeepLists.length === 0 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 25));
    }
    expect(navigator.gcKeepLists.length).toBeGreaterThanOrEqual(1);
    const keep = navigator.gcKeepLists.at(-1) as string[];
    expect(keep).toContain(live.session.profileId as string);
    expect(keep).not.toContain("bp_expired");
    // The expired row was swept from the registry.
    expect(profileRows(db).map((r) => r.id)).not.toContain("bp_expired");
    await service.stop();
  });

  test("the TTL sweep deletes expired dormant profiles but never in-use ones", async () => {
    const { service, db } = await setupService({
      browserProfileTtlMs: 150,
      browserSessionIdleMs: 100,
    });
    const held = await service.open("ex1", "hub1", { profile: "held" });
    const dormant = await service.open("ex1", "hub1", { profile: "dormant" });
    await service.close(dormant.session.sessionId, "t");
    service.start();
    // Keep the held session ACTIVE (touch) so the idle close never releases
    // its profile lock. Its profile row still expires (the TTL refreshes only
    // on open/save, not on activity) — the sweep must skip it because it is
    // in use, while the dormant expired row is deleted.
    const deadline = Date.now() + 5000;
    let dormantGone = false;
    while (Date.now() < deadline) {
      service.touch(held.session);
      const names = profileRows(db).map((r) => r.name);
      if (!names.includes("dormant")) {
        dormantGone = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 40));
    }
    expect(dormantGone).toBe(true);
    const names = profileRows(db).map((r) => r.name);
    expect(names).toContain("held");
    await service.stop();
    await service.close(held.session.sessionId, "t").catch(() => {});
  });

  test("a saved profile refreshes its idle TTL on close (profileSaved)", async () => {
    const { service, navigator, db } = await setupService({ browserProfileTtlMs: 60_000 });
    navigator.closeProfileSaved = true;
    const { session } = await service.open("ex1", "hub1", { profile: "work" });
    const before = profileRows(db)[0]?.expires_at as number;
    await new Promise((r) => setTimeout(r, 20));
    const result = await service.close(session.sessionId, "closed by agent", {
      saveProfile: true,
    });
    expect(result).not.toBe(false);
    if (result !== false) expect(result.profileSaved).toBe(true);
    const after = profileRows(db)[0]?.expires_at as number;
    expect(after).toBeGreaterThanOrEqual(before);
  });

  test("profile_in_use failures never leak session-cap slots (review fix 7)", async () => {
    // Review fix 7: resolveProfileForOpen ran OUTSIDE the guarded try, so
    // every profile_in_use throw leaked a cap reservation permanently — ten
    // failures exhausted the per-exclave cap and locked the exclave out until
    // a Hub restart. The resolve now runs inside the try and the catch
    // releases the reservation.
    const { service } = await setupService();
    const held = await service.open("ex1", "hub1", { profile: "work" });
    // Ten failures would exactly exhaust the per-exclave cap of 10 if each
    // one leaked its reservation.
    for (let i = 0; i < 10; i++) {
      await expect(service.open("ex1", "hub1", { profile: "work" })).rejects.toMatchObject({
        code: "profile_in_use",
      });
    }
    await service.close(held.session.sessionId, "t");
    // The exclave can still open sessions — no reservation leaked.
    const again = await service.open("ex1", "hub1", { profile: "work" });
    expect(again.session.profileId).toBe(held.session.profileId);
    await service.close(again.session.sessionId, "t");
  });

  test("profile_quota_exceeded failures never leak session-cap slots (review fix 7)", async () => {
    const { service } = await setupService({ browserMaxProfilesPerExclave: 1 });
    const first = await service.open("ex1", "hub1", { profile: "one" });
    await service.close(first.session.sessionId, "t");
    // The quota is reached (one dormant row); repeated quota failures must
    // not consume cap slots either.
    for (let i = 0; i < 10; i++) {
      await expect(service.open("ex1", "hub1", { profile: "two" })).rejects.toMatchObject({
        code: "profile_quota_exceeded",
      });
    }
    // Free the quota and open normally — proof the cap was not leaked.
    service.deleteProfile("ex1", "hub1", "one");
    const second = await service.open("ex1", "hub1", { profile: "two" });
    expect(second.session.profileName).toBe("two");
    await service.close(second.session.sessionId, "t");
  });

  test("the profile lock is held until the navigator close completes (review fix 9)", async () => {
    // Review fix 9: close() released activeProfileIds BEFORE awaiting the
    // navigator close, so a concurrent open could restore the saved profile
    // while the old session's commit was still in flight. The lock now
    // releases in a finally AFTER the navigator close settles.
    const { service, navigator } = await setupService();
    const held = await service.open("ex1", "hub1", { profile: "work" });
    let release!: () => void;
    navigator.closeGate = new Promise<void>((r) => {
      release = r;
    });
    const closing = service.close(held.session.sessionId, "t", { saveProfile: true });
    // Wait until the close request reached the (gated) fake navigator.
    await waitFor(() => navigator.closeCalls.length > 0);
    // Mid-close, a concurrent open of the same profile must still see the
    // lock held (pre-fix it sailed through and restored mid-commit).
    await expect(service.open("ex1", "hub1", { profile: "work" })).rejects.toMatchObject({
      code: "profile_in_use",
    });
    release();
    navigator.closeGate = null;
    await closing;
    // After the close completes, the profile opens again.
    const again = await service.open("ex1", "hub1", { profile: "work" });
    expect(again.session.profileId).toBe(held.session.profileId);
    await service.close(again.session.sessionId, "t");
  });
});

// ---------------------------------------------------------------------------
// 0.9.17: profile_in_use caller-owned sessionId recovery (service level)
// ---------------------------------------------------------------------------

describe("profile_in_use caller-owned sessionId recovery (0.9.17, service level)", () => {
  /** Runs fn and returns the thrown error; fails the test when nothing throws. */
  function catchSync(fn: () => unknown): BrowserServiceError {
    try {
      fn();
    } catch (err) {
      expect(err).toBeInstanceOf(BrowserServiceError);
      return err as BrowserServiceError;
    }
    throw new Error("expected the call to throw");
  }

  test("a same-caller duplicate open names the owning sessionId in message + details", async () => {
    const { service } = await setupService();
    const held = await service.open("ex1", "hub1", { profile: "work" });
    const err = await service.open("ex1", "hub1", { profile: "work" }).then(
      () => {
        throw new Error("expected the duplicate open to reject");
      },
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(BrowserServiceError);
    const e = err as BrowserServiceError;
    expect(e.code).toBe("profile_in_use");
    expect(e.message).toBe(browserProfileInUseOwnedMessage(held.session.sessionId));
    expect(e.message).toContain(held.session.sessionId);
    expect(e.details?.sessionId).toBe(held.session.sessionId);
    await service.close(held.session.sessionId, "t");
  });

  test("a different-hubSessionId duplicate open keeps the opaque text with no sessionId", async () => {
    const { service } = await setupService();
    const held = await service.open("ex1", "hub1", { profile: "work" });
    const err = await service.open("ex1", "hub2", { profile: "work" }).then(
      () => {
        throw new Error("expected the duplicate open to reject");
      },
      (e: unknown) => e,
    );
    const e = err as BrowserServiceError;
    expect(e.code).toBe("profile_in_use");
    expect(e.message).toBe(BROWSER_ERROR_MESSAGES.profile_in_use);
    expect(e.message).not.toContain(held.session.sessionId);
    expect(e.details?.sessionId).toBeUndefined();
    await service.close(held.session.sessionId, "t");
  });

  test("an in-flight owner (same caller) keeps the opaque text — only registered sessions are named", async () => {
    const { service, navigator } = await setupService();
    let releaseOpen: () => void = () => {};
    navigator.openGate = new Promise<void>((r) => {
      releaseOpen = r;
    });
    const first = service.open("ex1", "hub1", { profile: "work" });
    // Let the open take the profile lock and park on the navigator gate.
    await new Promise((r) => setTimeout(r, 50));
    const err = await service.open("ex1", "hub1", { profile: "work" }).then(
      () => {
        throw new Error("expected the duplicate open to reject");
      },
      (e: unknown) => e,
    );
    const e = err as BrowserServiceError;
    expect(e.code).toBe("profile_in_use");
    expect(e.message).toBe(BROWSER_ERROR_MESSAGES.profile_in_use);
    expect(e.details?.sessionId).toBeUndefined();
    releaseOpen();
    navigator.openGate = null;
    const { session } = await first;
    await service.close(session.sessionId, "t");
  });

  test("deleteProfile names the owning sessionId for the same caller and stays opaque for another hub session", async () => {
    const { service } = await setupService();
    const held = await service.open("ex1", "hub1", { profile: "work" });
    // Same (exclaveId, hubSessionId) caller: recovery message + details.
    const own = catchSync(() => service.deleteProfile("ex1", "hub1", "work"));
    expect(own.code).toBe("profile_in_use");
    expect(own.message).toBe(browserProfileInUseOwnedMessage(held.session.sessionId));
    expect(own.details?.sessionId).toBe(held.session.sessionId);
    // A different hub session: opaque text, no sessionId in message/details.
    const foreign = catchSync(() => service.deleteProfile("ex1", "hub2", "work"));
    expect(foreign.code).toBe("profile_in_use");
    expect(foreign.message).toBe(BROWSER_ERROR_MESSAGES.profile_in_use);
    expect(foreign.message).not.toContain(held.session.sessionId);
    expect(foreign.details?.sessionId).toBeUndefined();
    await service.close(held.session.sessionId, "t");
  });
});

// ---------------------------------------------------------------------------
// Round-4 findings 3/4/5/8 — service-level regression tests
// ---------------------------------------------------------------------------

describe("BrowserService profile revocation race (round-4 finding 3)", () => {
  test("a cascade during an in-flight save close reports no profileSaved and deletes the row", async () => {
    const { service, navigator, db } = await setupService();
    // Simulate the navigator committing the profile on close.
    navigator.closeProfileSaved = true;
    const { session } = await service.open("ex1", "hub1", { profile: "work" });
    service.recordFillSecret(session, "site-login", ["password"]);
    const profileId = session.profileId as string;
    // Hold the navigator close answer: the close is in flight (the session
    // is already out of the registry) when the cascade lands.
    let release!: () => void;
    navigator.closeGate = new Promise<void>((r) => {
      release = r;
    });
    const closing = service.close(session.sessionId, "closed by agent", { saveProfile: true });
    await waitFor(() => navigator.closeCalls.length > 0);
    // The secret cascade: the mid-close session is no longer in the sessions
    // map, so it is NOT force-closed here — the synchronous revocation
    // tombstone must cover its close continuation.
    await service.terminateForPolicyChange({ secretKey: "site-login" }, "secret deleted");
    expect(profileRows(db).map((r) => r.id)).not.toContain(profileId);
    release();
    navigator.closeGate = null;
    const result = await closing;
    // The navigator answered profileSaved:true (it committed), but the Hub
    // must not report a save for a revoked profile.
    expect(result).not.toBe(false);
    if (result !== false) expect(result.profileSaved).toBe(false);
    await waitFor(() => navigator.deletedProfiles.includes(profileId));
    expect(navigator.deletedProfiles).toContain(profileId);
    // The deleted row was not re-touched by the close continuation.
    expect(profileRows(db).map((r) => r.id)).not.toContain(profileId);
  });

  test("a normal save close still reports profileSaved:true when nothing was revoked", async () => {
    const { service, navigator } = await setupService();
    navigator.closeProfileSaved = true;
    const { session } = await service.open("ex1", "hub1", { profile: "work" });
    const result = await service.close(session.sessionId, "closed by agent", {
      saveProfile: true,
    });
    expect(result).not.toBe(false);
    if (result !== false) expect(result.profileSaved).toBe(true);
  });
});

describe("BrowserService markTerminated profile lock (round-4 finding 4)", () => {
  test("markTerminated releases the profile lock so the saved profile reopens immediately", async () => {
    const { service } = await setupService();
    const first = await service.open("ex1", "hub1", { profile: "work" });
    expect(service.listProfiles("ex1")[0]?.inUse).toBe(true);
    expect(service.markTerminated(first.session.sessionId, "navigator unhealthy")).toBe(true);
    // Idempotent.
    expect(service.markTerminated(first.session.sessionId, "navigator unhealthy")).toBe(false);
    // The lock is released: the profile no longer shows in use.
    expect(service.listProfiles("ex1")[0]?.inUse).toBe(false);
    // The saved profile reopens immediately (same row, same profile id).
    const second = await service.open("ex1", "hub1", { profile: "work" });
    expect(second.session.profileId).toBe(first.session.profileId);
    await service.close(second.session.sessionId, "t");
  });

  test("a stale close of a dead session does not release the new owner's profile lock", async () => {
    const { service } = await setupService();
    const first = await service.open("ex1", "hub1", { profile: "work" });
    service.markTerminated(first.session.sessionId, "navigator unhealthy");
    const second = await service.open("ex1", "hub2", { profile: "work" });
    expect(second.session.profileId).toBe(first.session.profileId);
    // The dead session's later explicit close must not release the NEW
    // session's lock on the same profile.
    await service.close(first.session.sessionId, "late close of dead session");
    await expect(service.open("ex1", "hub1", { profile: "work" })).rejects.toMatchObject({
      code: "profile_in_use",
    });
    // After the real owner closes, the profile opens again.
    await service.close(second.session.sessionId, "t");
    const third = await service.open("ex1", "hub1", { profile: "work" });
    expect(third.session.profileId).toBe(first.session.profileId);
    await service.close(third.session.sessionId, "t");
  });
});

describe("BrowserService duplicate profile open vs session cap (round-4 finding 5)", () => {
  test("a duplicate open of an in-use profile answers profile_in_use even at the cap", async () => {
    const { service } = await setupService({ browserMaxSessionsPerExclave: 1 });
    const first = await service.open("ex1", "hub1", { profile: "work" });
    // Duplicate open of the SAME profile: profile_in_use, not rate_limited.
    await expect(service.open("ex1", "hub1", { profile: "work" })).rejects.toMatchObject({
      code: "profile_in_use",
    });
    // A different profile under the reached cap still answers rate_limited.
    await expect(service.open("ex1", "hub1", { profile: "other" })).rejects.toMatchObject({
      code: "rate_limited",
    });
    // After close, the profile reopens.
    await service.close(first.session.sessionId, "t");
    const again = await service.open("ex1", "hub1", { profile: "work" });
    expect(again.session.profileId).toBe(first.session.profileId);
    await service.close(again.session.sessionId, "t");
  });
});

describe("BrowserService profile idle TTL on open (round-4 finding 8)", () => {
  test("a failed open of an existing profile leaves its TTL unchanged; a successful open refreshes it", async () => {
    const { service, navigator, db } = await setupService({ browserProfileTtlMs: 60_000 });
    const first = await service.open("ex1", "hub1", { profile: "work" });
    const profileId = first.session.profileId as string;
    await service.close(first.session.sessionId, "t");
    // Age the row: old last_used_at, expires_at still in the future (so the
    // row is reused, not treated as expired and replaced).
    const now = Date.now();
    const agedLastUsed = now - 100_000;
    const agedExpiry = now + 30_000;
    db.query("UPDATE browser_profiles SET last_used_at = ?, expires_at = ? WHERE id = ?").run(
      agedLastUsed,
      agedExpiry,
      profileId,
    );
    const readRow = () =>
      db
        .query("SELECT last_used_at, expires_at FROM browser_profiles WHERE id = ?")
        .get(profileId) as { last_used_at: number; expires_at: number };
    // A failed open (navigator refuses the restore) must leave the row
    // untouched — no TTL refresh before the open attempt.
    navigator.failOpenCode = "profile_unrestorable";
    await expect(service.open("ex1", "hub1", { profile: "work" })).rejects.toMatchObject({
      code: "profile_unrestorable",
    });
    expect(readRow().last_used_at).toBe(agedLastUsed);
    expect(readRow().expires_at).toBe(agedExpiry);
    // A successful open refreshes the idle TTL.
    navigator.failOpenCode = null;
    const second = await service.open("ex1", "hub1", { profile: "work" });
    expect(second.session.profileId).toBe(profileId);
    expect(readRow().expires_at).toBeGreaterThan(agedExpiry);
    expect(readRow().last_used_at).toBeGreaterThan(agedLastUsed);
    await service.close(second.session.sessionId, "t");
  });
});

// ---------------------------------------------------------------------------
// Full-stack route-ordering tests (real Hub REST routes + real browser service)
// ---------------------------------------------------------------------------

describe("source force-delete route cascade (Phase 1, review fix 8)", () => {
  test("DELETE /api/sources/:id?force=1 revokes profiles bound to the source's secrets", async () => {
    // Review fix 8: the route used to call onBrowserPolicyChanged AFTER
    // deleteSource had already removed the secret_bindings rows, so the
    // cascade's source→keys lookup returned [] and no profile was revoked.
    // The route now snapshots the bound secret keys BEFORE the delete and
    // passes them in the scope. This test drives the REAL route end to end.
    const stack = await setupBrowserStack();
    const db = stack.ctx.instance.db;
    const now = new Date().toISOString();

    // A real source through the real REST route (vaultwarden creates
    // offline; no probe happens at create time).
    const created = await stack.ctx.api("/api/sources", {
      method: "POST",
      body: JSON.stringify({
        kind: "vaultwarden",
        baseUrl: "https://vault.example.com",
        name: "cascade-vault",
        config: { email: "ops@example.com", masterPassword: "test-master-password" },
      }),
    });
    expect(created.status).toBe(201);
    const source = (await created.json()) as { id: string };

    // A secret bound to that source (direct SQL — the bind flow itself is
    // covered by the sources/external feature tests).
    db.query(
      "INSERT INTO secrets (id, key, type, created_at, updated_at) VALUES (?, ?, 'text', ?, ?)",
    ).run("sec-cascade", "vault-login", now, now);
    db.query(
      "INSERT INTO secret_bindings (secret_id, source_id, external_ref, item_type, created_at, updated_at) VALUES (?, ?, ?, 'login', ?, ?)",
    ).run("sec-cascade", source.id, "item/1", now, now);

    // A profile session that filled from that secret key.
    const open = await callOp(stack.conn, "browser.open", { profile: "work" });
    expect(open.type).toBe(MESSAGE_TYPE.RESULT);
    const profileRow = db
      .query("SELECT id FROM browser_profiles WHERE name = 'work' AND exclave_id = ?")
      .get(stack.creds.exclaveId) as { id: string } | null;
    expect(profileRow).not.toBeNull();
    const profileId = (profileRow as { id: string }).id;
    db.query("INSERT INTO browser_profile_secrets (profile_id, secret_key) VALUES (?, ?)").run(
      profileId,
      "vault-login",
    );

    // The force delete: bindings are removed inside deleteSource, BEFORE the
    // policy-change hook runs — exactly the ordering that used to break the
    // cascade.
    const deleted = await stack.ctx.api(`/api/sources/${source.id}?force=1`, {
      method: "DELETE",
    });
    expect(deleted.status).toBe(200);
    // Sanity: the bindings really are gone at cascade time.
    const bindingsLeft = db
      .query("SELECT COUNT(*) AS n FROM secret_bindings WHERE source_id = ?")
      .get(source.id) as { n: number };
    expect(bindingsLeft.n).toBe(0);

    // The profile was revoked through the pre-delete key snapshot: row gone,
    // navigator bytes deleted (best-effort, so poll), session force-closed.
    expect(
      db.query("SELECT COUNT(*) AS n FROM browser_profiles WHERE id = ?").get(profileId) as {
        n: number;
      },
    ).toEqual({ n: 0 });
    await waitFor(() => stack.navigator.deletedProfiles.includes(profileId));
    expect(stack.navigator.deletedProfiles).toContain(profileId);
    expect(stack.navigator.closeCalls.length).toBeGreaterThanOrEqual(1);
    const closeBody = stack.navigator.closeBodies.at(-1) as Record<string, unknown>;
    expect(closeBody.saveProfile).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Round-5 findings 2+7: fill-vs-cascade race and secret-link failure
// ---------------------------------------------------------------------------

describe("BrowserService fill-secret fail-closed (round-5 findings 2+7)", () => {
  test("recordFillSecret refuses when the session was terminated during the fill await (finding 2)", async () => {
    const { service, db } = await setupService();
    const { session } = await service.open("ex1", "hub1", { profile: "work" });
    // Simulate a cascade that terminated the session during the navigator
    // fill await: mark the session terminated (removes it from active).
    service.markTerminated(session.sessionId, "cascade during fill");
    // A late recordFillSecret must NOT insert a link or report success.
    const result = service.recordFillSecret(session, "site-login", ["password"]);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.code).toBe("session_terminated");
    expect(secretLinks(db).length).toBe(0);
  });

  test("recordFillSecret refuses when the profile was revoked during the fill await (finding 2)", async () => {
    const { service, db } = await setupService();
    const { session } = await service.open("ex1", "hub1", { profile: "work" });
    const profileId = session.profileId as string;
    // Simulate a cascade that revoked the profile during the fill await.
    await service.terminateForPolicyChange({ revokeAllProfiles: true }, "cascade during fill");
    // The session was force-closed by the cascade; a late recordFillSecret
    // must not insert a link for the revoked key.
    const result = service.recordFillSecret(session, "site-login", ["password"]);
    expect(result.ok).toBe(false);
    expect(secretLinks(db).length).toBe(0);
    expect(profileRows(db).length).toBe(0);
  });

  test("recordFillSecret succeeds for an active session with a live profile (normal path)", async () => {
    const { service, db } = await setupService();
    const { session } = await service.open("ex1", "hub1", { profile: "work" });
    const result = service.recordFillSecret(session, "site-login", ["username", "password"]);
    expect(result.ok).toBe(true);
    expect(secretLinks(db).length).toBe(1);
    expect(secretLinks(db)[0]?.secret_key).toBe("site-login");
    await service.close(session.sessionId, "t");
  });

  test("recordFillSecret on link-insert failure revokes the profile and reports failure (finding 7)", async () => {
    const { service, navigator, db } = await setupService();
    const { session } = await service.open("ex1", "hub1", { profile: "work" });
    const profileId = session.profileId as string;
    // Fault injection: drop the browser_profile_secrets table so the link
    // insert fails.
    db.run("DROP TABLE browser_profile_secrets");
    const result = service.recordFillSecret(session, "site-login", ["password"]);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.code).toBe("profile_io");
    // The profile was revoked: row gone, navigator bytes deleted best-effort.
    expect(profileRows(db).length).toBe(0);
    await waitFor(() => navigator.deletedProfiles.includes(profileId));
    expect(navigator.deletedProfiles).toContain(profileId);
  });
});

// ---------------------------------------------------------------------------
// Round-5 finding 4: explicit delete during an in-flight open
// ---------------------------------------------------------------------------

describe("BrowserService delete-during-open (round-5 finding 4)", () => {
  test("delete during an in-flight open on a dormant existing profile cancels the open (finding 4)", async () => {
    const { service, navigator, db } = await setupService();
    // First create and close a profile so it exists as a dormant row.
    const first = await service.open("ex1", "hub1", { profile: "work" });
    await service.close(first.session.sessionId, "t");
    const profileId = first.session.profileId as string;
    expect(profileRows(db).length).toBe(1);

    // Hold the navigator open in flight.
    let releaseOpen: () => void = () => {};
    navigator.openGate = new Promise<void>((resolve) => {
      releaseOpen = resolve;
    });

    // Start an open that will block on the navigator gate.
    const openPromise = service.open("ex1", "hub1", { profile: "work" });
    // Give the open a tick to reach the navigator await and take the lock.
    await new Promise((r) => setTimeout(r, 50));

    // Delete the profile while the open is in flight — should cancel, not
    // throw profile_in_use.
    service.deleteProfile("ex1", "hub1", "work");
    expect(profileRows(db).length).toBe(0);

    // Release the navigator gate — the open should fail with session_terminated.
    releaseOpen();
    await expect(openPromise).rejects.toMatchObject({ code: "session_terminated" });

    // No orphan session, no resurrected row.
    expect(service.listSessions().length).toBe(0);
    expect(profileRows(db).length).toBe(0);
    await waitFor(() => navigator.deletedProfiles.includes(profileId));
  });

  test("delete during an in-flight open on a brand-new profile cancels the open and removes the row (finding 4)", async () => {
    const { service, navigator, db } = await setupService();
    // Hold the navigator open in flight.
    let releaseOpen: () => void = () => {};
    navigator.openGate = new Promise<void>((resolve) => {
      releaseOpen = resolve;
    });

    const openPromise = service.open("ex1", "hub1", { profile: "brandnew" });
    // Give the open a tick to reach the navigator await and take the lock.
    await new Promise((r) => setTimeout(r, 50));
    // The row was created by the open.
    expect(profileRows(db).length).toBe(1);

    // Delete while the open is in flight — cancels, not profile_in_use.
    service.deleteProfile("ex1", "hub1", "brandnew");
    expect(profileRows(db).length).toBe(0);

    // Release the navigator gate — the open fails with session_terminated.
    releaseOpen();
    await expect(openPromise).rejects.toMatchObject({ code: "session_terminated" });
    expect(service.listSessions().length).toBe(0);
    expect(profileRows(db).length).toBe(0);
  });

  test("delete while an active registered session holds the profile still answers profile_in_use (finding 4)", async () => {
    const { service } = await setupService();
    const { session } = await service.open("ex1", "hub1", { profile: "work" });
    // The session is registered and active — delete must fail.
    expect(() => service.deleteProfile("ex1", "hub1", "work")).toThrow(BrowserServiceError);
    try {
      service.deleteProfile("ex1", "hub1", "work");
    } catch (err) {
      expect((err as BrowserServiceError).code).toBe("profile_in_use");
    }
    await service.close(session.sessionId, "t");
  });

  test("after a cancelled open, subsequent opens and deletes work normally (finding 4)", async () => {
    const { service, navigator, db } = await setupService();
    // Hold the navigator open in flight, then cancel via delete.
    let releaseOpen: () => void = () => {};
    navigator.openGate = new Promise<void>((resolve) => {
      releaseOpen = resolve;
    });
    const openPromise = service.open("ex1", "hub1", { profile: "work" });
    await new Promise((r) => setTimeout(r, 50));
    service.deleteProfile("ex1", "hub1", "work");
    releaseOpen();
    await expect(openPromise).rejects.toMatchObject({ code: "session_terminated" });
    // Clear the gate so subsequent opens proceed normally.
    navigator.openGate = null;

    // A fresh open of the same name works (new row, new id).
    const reopen = await service.open("ex1", "hub1", { profile: "work" });
    expect(reopen.session.profileId).toMatch(/^bp_/);
    expect(profileRows(db).length).toBe(1);
    await service.close(reopen.session.sessionId, "t");

    // And delete works on the dormant profile.
    service.deleteProfile("ex1", "hub1", "work");
    expect(profileRows(db).length).toBe(0);
  });
});
