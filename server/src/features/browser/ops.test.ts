/**
 * Hub browser ops tests for the 0.9.2 compact snapshot mode: the
 * `browser.snapshot` / `browser.navigate` / `browser.act` param validation
 * (the shared @muzzle/protocol/browser-dto contracts) and the forwarding of
 * `mode` / `maxDepth` / `snapshotMode` to the navigator client, against a
 * stubbed BrowserService (the navigator itself is covered by the navigator
 * unit tests and the compose e2e suite).
 */

import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import type { ServerConfig } from "../../core/config";
import type { OpsPeer } from "../../core/ops";
import { createBrowserOpsHandler } from "./ops";
import type { BrowserService } from "./service";

const EXCLAVE_ID = "ex_ops-browser-1";
const SESSION_ID = "bs_ops-browser-1";

interface FakePeer extends OpsPeer {
  frames: Array<Record<string, unknown>>;
}

function makePeer(): FakePeer {
  const frames: Array<Record<string, unknown>> = [];
  return {
    frames,
    identity: { exclaveId: EXCLAVE_ID },
    sessionId: "hub-sess-1",
    send(payload) {
      frames.push(payload as Record<string, unknown>);
      return true;
    },
  };
}

interface NavigatorCall {
  method: string;
  args: unknown[];
}

function makeService(calls: NavigatorCall[]): BrowserService {
  const session = {
    sessionId: SESSION_ID,
    grantExpiresAt: Date.now() + 60_000,
    status: "active",
  };
  const navigator = {
    snapshot: async (...args: unknown[]) => {
      calls.push({ method: "snapshot", args });
      return {
        ok: true,
        snapshot: '- button "Save" [ref=e5]',
        challenge: { detected: false, kind: null },
      };
    },
    navigate: async (...args: unknown[]) => {
      calls.push({ method: "navigate", args });
      return {
        ok: true,
        url: "https://example.com/",
        title: "Fake",
        challenge: { detected: false, kind: null },
      };
    },
    act: async (...args: unknown[]) => {
      calls.push({ method: "act", args });
      return { ok: true, url: "https://example.com/", title: "Fake", urlChanged: false };
    },
  };
  return {
    ready: () => ({ ok: true }),
    getForCaller: (sessionId: string, exclaveId: string) =>
      sessionId === SESSION_ID && exclaveId === EXCLAVE_ID ? session : null,
    touch: () => {},
    recordNavigation: () => {},
    markTerminated: () => {},
    navigator,
  } as unknown as BrowserService;
}

function makeHandler(calls: NavigatorCall[]) {
  const service = makeService(calls);
  return createBrowserOpsHandler(
    null as unknown as Database,
    null as unknown as ServerConfig,
    service,
  );
}

async function call(
  handler: ReturnType<typeof makeHandler>,
  peer: FakePeer,
  method: string,
  params: Record<string, unknown>,
): Promise<void> {
  await handler.handle(peer, { opId: 1, method, params });
}

function lastFrame(peer: FakePeer): Record<string, unknown> {
  const frame = peer.frames[peer.frames.length - 1];
  if (frame === undefined) throw new Error("no frame sent");
  return frame;
}

describe("browser.snapshot op params (0.9.2)", () => {
  test("forwards mode and maxDepth to the navigator", async () => {
    const calls: NavigatorCall[] = [];
    const handler = makeHandler(calls);
    const peer = makePeer();
    await call(handler, peer, "browser.snapshot", {
      sessionId: SESSION_ID,
      mode: "interactive",
      maxDepth: 4,
    });
    const frame = lastFrame(peer);
    expect(frame.type).toBe("ok");
    expect(calls).toEqual([
      { method: "snapshot", args: [SESSION_ID, { mode: "interactive", maxDepth: 4 }] },
    ]);
    expect((frame.result as Record<string, unknown>).snapshot).toBe('- button "Save" [ref=e5]');
  });

  test("keeps the backward-compatible {} shape (no options forwarded)", async () => {
    const calls: NavigatorCall[] = [];
    const handler = makeHandler(calls);
    const peer = makePeer();
    await call(handler, peer, "browser.snapshot", { sessionId: SESSION_ID });
    expect(lastFrame(peer).type).toBe("ok");
    expect(calls).toEqual([{ method: "snapshot", args: [SESSION_ID, {}] }]);
  });

  test("rejects an invalid mode / maxDepth / unknown key with bad_request (navigator not called)", async () => {
    const calls: NavigatorCall[] = [];
    const handler = makeHandler(calls);
    for (const params of [
      { sessionId: SESSION_ID, mode: "minimal" },
      { sessionId: SESSION_ID, maxDepth: 0 },
      { sessionId: SESSION_ID, maxDepth: 33 },
      { sessionId: SESSION_ID, selector: ".foo" },
    ]) {
      const peer = makePeer();
      await call(handler, peer, "browser.snapshot", params);
      const frame = lastFrame(peer);
      expect(frame.type).toBe("err");
      expect(frame.code).toBe("bad_request");
    }
    expect(calls).toEqual([]);
  });
});

describe("browser.navigate snapshotMode (0.9.2)", () => {
  test("forwards snapshotMode together with includeSnapshot", async () => {
    const calls: NavigatorCall[] = [];
    const handler = makeHandler(calls);
    const peer = makePeer();
    await call(handler, peer, "browser.navigate", {
      sessionId: SESSION_ID,
      url: "https://example.com/",
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    expect(lastFrame(peer).type).toBe("ok");
    expect(calls).toEqual([
      {
        method: "navigate",
        args: [
          SESSION_ID,
          "https://example.com/",
          { includeSnapshot: true, snapshotMode: "compact" },
        ],
      },
    ]);
  });

  test("0.9.7: normalizes snapshotMode without includeSnapshot to includeSnapshot: true", async () => {
    const calls: NavigatorCall[] = [];
    const handler = makeHandler(calls);
    const peer = makePeer();
    await call(handler, peer, "browser.navigate", {
      sessionId: SESSION_ID,
      url: "https://example.com/",
      snapshotMode: "interactive",
    });
    expect(lastFrame(peer).type).toBe("ok");
    expect(calls).toEqual([
      {
        method: "navigate",
        args: [
          SESSION_ID,
          "https://example.com/",
          { includeSnapshot: true, snapshotMode: "interactive" },
        ],
      },
    ]);
  });

  test("rejects snapshotMode with an explicit includeSnapshot: false with bad_request", async () => {
    const calls: NavigatorCall[] = [];
    const handler = makeHandler(calls);
    const peer = makePeer();
    await call(handler, peer, "browser.navigate", {
      sessionId: SESSION_ID,
      url: "https://example.com/",
      includeSnapshot: false,
      snapshotMode: "interactive",
    });
    const frame = lastFrame(peer);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("bad_request");
    expect(calls).toEqual([]);
  });
});

describe("browser.act snapshotMode (0.9.2)", () => {
  test("forwards snapshotMode together with includeSnapshot", async () => {
    const calls: NavigatorCall[] = [];
    const handler = makeHandler(calls);
    const peer = makePeer();
    await call(handler, peer, "browser.act", {
      sessionId: SESSION_ID,
      action: "click",
      ref: "e5",
      includeSnapshot: true,
      snapshotMode: "interactive",
    });
    expect(lastFrame(peer).type).toBe("ok");
    expect(calls).toEqual([
      {
        method: "act",
        args: [
          SESSION_ID,
          { action: "click", ref: "e5", includeSnapshot: true, snapshotMode: "interactive" },
        ],
      },
    ]);
  });

  test("0.9.7: normalizes snapshotMode without includeSnapshot to includeSnapshot: true", async () => {
    const calls: NavigatorCall[] = [];
    const handler = makeHandler(calls);
    const peer = makePeer();
    await call(handler, peer, "browser.act", {
      sessionId: SESSION_ID,
      action: "click",
      ref: "e5",
      snapshotMode: "compact",
    });
    expect(lastFrame(peer).type).toBe("ok");
    expect(calls).toEqual([
      {
        method: "act",
        args: [
          SESSION_ID,
          { action: "click", ref: "e5", includeSnapshot: true, snapshotMode: "compact" },
        ],
      },
    ]);
  });

  test("rejects snapshotMode with an explicit includeSnapshot: false with bad_request (navigator not called)", async () => {
    const calls: NavigatorCall[] = [];
    const handler = makeHandler(calls);
    const peer = makePeer();
    await call(handler, peer, "browser.act", {
      sessionId: SESSION_ID,
      action: "click",
      ref: "e5",
      includeSnapshot: false,
      snapshotMode: "compact",
    });
    const frame = lastFrame(peer);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("bad_request");
    expect(calls).toEqual([]);
  });
});

// --- 0.9.18 egress identity on browser.open -----------------------------------

describe("browser.open egress identity params (0.9.18)", () => {
  interface OpenCall {
    exclaveId: string;
    hubSessionId: string;
    opts: Record<string, unknown>;
  }

  function makeOpenHandler(openCalls: OpenCall[]) {
    const service = {
      ready: () => ({ ok: true }),
      open: async (exclaveId: string, hubSessionId: string, opts: Record<string, unknown>) => {
        openCalls.push({ exclaveId, hubSessionId, opts });
        return {
          session: { sessionId: SESSION_ID },
          grant: { sessionId: SESSION_ID, token: "t".repeat(64) },
          profileStatus: undefined,
        };
      },
    } as unknown as BrowserService;
    return createBrowserOpsHandler(
      null as unknown as Database,
      null as unknown as ServerConfig,
      service,
    );
  }

  test("forwards valid egressLocale/egressTimezone into the service.open opts", async () => {
    const openCalls: OpenCall[] = [];
    const handler = makeOpenHandler(openCalls);
    const peer = makePeer();
    await call(handler, peer, "browser.open", {
      egressLocale: "pl-PL",
      egressTimezone: "Europe/Warsaw",
    });
    const frame = lastFrame(peer);
    expect(frame.type).toBe("ok");
    expect(openCalls).toHaveLength(1);
    expect(openCalls[0]?.opts.egressLocale).toBe("pl-PL");
    expect(openCalls[0]?.opts.egressTimezone).toBe("Europe/Warsaw");
  });

  test("keeps the backward-compatible shape when the fields are absent", async () => {
    const openCalls: OpenCall[] = [];
    const handler = makeOpenHandler(openCalls);
    const peer = makePeer();
    await call(handler, peer, "browser.open", {});
    expect(lastFrame(peer).type).toBe("ok");
    expect(openCalls).toHaveLength(1);
    expect(openCalls[0]?.opts.egressLocale).toBeUndefined();
    expect(openCalls[0]?.opts.egressTimezone).toBeUndefined();
  });

  test("rejects malformed egressLocale/egressTimezone with bad_request (service.open never called)", async () => {
    const openCalls: OpenCall[] = [];
    const handler = makeOpenHandler(openCalls);
    for (const params of [
      { egressLocale: "" },
      { egressLocale: "EN-US" },
      { egressLocale: "en_US" },
      { egressLocale: "../etc" },
      { egressLocale: "x".repeat(36) },
      { egressLocale: 42 },
      { egressTimezone: "Mars/Olympus" },
      { egressTimezone: "Invalid/Zone" },
      { egressTimezone: "../etc" },
      { egressTimezone: "" },
      { egressTimezone: "x".repeat(65) },
      { egressTimezone: 42 },
    ]) {
      const peer = makePeer();
      await call(handler, peer, "browser.open", params);
      const frame = lastFrame(peer);
      expect(frame.type).toBe("err");
      expect(frame.code).toBe("bad_request");
    }
    expect(openCalls).toEqual([]);
  });
});
