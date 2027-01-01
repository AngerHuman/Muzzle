/**
 * Hub admin-channel failure algebra, driven directly against the domain with
 * fake channels: the real-socket tests cannot make a server-side send fail,
 * and a failed send is exactly where the zombie-feed bug lived (channel
 * forgotten while the socket kept pinging).
 */

import type { Database } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import type { ServerConfig } from "../src/core/config";
import { ADMIN_RESYNC_MIN_INTERVAL_MS } from "../src/features/hub/admin-requests";
import type { ExclaveConnection } from "../src/features/hub/ports";
import type { Hub } from "../src/features/hub/service";
import { createHubCore, FakeAdminChannel, type HubCore } from "./hub-test-support";

/**
 * The suite drives the domain with a minimal hand-rolled config (no
 * loadConfig); the shared core builds the in-memory db and the Hub around it.
 */
const HUB_CONFIG = {
  heartbeatIntervalMs: 30_000,
  sessionTimeoutMs: 90_000,
  sessionStaleMs: 60_000,
} as unknown as ServerConfig;

let activeCore: HubCore | undefined;

afterEach(() => {
  // The per-test finally blocks still shut their hub down; the shared core's
  // idempotent cleanup additionally closes the db those blocks never closed.
  activeCore?.cleanup();
  activeCore = undefined;
});

function makeHubWithDb(): { hub: Hub; db: Database } {
  const core = createHubCore({ config: HUB_CONFIG, auth: false });
  activeCore = core;
  const hub = core.hub;
  if (hub === undefined) throw new Error("makeHubWithDb requires the core's Hub");
  return { hub, db: core.db };
}

function makeHub(): Hub {
  return makeHubWithDb().hub;
}

describe("hub admin channel failures", () => {
  test("a failed send closes the channel instead of forgetting it open", () => {
    const hub = makeHub();
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);
      expect(channel.types()).toEqual(["snapshot"]);

      channel.sendOk = false;
      hub.broadcast({ type: "exclave.deleted", exclaveId: "ex_1" });

      // Honest death: closed with a code, not silently dropped from the map
      // while the socket keeps answering keepalives.
      expect(channel.closed).toEqual({ code: 1001, reason: "send_failed" });
    } finally {
      hub.shutdown();
    }
  });

  test("an oversized broadcast event is dropped with a log, not sent — no size-induced eviction (F63)", () => {
    const hub = makeHub();
    const original = console.warn;
    const lines: string[] = [];
    console.warn = (...args: unknown[]) => {
      lines.push(args.map(String).join(" "));
    };
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);
      channel.frames = [];

      // A payload beyond the admin frame cap: `send` would answer false on a
      // real socket and evict the channel; the guard drops it first.
      // The minimal operation.updated nudge is small and goes through...
      hub.broadcast({
        type: "operation.updated",
        operation: {
          operationId: "op_1",
          exclaveId: "ex_1",
          kind: "sudo.exec",
          status: "ready",
          requiresApproval: true,
          summary: "sudo ls",
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
          expiresAt: null,
        },
      });
      // ...but a payload beyond the admin frame cap is dropped, not sent.
      hub.broadcast({ type: "exclave.deleted", exclaveId: "x".repeat(70_000) } as never);

      expect(channel.types()).toEqual(["operation.updated"]);
      expect(channel.closed).toBeNull();
      expect(lines.some((line) => line.startsWith("[admin] dropping oversized"))).toBe(true);

      // A small event still goes through on the same channel afterwards.
      hub.broadcast({ type: "exclave.deleted", exclaveId: "ex_1" });
      expect(channel.types()).toEqual(["operation.updated", "exclave.deleted"]);
    } finally {
      console.warn = original;
      hub.shutdown();
    }
  });

  test("requests after an eviction get silence — the channel is never resurrected (T20)", () => {
    const hub = makeHub();
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);
      channel.sendOk = false;
      hub.broadcast({ type: "exclave.deleted", exclaveId: "ex_1" });
      expect(channel.closed).not.toBeNull();

      // The bus closed the socket honestly; a late request must not
      // re-subscribe the evicted channel with a snapshot nobody consumed.
      channel.frames = [];
      channel.sendOk = true;
      hub.request(channel, { type: "logs.watch", exclaveId: "ex_1", reqId: "w1" });
      hub.request(channel, { type: "resync", reqId: "r1" });

      expect(channel.frames).toEqual([]);
      expect(channel.closed).toEqual({ code: 1001, reason: "send_failed" });
    } finally {
      hub.shutdown();
    }
  });

  test("unknown frames and resync on an evicted channel do not re-arm it (T20)", () => {
    const hub = makeHub();
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);
      channel.sendOk = false;
      hub.broadcast({ type: "exclave.deleted", exclaveId: "ex_1" });

      channel.frames = [];
      channel.sendOk = true;
      hub.request(channel, { type: "bogus" });
      expect(channel.frames).toEqual([]); // no snapshot for unrecognized junk

      hub.request(channel, { type: "resync" });
      // T20: no resurrection — an evicted channel gets silence, not a
      // snapshot; the honest close stands.
      expect(channel.frames).toEqual([]);
    } finally {
      hub.shutdown();
    }
  });

  test("a dropped request response closes the channel honestly", () => {
    const hub = makeHub();
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);

      // The answer to `resync` cannot leave: that is a broken feed, not a
      // consumer problem — close, don't strand the Refresh spinner.
      channel.sendOk = false;
      hub.request(channel, { type: "resync" });
      expect(channel.closed).toEqual({ code: 1001, reason: "send_failed" });

      // Surviving client asks again after the close lands: silence — the
      // evicted channel is never resurrected (T20).
      channel.frames = [];
      channel.sendOk = true;
      hub.request(channel, { type: "resync" });
      expect(channel.frames).toEqual([]);
    } finally {
      hub.shutdown();
    }
  });

  test("logs.watch changes the tail filter without answering", () => {
    const hub = makeHub();
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);
      channel.frames = [];

      hub.request(channel, { type: "logs.watch", exclaveId: "ex_1", status: "err" });
      // Fire-and-forget: the tail is state, not a question.
      expect(channel.frames).toEqual([]);

      hub.request(channel, { type: "logs.watch", exclaveId: null, status: null });
      hub.request(channel, { type: "logs.unwatch" });
      expect(channel.frames).toEqual([]);
    } finally {
      hub.shutdown();
    }
  });

  test("resync echoes the caller's reqId on the snapshot", () => {
    const hub = makeHub();
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);
      channel.frames = [];

      hub.request(channel, { type: "resync", reqId: "tab-7" });
      expect(channel.frames).toEqual([
        expect.objectContaining({ type: "snapshot", reqId: "tab-7" }),
      ]);
    } finally {
      hub.shutdown();
    }
  });

  test("a resync inside the floor is refused with reqId, not silently dropped", () => {
    const hub = makeHub();
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);
      hub.request(channel, { type: "resync" });
      channel.frames = [];

      hub.request(channel, { type: "resync", reqId: 3 });
      expect(channel.frames).toEqual([
        expect.objectContaining({
          type: "admin.error",
          for: "resync",
          code: "rate_limited",
          reqId: 3,
        }),
      ]);
      expect(ADMIN_RESYNC_MIN_INTERVAL_MS).toBeGreaterThan(0);
    } finally {
      hub.shutdown();
    }
  });

  test("a bad logs.watch filter answers bad_request and keeps the old tail", () => {
    const hub = makeHub();
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);
      hub.request(channel, { type: "logs.watch", status: "err", reqId: 11 });
      channel.frames = [];

      hub.request(channel, { type: "logs.watch", status: "pending", reqId: 12 });
      expect(channel.frames).toEqual([
        expect.objectContaining({
          type: "admin.error",
          for: "logs.watch",
          code: "bad_request",
          reqId: 12,
        }),
      ]);
    } finally {
      hub.shutdown();
    }
  });

  test("a resync on an evicted channel gets silence, not a resurrected snapshot (T20)", () => {
    const hub = makeHub();
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);
      channel.sendOk = false;
      hub.broadcast({ type: "exclave.deleted", exclaveId: "ex_1" });
      expect(channel.closed).not.toBeNull();

      channel.frames = [];
      channel.sendOk = true;
      hub.request(channel, { type: "resync", reqId: 21 });
      // No resurrection: the reqId is not answered on a channel the bus
      // already closed honestly.
      expect(channel.frames).toEqual([]);
    } finally {
      hub.shutdown();
    }
  });

  test("delete eviction frees the slot so a fast reconnect admits clean", () => {
    const { hub, db } = makeHubWithDb();
    db.query(
      `INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, created_at)
       VALUES ('ex_1', 'laptop', 'hash', 'ex_1', 'http://127.0.0.1:8081', 'bun-linux-x64', '2026-11-20T10:00:00.000Z')`,
    ).run();
    try {
      const admin = new FakeAdminChannel();
      hub.subscribe(admin);

      const first = fakeExclaveConnection("ex_1");
      expect(hub.admit(first).type).toBe("accept");
      hub.heartbeat(first); // leaves a lastTouch entry to clean up

      // Hard delete evicts; the row still exists for a moment. A binary
      // reconnecting inside that window must not pay a conflict against a
      // connection that is already gone.
      hub.evictExclave("ex_1");
      expect(first.closeReason).toBe("revoked");

      const second = fakeExclaveConnection("ex_1");
      expect(hub.admit(second).type).toBe("accept");
      expect(admin.frames.some((frame) => frame.type === "session.conflict")).toBe(false);

      // The old socket's late `closed()` must not evict the new holder.
      hub.closed(first, "revoked");
      const third = fakeExclaveConnection("ex_1");
      expect(hub.admit(third).type).toBe("conflict");

      // No bookkeeping left behind by the eviction: the late `closed()`
      // never reaches `lastTouch` cleanup for a connection already gone.
      // The throttle map lives in the presence module now.
      const touch = (hub as unknown as { presence: { lastTouch: Map<unknown, number> } }).presence
        .lastTouch;
      expect(touch.has(first)).toBe(false);
    } finally {
      hub.shutdown();
    }
  });
});

function fakeExclaveConnection(exclaveId: string): ExclaveConnection {
  return {
    identity: { exclaveId, remoteAddr: "127.0.0.1:9", userAgent: null, ctx: {} },
    sessionId: "",
    lastActivity: Date.now(),
    send: () => true,
    close: () => {},
    ping: () => {},
  } as unknown as ExclaveConnection;
}
