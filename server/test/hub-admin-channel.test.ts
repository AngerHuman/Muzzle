/**
 * Hub admin-channel failure algebra, driven directly against the domain with
 * fake channels: the real-socket tests cannot make a server-side send fail,
 * and a failed send is exactly where the zombie-feed bug lived (channel
 * forgotten while the socket kept pinging).
 */

import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import type { ServerConfig } from "../src/core/config";
import { openDatabase } from "../src/core/db";
import { ADMIN_REQUESTS_PER_WINDOW } from "../src/features/hub/admin-requests";
import type { AdminChannel, ExclaveConnection } from "../src/features/hub/ports";
import { Hub } from "../src/features/hub/service";

class FakeAdminChannel implements AdminChannel {
  frames: Record<string, unknown>[] = [];
  closed: { code: number; reason: string } | null = null;
  sendOk = true;

  send(payload: unknown): boolean {
    if (!this.sendOk) return false;
    this.frames.push(payload as Record<string, unknown>);
    return true;
  }

  close(code: number, reason: string): void {
    this.closed = { code, reason };
  }

  ping(): void {}

  types(): string[] {
    return this.frames.map((frame) => String(frame.type));
  }
}

function makeHubWithDb(): { hub: Hub; db: Database } {
  const config = {
    heartbeatIntervalMs: 30_000,
    sessionTimeoutMs: 90_000,
    sessionStaleMs: 60_000,
  } as unknown as ServerConfig;
  const db = openDatabase(":memory:");
  return { hub: new Hub(db, config), db };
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
      hub.broadcast({ type: "exclave.connected", exclaveId: "ex_1" });

      // Honest death: closed with a code, not silently dropped from the map
      // while the socket keeps answering keepalives.
      expect(channel.closed).toEqual({ code: 1001, reason: "send_failed" });
    } finally {
      hub.shutdown();
    }
  });

  test("requests after an eviction are answered, not swallowed", () => {
    const hub = makeHub();
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);
      channel.sendOk = false;
      hub.broadcast({ type: "exclave.connected", exclaveId: "ex_1" });
      expect(channel.closed).not.toBeNull();

      // Client survived the close race and asks anyway: it gets a fresh
      // baseline plus the real answer to its request.
      channel.frames = [];
      channel.sendOk = true;
      hub.request(channel, { type: "sessions.get", exclaveId: "ex_missing" });

      expect(channel.types()).toContain("snapshot");
      const error = channel.frames.find((frame) => frame.type === "admin.error");
      expect(error).toMatchObject({
        for: "sessions.get",
        code: "not_found",
        exclaveId: "ex_missing",
      });
    } finally {
      hub.shutdown();
    }
  });

  test("unknown frames on an evicted channel do not re-arm it", () => {
    const hub = makeHub();
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);
      channel.sendOk = false;
      hub.broadcast({ type: "exclave.connected", exclaveId: "ex_1" });

      channel.frames = [];
      channel.sendOk = true;
      hub.request(channel, { type: "bogus" });
      expect(channel.frames).toEqual([]); // no snapshot for unrecognized junk

      hub.request(channel, { type: "resync" });
      expect(channel.types()).toEqual(["snapshot"]); // re-arm answers in full
    } finally {
      hub.shutdown();
    }
  });

  test("a dropped request response closes the channel honestly", () => {
    const hub = makeHub();
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);

      // The answer to `sessions.get` cannot leave: that is a broken feed,
      // not a consumer problem — close, don't strand "Loading…".
      channel.sendOk = false;
      hub.request(channel, { type: "sessions.get", exclaveId: "ex_missing" });
      expect(channel.closed).toEqual({ code: 1001, reason: "send_failed" });

      // Surviving client asks again after the close lands: clean re-arm.
      channel.frames = [];
      channel.sendOk = true;
      hub.request(channel, { type: "resync" });
      expect(channel.types()).toEqual(["snapshot"]);
    } finally {
      hub.shutdown();
    }
  });

  test("logs.page echoes the filter and cursor it was drafted under", () => {
    const hub = makeHub();
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);
      hub.request(channel, {
        type: "logs.subscribe",
        exclaveId: null,
        status: "err",
        limit: 50,
      });

      const page = channel.frames.find((frame) => frame.type === "logs.page");
      expect(page).toMatchObject({
        filter: { exclaveId: null, status: "err" },
        before: null, // baseline: the client replaces its table
        entries: [],
        oldestId: null,
        hasMore: false,
      });

      // An older page echoes its numeric cursor: the client merges those.
      channel.frames = [];
      hub.request(channel, { type: "logs.more", before: 5, limit: 50 });
      const more = channel.frames.find((frame) => frame.type === "logs.page");
      expect(more).toMatchObject({ before: 5 });
    } finally {
      hub.shutdown();
    }
  });

  test("a rate-limited sessions.get echoes the exclaveId for routing", () => {
    const hub = makeHub();
    try {
      const channel = new FakeAdminChannel();
      hub.subscribe(channel);
      for (let index = 0; index < ADMIN_REQUESTS_PER_WINDOW; index += 1) {
        hub.request(channel, { type: "resync" });
      }
      channel.frames = [];
      hub.request(channel, { type: "sessions.get", exclaveId: "ex_1" });

      const error = channel.frames.find((frame) => frame.type === "admin.error");
      expect(error).toMatchObject({
        for: "sessions.get",
        code: "rate_limited",
        exclaveId: "ex_1",
      });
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
      const touch = (hub as unknown as { lastTouch: Map<unknown, number> }).lastTouch;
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
