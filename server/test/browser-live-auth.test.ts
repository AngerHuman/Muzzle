/**
 * HITP Phase 1 PR 4: the live-view ticket store and the session-access seam
 * unit tests — mint shape, single-use atomic consume, session/operator
 * binding, expiry, revocation on session close, and the Phase 1 admin-only
 * authorizeSessionAccess decision.
 */
import { describe, expect, test } from "bun:test";
import {
  authorizeSessionAccess,
  LIVE_TICKET_RE,
  LIVE_TICKET_STORE_CAP,
  LIVE_TICKET_TTL_MS,
  LiveTicketStore,
} from "../src/features/browser/takeover-auth";

describe("LiveTicketStore", () => {
  test("mint returns a 256-bit hex ticket and an ISO expiry one TTL out", () => {
    const now = 1_000_000;
    const store = new LiveTicketStore({ now: () => now });
    const minted = store.mint("bs_1", "operator");
    expect(LIVE_TICKET_RE.test(minted.ticket)).toBe(true);
    expect(minted.ticket).toHaveLength(64);
    expect(Date.parse(minted.expiresAt)).toBe(now + LIVE_TICKET_TTL_MS);
    store.stop();
  });

  test("minted tickets are unique", () => {
    const store = new LiveTicketStore();
    const a = store.mint("bs_1", "operator");
    const b = store.mint("bs_1", "operator");
    expect(a.ticket).not.toBe(b.ticket);
    store.stop();
  });

  test("consume succeeds once, then the replay fails (atomic consume-once)", () => {
    const store = new LiveTicketStore();
    const { ticket } = store.mint("bs_1", "operator");
    expect(store.consume(ticket, "bs_1", "operator")).toBe(true);
    expect(store.consume(ticket, "bs_1", "operator")).toBe(false);
    store.stop();
  });

  test("a wrong session burns the ticket and fails", () => {
    const store = new LiveTicketStore();
    const { ticket } = store.mint("bs_1", "operator");
    expect(store.consume(ticket, "bs_2", "operator")).toBe(false);
    // The failed presentation consumed it — the right session cannot reuse it.
    expect(store.consume(ticket, "bs_1", "operator")).toBe(false);
    store.stop();
  });

  test("a wrong operator burns the ticket and fails", () => {
    const store = new LiveTicketStore();
    const { ticket } = store.mint("bs_1", "operator");
    expect(store.consume(ticket, "bs_1", "intruder")).toBe(false);
    expect(store.consume(ticket, "bs_1", "operator")).toBe(false);
    store.stop();
  });

  test("an unknown ticket fails", () => {
    const store = new LiveTicketStore();
    expect(store.consume("0".repeat(64), "bs_1", "operator")).toBe(false);
    store.stop();
  });

  test("an expired ticket fails", () => {
    let now = 1_000_000;
    const store = new LiveTicketStore({ now: () => now, ttlMs: 1_000 });
    const { ticket } = store.mint("bs_1", "operator");
    now += 1_001;
    expect(store.consume(ticket, "bs_1", "operator")).toBe(false);
    store.stop();
  });

  test("revokeSession invalidates every pending ticket of the session", () => {
    const store = new LiveTicketStore();
    const mine = store.mint("bs_1", "operator");
    const other = store.mint("bs_2", "operator");
    store.revokeSession("bs_1");
    expect(store.consume(mine.ticket, "bs_1", "operator")).toBe(false);
    expect(store.consume(other.ticket, "bs_2", "operator")).toBe(true);
    store.stop();
  });

  test("pendingCount counts only live tickets, optionally per session", () => {
    let now = 1_000_000;
    const store = new LiveTicketStore({ now: () => now, ttlMs: 1_000 });
    store.mint("bs_1", "operator");
    store.mint("bs_1", "operator");
    store.mint("bs_2", "operator");
    expect(store.pendingCount()).toBe(3);
    expect(store.pendingCount("bs_1")).toBe(2);
    now += 1_001;
    expect(store.pendingCount()).toBe(0);
    store.stop();
  });

  test("stop clears every pending ticket", () => {
    const store = new LiveTicketStore();
    const { ticket } = store.mint("bs_1", "operator");
    store.stop();
    expect(store.consume(ticket, "bs_1", "operator")).toBe(false);
  });

  test("the store is bounded: beyond the cap the oldest ticket is evicted", () => {
    const store = new LiveTicketStore();
    const first = store.mint("bs_1", "operator");
    for (let i = 0; i < LIVE_TICKET_STORE_CAP; i += 1) {
      store.mint("bs_1", "operator");
    }
    expect(store.pendingCount()).toBe(LIVE_TICKET_STORE_CAP);
    // The oldest ticket was evicted; the newest still consumes.
    expect(store.consume(first.ticket, "bs_1", "operator")).toBe(false);
    store.stop();
  });
});

describe("authorizeSessionAccess (Phase 1 admin-only seam)", () => {
  test("the administrator role is authorized for any session", () => {
    const decision = authorizeSessionAccess({ name: "admin", role: "Administrator" }, "bs_any");
    expect(decision).toEqual({ allow: true });
  });

  test("any other role is denied with a stable machine-readable reason", () => {
    const decision = authorizeSessionAccess({ name: "viewer", role: "Viewer" }, "bs_any");
    expect(decision.allow).toBe(false);
    expect(decision.reason).toBe("role_not_authorized");
  });
});
