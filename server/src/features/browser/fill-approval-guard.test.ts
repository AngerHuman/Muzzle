import { describe, expect, test } from "bun:test";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import type { OpsPeer } from "../../core/ops";
import { insertSecretRow, validateSecretCreate } from "../secrets";
import { createBrowserOpsHandler } from "./ops";
import type { BrowserService, BrowserSession } from "./service";

/**
 * The browser.fill_secret PR 2 fail-closed guard at the ops-handler level:
 * an approval-gated secret is refused with the stable reason
 * `browser_approval_pending` — code `approval_not_supported` for a peer that
 * advertised operations.v1, `approval_required_upgrade_client` for an old
 * client — and the navigator never receives any secret material. PR 3
 * replaces this guard with the full secret.browser approval flow.
 */

const EXCLAVE = "ex_browser_guard";
const HUB_SESSION = "hub_session_1";
const SESSION_ID = "sess_guard1";
const SECRET_PASSWORD = "sk-proj-browser-guard-password";
const OPS_CAPABILITY = "operations.v1";

let opIdCounter = 1;

interface FakePeer {
  conn: OpsPeer;
  sent: Array<Record<string, unknown>>;
}

function makePeer(capabilities: readonly string[] | undefined): FakePeer {
  const sent: Array<Record<string, unknown>> = [];
  const conn: OpsPeer = {
    identity: { exclaveId: EXCLAVE },
    sessionId: HUB_SESSION,
    ...(capabilities !== undefined ? { helloCapabilities: capabilities } : {}),
    send: (payload: unknown) => {
      sent.push(payload as Record<string, unknown>);
      return true;
    },
  };
  return { conn, sent };
}

/** A minimal BrowserService fake: one active session, a live HTTPS URL, a fill spy. */
function makeFakeService(fillCalls: Array<unknown>): BrowserService {
  const session = {
    sessionId: SESSION_ID,
    grantExpiresAt: Date.now() + 60_000,
    status: "active",
  } as unknown as BrowserSession;
  const fake = {
    ready: () => ({ ok: true }),
    getForCaller: (sessionId: string, exclaveId: string, hubSessionId: string) =>
      sessionId === SESSION_ID && exclaveId === EXCLAVE && hubSessionId === HUB_SESSION
        ? session
        : undefined,
    touch: () => {},
    navigator: {
      getCurrentUrl: async () => ({ url: "https://login.test/" }),
      fillSecret: async (...args: unknown[]) => {
        fillCalls.push(args);
        return { filled: ["password"], status: "ok" };
      },
    },
    recordFillSecret: () => ({ ok: true }),
  };
  return fake as unknown as BrowserService;
}

function makeDb(withGatedSecret: boolean) {
  const db = openDatabase(":memory:");
  const row = insertSecretRow(
    db,
    validateSecretCreate({
      key: "gated_login",
      type: "login",
      data: { type: "login", username: "alice", password: SECRET_PASSWORD },
      ...(withGatedSecret ? { requireApproval: true } : {}),
    }),
  );
  return { db, secretId: row.id };
}

async function callFillSecret(
  db: ReturnType<typeof openDatabase>,
  peer: FakePeer,
  fillCalls: Array<unknown>,
) {
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const handler = createBrowserOpsHandler(db, config, makeFakeService(fillCalls));
  const opId = opIdCounter++;
  const outcome = await handler.handle(peer.conn, {
    type: "op",
    opId,
    method: "browser.fill_secret",
    params: { sessionId: SESSION_ID, secretKey: "gated_login" },
  });
  const frame = peer.sent[peer.sent.length - 1] as Record<string, unknown>;
  return { outcome, frame };
}

describe("browser.fill_secret approval guard (handler level)", () => {
  test("a peer with operations.v1 gets approval_not_supported with reason browser_approval_pending", async () => {
    const { db } = makeDb(true);
    const peer = makePeer([OPS_CAPABILITY]);
    const fillCalls: Array<unknown> = [];

    const { frame } = await callFillSecret(db, peer, fillCalls);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("approval_not_supported");
    expect((frame.details as Record<string, unknown>).reason).toBe("browser_approval_pending");
    // No secret material in the frame, and the navigator was never asked.
    expect(JSON.stringify(frame)).not.toContain(SECRET_PASSWORD);
    expect(fillCalls).toHaveLength(0);
    db.close();
  });

  test("an old client (no operations.v1) gets approval_required_upgrade_client, same reason", async () => {
    const { db } = makeDb(true);
    const peer = makePeer([]);
    const fillCalls: Array<unknown> = [];

    const { frame } = await callFillSecret(db, peer, fillCalls);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("approval_required_upgrade_client");
    expect((frame.details as Record<string, unknown>).reason).toBe("browser_approval_pending");
    expect(JSON.stringify(frame)).not.toContain(SECRET_PASSWORD);
    expect(fillCalls).toHaveLength(0);

    // Absent HELLO capabilities fail the same way.
    const peerNoHello = makePeer(undefined);
    const second = await callFillSecret(db, peerNoHello, fillCalls);
    expect(second.frame.type).toBe("err");
    expect(second.frame.code).toBe("approval_required_upgrade_client");
    expect(fillCalls).toHaveLength(0);
    db.close();
  });

  test("a non-gated secret still fills (the guard is scoped to require_approval = 1)", async () => {
    const { db } = makeDb(false);
    const peer = makePeer([OPS_CAPABILITY]);
    const fillCalls: Array<unknown> = [];

    const { frame } = await callFillSecret(db, peer, fillCalls);
    expect(frame.type).toBe("ok");
    expect(fillCalls).toHaveLength(1);
    db.close();
  });
});
