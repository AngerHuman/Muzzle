/**
 * HITP Phase 1 PR 3: the takeover plane over the REAL exclave mTLS ops wire
 * — the full in-process stack (real Hub server with the browser feature
 * enabled and the composition-root wiring, fake navigator control API).
 * Covers the wire advertisement of browser.request_takeover, the request op
 * end to end (capability gate, idempotent duplicate, uniform shape), the
 * takeover_active gate on other ops, the browser.close exemption, the
 * operator claim/release driven through the composition root's browser
 * service, the value-free operations.claim, and the operations.cancel wire
 * hook releasing the live takeover state.
 */
import { describe, expect, test } from "bun:test";
import { OPERATIONS_CAPABILITY } from "@muzzle/protocol/operations";
import { MESSAGE_TYPE } from "@muzzle/wire";
import type { BrowserService } from "../src/features/browser/service";
import { type BrowserStack, createBrowserStackHarness } from "./browser-stack";

const NAVIGATOR_TOKEN = "test-navigator-token";

const stackHarness = createBrowserStackHarness({
  navigatorToken: NAVIGATOR_TOKEN,
  tempPrefix: "muzzle-browser-takeover-",
});
const { callOp, setupBrowserStack } = stackHarness;

/** Opens a browser session over the wire and returns its session id. */
async function openSession(stack: BrowserStack): Promise<string> {
  const res = await callOp(stack.conn, "browser.open", {});
  expect(res.type).toBe(MESSAGE_TYPE.RESULT);
  return (res.result as { sessionId: string }).sessionId;
}

/** The composition root's live browser service (null when disabled). */
function browserServiceOf(stack: BrowserStack): BrowserService {
  const service = stack.ctx.instance.browserService;
  if (service === null) throw new Error("browser service not wired");
  return service;
}

describe("browser.request_takeover over the wire (HITP PR 3)", () => {
  test("the welcome advertises browser.request_takeover with the browser feature enabled", async () => {
    const stack = await setupBrowserStack({}, { helloCapabilities: [OPERATIONS_CAPABILITY] });
    expect(stack.welcome.capabilities).toContain("browser.request_takeover");
    expect(stack.welcome.capabilities).toContain(OPERATIONS_CAPABILITY);
  });

  test("the request op answers the uniform waiting_human shape and duplicates are idempotent", async () => {
    const stack = await setupBrowserStack({}, { helloCapabilities: [OPERATIONS_CAPABILITY] });
    const sessionId = await openSession(stack);
    const first = await callOp(stack.conn, "browser.request_takeover", {
      sessionId,
      reason: "please solve the captcha",
    });
    expect(first.type).toBe(MESSAGE_TYPE.RESULT);
    const result = first.result as Record<string, unknown>;
    expect(result.status).toBe("waiting_human");
    expect(result.sessionId).toBe(sessionId);
    expect(result.operationId).toMatch(/^op_[0-9a-f]{48}$/);
    expect(typeof result.expiresAt).toBe("string");
    // The live state moved to requested through the real composition root.
    expect(browserServiceOf(stack).getTakeover(sessionId)?.status).toBe("requested");
    // A duplicate returns the SAME operation.
    const second = await callOp(stack.conn, "browser.request_takeover", { sessionId });
    expect(second.type).toBe(MESSAGE_TYPE.RESULT);
    expect((second.result as Record<string, unknown>).operationId).toBe(result.operationId);
  });

  test("an old client without operations.v1 fails closed with approval_required_upgrade_client", async () => {
    const stack = await setupBrowserStack({}, { helloCapabilities: [] });
    const sessionId = await openSession(stack);
    const res = await callOp(stack.conn, "browser.request_takeover", { sessionId });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("approval_required_upgrade_client");
    expect(browserServiceOf(stack).getTakeover(sessionId)?.status).toBe("none");
  });

  test("the takeover_active gate rejects other ops; browser.close stays allowed and cancels the op", async () => {
    const stack = await setupBrowserStack({}, { helloCapabilities: [OPERATIONS_CAPABILITY] });
    const sessionId = await openSession(stack);
    const request = await callOp(stack.conn, "browser.request_takeover", { sessionId });
    const operationId = (request.result as Record<string, unknown>).operationId as string;
    // While requested, a snapshot answers takeover_active.
    const snapshot = await callOp(stack.conn, "browser.snapshot", { sessionId });
    expect(snapshot.type).toBe(MESSAGE_TYPE.ERROR);
    expect(snapshot.code).toBe("takeover_active");
    // browser.request_takeover itself stays allowed (idempotent duplicate).
    const duplicate = await callOp(stack.conn, "browser.request_takeover", { sessionId });
    expect(duplicate.type).toBe(MESSAGE_TYPE.RESULT);
    // browser.close is exempt and cancels the linked operation.
    const close = await callOp(stack.conn, "browser.close", { sessionId });
    expect(close.type).toBe(MESSAGE_TYPE.RESULT);
    const get = await callOp(stack.conn, "operations.get", { operationId });
    expect((get.result as Record<string, unknown>).status).toBe("cancelled");
  });

  test("operator claim and release drive the operation to a value-free consumed claim", async () => {
    const stack = await setupBrowserStack({}, { helloCapabilities: [OPERATIONS_CAPABILITY] });
    const sessionId = await openSession(stack);
    const service = browserServiceOf(stack);
    const request = await callOp(stack.conn, "browser.request_takeover", {
      sessionId,
      reason: "mfa",
    });
    const operationId = (request.result as Record<string, unknown>).operationId as string;
    // The PR 4 REST layer will call these; PR 3 drives them through the
    // composition root's service directly.
    const claim = await service.claimTakeover(sessionId, "operator:ann");
    expect(claim.status).toBe("active");
    expect(service.getTakeover(sessionId)?.status).toBe("active");
    // The fake navigator saw the takeover-state activation.
    expect(stack.navigator.takeoverStateBodies).toEqual([{ sessionId, active: true }]);
    // Agent ops are gated while active.
    const snapshot = await callOp(stack.conn, "browser.snapshot", { sessionId });
    expect(snapshot.code).toBe("takeover_active");
    // The operator releases; the operation becomes ready.
    await service.releaseTakeover(claim.leaseId, "operator:ann");
    expect(service.getTakeover(sessionId)?.status).toBe("none");
    expect(stack.navigator.takeoverStateBodies.map((b) => b.active)).toEqual([true, false]);
    const get = await callOp(stack.conn, "operations.get", { operationId });
    expect((get.result as Record<string, unknown>).status).toBe("ready");
    // The agent claims: the materializer answers value-free release metadata.
    const claimed = await callOp(stack.conn, "operations.claim", { operationId });
    expect(claimed.type).toBe(MESSAGE_TYPE.RESULT);
    const claimResult = claimed.result as Record<string, unknown>;
    expect(claimResult.kind).toBe("browser.takeover");
    expect(claimResult.sessionId).toBe(sessionId);
    expect(claimResult.releasedBy).toBe("operator:ann");
    expect(typeof claimResult.releasedAt).toBe("string");
    expect(Object.keys(claimResult).sort()).toEqual(
      ["kind", "operationId", "releasedAt", "releasedBy", "sessionId"].sort(),
    );
    // Agent ops work again after the release.
    const after = await callOp(stack.conn, "browser.snapshot", { sessionId });
    expect(after.type).toBe(MESSAGE_TYPE.RESULT);
  });

  test("a wire operations.cancel releases the live takeover state through the composition root", async () => {
    const stack = await setupBrowserStack({}, { helloCapabilities: [OPERATIONS_CAPABILITY] });
    const sessionId = await openSession(stack);
    const service = browserServiceOf(stack);
    const request = await callOp(stack.conn, "browser.request_takeover", { sessionId });
    const operationId = (request.result as Record<string, unknown>).operationId as string;
    await service.claimTakeover(sessionId, "operator:ann");
    expect(service.getTakeover(sessionId)?.status).toBe("active");
    // The agent cancels its own operation over the wire: the row is
    // cancelled AND the composition-root hook clears the live takeover.
    const cancel = await callOp(stack.conn, "operations.cancel", { operationId });
    expect(cancel.type).toBe(MESSAGE_TYPE.RESULT);
    expect((cancel.result as Record<string, unknown>).status).toBe("cancelled");
    expect(service.getTakeover(sessionId)?.status).toBe("none");
    expect(service.getTakeover(sessionId)?.leaseId).toBeNull();
    // The navigator side was released best-effort; the session stays open.
    expect(stack.navigator.takeoverStateBodies.map((b) => b.active)).toEqual([true, false]);
    const snapshot = await callOp(stack.conn, "browser.snapshot", { sessionId });
    expect(snapshot.type).toBe(MESSAGE_TYPE.RESULT);
  });
});
