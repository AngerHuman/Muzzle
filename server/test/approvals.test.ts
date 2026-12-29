import { describe, expect, test } from "bun:test";
import type { ApprovalsListResponse } from "@muzzle/protocol/admin";
import type { OperationSnapshot } from "@muzzle/protocol/operations";
import { createOperation } from "../src/features/operations";
import { adminWsUrl, connectWs, isType, useTestServer } from "./helpers";

/**
 * Full-server e2e for the approvals admin plane (0.10.0 PR 2): the REST queue
 * and decide through the real HTTP stack (real session-cookie auth, real
 * Origin headers) and the admin WS snapshot's pendingApprovals.
 *
 * REQUIRES THE app.ts WIRING from the PR 2 Agent-A chunk report:
 *   1. `registerApprovalsRoutes(router, { db, auth, config, operations: operationsDeps })`
 *   2. the AdminBus approvals source (snapshot pendingApprovals), and
 *   3. `operationsDeps.adminEvents` / `operationsDeps.projectOperation`.
 * Until the composition root wires those, every `/api/approvals` call answers
 * 404 and the WS snapshot carries no `pendingApprovals` — the tests below
 * fail with exactly that signature, not with a feature defect. The
 * feature-level suites (`src/features/approvals/*.test.ts`,
 * `src/features/hub/*.test.ts`) pin the same behavior without the wiring.
 */

const ctx = useTestServer();

/** Mints one approval-gated operation straight through the operations seam. */
function mintWaitingOperation(summary = "sudo systemctl restart nginx") {
  return createOperation(ctx.instance.operations, {
    exclaveId: "ex_e2e",
    sessionId: null,
    kind: "sudo.exec",
    requiresApproval: true,
    requestPayload: { mint: crypto.randomUUID() },
    summary,
    details: {},
    initialStatus: "waiting_human",
  }).operation;
}

/** A cookie-auth API call carrying the browser's same-origin Origin. */
function cookieApi(path: string, init: RequestInit = {}, origin: string | null = ctx.baseUrl) {
  const headers = new Headers(init.headers);
  headers.set("cookie", ctx.cookie);
  if (origin !== null) headers.set("origin", origin);
  if (init.body && !headers.has("content-type")) {
    headers.set("content-type", "application/json");
  }
  return fetch(`${ctx.baseUrl}${path}`, { ...init, headers });
}

describe("approvals e2e: REST queue and decide (cookie auth)", () => {
  test("GET /api/approvals lists the waiting operation through the bounded projection", async () => {
    const operation = mintWaitingOperation();
    const response = await cookieApi("/api/approvals");
    expect(response.status).toBe(200);
    const body = (await response.json()) as ApprovalsListResponse;
    const item = body.approvals.find((a) => a.operationId === operation.id);
    expect(item).toBeDefined();
    expect(item?.kind).toBe("sudo.exec");
    expect(item?.status).toBe("waiting_human");
    expect(item?.requiresApproval).toBe(true);
  });

  test("GET /api/approvals/:id returns the operation snapshot", async () => {
    const operation = mintWaitingOperation();
    const response = await cookieApi(`/api/approvals/${operation.id}`);
    expect(response.status).toBe(200);
    const snapshot = (await response.json()) as OperationSnapshot;
    expect(snapshot.operationId).toBe(operation.id);
    expect(snapshot.status).toBe("waiting_human");
  });

  test("POST decide without an Origin is refused 403 (strict CSRF)", async () => {
    const operation = mintWaitingOperation();
    const response = await cookieApi(
      `/api/approvals/${operation.id}/decide`,
      { method: "POST", body: JSON.stringify({ decision: "approve" }) },
      null,
    );
    expect(response.status).toBe(403);
  });

  test("POST decide with a cross Origin is refused 403", async () => {
    const operation = mintWaitingOperation();
    const response = await cookieApi(
      `/api/approvals/${operation.id}/decide`,
      { method: "POST", body: JSON.stringify({ decision: "approve" }) },
      "https://evil.example",
    );
    expect(response.status).toBe(403);
  });

  test("POST decide with a same-origin Origin approves; a replay answers 409", async () => {
    const operation = mintWaitingOperation();
    const decided = await cookieApi(`/api/approvals/${operation.id}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision: "approve", note: "e2e ok" }),
    });
    expect(decided.status).toBe(200);
    const snapshot = (await decided.json()) as OperationSnapshot;
    expect(snapshot.status).toBe("ready");
    expect(snapshot.decisionNote).toBe("e2e ok");

    const replay = await cookieApi(`/api/approvals/${operation.id}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision: "deny" }),
    });
    expect(replay.status).toBe(409);
    const body = (await replay.json()) as Record<string, unknown>;
    expect(body.code).toBe("operation_conflict");
    expect(body.status).toBe("ready");
  });

  test("a Bearer decide without a cookie skips the Origin check", async () => {
    const operation = mintWaitingOperation();
    const response = await ctx.api(`/api/approvals/${operation.id}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision: "deny" }),
    });
    expect(response.status).toBe(200);
    const snapshot = (await response.json()) as OperationSnapshot;
    expect(snapshot.status).toBe("denied");
  });

  test("an unknown id answers 404 on both the read and the decide", async () => {
    const unknown = "op_000000000000000000000000000000000000000000000000";
    expect((await cookieApi(`/api/approvals/${unknown}`)).status).toBe(404);
    expect(
      (
        await cookieApi(`/api/approvals/${unknown}/decide`, {
          method: "POST",
          body: JSON.stringify({ decision: "approve" }),
        })
      ).status,
    ).toBe(404);
  });
});

describe("approvals e2e: admin WS snapshot pendingApprovals", () => {
  test("the snapshot carries the waiting approvals through the bounded projection", async () => {
    const operation = mintWaitingOperation("sudo e2e snapshot probe");
    const admin = connectWs(adminWsUrl(ctx), {
      headers: { cookie: ctx.cookie, origin: ctx.baseUrl },
    });
    try {
      await admin.opened;
      const snapshot = await admin.waitFor<{
        type: string;
        pendingApprovals?: Array<{ operationId: string; summary: string }>;
      }>((message) => isType(message, "snapshot"));
      const pending = snapshot.pendingApprovals ?? [];
      const item = pending.find((a) => a.operationId === operation.id);
      expect(item).toBeDefined();
      expect(item?.summary).toBe("sudo e2e snapshot probe");
    } finally {
      admin.close();
    }
  });
});
