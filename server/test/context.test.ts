import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import {
  appContext,
  currentContext,
  newRequestId,
  withAppContext,
  withSocketContext,
} from "../src/core/context";
import { makeTestServer, type TestContext } from "./helpers";

describe("context: AsyncLocalStorage primitives", () => {
  test("withAppContext propagates through awaits and restores afterwards", async () => {
    expect(currentContext()).toBeUndefined();

    const ctx = { kind: "http" as const, requestId: newRequestId() };
    const seen = await withAppContext(ctx, async () => {
      await Bun.sleep(1);
      return currentContext();
    });

    expect(seen).toBe(ctx);
    expect(appContext.getStore()).toBeUndefined();
  });

  test("nested runs stay isolated", () => {
    withAppContext({ kind: "http", requestId: "outer" }, () => {
      expect(currentContext()?.requestId).toBe("outer");

      withAppContext({ kind: "http", requestId: "inner" }, () => {
        expect(currentContext()?.requestId).toBe("inner");
      });

      expect(currentContext()?.requestId).toBe("outer");
    });
  });

  test("withSocketContext re-enters a socket's context without leaking", () => {
    const ctx = {
      kind: "ws" as const,
      requestId: "ws-1",
      enclaveId: "cl_ws",
      sessionId: "session_ws",
    };

    expect(withSocketContext({ data: { ctx } }, () => currentContext())).toBe(ctx);
    expect(appContext.getStore()).toBeUndefined();
    expect(withSocketContext({ data: {} }, () => currentContext())).toBeUndefined();
  });
});

describe("context: HTTP request scope", () => {
  let ctx: TestContext;

  beforeAll(async () => {
    ctx = await makeTestServer();
  });

  afterAll(async () => {
    await ctx.cleanup();
  });

  beforeEach(async () => {
    await ctx.login();
  });

  test("API responses carry a fresh x-request-id from the request context", async () => {
    const first = await ctx.api("/api/secrets");
    const second = await ctx.api("/api/secrets");

    const firstId = first.headers.get("x-request-id");
    const secondId = second.headers.get("x-request-id");

    expect(firstId).toBeTruthy();
    expect(secondId).toBeTruthy();
    expect(secondId).not.toBe(firstId);
  });

  test("error responses keep the request's x-request-id", async () => {
    const response = await ctx.api("/api/enclaves/cl_missing");

    expect(response.status).toBe(404);
    expect(response.headers.get("x-request-id")).toBeTruthy();
  });

  test("static responses do not carry x-request-id", async () => {
    const response = await fetch(`${ctx.baseUrl}/`);

    expect(response.ok).toBe(true);
    expect(response.headers.get("x-request-id")).toBeNull();
  });
});
