import { describe, expect, test } from "bun:test";
import { basicAuth, closeCodeForExclave, useTestServer } from "./helpers";

/**
 * The per-IP credential budget (8 failures / 60 s) guards the exclave mTLS
 * TCP listener exactly like HTTP admin requests. Each endpoint gets its own
 * server fixture so the failures of one suite do not spend the other's budget.
 */

describe("exclave TCP rate limit", () => {
  const ctx = useTestServer();

  test("eight bad client certificates lock the listener for the IP", async () => {
    const built = await ctx.buildMockExclave();

    for (let attempt = 0; attempt < 8; attempt += 1) {
      const closed = await closeCodeForExclave(ctx, built.credentials, { noClientCert: true });
      expect(closed.code).toBe(4401);
      expect(closed.reason).toBe("invalid_certificate");
    }

    // Once limited, even a valid certificate is dropped at open: the socket
    // closes without a bye frame (observed as an abnormal close, 1006).
    const limited = await closeCodeForExclave(ctx, built.credentials);
    expect(limited.code).toBe(1006);
  });
});

describe("admin WS upgrade rate limit", () => {
  const ctx = useTestServer({}, { login: false });

  test("eight bad Basic attempts lock the endpoint with HTTP 429", async () => {
    for (let attempt = 0; attempt < 8; attempt += 1) {
      const response = await fetch(`${ctx.baseUrl}/ws/admin`, {
        headers: { authorization: basicAuth("definitely-wrong") },
      });
      expect(response.status).toBe(401);
    }

    const limited = await fetch(`${ctx.baseUrl}/ws/admin`);
    expect(limited.status).toBe(429);
    expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);
  });
});
