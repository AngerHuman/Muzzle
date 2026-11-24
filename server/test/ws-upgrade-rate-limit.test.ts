import { describe, expect, test } from "bun:test";
import { basicAuth, bearerHeaders, closeCodeFor, useTestServer } from "./helpers";

/**
 * The per-IP credential budget (8 failures / 60 s) guards WS upgrades exactly
 * like HTTP admin requests. Each endpoint gets its own server fixture so the
 * failures of one suite do not spend the other's budget.
 */

describe("enclave WS upgrade rate limit", () => {
  const ctx = useTestServer({}, { login: false });

  test("eight bad Bearer upgrades lock the endpoint with HTTP 429", async () => {
    for (let attempt = 0; attempt < 8; attempt += 1) {
      const closed = await closeCodeFor(`${ctx.wsUrl}/ws/enclave`, bearerHeaders("nope"));
      expect(closed.code).toBe(4401);
      expect(closed.reason).toBe("invalid_token");
    }

    const limited = await fetch(`${ctx.baseUrl}/ws/enclave`);
    expect(limited.status).toBe(429);
    expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);
    const body = (await limited.json()) as { error?: string };
    expect(body.error).toBe("Too many failed attempts. Try again in a minute.");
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
